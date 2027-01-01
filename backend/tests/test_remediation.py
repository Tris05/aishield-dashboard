"""The whole fix flow through the API: generate, review, decide and push. Gemini is replaced, Git is real."""
import json, os, subprocess, tempfile, time, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main as main_module
from app.main import app
from app.services import gemini, patching, remediation
from fakes import FakeDB

APP = ('import json\nAPI_KEY = "sk-' 'proj-abcdefghijklmnop1234"\n\n\ndef page(answer):\n    return f"<p>{answer}</p>"\n\n\n'
       'def run(command):\n    return json.dumps(command)\n\n\ndef find(db, name):\n    return db.execute(f"SELECT * FROM t WHERE n = \'{name}\'")\n')
UTIL = "import requests\r\n\r\n\r\ndef load(url):\r\n    return requests.get(url, verify=False).text\r\n"
FINDINGS = [
    {"id": "html", "title": "Model output in HTML", "severity": "high", "category": "llm-application-security", "path": "src/app.py", "line": 6, "fix_spec": "unsafe-llm-output"},
    {"id": "html2", "title": "Same line, other scanner", "severity": "medium", "category": "sast", "path": "src/app.py", "line": 6, "cwe": "CWE-79"},
    {"id": "sql", "title": "SQL injection", "severity": "high", "category": "sast", "path": "src/app.py", "line": 14, "cwe": "CWE-89"},
    {"id": "key", "title": "Hardcoded key", "severity": "critical", "category": "secrets", "path": "src/app.py", "line": 2, "cwe": "CWE-798"},
    {"id": "tls", "title": "TLS off", "severity": "medium", "category": "sast", "path": "src/util.py", "line": 5, "cwe": "CWE-295"},
    {"id": "dep", "title": "CVE-2025-0002 in lodash", "severity": "high", "category": "dependency", "path": "package-lock.json", "line": None, "package": "lodash", "installed_version": "4.17.0", "fixed_version": "4.17.21"},
    {"id": "req", "title": "CVE-2024-35195 in requests", "severity": "medium", "category": "dependency", "path": "requirements.txt", "line": None, "package": "requests", "installed_version": "2.31.0", "fixed_version": "2.32.0"},
    {"id": "low", "title": "Low", "severity": "low", "category": "sast", "path": "src/app.py", "line": 1},
    {"id": "ci", "title": "CI", "severity": "high", "category": "sast", "path": ".gitlab-ci.yml", "line": 1},
    {"id": "env", "title": "Env", "severity": "high", "category": "secrets", "path": "config.yaml", "line": 1},
]
IMPORT = {"search": "import json\n", "replace": "import json\nimport os\n"}
FIXES = {
    "Model output in HTML": [{"search": "import json\n", "replace": "import json\nfrom html import escape\n"}, {"search": "<p>{answer}</p>", "replace": "<p>{escape(answer)}</p>"}],
    "SQL injection": [{"search": "db.execute(f\"SELECT * FROM t WHERE n = '{name}'\")", "replace": 'db.execute("SELECT * FROM t WHERE n = ?", (name,))'}],
    "Hardcoded key": [IMPORT, {"search": 'API_KEY = "__AISHIELD_SECRET_1__"', "replace": 'API_KEY = os.environ["API_KEY"]'}],
    "TLS off": [{"search": "requests.get(url, verify=False)", "replace": "requests.get(url, timeout=10)"}],
}
REQUIREMENTS = "flask==3.0.0\nrequests==2.31.0  # http\n"
NO_GIT_CONFIG = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def answer(edits, status="fix"):
    return json.dumps({"status": status, "explanation": "Why.", "risk": "Little.", "edits": edits})


def git(folder, *args):
    done = subprocess.run(["git", *args], cwd=folder, capture_output=True, env=NO_GIT_CONFIG)
    assert done.returncode == 0, done.stderr
    return done.stdout


class FlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        work = Path(cls.folder.name, "work")
        (work / "src").mkdir(parents=True)
        (work / "src/app.py").write_bytes(APP.encode())
        (work / "src/util.py").write_bytes(UTIL.encode())
        (work / "requirements.txt").write_bytes(REQUIREMENTS.encode())
        (work / ".gitattributes").write_bytes(b"* text eol=crlf\n*.py -text\n")
        git(work, "init", "-q", "-b", "main")
        git(work, "add", "-A")
        git(work, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "first")
        cls.commit = git(work, "rev-parse", "HEAD").decode().strip()
        cls.template = work

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def setUp(self):
        self.remote = tempfile.mkdtemp(dir=self.folder.name)
        git(self.remote, "clone", "-q", "--bare", str(self.template), "repo.git")
        git(Path(self.remote, "repo.git"), "config", "uploadpack.allowFilter", "true")
        self.db, self.client, self.calls = FakeDB(), TestClient(app), []
        self.reply = lambda instructions, messages: answer(FIXES[json.loads(messages[0][1])["findings"][0]["title"]])

        self.levels = []

        def call(instructions, messages, level):
            self.levels.append(level)
            self.calls.append((instructions, [tuple(m) for m in messages]))
            return self.reply(instructions, messages)

        real_git = patching.run_git

        def local_git(args, *rest, **more):
            url = Path(self.remote, "repo.git").as_uri()
            args = [url if a.startswith("https://github.com/") else a.replace("protocol.file.allow=never", "protocol.file.allow=always") for a in args]
            return real_git(args, *rest, **more)

        def fetch(url, commit, path, token=""):
            self.token = token
            return {"src/app.py": APP, "src/util.py": UTIL, "requirements.txt": REQUIREMENTS}[path]

        for target, name, value in [(main_module, "get_database", lambda: self.db), (gemini, "call_model", call), (patching, "run_git", local_git), (remediation, "fetch_source", fetch)]:
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, value in [("ingest_token", "test-ingest-token"), ("gemini_api_key", "test"), ("gitlab_verification_project_id", "")]:
            patcher = patch(f"app.config.settings.{name}", value)
            patcher.start()
            self.addCleanup(patcher.stop)
        uploaded = self.client.post("/api/v1/scans/upload", headers={"Authorization": "Bearer test-ingest-token"},
                                    json={"repository_url": "https://github.com/acme/demo", "branch": "main", "commit_sha": self.commit, "report": {"findings": FINDINGS}})
        self.view = uploaded.json()["dashboard_url"].rsplit("/", 1)[-1]
        self.headers = {"X-AIShield-Viewer-Token": self.view}

    def open(self, ids=None):
        made = self.client.post(f"/api/v1/public/scans/{self.view}/remediation/sessions", json={"consent": True, "finding_ids": ids or []})
        self.assertEqual(made.status_code, 200, made.text)
        self.session = made.json()["session_id"]
        return self.generate()

    def generate(self, **body):
        started = self.client.post(f"/api/v1/remediation/sessions/{self.session}/generate", json=body, headers=self.headers)
        self.assertEqual(started.status_code, 202, started.text)
        return self.wait()

    def wait(self):
        for _ in range(200):
            state = self.client.get(f"/api/v1/remediation/sessions/{self.session}", headers=self.headers).json()
            if not state["pending"]:
                return {p["finding_id"]: p for p in state["proposals"]}
            time.sleep(0.02)
        self.fail("Generation did not finish")

    def decide(self, **decisions):
        return self.client.patch(f"/api/v1/remediation/sessions/{self.session}/decisions", json={"decisions": decisions}, headers=self.headers)

    def push(self, branch="aishield/fix"):
        return self.client.post(f"/api/v1/remediation/sessions/{self.session}/apply", json={"git_token": "secret-token-123", "branch_name": branch}, headers=self.headers)

    def file(self, branch, path):
        return git(Path(self.remote, "repo.git"), "cat-file", "blob", f"{branch}:{path}").decode()

    def test_all_fixes_reach_one_commit_on_a_new_branch(self):
        found = self.open()
        self.assertEqual({k: p["status"] for k, p in found.items()}, dict.fromkeys(["html", "sql", "key", "tls", "req"], "proposed"))
        self.assertEqual(len(self.calls), 4, "a package update does not use Gemini")
        self.assertEqual(sorted(found["html"]["finding_ids"]), ["html", "html2"])
        self.assertEqual(self.decide(**{p["fix_id"]: "accepted" for p in found.values()}).status_code, 200)
        done = self.push()
        self.assertEqual(done.status_code, 200, done.text)
        self.assertEqual(done.json()["changed_files"], ["requirements.txt", "src/app.py", "src/util.py"])
        self.assertEqual(self.file("aishield/fix", "requirements.txt"), "flask==3.0.0\nrequests==2.32.0  # http\n")
        text = self.file("aishield/fix", "src/app.py")
        compile(text, "app.py", "exec")
        for part in ("import os\n", "from html import escape\n", "escape(answer)", 'WHERE n = ?", (name,)', 'os.environ["API_KEY"]'):
            self.assertEqual(text.count(part), 1, part)
        self.assertNotIn("sk-proj", text)
        self.assertEqual(self.file("aishield/fix", "src/util.py"), UTIL.replace("verify=False", "timeout=10"))
        log = git(Path(self.remote, "repo.git"), "log", "--format=%P|%an|%B", "-1", "aishield/fix").decode()
        self.assertTrue(log.startswith(f"{self.commit}|AIShield Bot|fix(security)"), log)
        self.assertEqual({p["status"] for p in self.wait().values()}, {"pushed"})

    def test_secrets_reach_neither_gemini_nor_the_database(self):
        found = self.open()
        self.assertIn("__AISHIELD_SECRET_1__", found["key"]["patch"])
        self.assertTrue(any("provider" in n for n in found["key"]["notes"]))
        self.assertNotIn("sk-proj", repr(self.calls) + repr(self.db.fix_proposals.docs) + repr(self.db.remediation_sessions.docs))

    def test_gemini_gets_the_matching_guide_and_the_whole_small_file(self):
        self.open(["sql"])
        instructions, messages = self.calls[0]
        self.assertIn("FIX GUIDE: sql-injection", instructions)
        self.assertNotIn("FIX GUIDE: command-injection", instructions)
        request = json.loads(messages[0][1])
        self.assertTrue(request["source_is_complete_file"])
        self.assertIn("db.execute", request["flagged_line"])

    def test_a_refused_answer_is_corrected_once(self):
        replies = [answer([{"search": "not there", "replace": "x"}]), answer(FIXES["SQL injection"])]
        self.reply = lambda i, m: replies.pop(0)
        self.assertEqual(self.open(["sql"])["sql"]["status"], "proposed")
        self.assertEqual([r for r, _ in self.calls[1][1]], ["user", "model", "user"])
        self.assertIn("does not occur", self.calls[1][1][2][1])

    def test_unusable_answers_end_with_a_clear_reason(self):
        for reply, words in [("sorry, I cannot", "not valid JSON"), ("", "empty answer"), ('{"status":"fix"', "not valid JSON"), (answer([]), "No edits"),
                             (answer([{"search": "    return json.dumps(command)", "replace": "    return eval(command)"}]), "runs text as code")]:
            with self.subTest(words):
                self.setUp()
                self.reply = lambda i, m, reply=reply: reply
                result = self.open(["sql"])["sql"]
                self.assertEqual((result["status"], result["patch"], len(self.calls)), ("failed", "", 2))
                self.assertIn(words, result["validation_message"])

    def test_no_safe_fix_is_shown_with_its_explanation_and_can_be_repeated(self):
        self.reply = lambda i, m: answer([], "no_safe_fix")
        result = self.open(["sql"])["sql"]
        self.assertEqual((result["status"], result["explanation"]), ("manual", "Why."))
        self.reply = lambda i, m: answer(FIXES["SQL injection"])
        self.assertEqual(self.generate(finding_ids=["sql"])["sql"]["status"], "proposed")
        self.generate(finding_ids=["sql"])
        self.assertEqual(len(self.calls), 2, "a finished proposal is not generated again")

    def test_another_finding_joins_the_same_session_and_the_token_is_not_stored(self):
        self.open(["sql"])
        self.assertEqual(set(self.generate(finding_ids=["tls"], git_token="read-token-1")), {"sql", "tls"})
        self.assertEqual(self.token, "read-token-1")
        self.assertNotIn("read-token-1", repr(vars(self.db.fix_proposals)) + repr(vars(self.db.remediation_sessions)))

    def test_fixes_that_do_not_fit_together_cannot_both_be_accepted(self):
        whole = 'def run(command):\n    return json.dumps(command)\n\n\ndef find(db, name):\n    return db.execute(f"SELECT * FROM t WHERE n = \'{name}\'")\n'
        FIXES_LOCAL = {"SQL injection": FIXES["SQL injection"], "Model output in HTML": [{"search": whole, "replace": "def run(command):\n    return None\n"}]}
        self.reply = lambda i, m: answer(FIXES_LOCAL[json.loads(m[0][1])["findings"][0]["title"]])
        found = self.open(["sql", "html"])
        self.assertEqual(found["sql"]["conflicts_with"], [found["html"]["fix_id"]])
        both = self.decide(**{p["fix_id"]: "accepted" for p in found.values()})
        self.assertEqual(both.status_code, 409, both.text)
        self.assertEqual(self.decide(**{found["sql"]["fix_id"]: "accepted", found["html"]["fix_id"]: "rejected"}).status_code, 200)
        self.assertEqual(self.push().status_code, 200)

    def test_push_never_touches_an_existing_or_the_scanned_branch(self):
        found = self.open(["sql"])
        self.decide(**{found["sql"]["fix_id"]: "accepted"})
        git(Path(self.remote, "repo.git"), "branch", "taken", "main")
        for name, status in (("main", 400), ("taken", 409), ("-x", 400), ("a..b", 400)):
            self.assertEqual(self.push(name).status_code, status, name)
        self.assertEqual(git(Path(self.remote, "repo.git"), "rev-parse", "main", "taken").decode().split(), [self.commit] * 2)

    def test_push_needs_the_same_fixes_as_the_page_shows(self):
        found = self.open(["sql", "tls"])
        self.decide(**{p["fix_id"]: "accepted" for p in found.values()})
        body = {"git_token": "secret-token-123", "branch_name": "aishield/fix", "fix_ids": [found["sql"]["fix_id"]]}
        done = self.client.post(f"/api/v1/remediation/sessions/{self.session}/apply", json=body, headers=self.headers)
        self.assertEqual(done.status_code, 409)
        self.assertNotIn(b"aishield/fix", git(Path(self.remote, "repo.git"), "branch"))

    def test_a_changed_source_is_not_patched(self):
        found = self.open(["sql"])
        self.decide(**{found["sql"]["fix_id"]: "accepted"})
        self.db.fix_proposals.docs[0]["source_hash"] = "other"
        done = self.push()
        self.assertEqual(done.status_code, 409)
        self.assertNotIn(b"aishield/fix", git(Path(self.remote, "repo.git"), "branch"))

    def test_the_report_says_why_a_finding_cannot_be_fixed(self):
        reasons = self.client.get(f"/api/v1/public/scans/{self.view}").json()["not_fixable"]
        self.assertEqual(set(reasons), {"dep", "low", "ci", "env"})
        made = self.client.post(f"/api/v1/public/scans/{self.view}/remediation/sessions", json={"consent": True, "finding_ids": ["dep"]}).json()
        refused = self.client.post(f"/api/v1/remediation/sessions/{made['session_id']}/generate", headers=self.headers)
        self.assertEqual(refused.status_code, 422)

    def test_a_rejected_first_answer_gets_more_thinking_and_the_page_is_told(self):
        good, shown = self.reply, []

        def reply(instructions, messages):
            state = self.client.get(f"/api/v1/remediation/sessions/{self.session}", headers=self.headers).json()["proposals"][0]
            shown.append((state["status"], state["validation_message"]))
            return "not json" if len(self.levels) == 1 else good(instructions, messages[:1])

        self.reply = reply
        self.assertEqual(self.open(["sql"])["sql"]["status"], "proposed")
        self.assertEqual(self.levels, ["low", "medium"])
        self.assertEqual(shown[0], ("working", ""))
        self.assertEqual(shown[1][0], "working")
        self.assertIn("Asking Gemini again", shown[1][1])

    def test_limit_per_report(self):
        with patch("app.config.settings.max_fixes_per_scan", 1):
            self.assertEqual(len(self.open()), 1)
            refused = self.client.post(f"/api/v1/remediation/sessions/{self.session}/generate", json={"finding_ids": ["tls", "sql", "html"]}, headers=self.headers)
            self.assertEqual(refused.status_code, 429)

    def test_a_source_that_cannot_be_read_is_reported(self):
        with patch.object(remediation, "fetch_source", side_effect=HTTPException(404, "File not found")):
            self.assertEqual(self.open(["sql"])["sql"]["validation_message"], "File not found")

    def test_the_host_s_refusal_is_explained_and_not_repeated(self):
        from app.services import source
        args = ("https://gitlab.com/acme/demo", "a" * 40, "app/main.py")
        for status, token, expected in ((429, "", "Enter an access token above"), (429, "t", "Wait a few minutes"), (404, "", "enter an access token above"), (401, "t", "Check the token"), (500, "t", "it answered 500")):
            answer = source.requests.Response()
            answer.status_code = status
            with self.subTest(status=status, token=token), patch.object(source.requests, "get", return_value=answer), self.assertRaises(HTTPException) as refused:
                source.fetch_source(*args, token)
            self.assertIn(expected, refused.exception.detail)
        scan = {"repository_url": args[0], "commit_sha": args[1]}
        for status, requests_made in ((429, 1), (404, 2)):  # a limit stops every download, a missing file only its own
            files = remediation._Sources(scan, "")
            with self.subTest(status=status), patch.object(remediation, "fetch_source", side_effect=HTTPException(status, "refused")) as fetch:
                for path in ("a.py", "a.py", "b.py"):
                    with self.assertRaises(HTTPException):
                        files.get(path)
                self.assertEqual(fetch.call_count, requests_made)


class RecheckTests(FlowTests):
    """The scan of the pushed branch reports back to the page that made the fixes."""
    STAGES = ["static_analysis", "llm_security", "secrets_scan", "dependencies", "infrastructure_scan"]

    def scan(self, findings, commit, branch="aishield/fix", unfinished=(), **more):
        report = {"findings": findings, "pipeline_status": [{"module": m, "scan_status": "incomplete" if m in unfinished else "completed"} for m in self.STAGES]}
        done = self.client.post("/api/v1/scans/upload", headers={"Authorization": "Bearer test-ingest-token"},
                                json={"repository_url": "https://github.com/acme/demo", "branch": branch, "commit_sha": commit, "report": report, **more})
        self.assertEqual(done.status_code, 200, done.text)
        return done.json()

    def pushed(self, *ids):
        found = self.open(list(ids))
        self.decide(**{p["fix_id"]: "accepted" for p in found.values()})
        done = self.push()
        self.assertEqual(done.status_code, 200, done.text)
        return done.json()["commit_sha"]

    def recheck(self):
        return self.client.get(f"/api/v1/remediation/sessions/{self.session}", headers=self.headers).json()["pushes"][0]

    def test_result_reaches_the_original_report(self):
        commit = self.pushed("sql", "tls")
        self.assertIsNone(self.recheck()["recheck"])
        self.assertEqual(self.scan([], commit, "main")["compared_fix_branches"], 0)
        rest = [{**f, "scanner": "semgrep"} for f in FINDINGS if f["id"] not in {"sql", "tls"}]
        self.assertEqual(self.scan(rest, commit, ci={"job_url": "https://gitlab.com/acme/demo/-/jobs/1"})["compared_fix_branches"], 1)
        push = self.recheck()
        # The upload in setUp names no scanner, so an absent finding is not proof that it was checked.
        self.assertEqual((push["recheck"]["status"], sorted(push["recheck"]["not_checked"])), ("incomplete", ["sql", "tls"]))
        self.assertEqual(push["recheck"]["job_url"], "https://gitlab.com/acme/demo/-/jobs/1")
        self.scan(rest + [{**FINDINGS[2], "id": "moved", "line": 20, "scanner": "semgrep"}], "f" * 40)
        self.assertEqual(self.recheck()["recheck"]["status"], "incomplete", "a later commit does not replace the check of the pushed commit")


for _name in [n for n in dir(FlowTests) if n.startswith("test_")]:
    setattr(RecheckTests, _name, None)  # only the new test runs here


class ModelCallTests(unittest.TestCase):
    """The Gemini library itself, with only the network request replaced."""

    def call(self, reason="STOP", parts=None, candidates=True):
        from google.genai import types
        content = types.Content(role="model", parts=parts or [types.Part(text="thinking", thought=True), types.Part(text='{"a":'), types.Part(text="1}")])
        response = types.GenerateContentResponse(candidates=[types.Candidate(content=content, finish_reason=reason)] if candidates else [])
        with patch("google.genai.models.Models._generate_content", return_value=response) as sent, patch("app.config.settings.gemini_api_key", "test"):
            text = gemini.call_model("rules", [("user", "x")])
        return text, sent.call_args.kwargs

    def test_reads_the_answer_without_the_thoughts(self):
        text, sent = self.call()
        self.assertEqual(text, '{"a":1}')
        self.assertEqual(sent["config"].response_json_schema, gemini.ANSWER_SCHEMA)
        self.assertIsNone(sent["config"].temperature)

    def test_incomplete_answers_are_never_used(self):
        for reason, words in (("MAX_TOKENS", "cut off"), ("SAFETY", "SAFETY")):
            with self.assertRaisesRegex(gemini.ed.EditError, words):
                self.call(reason)
        with self.assertRaisesRegex(gemini.ed.EditError, "blocked"):
            self.call(candidates=False)

    def test_thinking_level_depends_on_the_try_and_the_model(self):
        for model, level, expected in (("gemini-3.8-flash", "low", "LOW"), ("gemini-3.8-flash", "medium", "MEDIUM"), ("gemini-3-pro", "low", "LOW"),
                                       ("gemini-3-pro", "medium", None), ("gemini-2.5-flash", "low", None), ("gemini-flash-latest", "low", None)):
            with self.subTest(model=model, level=level), patch("app.config.settings.gemini_model", model):
                config = gemini._thinking(level)
                self.assertEqual(config and config.thinking_level.value, expected)
        self.assertEqual(self.call()[1]["config"].thinking_config.thinking_level.value, "LOW")

    def test_temporary_errors_are_repeated_and_shown(self):
        import httpx
        from google.genai import errors
        busy, limit, refused = (errors.APIError(code, {"error": {"message": "x"}}) for code in (503, 429, 403))

        def ask(*results):
            notes = []
            with patch.object(gemini, "call_model", side_effect=results) as sent, patch.object(gemini.time, "sleep") as slept:
                try:
                    answer = gemini.ask("rules", [], "low", notes.append)
                except Exception as exc:
                    answer = exc
            return answer, notes, sent.call_count, slept.call_count

        answer, notes, sent, slept = ask(busy, httpx.ReadTimeout("slow"), "done")
        self.assertEqual((answer, sent, slept), ("done", 3, 2))
        self.assertRegex(notes[0], r"^Gemini is busy\. Trying again in \d+ seconds \(try 2 of 3\)\.$")
        self.assertIn("did not answer in time", notes[1])
        self.assertEqual(ask(limit, limit, limit, "never")[0::2], (limit, 3))
        self.assertEqual(ask(refused, "never"), (refused, [], 1, 0))
        self.assertEqual(ask(gemini.ed.EditError("cut off"), "never")[1:], ([], 1, 0))

    def test_api_errors_become_useful_messages(self):
        self.assertIn("limit", gemini._api_failure(SimpleNamespace(code=429)))
        self.assertIn("GEMINI_MODEL", gemini._api_failure(SimpleNamespace(code=404)))


class GitHostTests(unittest.TestCase):
    PROPOSAL = {"path": "a.py", "edits": [{"search": "a", "replace": "b"}], "source_hash": "x", "line": 1, "fix_id": "f"}

    def fail_with(self, message, repository="https://gitlab.com/group/sub/app"):
        calls = []

        def run(args, *_rest, **_more):
            calls.append(args)
            return subprocess.CompletedProcess(args, 128, b"", message.encode())

        with patch.object(patching, "run_git", run), self.assertLogs(patching.logger, "ERROR"), self.assertRaises(HTTPException) as caught:
            patching.apply_and_push(repository, "a" * 40, "main", "aishield/fix", [self.PROPOSAL], "secret-token-123")
        return calls, caught.exception.detail

    def test_clone_address_ends_with_git_so_that_gitlab_does_not_redirect(self):
        for given in ("https://gitlab.com/group/sub/app", "https://gitlab.com/group/sub/app/", "https://gitlab.com/group/sub/app.git"):
            calls, _ = self.fail_with("fatal: error", given)
            self.assertIn("https://gitlab.com/group/sub/app.git", calls[0])
            self.assertIn("http.followRedirects=false", calls[0])

    def test_the_message_names_the_real_reason(self):
        for message, expected in {
            "remote: HTTP Basic: Access denied.\nfatal: Authentication failed for 'https://gitlab.com/group/sub/app.git/'": "refused the token",
            "remote: Write access to repository not granted.\nfatal: The requested URL returned error: 403": "may not do this",
            "remote: The project you were looking for could not be found or you don't have permission to view it.": "was not found",
            "fatal: unable to access: Could not resolve host: gitlab.com": "could not be reached",
            "fatal: something else secret-token-123": "backend log",
        }.items():
            with self.subTest(message=message):
                detail = self.fail_with(message)[1]
                self.assertIn(expected, detail)
                self.assertIn("No branch was pushed.", detail)
                self.assertNotIn("secret-token-123", detail)


if __name__ == "__main__":
    unittest.main()
