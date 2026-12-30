import subprocess, tempfile, unittest
from pathlib import Path

from app.services import edits as ed

SECRETS = {
    "openai": 'client = OpenAI(api_key="sk-' 'proj-abcdefghijklmnop1234")\n',
    "slack": 'x = "xoxb' '-123456789012-abcdefghij"\n',
    "gitlab": 'x = "glpat' '-abcdefghij0123456789"\n',
    "generic token": 'token = "hunter22"\n',
    "json": '{"client_secret": "abcd1234"}\n',
    "typed": 'DB_PASSWORD: str = "abcd1234"\n',
    "url": 'db = "mongodb+srv://bob:p4ssw0rd@host/db"\n',
    "multi-line key": 'k = """-----BEGIN RSA ' 'PRIVATE KEY-----\nabcdef\n-----END RSA PRIVATE KEY-----"""\n',
}


class MaskTests(unittest.TestCase):
    def test_masks_restores_and_keeps_line_numbers(self):
        for name, text in SECRETS.items():
            with self.subTest(name):
                masked = ed.mask(text)
                self.assertTrue(masked.values)
                self.assertFalse(any(v in masked.text for v in masked.values.values()))
                self.assertEqual(masked.restore(masked.text), text)
                self.assertEqual(masked.text.count("\n"), text.count("\n"))
                self.assertEqual(ed.mask(masked.text).text, masked.text)

    def test_leaves_normal_code_alone(self):
        for text in ('password = request.form["password"]\n', 'tokens = count(text)\n', 'key = lambda x: x\n', 'print("hello there")\n'):
            self.assertEqual(ed.mask(text).text, text)

    def test_masks_the_flagged_line_whatever_it_looks_like(self):
        self.assertIn("correct horse", ed.mask('a = 1\nphrase = "correct horse"\n').text)
        self.assertNotIn("correct horse", ed.mask('a = 1\nphrase = "correct horse"\n', 2).text)


class ApplyTests(unittest.TestCase):
    def refuse(self, words, text, edits, ranges=None):
        with self.assertRaises(ed.EditError) as caught:
            ed.apply_edits(text, edits, ranges)
        self.assertIn(words, str(caught.exception))

    def test_applies_edits_in_any_order(self):
        self.assertEqual(ed.apply_edits("a\nb\nc\n", [{"search": "c\n", "replace": "z\n"}, {"search": "a", "replace": "x"}]), "x\nb\nz\n")

    def test_refuses_unusable_edits(self):
        self.refuse("more than once", "a\na\n", [{"search": "a", "replace": "b"}])
        self.refuse("closest existing text", "    return value\n", [{"search": "  return values", "replace": "x"}])
        self.refuse("Two edits", "abcd", [{"search": "abc", "replace": "x"}, {"search": "cd", "replace": "y"}])
        self.refuse("not part of the supplied source", "a\nb\nc\n", [{"search": "c", "replace": "d"}], [(1, 2)])
        self.refuse("empty search", "a", [{"search": " ", "replace": "d"}])
        self.refuse("No edits", "a", [])

    def test_combines_fixes_and_a_shared_import_once(self):
        new_import = {"search": "import json\n", "replace": "import json\nimport os\n"}
        text = "import json\na = 1\nb = 2\n"
        self.assertEqual(ed.combine(text, [[new_import, {"search": "a = 1", "replace": "a = 3"}], [new_import, {"search": "b = 2", "replace": "b = 4"}]]),
                         "import json\nimport os\na = 3\nb = 4\n")

    def test_line_endings_and_byte_order_mark_survive(self):
        for original in ("a\r\nb\r\nc\r\n", "a\nb\r\nc", "\ufeffa\r\nb", "a\nb\n"):
            plain = ed.normalize_newlines(original)
            self.assertEqual(ed.restore_newlines(original, plain), original)
            self.assertEqual(ed.normalize_newlines(ed.restore_newlines(original, plain.replace("b", "x\ny"))), plain.replace("b", "x\ny"))
        self.assertEqual(ed.restore_newlines("a\r\nb\r\n", "a\nx\nb\n"), "a\r\nx\r\nb\r\n")

    def test_shown_diff_is_accepted_by_git_and_gives_the_same_file(self):
        cases = [("a\nb\nc\n", "a\nx\nc\n"), ("a\nb", "a\nb\nc"), ("a\n-- old comment\nb\n", "a\nb\n"), ("x\x0cy\nb\n", "x\x0cy\nc\n"), ("a\n" * 40, "a\n" * 20 + "b\n" + "a\n" * 20)]
        for old, new in cases:
            with self.subTest(old=old[:20]), tempfile.TemporaryDirectory() as folder:
                target = Path(folder, "app.py")
                target.write_bytes(old.encode())
                diff = ed.display_diff("app.py", old, new)
                done = subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "-"], cwd=folder, input=diff.encode(), capture_output=True)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(target.read_bytes().decode(), new)


class CheckTests(unittest.TestCase):
    def refuse(self, words, old, new, path="app.py"):
        with self.assertRaises(ed.EditError) as caught:
            ed.check_change(path, old, new)
        self.assertIn(words, str(caught.exception))

    def test_refuses_unsafe_results(self):
        self.refuse("not valid code", "x = 1\n", "x = (1\n")
        self.refuse("not valid code", "const a = {b: 1};\n", "const a = {b: 1;\n", "app.js")
        self.refuse("not valid code", "const a: number = 1;\n", "const a: number = ;\n", "app.ts")
        self.refuse("suppression", "x = f()\n", "x = f()  # nosec\n")
        self.refuse("Only comments", "x = f()\n", "# checked\nx = f()\n")
        self.refuse("authentication", "@login_required\ndef f():\n    pass\n", "def f():\n    pass\n")
        self.refuse("hardcoded credential", "x = 1\n", 'api_key = "abcdef123456"\n')
        self.refuse("TLS", "get(u)\n", "get(u, verify=False)\n")
        self.refuse("shell", "run(c)\n", "run(c, shell=True)\n")
        self.refuse("masked secret", 'k = "__AISHIELD_SECRET_1__"\n', 'k = "__AISHIELD_SECRET_1__"\nj = "__AISHIELD_SECRET_1__"\n')
        self.refuse("masked secret", "k = 1\n", 'k = "__AISHIELD_SECRET_7__"\n')
        self.refuse("redaction placeholder", "k = 1\n", 'k = "[REDACTED]"\n')
        self.refuse("too large", "x = 1\n", "x = 1\n" * 300)

    def test_accepts_good_fixes_and_reports_doubts(self):
        self.assertEqual(ed.check_change("a.py", 'k = "__AISHIELD_SECRET_1__"\n', 'k = os.environ["K"]\n'), [])
        self.assertIn("not checked", ed.check_change("a.go", "a", "b")[0])
        self.assertIn("still contains", ed.check_change("a.py", "run(c, shell=True)\n", "run(d, shell=True)\n", "command-injection")[0])
        self.assertIn("already had", ed.check_change("a.py", "print 'a'\n", "print 'b'\n")[0])


class ContextTests(unittest.TestCase):
    def test_large_file_shows_imports_and_the_whole_function(self):
        body = "\n".join(f"    x{i} = {i}" for i in range(120))
        text = "import os\nimport json\n" + "a = 1\n" * 500 + f"@route\ndef target():\n{body}\n    return 1\n" + "b = 2\n" * 500
        ranges = ed.visible_ranges("a.py", text, 560, 560)
        shown = [text.split("\n")[a - 1:b] for a, b in ranges]
        self.assertIn("import json", shown[0])
        self.assertTrue({"@route", "def target():", "    x119 = 119", "    return 1"} <= set(shown[1]))
        self.assertLess(sum(map(len, shown)), 260)

    def test_small_file_is_shown_whole(self):
        self.assertEqual(ed.visible_ranges("a.js", "a\nb\nc", 2, 2), [(1, 3)])


if __name__ == "__main__":
    unittest.main()
