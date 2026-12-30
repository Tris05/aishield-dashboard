import unittest

from app.services import verification as v

STAGES = ["static_analysis", "llm_security", "redteam", "dependencies", "infrastructure_scan"]


def finding(id, line=1, scanner="semgrep", **more):
    return {"id": id, "title": f"Title {id}", "severity": "high", "category": "sast", "path": "a.py", "line": line, "cwe": "CWE-89", "scanner": scanner, "source_scanners": [scanner], **more}


def report(*findings, **states):
    return {"findings": list(findings), "pipeline_status": [{"module": m, "scan_status": states.get(m, "completed")} for m in STAGES]}


class CompareTests(unittest.TestCase):
    def check(self, before, after, *fixed):
        return v.compare(before, after, set(fixed))

    def test_a_finding_that_is_gone_is_confirmed(self):
        result = self.check(report(finding("a")), report(), "a")
        self.assertEqual((result["status"], result["fixed"]), ("confirmed", ["a"]))

    def test_a_finding_on_another_line_or_from_another_tool_is_not_fixed(self):
        result = self.check(report(finding("a")), report(finding("b", 9, "bandit", title="Other words")), "a")
        self.assertEqual((result["status"], result["remaining"], result["new"]), ("attention", ["a"], []))

    def test_findings_nobody_fixed_do_not_hide_success(self):
        before = report(finding("a", 1), finding("b", 5))
        self.assertEqual(self.check(before, report(finding("b", 7)), "a")["fixed"], ["a"])
        self.assertEqual(self.check(before, report(finding("a", 1), finding("b", 7)), "a")["remaining"], ["a"])

    def test_a_stage_that_did_not_finish_proves_nothing(self):
        for state in ("incomplete", "coverage_gap", "skipped", "timeout"):
            result = self.check(report(finding("a")), report(static_analysis=state), "a")
            self.assertEqual((result["status"], result["not_checked"]), ("incomplete", ["a"]), state)
        self.assertEqual(self.check(report(finding("a")), {"findings": []}, "a")["status"], "incomplete")
        both = finding("a", source_scanners=["semgrep", "prompt-flow"])
        self.assertEqual(self.check(report(both), report(llm_security="incomplete"), "a")["not_checked"], ["a"])

    def test_new_problems_are_shown_unless_they_were_never_looked_for(self):
        new = finding("n", cwe="CWE-78")
        self.assertEqual([x["title"] for x in self.check(report(finding("a")), report(new), "a")["new"]], ["Title n"])
        self.assertEqual(self.check(report(finding("a"), llm_security="skipped"), report(finding("n", scanner="prompt-flow", cwe="CWE-78")), "a")["new"], [])
        self.assertEqual(self.check(report(finding("a")), report(finding("n", cwe="CWE-78", severity="low")), "a")["new"], [])

    def test_live_tests_and_packages_have_their_own_identity(self):
        live = finding("a", 23, "redteam", category="llm-runtime-security", rule_id="aishield.redteam.x", cwe="CWE-1427")
        self.assertEqual(self.check(report(live), report({**live, "id": "b", "line": 40}), "a")["remaining"], ["a"])
        self.assertEqual(self.check(report(live), report(redteam="skipped"), "a")["not_checked"], ["a"])
        package = {"id": "p", "category": "dependency", "severity": "high", "path": "requirements.txt", "line": None, "package": "Requests", "vulnerability_id": "GHSA-9wx4-h78v-vm56",
                   "evidence": "aliases=CVE-2024-35195", "scanner": "osv-scanner"}
        same = {**package, "id": "q", "scanner": "trivy", "vulnerability_id": "CVE-2024-35195", "evidence": "", "package": "requests"}
        self.assertEqual(self.check(report(package), report(same), "p")["remaining"], ["p"])
        self.assertEqual(self.check(report(package), report(), "p")["fixed"], ["p"])

    def test_only_gitlab_links_are_shown(self):
        self.assertEqual(v._link({"job_url": "javascript:alert(1)"}), "")
        self.assertEqual(v._link({"job_url": "https://gitlab.com/a/b/-/jobs/1"}), "https://gitlab.com/a/b/-/jobs/1")
        self.assertEqual(v._link(None), "")


if __name__ == "__main__":
    unittest.main()
