import ast, re, unittest

from app.services import gemini

SECTIONS = ["Applies when", "Required result", "Examples", "Do not", "Answer no_safe_fix when", "Verify"]
# Every fix_spec the scanner can put into a report (aishield-scanner: common.py, prompt_flow.py, redteam_suite.py, mcp_security.py).
SCANNER_SPECS = ["code-injection", "command-injection", "excessive-agency", "hardcoded-secret", "mcp-tool-hardening", "path-traversal", "prompt-injection-direct",
                 "prompt-injection-indirect", "rag-access-control", "sensitive-data-in-context", "sql-injection", "ssrf", "system-prompt-secret", "tls-verification",
                 "unbounded-consumption", "unsafe-deserialization", "unsafe-llm-output"]


class FixSpecTests(unittest.TestCase):
    def test_every_scanner_spec_and_cwe_has_a_guide(self):
        for name in SCANNER_SPECS:
            self.assertEqual(gemini.choose_spec({"fix_spec": name}), name)
        for cwe, name in gemini.SPEC_BY_CWE.items():
            self.assertTrue((gemini.SPEC_DIR / f"{name}.md").is_file(), name)
            self.assertEqual(gemini.choose_spec({"cwe": cwe}), name)

    def test_unknown_or_hostile_names_use_the_general_guide(self):
        for name in ("", "nope", "../policies/constitution", "_schema", None):
            self.assertEqual(gemini.choose_spec({"fix_spec": name}), "general")

    def test_guides_are_complete(self):
        for path in gemini.SPEC_DIR.glob("[!_]*.md"):
            with self.subTest(path.name):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(re.findall(r"^## (.+)$", text, re.M), SECTIONS)
                self.assertLess(len(text), 6000)
                for block in re.findall(r"```python\n(.*?)```", text, re.S):
                    lines = [x for x in block.split("\n")]
                    ast.parse("def f():\n    " + "\n    ".join(lines) + "\n    pass\n")

    def test_instructions_hold_the_rules_and_the_guide(self):
        text = gemini.build_instructions(["prompt-injection-direct"])
        for part in ("Remediation Constitution", "Automated Patch Policy", "LLM, RAG and Agent", "Direct prompt injection"):
            self.assertIn(part, text)
        self.assertIn("Secure Coding Policy", gemini.build_instructions(["sql-injection"]))
        self.assertNotRegex(text, r"(?i)unified diff only")


if __name__ == "__main__":
    unittest.main()
