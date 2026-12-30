import unittest
from fastapi import HTTPException
from app.services.source import safe_relative_path

class PathTests(unittest.TestCase):
    def test_controls_credentials_and_traversal_are_excluded(self):
        for raw in [".gitlab-ci.yml", ".github/workflows/build.yml", "policy/secure-coding.md", "../secret.py", "/etc/passwd", "a//b.py", "a\nb.py", ".env", "deploy/.env.production", "certs/server.key", "uv.lock"]:
            with self.subTest(path=raw), self.assertRaises(HTTPException):
                safe_relative_path(raw)
    def test_source_files_are_allowed(self):
        self.assertEqual(safe_relative_path("src\\app.py"),"src/app.py")
        self.assertEqual(safe_relative_path("src/environment.py"),"src/environment.py")

if __name__=="__main__": unittest.main()
