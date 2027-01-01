import json
import time
import unittest
from unittest.mock import patch

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app import main as main_module
from app.config import settings
from app.services import gitlab_identity

from fakes import FakeDB

API = "https://api.example.com"
GITLAB, STRANGER = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))


class UploadIdentityTests(unittest.TestCase):
    def setUp(self):
        self.db, self.client, self.downloads = FakeDB(), TestClient(main_module.app), 0
        jwk = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(GITLAB.public_key())), "kid": "k1"}

        def get(url, **_):
            self.downloads += 1
            self.assertEqual(url, "https://gitlab.com/oauth/discovery/keys")
            response = requests.Response()
            response.status_code, response._content = 200, json.dumps({"keys": [jwk]}).encode()
            return response

        for p in (patch.object(main_module, "get_database", return_value=self.db), patch.object(gitlab_identity.requests, "get", get), patch.object(gitlab_identity, "_keys", {}),
                  patch.object(settings, "api_url", API), patch.object(settings, "ingest_token", "shared"), patch.object(settings, "upload_namespaces", ()), patch.object(settings, "max_uploads_per_hour", 3)):
            p.start()
            self.addCleanup(p.stop)

    def token(self, key=GITLAB, kid="k1", algorithm="RS256", drop=(), **claims):
        now = int(time.time())
        body = {"iss": "https://gitlab.com", "aud": API, "sub": "project_path:acme/app:ref_type:branch:ref:main", "iat": now, "nbf": now - 5, "exp": now + 600,
                "project_id": "20", "project_path": "acme/app", **claims}
        return jwt.encode({k: v for k, v in body.items() if k not in drop}, key, algorithm=algorithm, headers={"kid": kid})

    def upload(self, token, repository="https://gitlab.com/acme/app", **more):
        return self.client.post("/api/v1/scans/upload", headers={"Authorization": f"Bearer {token}"}, json={"repository_url": repository, "branch": "main", "report": {"findings": []}, **more})

    def test_a_project_uploads_its_own_report_without_setup(self):
        done = self.upload(self.token())
        self.assertEqual(done.status_code, 200, done.text)
        # The operator's token reaches the same project, so old and new uploads share one history.
        self.assertEqual(self.upload("shared").json()["project_id"], done.json()["project_id"])
        self.assertEqual(self.upload(self.token(aud=f"{API}/")).status_code, 200)
        self.assertEqual(self.downloads, 1, "the keys are kept")

    def test_forged_or_foreign_tokens_are_refused(self):
        hs = jwt.encode({"iss": "https://gitlab.com", "aud": API, "sub": "x", "iat": 1, "exp": int(time.time()) + 600, "project_id": "20", "project_path": "acme/app"}, "x" * 40, algorithm="HS256", headers={"kid": "k1"})
        unsigned = jwt.encode({"iss": "https://gitlab.com", "aud": API}, None, algorithm="none", headers={"kid": "k1"})
        for name, token in {"other key": self.token(STRANGER), "unknown key id": self.token(STRANGER, kid="k2"), "other dashboard": self.token(aud="https://evil.example"), "other GitLab": self.token(iss="https://gitlab.evil.example"),
                            "expired": self.token(exp=int(time.time()) - 120), "no expiry": self.token(drop=("exp",)), "no project": self.token(drop=("project_path",)), "HS256": hs, "unsigned": unsigned,
                            "text": "a.b.c", "wrong shared": "nope", "empty": ""}.items():
            self.assertEqual(self.upload(token).status_code, 401, name)
        self.assertEqual(self.db.scans.docs, [])
        self.assertLessEqual(self.downloads, 2, "unknown key IDs cannot make the backend call GitLab each time")

    def test_reports_about_another_repository_stay_separate(self):
        own = self.upload("shared", "https://github.com/victim/app").json()["project_id"]
        self.db.scans.insert_one({"scan_id": "s", "report": {"findings": []}})
        self.db.fix_pushes.insert_one({"push_id": "p", "project_id": own, "repository_url": "https://github.com/victim/app", "branch_name": "fix", "commit_sha": "a" * 40, "scan_id": "s", "finding_ids": []})
        foreign = self.upload(self.token(), "https://github.com/victim/app", branch="fix").json()
        self.assertNotEqual(foreign["project_id"], own)
        self.assertEqual(foreign["compared_fix_branches"], 0, "a stranger cannot confirm someone else's fix")
        self.assertEqual(self.upload("shared", "https://github.com/victim/app", branch="fix").json()["compared_fix_branches"], 1)

    def test_operator_scan_confirms_a_fix_made_from_a_separate_report(self):
        separate = self.upload(self.token(), "https://github.com/acme/site").json()
        self.db.fix_pushes.insert_one({"push_id": "p", "project_id": separate["project_id"], "repository_url": "https://github.com/acme/site", "branch_name": "fix", "commit_sha": "a" * 40, "scan_id": separate["scan_id"], "finding_ids": []})
        self.assertEqual(self.upload("shared", "https://github.com/acme/site", branch="fix").json()["compared_fix_branches"], 1)

    def test_limits(self):
        self.assertEqual([self.upload(self.token()).status_code for _ in range(4)], [200, 200, 200, 403])
        self.assertEqual(self.upload(self.token(project_id="21", project_path="other/app"), "https://gitlab.com/other/app").status_code, 200)
        with patch.object(settings, "upload_namespaces", ("acme",)):
            for path, status in {"acme/new": 200, "acme/team/new": 200, "acme-evil/app": 403}.items():
                self.assertEqual(self.upload(self.token(project_id=str(abs(hash(path)) % 9999 + 100), project_path=path), f"https://gitlab.com/{path}").status_code, status, path)

    def test_gitlab_outage_is_temporary(self):
        with patch.object(gitlab_identity.requests, "get", side_effect=requests.ConnectionError()):
            self.assertEqual(self.upload(self.token()).status_code, 503)


if __name__ == "__main__":
    unittest.main()
