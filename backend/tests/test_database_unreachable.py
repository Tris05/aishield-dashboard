import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from pymongo.errors import ConfigurationError, ServerSelectionTimeoutError

from app import main


class DatabaseUnreachableTests(unittest.TestCase):
    def test_the_reason_is_explained_without_naming_the_server(self):
        client = TestClient(main.app, raise_server_exceptions=False)
        origin = main.settings.cors_origins[0]
        for error in (ConfigurationError("no such name: secret-host.mongodb.net"), ServerSelectionTimeoutError("secret-host.mongodb.net: timed out")):
            with self.subTest(type(error).__name__), patch.object(main, "get_database", side_effect=error), self.assertLogs("app.main", "ERROR"):
                response = client.get("/api/v1/public/scans/any", headers={"Origin": origin})
                self.assertEqual(response.status_code, 503)
                self.assertIn("cannot reach its database", response.json()["detail"])
                self.assertNotIn("secret-host", response.text)
                # Without this header the website could only show a network error.
                self.assertIn("access-control-allow-origin", response.headers)


if __name__ == "__main__":
    unittest.main()
