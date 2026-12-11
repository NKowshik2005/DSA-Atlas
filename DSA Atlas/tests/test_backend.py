import http.cookiejar
import json
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

import server


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        server.DB_PATH = Path(__file__).resolve().parent.parent / "dsa_atlas_test.sqlite3"
        for suffix in ("", "-wal", "-shm"):
            Path(str(server.DB_PATH) + suffix).unlink(missing_ok=True)
        server.attempts.clear()
        server.init_db()
        self.base = f"http://127.0.0.1:{self.port}"
        self.admin_client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.user_client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def tearDown(self):
        for suffix in ("", "-wal", "-shm"):
            Path(str(server.DB_PATH) + suffix).unlink(missing_ok=True)

    def call(self, client, method, route, data=None):
        body = json.dumps(data).encode() if data is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = Request(self.base + route, data=body, headers=headers, method=method)
        try:
            with client.open(req) as response:
                return response.status, json.loads(response.read())
        except HTTPError as err:
            status = err.code
            body = err.read()
            err.close()
            return status, json.loads(body)

    def test_only_reserved_email_can_create_single_admin(self):
        status, data = self.call(self.admin_client, "GET", "/api/auth/status")
        self.assertEqual(status, 200)
        self.assertFalse(data["configured"])

        status, _ = self.call(self.admin_client, "POST", "/api/auth/register", {
            "displayName": "Impersonator", "email": server.ADMIN_EMAIL, "password": "A-test-password-that-is-long-enough"
        })
        self.assertEqual(status, 403)

        status, _ = self.call(self.admin_client, "POST", "/api/auth/setup", {
            "displayName": "Wrong address", "email": "other@example.test", "password": "A-test-password-that-is-long-enough"
        })
        self.assertEqual(status, 403)

        status, admin = self.call(self.admin_client, "POST", "/api/auth/setup", {
            "displayName": "Test Admin", "email": server.ADMIN_EMAIL, "password": "Test-only-password-9!42"
        })
        self.assertEqual(status, 201)
        self.assertEqual(admin["user"]["role"], "admin")
        self.assertNotIn("password", admin)

        status, _ = self.call(self.admin_client, "POST", "/api/auth/setup", {
            "displayName": "Second Admin", "email": server.ADMIN_EMAIL, "password": "Another-test-password-7!"
        })
        self.assertEqual(status, 409)

        status, _ = self.call(self.user_client, "POST", "/api/auth/register", {
            "displayName": "Regular Learner", "email": "learner@example.test", "password": "Regular-test-password-8!"
        })
        self.assertEqual(status, 201)
        learner_login = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
        status, signed_in = self.call(learner_login, "POST", "/api/auth/login", {
            "email": "learner@example.test", "password": "Regular-test-password-8!"
        })
        self.assertEqual(status, 200)
        self.assertEqual(signed_in["user"]["role"], "user")
        status, _ = self.call(self.user_client, "GET", "/api/admin/overview")
        self.assertEqual(status, 403)

        status, overview = self.call(self.admin_client, "GET", "/api/admin/overview")
        self.assertEqual(status, 200)
        self.assertEqual(overview["counts"]["users"], 2)
        self.assertEqual({u["role"] for u in overview["users"]}, {"admin", "user"})
        self.assertNotIn("password_hash", json.dumps(overview))

        question = {"title": "Test Question", "topic": "Arrays", "difficulty": "Easy", "tags": ["Array"], "description": "Test prompt", "starter": "console.log(1)"}
        status, result = self.call(self.admin_client, "POST", "/api/admin/questions", question)
        self.assertEqual(status, 201)
        self.assertEqual(result["problem"]["title"], "Test Question")
        status, feed = self.call(self.user_client, "GET", "/api/problems")
        self.assertEqual(status, 200)
        self.assertEqual(feed["problems"][0]["title"], "Test Question")
        status, _ = self.call(self.user_client, "POST", "/api/admin/questions", question)
        self.assertEqual(status, 403)

    def test_learning_records_are_scoped_to_signed_in_user(self):
        self.call(self.admin_client, "POST", "/api/auth/setup", {
            "displayName": "Admin", "email": server.ADMIN_EMAIL, "password": "Test-only-password-9!42"
        })
        self.call(self.user_client, "POST", "/api/auth/register", {
            "displayName": "Learner", "email": "learner@example.test", "password": "Regular-test-password-8!"
        })
        status, _ = self.call(self.user_client, "PUT", "/api/me/data", {"completed": ["arrays"], "bookmarks": ["two-sum"]})
        self.assertEqual(status, 200)
        status, profile = self.call(self.user_client, "POST", "/api/me/profile", {"displayName": "Updated Learner"})
        self.assertEqual(status, 200)
        self.assertEqual(profile["user"]["displayName"], "Updated Learner")
        status, data = self.call(self.user_client, "GET", "/api/me/data")
        self.assertEqual(status, 200)
        self.assertEqual(data, {"completed": ["arrays"], "bookmarks": ["two-sum"]})

    def test_backend_pages_and_health_endpoint(self):
        for route in ("/", "/account", "/backend", "/database"):
            req = Request(self.base + route)
            with self.admin_client.open(req) as response:
                self.assertEqual(response.status, 200)
        status, health = self.call(self.admin_client, "GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(health["ok"])
        self.assertEqual(health["database"], "SQLite")


if __name__ == "__main__":
    unittest.main()
