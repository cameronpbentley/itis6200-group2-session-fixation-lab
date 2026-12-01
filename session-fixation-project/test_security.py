import unittest
import time
import app as application


class SecurityTests(unittest.TestCase):

    def setUp(self):
        application.app.config["TESTING"] = True
        self.client = application.app.test_client()

        for sessions in application.SESSIONS.values():
            sessions.clear()

    def request(self, method, path, mode="secure", **kwargs):
        return self.client.open(
            path,
            method=method,
            environ_overrides={"demo.mode": mode},
            **kwargs
        )

    def login(self, mode="secure"):
        return self.request(
            "POST", "/login", mode,
            data={
                "username": application.USERNAME,
                "password": application.PASSWORD
            }
        )

    def get_sid(self):
        return self.client.get_cookie(
            application.COOKIE_NAME
        ).value

    def test_unauthenticated_access(self):
        response = self.request("GET", "/dashboard")
        self.assertEqual(response.status_code, 401)

    def test_invalid_credentials(self):
        response = self.request(
            "POST", "/login",
            data={
                "username": application.USERNAME,
                "password": "incorrect-password"
            }
        )

        self.assertEqual(response.status_code, 401)

        response = self.request("GET", "/dashboard")
        self.assertEqual(response.status_code, 401)

    def test_successful_login(self):
        response = self.login()
        self.assertEqual(response.status_code, 302)

        response = self.request("GET", "/dashboard")
        self.assertEqual(response.status_code, 200)

    def test_session_regeneration(self):
        self.request("GET", "/login")
        old_sid = self.get_sid()

        self.login()
        new_sid = self.get_sid()

        self.assertNotEqual(old_sid, new_sid)
        self.assertNotIn(
            old_sid, application.SESSIONS["secure"]
        )
        self.assertIn(
            new_sid, application.SESSIONS["secure"]
        )

    def test_logout_invalidation(self):
        self.login()
        sid = self.get_sid()

        response = self.request("POST", "/logout")
        self.assertEqual(response.status_code, 302)

        self.assertNotIn(
            sid, application.SESSIONS["secure"]
        )

        response = self.request("GET", "/dashboard")
        self.assertEqual(response.status_code, 401)

    def test_idle_timeout(self):
        self.login()
        sid = self.get_sid()

        application.SESSIONS["secure"][sid]["last_seen"] = (
            time.time() - application.IDLE_TIMEOUT - 1
        )

        response = self.request("GET", "/dashboard")
        self.assertEqual(response.status_code, 401)
        self.assertNotIn(
            sid, application.SESSIONS["secure"]
        )

    def test_absolute_timeout(self):
        self.login()
        sid = self.get_sid()

        application.SESSIONS["secure"][sid]["created"] = (
            time.time() - application.ABSOLUTE_TIMEOUT - 1
        )

        response = self.request("GET", "/dashboard")
        self.assertEqual(response.status_code, 401)
        self.assertNotIn(
            sid, application.SESSIONS["secure"]
        )

    def test_cookie_security(self):
        for mode in application.MODES:
            with self.subTest(mode=mode):
                self.client = application.app.test_client()

                response = self.request(
                    "GET", "/login", mode
                )

                cookie = response.headers["Set-Cookie"]

                if mode == "broken":
                    self.assertNotIn("HttpOnly", cookie)
                    self.assertNotIn("SameSite", cookie)
                else:
                    self.assertIn("HttpOnly", cookie)
                    self.assertIn("SameSite=Lax", cookie)
                    self.assertIn("Max-Age=", cookie)

                    if application.COOKIE_SECURE:
                        self.assertIn("; Secure", cookie)
                    else:
                        self.assertNotIn("; Secure", cookie)

    def test_url_session_id_variants(self):
        for mode in ("partial", "secure"):
            for parameter in application.URL_SID_PARAMS:
                with self.subTest(
                    mode=mode, parameter=parameter
                ):
                    response = self.request(
                        "GET", "/login", mode,
                        query_string={
                            parameter: "test-session"
                        }
                    )

                    self.assertEqual(
                        response.status_code, 400
                    )


if __name__ == "__main__":
    unittest.main()