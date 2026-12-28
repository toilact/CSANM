"""Unit tests cho demo/google_sso.py (chạy offline, giả lập phản hồi từ Google IdP)."""
import json
import pathlib
import ssl
import sys
import tempfile
import time
import unittest
import urllib.error
from urllib.parse import parse_qsl, urlsplit

DEMO_DIR = pathlib.Path(__file__).resolve().parent
if str(DEMO_DIR) not in sys.path:
    sys.path.insert(0, str(DEMO_DIR))

from mat_ma import b64url, jwt_encode, rsa_generate
import google_sso


class FakeRequest:
    """Giả lập đối tượng request của demo/web.py."""

    def __init__(self, route, query=None, cookies=None):
        self.route = route
        self.query = dict(query or {})
        self.cookies = dict(cookies or {})
        self.status = None
        self.body = ""
        self.headers = []
        self.cls = ""

    def redirect(self, url, headers=()):
        self.status = 302
        self.headers = [("Location", url), *headers]

    def page(self, title, body, status=200, headers=(), cls=""):
        self.status = status
        self.title = title
        self.body = body
        self.headers = list(headers)
        self.cls = cls

    def reply(self, status, body, kind="text/html", headers=()):
        self.status = status
        self.body = body
        self.headers = list(headers)

    def cookie_map(self):
        out = {}
        for k, v in self.headers:
            if k.lower() == "set-cookie":
                name, val = v.split(";", 1)[0].split("=", 1)
                out[name] = val
        return out

    def location(self):
        for k, v in self.headers:
            if k.lower() == "location":
                return v
        return None


def make_jwks(key, kid="google-test-kid-1"):
    n_bytes = key["n"].to_bytes((key["n"].bit_length() + 7) // 8, "big")
    e_bytes = key["e"].to_bytes((key["e"].bit_length() + 7) // 8, "big")
    return {
        "keys": [{
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": kid,
            "n": b64url(n_bytes),
            "e": b64url(e_bytes),
        }]
    }


class TestGoogleSSO(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa_key = rsa_generate(2048)
        cls.kid = "google-test-kid-1"
        cls.jwks = make_jwks(cls.rsa_key, cls.kid)
        cls.client_id = "123456-test.apps.googleusercontent.com"
        cls.client_secret = "GOCSPX-test-secret"

    def _start_login(self, app):
        req = FakeRequest("/login")
        app.handle(req)
        loc = req.location()
        params = dict(parse_qsl(urlsplit(loc).query))
        return req, loc, params, req.cookie_map()

    def _make_id_token(self, nonce, **overrides):
        now = int(time.time())
        claims = {
            "iss": "https://accounts.google.com",
            "aud": self.client_id,
            "sub": "109876543210",
            "email": "sv.hutech@gmail.com",
            "email_verified": True,
            "name": "Nguyen Van A",
            "nonce": nonce,
            "iat": now,
            "exp": now + 3600,
        }
        claims.update(overrides)
        return jwt_encode(claims, self.rsa_key, self.kid)

    def test_load_config_from_env_and_file_and_missing(self):
        cid, csec = google_sso.load_config(
            config_path=pathlib.Path("/nonexistent/file.json"),
            env={"GOOGLE_CLIENT_ID": "env-id", "GOOGLE_CLIENT_SECRET": "env-sec"},
        )
        self.assertEqual((cid, csec), ("env-id", "env-sec"))

        with tempfile.TemporaryDirectory() as tmp:
            cfg = pathlib.Path(tmp) / "google_config.json"
            cfg.write_text(json.dumps({
                "GOOGLE_CLIENT_ID": "file-id",
                "GOOGLE_CLIENT_SECRET": "file-sec",
            }))
            cid, csec = google_sso.load_config(config_path=cfg, env={})
            self.assertEqual((cid, csec), ("file-id", "file-sec"))

            cfg.write_text(json.dumps({
                "GOOGLE_CLIENT_ID": "YOUR_GOOGLE_CLIENT_ID.apps.googleusercontent.com",
                "GOOGLE_CLIENT_SECRET": "YOUR_GOOGLE_CLIENT_SECRET",
            }))
            with self.assertRaises(SystemExit) as ctx:
                google_sso.load_config(config_path=cfg, env={})
            self.assertIn("GOOGLE_CLIENT_ID", str(ctx.exception))

        with self.assertRaises(SystemExit) as ctx:
            google_sso.load_config(config_path=pathlib.Path("/nonexistent/file.json"), env={})
        self.assertIn("GOOGLE_CLIENT_ID", str(ctx.exception))

    def test_login_redirects_to_google_with_oidc_pkce_params(self):
        app = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005)
        req, loc, params, cookies = self._start_login(app)
        self.assertEqual(req.status, 302)
        self.assertTrue(loc.startswith("https://accounts.google.com/o/oauth2/v2/auth?"))
        self.assertEqual(params["response_type"], "code")
        self.assertEqual(params["scope"], "openid email profile")
        self.assertEqual(params["client_id"], self.client_id)
        self.assertEqual(params["redirect_uri"], "http://localhost:9005/callback")
        self.assertEqual(params["code_challenge_method"], "S256")
        self.assertEqual(params["prompt"], "select_account")
        self.assertTrue(params["state"])
        self.assertTrue(params["nonce"])
        self.assertTrue(params["code_challenge"])
        self.assertIn("g_login", cookies)

    def test_callback_accepts_valid_google_rs256_token(self):
        captured = {}

        def fake_http(url, form=None):
            if url == google_sso.GOOGLE_TOKEN_URL:
                captured["token_form"] = form
                return {"id_token": self._make_id_token(captured["nonce"]), "access_token": "ya29.fake"}
            if url == google_sso.GOOGLE_JWKS_URL:
                return self.jwks
            raise AssertionError("Unexpected URL: " + url)

        app = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005, http_get_json=fake_http)
        _, _, params, cookies = self._start_login(app)
        captured["nonce"] = params["nonce"]

        cb = FakeRequest("/callback", query={"code": "4/0Af-fake-code", "state": params["state"]}, cookies=cookies)
        app.handle(cb)
        self.assertEqual(cb.status, 302)
        self.assertEqual(cb.location(), "/")
        self.assertIn("code_verifier", captured["token_form"])
        session_cookies = cb.cookie_map()
        self.assertIn("g_session", session_cookies)

        home = FakeRequest("/", cookies={"g_session": session_cookies["g_session"]})
        app.handle(home)
        self.assertEqual(home.status, 200)
        self.assertIn("Nguyen Van A", home.body)
        self.assertIn("sv.hutech@gmail.com", home.body)
        self.assertIn(self.kid, home.body)
        self.assertIn("RS256", home.body)

    def test_callback_rejects_tampered_id_token_signature(self):
        holder = {}

        def fake_http(url, form=None):
            if url == google_sso.GOOGLE_TOKEN_URL:
                good = self._make_id_token(holder["nonce"])
                h, _, s = good.split(".")
                evil_payload = b64url(json.dumps({
                    "iss": "https://accounts.google.com",
                    "aud": self.client_id,
                    "sub": "admin-999",
                    "email": "hacker@evil.com",
                    "name": "Admin Gia Mao",
                    "nonce": holder["nonce"],
                    "exp": int(time.time()) + 3600,
                }).encode())
                return {"id_token": f"{h}.{evil_payload}.{s}"}
            if url == google_sso.GOOGLE_JWKS_URL:
                return self.jwks
            raise AssertionError("Unexpected URL: " + url)

        app = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005, http_get_json=fake_http)
        _, _, params, cookies = self._start_login(app)
        holder["nonce"] = params["nonce"]

        cb = FakeRequest("/callback", query={"code": "4/0Af-code", "state": params["state"]}, cookies=cookies)
        app.handle(cb)
        self.assertEqual(cb.status, 400)
        self.assertIn("chữ ký sai", cb.body)

    def test_callback_rejects_alg_none(self):
        holder = {}

        def fake_http(url, form=None):
            if url == google_sso.GOOGLE_TOKEN_URL:
                h = b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
                p = b64url(json.dumps({
                    "iss": "https://accounts.google.com",
                    "aud": self.client_id,
                    "sub": "123",
                    "nonce": holder["nonce"],
                    "exp": int(time.time()) + 3600,
                }).encode())
                return {"id_token": f"{h}.{p}."}
            if url == google_sso.GOOGLE_JWKS_URL:
                return self.jwks
            raise AssertionError("Unexpected URL: " + url)

        app = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005, http_get_json=fake_http)
        _, _, params, cookies = self._start_login(app)
        holder["nonce"] = params["nonce"]

        cb = FakeRequest("/callback", query={"code": "4/0Af-code", "state": params["state"]}, cookies=cookies)
        app.handle(cb)
        self.assertEqual(cb.status, 400)
        self.assertIn("alg không phải RS256", cb.body)

    def test_callback_rejects_csrf_state_mismatch_and_replay(self):
        app = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005)
        _, _, params, cookies = self._start_login(app)

        bad = FakeRequest("/callback", query={"code": "abc", "state": "wrong-state"}, cookies=cookies)
        app.handle(bad)
        self.assertEqual(bad.status, 400)
        self.assertIn("state không khớp", bad.body)

        # Phiên đã bị hủy sau lần callback đầu, dùng lại state cũ cũng phải bị chặn
        replay = FakeRequest("/callback", query={"code": "abc", "state": params["state"]}, cookies=cookies)
        app.handle(replay)
        self.assertEqual(replay.status, 400)
        self.assertIn("state không khớp", replay.body)

    def test_callback_handles_google_error_param(self):
        app = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005)
        _, _, params, cookies = self._start_login(app)

        cb = FakeRequest("/callback", query={"error": "access_denied", "state": params["state"]}, cookies=cookies)
        app.handle(cb)
        self.assertEqual(cb.status, 400)
        self.assertIn("access_denied", cb.body)

    def test_callback_handles_network_and_tls_errors(self):
        def ssl_fail(url, form=None):
            raise ssl.SSLCertVerificationError(1, "certificate verify failed")

        app = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005,
                                      proxy="http://127.0.0.1:8080", http_get_json=ssl_fail)
        _, _, params, cookies = self._start_login(app)
        cb = FakeRequest("/callback", query={"code": "abc", "state": params["state"]}, cookies=cookies)
        app.handle(cb)
        self.assertEqual(cb.status, 400)
        self.assertIn("--burp-ca", cb.body)

        def net_fail(url, form=None):
            raise urllib.error.URLError("Connection refused")

        app2 = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005,
                                       proxy="http://127.0.0.1:8080", http_get_json=net_fail)
        _, _, params2, cookies2 = self._start_login(app2)
        cb2 = FakeRequest("/callback", query={"code": "abc", "state": params2["state"]}, cookies=cookies2)
        app2.handle(cb2)
        self.assertEqual(cb2.status, 400)
        self.assertIn("Burp", cb2.body)

    def test_callback_handles_invalid_jwks_and_non_string_id_token(self):
        holder = {}

        def bad_jwks(url, form=None):
            if url == google_sso.GOOGLE_TOKEN_URL:
                return {"id_token": self._make_id_token(holder["nonce"])}
            return {"error": "HTTP 502"}

        app = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005, http_get_json=bad_jwks)
        _, _, params, cookies = self._start_login(app)
        holder["nonce"] = params["nonce"]
        cb = FakeRequest("/callback", query={"code": "abc", "state": params["state"]}, cookies=cookies)
        app.handle(cb)
        self.assertEqual(cb.status, 400)
        self.assertIn("JWKS", cb.body)

        def null_token(url, form=None):
            if url == google_sso.GOOGLE_TOKEN_URL:
                return {"id_token": None}
            return self.jwks

        app2 = google_sso.GoogleSSOApp(self.client_id, self.client_secret, port=9005, http_get_json=null_token)
        _, _, params2, cookies2 = self._start_login(app2)
        cb2 = FakeRequest("/callback", query={"code": "abc", "state": params2["state"]}, cookies=cookies2)
        app2.handle(cb2)
        self.assertEqual(cb2.status, 400)
        self.assertIn("id_token", cb2.body.lower())

    def test_build_http_client_rejects_bad_burp_ca_cleanly(self):
        with self.assertRaises(SystemExit) as ctx:
            google_sso.build_http_client(proxy="http://127.0.0.1:8080", cafile="/nonexistent/burp.pem")
        self.assertIn("--burp-ca", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
