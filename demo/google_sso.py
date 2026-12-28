"""Demo thực tế: Đăng nhập bằng Google IdP thật (OIDC + PKCE + RS256) qua Burp Suite.

Chạy độc lập với bản demo nội bộ (chay.py), không cần cài thêm thư viện ngoài.
Tái sử dụng trực tiếp mat_ma.py (rs256_verify tự viết) và app.py (verify_id_token)
để xác minh ID Token thật do Google ký bằng khóa công khai từ Google JWKS.

Cách chạy:
  python3 google_sso.py                                    # chạy trực tiếp
  python3 google_sso.py --burp --burp-ca burp.pem          # đi qua Burp Suite (127.0.0.1:8080)
"""
import argparse
from html import escape
import hmac
import json
import os
import pathlib
import secrets
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import urlencode
import webbrowser

DEMO_DIR = pathlib.Path(__file__).resolve().parent
if str(DEMO_DIR) not in sys.path:
    sys.path.insert(0, str(DEMO_DIR))

from app import verify_id_token
from mat_ma import jwt_parts, pkce_challenge
from web import cookie, serve

GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
DEFAULT_CONFIG_PATH = DEMO_DIR / "google_config.json"


def _is_placeholder(val: str) -> bool:
    return not val or val.startswith("YOUR_")


def load_config(config_path=None, env=None):
    """Đọc GOOGLE_CLIENT_ID và GOOGLE_CLIENT_SECRET từ biến môi trường hoặc file JSON cục bộ."""
    env = os.environ if env is None else env
    cid = (env.get("GOOGLE_CLIENT_ID") or "").strip()
    csec = (env.get("GOOGLE_CLIENT_SECRET") or "").strip()

    path = pathlib.Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    if (_is_placeholder(cid) or _is_placeholder(csec)) and path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as err:
            raise SystemExit(f"Không đọc được file cấu hình {path}: {err}")
        cid = cid or str(data.get("GOOGLE_CLIENT_ID") or "").strip()
        csec = csec or str(data.get("GOOGLE_CLIENT_SECRET") or "").strip()

    if _is_placeholder(cid) or _is_placeholder(csec):
        raise SystemExit(
            "Thiếu cấu hình Google OAuth (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET).\n"
            f"Cách 1: export GOOGLE_CLIENT_ID=... và export GOOGLE_CLIENT_SECRET=...\n"
            f"Cách 2: copy demo/google_config.example.json thành {path} và điền thông tin từ Google Cloud Console.\n"
            "Lưu ý: không đưa google_config.json vào bản nộp bài hoặc git."
        )
    return cid, csec


def build_http_client(proxy=None, cafile=None):
    """Tạo hàm gọi HTTP/HTTPS kênh sau (hỗ trợ proxy Burp Suite và chứng chỉ CA của Burp)."""
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    try:
        ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    except (OSError, ssl.SSLError) as err:
        raise SystemExit(
            f"Không nạp được chứng chỉ CA từ --burp-ca ({cafile}): {err}\n"
            "Hãy kiểm tra đúng đường dẫn và đảm bảo file ở định dạng .pem (chuyển từ burp.der bằng openssl)."
        )
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)

    def fetch_json(url, form=None):
        data = urlencode(form).encode("utf-8") if form is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, headers=headers)
        try:
            with opener.open(req, timeout=600) as res:
                return json.load(res)
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            try:
                return json.loads(body)
            except ValueError:
                return {"error": f"HTTP {err.code}", "error_description": body[:200]}

    return fetch_json


def _render_dl(mapping):
    return "".join(f"<dt>{escape(str(k))}</dt><dd>{escape(str(v))}</dd>" for k, v in mapping.items())


class GoogleSSOApp:
    """Ứng dụng nhỏ kết nối Google IdP thật và kiểm tra chữ ký RS256 bằng mat_ma.py."""

    def __init__(self, client_id, client_secret, port=9005, proxy=None, cafile=None, http_get_json=None):
        self.client_id = client_id
        self.client_secret = client_secret
        self.port = port
        self.url = f"http://localhost:{port}"
        self.redirect_uri = f"{self.url}/callback"
        self.proxy = proxy
        self.cafile = cafile
        self.http_get_json = http_get_json or build_http_client(proxy=proxy, cafile=cafile)
        self.logins = {}
        self.sessions = {}

    def handle(self, r):
        routes = {"/": self.home, "/login": self.login, "/callback": self.callback, "/logout": self.logout}
        routes.get(r.route, lambda req: req.reply(404, "Không có trang này"))(r)

    def home(self, r):
        session = self.sessions.get(r.cookies.get("g_session"))
        proxy_note = f"Burp Suite proxy: {self.proxy}" if self.proxy else "Kết nối trực tiếp (không qua Burp)"
        if session:
            claims = session["claims"]
            who = escape(str(claims.get("name") or claims.get("email") or claims.get("sub")))
            email = escape(str(claims.get("email") or ""))
            account = f'<span class="who">{who}</span><a class="out" href="/logout">Thoát</a>'
            header_rows = _render_dl(session["header"])
            jwk_rows = _render_dl(session["jwk_summary"])
            claim_rows = _render_dl(claims)
            raw_tok = escape(session["raw_token"])
            body = f"""<header><a class="logo" href="/">Google OIDC Demo</a><nav>{account}</nav></header>
<main>
  <section class="lead">
    <div>
      <h1>Xin chào {who}</h1>
      <p class="intro">{email} — Đã xác thực qua Google IdP thật ({escape(proxy_note)}).</p>
      <p class="intro"><strong>RS256 hợp lệ:</strong> chữ ký của ID Token thật do Google cấp đã vượt qua
      <code>rs256_verify</code> (<code>mat_ma.py</code>) bằng khóa công khai tải từ Google JWKS.</p>
    </div>
    <aside class="token">
      <h2>Header JWT &amp; Khóa công khai Google (JWKS)</h2>
      <dl>{header_rows}{jwk_rows}</dl>
    </aside>
  </section>
  <section class="token" style="margin-top:1.5rem">
    <h2>Nội dung ID Token (Claims)</h2>
    <dl>{claim_rows}</dl>
    <details style="margin-top:1rem"><summary>Xem chuỗi ID Token thô (để đối chiếu với Burp Suite)</summary>
      <pre style="white-space:pre-wrap;word-break:break-all;margin-top:.5rem">{raw_tok}</pre>
    </details>
  </section>
</main>"""
            r.page("Google OIDC Demo", body, cls="shop in")
            return

        body = f"""<header><a class="logo" href="/">Google OIDC Demo</a>
<nav><a class="go" href="/login">Đăng nhập bằng Google</a></nav></header>
<main>
  <section class="lead">
    <div>
      <h1>Demo OIDC với Google IdP thật</h1>
      <p class="intro">Trạng thái: <strong>{escape(proxy_note)}</strong>.</p>
      <p class="intro">Redirect URI: <code>{escape(self.redirect_uri)}</code>. Bấm nút đăng nhập để
      bắt gói kênh trước và kênh sau trong Burp Suite, rồi xem <code>mat_ma.py</code> kiểm tra chữ ký RS256 thật của Google.</p>
      <p style="margin-top:1.25rem"><a class="go" href="/login">Đăng nhập bằng Google</a></p>
    </div>
  </section>
</main>"""
        r.page("Google OIDC Demo", body, cls="shop")

    def login(self, r):
        tx = {
            "state": secrets.token_urlsafe(16),
            "nonce": secrets.token_urlsafe(16),
            "verifier": secrets.token_urlsafe(32),
        }
        tx_id = secrets.token_urlsafe(32)
        self.logins[tx_id] = tx
        query = {
            "response_type": "code",
            "scope": "openid email profile",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "state": tx["state"],
            "nonce": tx["nonce"],
            "code_challenge": pkce_challenge(tx["verifier"]),
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        r.redirect(GOOGLE_AUTH_URL + "?" + urlencode(query), [cookie("g_login", tx_id, 600)])

    def callback(self, r):
        tx = self.logins.pop(r.cookies.get("g_login"), None)
        if not tx or not hmac.compare_digest(tx["state"], r.query.get("state", "")):
            return self.fail(r, "state không khớp, có thể là tấn công CSRF hoặc phiên đăng nhập đã dùng rồi")
        if "error" in r.query:
            desc = r.query.get("error_description")
            detail = f"{r.query['error']} ({desc})" if desc else r.query["error"]
            return self.fail(r, f"Google IdP báo lỗi: {detail}")
        if "code" not in r.query:
            return self.fail(r, "Thiếu mã code từ Google IdP")

        try:
            tokens = self.http_get_json(GOOGLE_TOKEN_URL, {
                "grant_type": "authorization_code",
                "code": r.query["code"],
                "redirect_uri": self.redirect_uri,
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "code_verifier": tx["verifier"],
            })
            if not isinstance(tokens, dict) or not isinstance(tokens.get("id_token"), str) or not tokens["id_token"]:
                err = (tokens.get("error_description") or tokens.get("error")) if isinstance(tokens, dict) else None
                return self.fail(r, f"Google từ chối đổi code hoặc id_token không hợp lệ: {err or 'không có id_token'}")
            jwks = self.http_get_json(GOOGLE_JWKS_URL)
            if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
                err = jwks.get("error") if isinstance(jwks, dict) else "dữ liệu không hợp lệ"
                return self.fail(r, f"Không tải được khóa công khai JWKS từ Google ({err})")
        except ssl.SSLError as err:
            return self.fail(r, self._tls_hint(err))
        except urllib.error.URLError as err:
            if isinstance(err.reason, ssl.SSLError):
                return self.fail(r, self._tls_hint(err.reason))
            hint = " Kiểm tra Burp Suite đã mở ở 127.0.0.1:8080 chưa." if self.proxy else ""
            return self.fail(r, f"Không gọi được Google IdP ({err.reason}).{hint}")
        except ValueError as err:
            return self.fail(r, f"Phản hồi JSON từ Google không hợp lệ: {err}")

        id_token = tokens["id_token"]
        try:
            claims = verify_id_token(id_token, jwks, GOOGLE_ISSUER, self.client_id, tx["nonce"])
            header, _, _, _ = jwt_parts(id_token)
        except ValueError as err:
            return self.fail(r, f"ID Token không hợp lệ: {err}")

        matched = next((k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid")), {})
        n_val = str(matched.get("n", ""))
        jwk_summary = {
            "jwks_source": GOOGLE_JWKS_URL,
            "matched_kid": matched.get("kid", ""),
            "kty / e": f"{matched.get('kty', '')} / {matched.get('e', '')}",
            "modulus n (rút gọn)": f"{n_val[:28]}...{n_val[-12:]}" if len(n_val) > 44 else n_val,
        }

        sid = secrets.token_urlsafe(32)
        self.sessions[sid] = {
            "claims": claims,
            "header": header,
            "jwk_summary": jwk_summary,
            "raw_token": id_token,
        }
        r.redirect("/", [cookie("g_session", sid), cookie("g_login", "", 0)])

    def _tls_hint(self, err):
        if self.proxy:
            return (f"Lỗi xác thực chứng chỉ TLS khi đi qua Burp Suite ({err}). "
                    "Hãy xuất chứng chỉ CA của Burp ra file .pem và chạy kèm --burp-ca burp.pem.")
        return f"Lỗi xác thực TLS khi kết nối Google IdP: {err}"

    def fail(self, r, why):
        r.page("Từ chối đăng nhập", f"""<main><p class="logo">Google OIDC Demo</p>
<h1>Từ chối đăng nhập</h1>
<p class="why">Lý do: {escape(why)}.</p>
<a class="go" href="/">Về trang đầu</a></main>""", 400, cls="stop")

    def logout(self, r):
        self.sessions.pop(r.cookies.get("g_session"), None)
        r.redirect("/", [cookie("g_session", "", 0)])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Demo OpenID Connect với Google IdP thật + Burp Suite")
    parser.add_argument("--port", type=int, default=9005, help="Cổng chạy cục bộ (mặc định: 9005)")
    parser.add_argument("--burp", action="store_true", help="Đưa lời gọi HTTPS kênh sau qua Burp Suite (127.0.0.1:8080)")
    parser.add_argument("--burp-ca", metavar="PEM", help="Đường dẫn chứng chỉ CA của Burp (.pem) để xác thực TLS")
    parser.add_argument("--config", metavar="JSON", help="File JSON chứa GOOGLE_CLIENT_ID và GOOGLE_CLIENT_SECRET")
    parser.add_argument("--no-browser", action="store_true", help="Không tự mở trình duyệt")
    args = parser.parse_args(argv)

    client_id, client_secret = load_config(args.config)
    proxy = "http://127.0.0.1:8080" if args.burp else None
    app = GoogleSSOApp(client_id, client_secret, port=args.port, proxy=proxy, cafile=args.burp_ca)
    serve(app, args.port)
    print(f"Google OIDC Demo: {app.url}")
    print(f"Redirect URI:     {app.redirect_uri}")
    if proxy:
        print(f"Burp Proxy:       {proxy}" + (f" (CA: {args.burp_ca})" if args.burp_ca else " (Cảnh báo: chưa truyền --burp-ca)"))
    print("Nhấn Ctrl+C để dừng.")
    if not args.no_browser:
        webbrowser.open(app.url)
    try:
        while True:
            input()
    except (KeyboardInterrupt, EOFError):
        print("\nĐã dừng.")


if __name__ == "__main__":
    main()
