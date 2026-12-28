"""Ứng dụng (Relying Party): nhờ IdP xác thực, rồi tự kiểm tra ID Token."""
import hmac
import json
import secrets
import urllib.error
import urllib.request
from urllib.parse import urlencode, urlsplit

from mat_ma import b64url_decode, jwt_parts, pkce_challenge, rs256_verify
import trang
from web import clock, cookie, log


def verify_id_token(token, jwks, issuer, client_id, nonce, now=None):
    """Kiểm tra ID Token (OIDC Core 3.1.3.7). Trượt một cửa là báo lỗi."""
    now = now or clock()
    try:
        header, claims, signed_part, signature = jwt_parts(token)
    except ValueError:
        raise ValueError("token sai định dạng")
    if header.get("alg") != "RS256":                         # chốt sẵn, không tin token tự khai
        raise ValueError("alg không phải RS256")
    key = next((k for k in jwks["keys"] if k["kid"] == header.get("kid")), None)
    if not key:
        raise ValueError("không tìm thấy khóa công khai")
    n, e = (int.from_bytes(b64url_decode(key[x]), "big") for x in "ne")
    if not rs256_verify(signed_part, signature, n, e):
        raise ValueError("chữ ký sai")
    if claims.get("iss") != issuer:
        raise ValueError("iss không đúng IdP")
    aud = claims.get("aud")
    if client_id != aud and aud != [client_id]:
        raise ValueError("aud không phải ứng dụng này")
    if now >= claims.get("exp", 0):
        raise ValueError("token hết hạn")
    if not nonce or not hmac.compare_digest(str(claims.get("nonce")), nonce):
        raise ValueError("nonce không khớp phiên")
    return claims


class App:
    def __init__(self, name, client_id, secret, url, issuer, proxy=None):
        self.name, self.client_id, self.secret = name, client_id, secret
        self.url, self.issuer, self.proxy = url, issuer, proxy
        self.redirect_uri = url + "/callback"
        self.logins = {}              # phiên đăng nhập dở: state, nonce, code_verifier
        self.sessions = {}            # người đã đăng nhập vào ứng dụng này

    def handle(self, r):
        routes = {"/": self.home, "/login": self.login, "/callback": self.callback, "/logout": self.logout}
        routes.get(r.route, lambda r: r.reply(404, "Không có trang này"))(r)

    def call_idp(self, path, form=None):
        """Kênh sau: máy chủ gọi thẳng máy chủ. Chạy thật phải là HTTPS."""
        host = urlsplit(self.issuer)
        url = self.issuer if self.proxy else f"http://127.0.0.1:{host.port}"
        req = urllib.request.Request(url + path, urlencode(form).encode() if form else None, {"Host": host.netloc})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": self.proxy} if self.proxy else {}))
        try:
            with opener.open(req, timeout=600) as res:         # chờ lâu vì gói có thể đang bị giữ
                return json.load(res)
        except urllib.error.HTTPError as err:
            return json.load(err)
        except (urllib.error.URLError, ValueError):
            return {"error": "không gọi được IdP"}

    def home(self, r):
        trang.home(r, self.name, self.sessions.get(r.cookies.get("app_session")))

    # ----- Bước 1 và 2 -----
    def login(self, r):
        tx = {"state": secrets.token_urlsafe(16), "nonce": secrets.token_urlsafe(16),
              "verifier": secrets.token_urlsafe(32)}         # 32 byte ngẫu nhiên = 43 ký tự
        tx_id = secrets.token_urlsafe(32)
        self.logins[tx_id] = tx
        log(1, "browser", "app", "Bấm “Đăng nhập bằng IdP”", self.name,
            state=tx["state"], nonce=tx["nonce"], code_verifier=tx["verifier"])
        query = {"response_type": "code", "scope": "openid profile", "client_id": self.client_id,
                 "redirect_uri": self.redirect_uri, "state": tx["state"], "nonce": tx["nonce"],
                 "code_challenge": pkce_challenge(tx["verifier"]), "code_challenge_method": "S256"}
        log(2, "app", "browser", "302: chuyển sang IdP", self.name, **query)
        r.redirect(self.issuer + "/authorize?" + urlencode(query), [cookie("app_login", tx_id, 600)])

    # ----- Bước 5 đến 10 -----
    def callback(self, r):
        tx = self.logins.pop(r.cookies.get("app_login"), None)       # mỗi phiên chỉ dùng một lần
        if not tx or not hmac.compare_digest(tx["state"], r.query.get("state", "")):
            return self.fail(r, "state không khớp, có thể là tấn công CSRF")
        if "code" not in r.query:
            return self.fail(r, "IdP báo lỗi: " + r.query.get("error", "không rõ"))

        log(6, "app", "idp", "POST /token: code + code_verifier", self.name,
            code=r.query["code"], code_verifier=tx["verifier"], client_secret="(bí mật của ứng dụng)")
        tokens = self.call_idp("/token", {"grant_type": "authorization_code", "code": r.query["code"],
                                          "redirect_uri": self.redirect_uri, "client_id": self.client_id,
                                          "client_secret": self.secret, "code_verifier": tx["verifier"]})
        if "id_token" not in tokens:
            return self.fail(r, "IdP từ chối đổi code: " + tokens.get("ly_do", tokens.get("error", "")))
        try:
            claims = verify_id_token(tokens["id_token"], self.call_idp("/jwks"), self.issuer,
                                     self.client_id, tx["nonce"])
        except ValueError as err:
            return self.fail(r, f"ID Token không hợp lệ: {err}")
        log(9, "app", "app", "RS256: ID Token hợp lệ", self.name, alg="đạt", chu_ky="đạt", iss=claims["iss"],
            aud=claims["aud"], exp="còn hạn", nonce="khớp")

        sid = secrets.token_urlsafe(32)
        self.sessions[sid] = claims
        log(10, "app", "browser", "Đăng nhập thành công", self.name, iss=claims["iss"], sub=claims["sub"])
        r.redirect("/", [cookie("app_session", sid), cookie("app_login", "", 0)])

    def fail(self, r, why):
        log("!", "app", "app", "TỪ CHỐI: " + why, self.name)
        trang.stop(r, self.name, why)

    def logout(self, r):
        self.sessions.pop(r.cookies.get("app_session"), None)
        r.redirect("/", [cookie("app_session", "", 0)])
