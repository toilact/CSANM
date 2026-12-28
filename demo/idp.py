"""IdP (OpenID Provider): giữ tài khoản, kiểm tra mật khẩu, ký ID Token."""
import hmac
import secrets
from urllib.parse import urlencode

from mat_ma import b64url, hash_password, jwt_encode, pkce_challenge, rsa_generate
import trang
from web import clock, cookie, log


class IdP:
    def __init__(self, issuer, clients, code_life=60):
        self.issuer, self.code_life = issuer, code_life      # code sống 60 giây
        self.clients = clients            # client_id -> {name, secret, redirect_uri}
        self.key, self.kid = rsa_generate(), "khoa-1"
        salt = secrets.token_bytes(16)
        self.users = {"an": {"sub": "24400320", "name": "Nguyễn An", "salt": salt,
                             "hash": hash_password("matkhau123", salt)}}
        self.pending = {}                 # yêu cầu đang chờ người dùng đăng nhập
        self.sessions = {}                # cookie phiên của IdP -> người dùng (nền của SSO)
        self.codes = {}                   # authorization code -> thông tin đi kèm
        self.access_tokens = {}

    def handle(self, r):
        routes = {"/.well-known/openid-configuration": self.discovery, "/jwks": self.jwks,
                  "/authorize": self.authorize, "/login": self.login, "/token": self.token,
                  "/userinfo": self.userinfo, "/logout": self.logout}
        routes.get(r.route, lambda r: r.reply(404, "Không có trang này"))(r)

    # ----- Thông tin công khai -----
    def discovery(self, r):
        r.json({"issuer": self.issuer, "authorization_endpoint": self.issuer + "/authorize",
                "token_endpoint": self.issuer + "/token", "userinfo_endpoint": self.issuer + "/userinfo",
                "jwks_uri": self.issuer + "/jwks", "response_types_supported": ["code"],
                "subject_types_supported": ["public"], "code_challenge_methods_supported": ["S256"],
                "id_token_signing_alg_values_supported": ["RS256"]})

    def jwks(self, r):
        """Khóa CÔNG KHAI: chỉ có n và e, tuyệt đối không có d."""
        num = lambda x: b64url(x.to_bytes((x.bit_length() + 7) // 8, "big"))
        r.json({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
                          "n": num(self.key["n"]), "e": num(self.key["e"])}]})

    # ----- Bước 3: nhận yêu cầu đăng nhập -----
    def authorize(self, r):
        q = r.query
        client = self.clients.get(q.get("client_id"))
        # redirect_uri sai thì KHÔNG chuyển hướng, vì có thể đang gửi code cho kẻ gian
        if not client or q.get("redirect_uri") != client["redirect_uri"]:
            log("!", "idp", "idp", "TỪ CHỐI: redirect_uri lạ", "", redirect_uri=q.get("redirect_uri", ""))
            return trang.stop(r, "IdP", "client_id hoặc redirect_uri không trùng với thông tin đã đăng ký")
        if (q.get("response_type") != "code" or "openid" not in q.get("scope", "").split()
                or q.get("code_challenge_method") != "S256" or len(q.get("code_challenge", "")) != 43):
            return r.redirect(client["redirect_uri"] + "?" + urlencode(
                {"error": "invalid_request", "state": q.get("state", "")}))
        log(3, "browser", "idp", "GET /authorize", client["name"], **q)

        user = self.sessions.get(r.cookies.get("idp_session"))
        if user:                                            # đã đăng nhập từ trước: SSO
            log(4, "browser", "idp", "Cookie phiên còn hiệu lực, không hỏi mật khẩu", client["name"],
                idp_session=r.cookies["idp_session"][:8] + "...", nguoi_dung=user["name"])
            return self.issue_code(r, q, user)
        rid = secrets.token_urlsafe(16)
        self.pending[rid] = q
        trang.login_form(r, rid, client["name"])

    # ----- Bước 4: kiểm tra mật khẩu -----
    def login(self, r):
        q = self.pending.get(r.form.get("rid"))
        if not q:
            return trang.stop(r, "IdP", "phiên đã hết, hãy quay lại ứng dụng và bấm đăng nhập lại")
        client = self.clients[q["client_id"]]
        user = self.users.get(r.form.get("username"))
        # ponytail: chưa giới hạn số lần thử; chạy thật phải thêm khóa tạm và xác thực hai lớp
        ok = user and hmac.compare_digest(hash_password(r.form.get("password", ""), user["salt"]), user["hash"])
        if not ok:
            return trang.login_form(r, r.form["rid"], client["name"], "Sai tài khoản hoặc mật khẩu.")
        del self.pending[r.form["rid"]]
        log(4, "browser", "idp", "Nhập mật khẩu tại IdP", client["name"],
            username=r.form["username"], password="(chỉ IdP thấy)")
        sid = secrets.token_urlsafe(32)
        self.sessions[sid] = user
        self.issue_code(r, q, user, [cookie("idp_session", sid)])

    # ----- Bước 5: phát code dùng một lần -----
    def issue_code(self, r, q, user, headers=()):
        code = secrets.token_urlsafe(32)
        self.codes[code] = {"client_id": q["client_id"], "redirect_uri": q["redirect_uri"],
                            "challenge": q["code_challenge"], "nonce": q.get("nonce"),
                            "user": user, "exp": clock() + self.code_life}
        name = self.clients[q["client_id"]]["name"]
        log(5, "idp", "app", "code + state, đi qua trình duyệt", name, code=code, state=q.get("state", ""))
        r.redirect(q["redirect_uri"] + "?" + urlencode({"code": code, "state": q.get("state", "")}), headers)

    # ----- Bước 6, 7, 8: đổi code lấy token -----
    def token(self, r):
        f = r.form
        client = self.clients.get(f.get("client_id"))
        if not client or not hmac.compare_digest(client["secret"], f.get("client_secret", "")):
            return r.json({"error": "invalid_client"}, 401)
        grant = self.codes.pop(f.get("code"), None)         # pop: lấy ra là xóa, chỉ dùng một lần
        if (f.get("grant_type") != "authorization_code" or not grant or grant["exp"] < clock()
                or grant["client_id"] != f["client_id"] or grant["redirect_uri"] != f.get("redirect_uri")):
            return r.json({"error": "invalid_grant", "ly_do": "code sai, hết hạn hoặc đã dùng"}, 400)

        computed = pkce_challenge(f.get("code_verifier", ""))             # PKCE: băm lại...
        match = hmac.compare_digest(computed, grant["challenge"])         # ...rồi so sánh
        log(7, "idp", "idp", "PKCE: " + ("khớp" if match else "KHÔNG khớp"), client["name"],
            bam_lai_verifier=computed, challenge_da_luu=grant["challenge"])
        if not match:
            return r.json({"error": "invalid_grant", "ly_do": "PKCE không khớp"}, 400)

        now, user = int(clock()), grant["user"]
        payload = {"iss": self.issuer, "sub": user["sub"], "aud": f["client_id"],
                   "iat": now, "exp": now + 300, "nonce": grant["nonce"], "name": user["name"]}
        id_token = jwt_encode(payload, self.key, self.kid)                # ký bằng khóa bí mật d
        access = secrets.token_urlsafe(32)
        self.access_tokens[access] = {"user": user, "exp": now + 300}
        log(8, "idp", "app", "ID Token (ký RS256) + Access Token", client["name"],
            id_token=id_token, access_token=access)
        r.json({"id_token": id_token, "access_token": access, "token_type": "Bearer", "expires_in": 300})

    def userinfo(self, r):
        t = self.access_tokens.get(r.headers.get("Authorization", "").removeprefix("Bearer "))
        if not t or t["exp"] < clock():
            return r.json({"error": "invalid_token"}, 401)
        r.json({"sub": t["user"]["sub"], "name": t["user"]["name"]})

    def logout(self, r):
        self.sessions.pop(r.cookies.get("idp_session"), None)
        trang.logged_out(r, [cookie("idp_session", "", 0)])
