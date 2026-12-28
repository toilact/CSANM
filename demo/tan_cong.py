"""Thử tấn công thật vào demo và xem cửa nào chặn: python3 tan_cong.py

Mọi máy chủ đều chạy trên chính máy này. File này cũng là bài kiểm thử:
nếu một kiểu tấn công lọt qua, chương trình báo lỗi và thoát với mã 1.
"""
import hashlib
import hmac
import http.client
import json
import sys
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from app import verify_id_token
from chay import start
from mat_ma import b64url, jwt_encode, jwt_parts, rsa_generate


class Browser:
    """Trình duyệt tối giản: tự giữ cookie theo tên miền, không tự chuyển hướng."""

    def __init__(self):
        self.jar = {}

    def open(self, url, form=None):
        u = urlsplit(url)
        jar = self.jar.setdefault(u.hostname, {})
        conn = http.client.HTTPConnection("127.0.0.1", u.port, timeout=10)
        headers = {"Host": u.netloc, "Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}
        if form:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request("POST" if form else "GET", f"{u.path or '/'}?{u.query}", urlencode(form or {}), headers)
        res = conn.getresponse()
        for h in res.headers.get_all("Set-Cookie") or []:
            name, value = h.split(";")[0].split("=", 1)
            jar[name] = value
        return res.status, res.headers.get("Location", ""), res.read().decode()

    def login_until_code(self, app):
        """Đi từ bước 1 đến bước 5, trả về địa chỉ callback có chứa code."""
        _, to_idp, _ = self.open(app.url + "/login")
        status, back, page = self.open(to_idp)
        if status == 200:                                    # IdP hiện form đăng nhập
            rid = page.split('name="rid" value="')[1].split('"')[0]
            _, back, _ = self.open(app.issuer + "/login",
                                   {"rid": rid, "username": "an", "password": "matkhau123"})
        return to_idp, back


def main():
    print("Đang bật IdP và hai ứng dụng...\n")
    idp, (shop, film) = start(9100)
    failed = 0

    def check(name, blocked, detail):
        nonlocal failed
        failed += not blocked
        print(f"  {'BỊ CHẶN' if blocked else 'LỌT QUA'}  {name:<42} {detail}")

    param = lambda url, key: parse_qs(urlsplit(url).query)[key][0]

    # --- Đối chứng: người dùng thật phải đăng nhập được, và SSO không hỏi mật khẩu ---
    user = Browser()
    _, back = user.login_until_code(shop)
    user.open(back)
    assert "Xin chào Nguyễn An" in user.open(shop.url + "/")[2], "đăng nhập bình thường bị hỏng"
    status, sso_back, _ = user.open(user.open(film.url + "/login")[1])
    assert status == 302 and "code=" in sso_back, "SSO bị hỏng"
    user.open(sso_back)
    assert "Xin chào Nguyễn An" in user.open(film.url + "/")[2]
    print("  THÀNH CÔNG  Đăng nhập ShopVui, sau đó vào PhimHay không cần mật khẩu\n")

    # --- Tấn công vào luồng ---
    def redeem(code, verifier):
        return json.loads(user.open(idp.issuer + "/token", {
            "grant_type": "authorization_code", "code": code, "redirect_uri": shop.redirect_uri,
            "client_id": shop.client_id, "client_secret": shop.secret, "code_verifier": verifier})[2])

    print("Tấn công vào luồng đăng nhập")
    _, back = Browser().login_until_code(shop)
    res = redeem(param(back, "code"), "ke-trom-doan-bua-mot-verifier-dai-du-43-ky-tu")
    check("Trộm code, không có verifier", res.get("ly_do") == "PKCE không khớp", res)

    victim = Browser()
    _, back = victim.login_until_code(shop)
    tx = shop.logins[victim.jar["shopvui.localhost"]["app_login"]]
    assert "id_token" in redeem(param(back, "code"), tx["verifier"])
    res = redeem(param(back, "code"), tx["verifier"])
    check("Dùng lại code lần thứ hai", res.get("error") == "invalid_grant", res)

    to_idp, _ = Browser().login_until_code(shop)
    evil = to_idp.replace(urlencode({"redirect_uri": shop.redirect_uri}),
                          urlencode({"redirect_uri": "http://kegian.localhost/callback"}))
    assert evil != to_idp
    status, where, _ = Browser().open(evil)
    check("Đổi redirect_uri sang trang kẻ gian", status == 400 and not where, f"HTTP {status}, không chuyển hướng")

    _, attacker_back = Browser().login_until_code(shop)
    victim = Browser()
    victim.open(shop.url + "/login")
    status, _, page = victim.open(attacker_back)
    check("CSRF: ép nạn nhân dùng code của kẻ gian", status == 400 and "state" in page, "state không khớp")

    # --- Tấn công vào ID Token ---
    print("\nTấn công vào ID Token")
    now = int(time.time())
    good = {"iss": idp.issuer, "sub": "24400320", "aud": "shopvui", "iat": now, "exp": now + 300,
            "nonce": "nonce-phien-nay", "name": "Nguyễn An"}
    jwks = shop.call_idp("/jwks")
    token = jwt_encode(good, idp.key, idp.kid)
    verify = lambda t: verify_id_token(t, jwks, idp.issuer, "shopvui", "nonce-phien-nay")
    assert verify(token)["sub"] == "24400320"
    pack = lambda obj: b64url(json.dumps(obj).encode())
    head, _, sig = token.split(".")
    admin = pack({**good, "sub": "admin"})
    fake_hs = pack({"alg": "HS256", "kid": idp.kid}) + "." + admin
    public_key = json.dumps(jwks["keys"][0]).encode()

    for name, bad, reason in [
        ("Sửa sub thành admin, giữ chữ ký cũ", f"{head}.{admin}.{sig}", "chữ ký sai"),
        ("Khai alg = none, bỏ chữ ký", pack({"alg": "none"}) + "." + admin + ".", "alg không phải RS256"),
        ("Ký HS256 bằng khóa công khai", fake_hs + "." + b64url(
            hmac.new(public_key, fake_hs.encode(), hashlib.sha256).digest()), "alg không phải RS256"),
        ("Ký bằng khóa RSA của kẻ gian", jwt_encode({**good, "sub": "admin"}, rsa_generate(), idp.kid), "chữ ký sai"),
        ("Đem token của PhimHay sang ShopVui", jwt_encode({**good, "aud": "phimhay"}, idp.key, idp.kid),
         "aud không phải ứng dụng này"),
        ("Token đã hết hạn", jwt_encode({**good, "exp": now - 1}, idp.key, idp.kid), "token hết hạn"),
        ("Phát lại token của phiên cũ", jwt_encode({**good, "nonce": "nonce-cu"}, idp.key, idp.kid),
         "nonce không khớp phiên"),
    ]:
        jwt_parts(bad)                                       # vẫn đọc được: Base64URL không che gì
        try:
            verify(bad)
            check(name, False, "")
        except ValueError as err:
            check(name, str(err) == reason, err)

    print(f"\n{'Tất cả 11 kiểu tấn công đều bị chặn.' if not failed else f'CÓ {failed} KIỂU LỌT QUA!'}")
    return failed


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
