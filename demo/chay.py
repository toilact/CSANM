"""Chạy toàn bộ demo: python3 chay.py  (cần Python 3.9 trở lên, không cài thêm gì)

python3 chay.py --burp : đưa cả lời gọi máy chủ tới máy chủ qua Burp Suite ở 127.0.0.1:8080
"""
import secrets
import sys
import webbrowser

from app import App
from idp import IdP
from web import Monitor, serve

NHOM = []      # điền tên để hiện ở trang mở đầu, ví dụ: ["Nguyễn Văn A", "Trần Thị B"]


def start(base=9000, burp=False):
    """Bật một IdP và hai ứng dụng. Trả về các đối tượng để tan_cong.py dùng lại."""
    issuer = f"http://idp.localhost:{base}"
    apps = [App(name, cid, secrets.token_urlsafe(32), f"http://{cid}.localhost:{base + i}", issuer,
                "http://127.0.0.1:8080" if burp else None)
            for i, (name, cid) in enumerate([("ShopVui", "shopvui"), ("PhimHay", "phimhay")], 1)]
    # Đăng ký ứng dụng với IdP: việc này làm một lần, trước khi có ai đăng nhập
    idp = IdP(issuer, {a.client_id: {"name": a.name, "secret": a.secret, "redirect_uri": a.redirect_uri}
                       for a in apps}, 600 if burp else 60)    # Burp giữ gói lâu nên code sống 10 phút
    for i, site in enumerate([idp, *apps]):
        serve(site, base + i)
    return idp, apps


if __name__ == "__main__":
    print("Đang tạo khóa RSA 2048 bit...")
    idp, apps = start(burp="--burp" in sys.argv)
    serve(Monitor({"ShopVui": apps[0].url, "PhimHay": apps[1].url, "Đăng xuất IdP": idp.issuer + "/logout"},
                  idp.key["n"], NHOM), 9010)
    print("Trang mở đầu: http://localhost:9010\nShopVui:", apps[0].url, "\nPhimHay:", apps[1].url,
          "\nTài khoản mẫu: an / matkhau123\nNhấn Ctrl+C để dừng.")
    webbrowser.open("http://localhost:9010")
    try:
        input()
        while True:
            input()
    except (KeyboardInterrupt, EOFError):
        print("\nĐã dừng.")
