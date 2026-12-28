"""Phần HTTP dùng chung, nhật ký và cổng chặn gói. Không chứa logic OIDC."""
import html
import json
import pathlib
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

EVENTS = []          # mọi thông điệp của giao thức, để vẽ lên màn hình theo dõi
HERE = pathlib.Path(__file__).parent


def log(step, src, dst, title, app, **data):
    """Ghi một bước. src và dst là 'browser', 'app' hoặc 'idp'."""
    EVENTS.append({"step": step, "src": src, "dst": dst, "title": title, "app": app, "data": data})


class Gate:
    """Cổng chặn gói: giữ thông điệp lại để người xem đọc, sửa, rồi mới cho đi (như Burp Intercept)."""
    routes = {"/authorize": ("browser", "idp"), "/login": ("browser", "idp"),
              "/callback": ("browser", "app"), "/token": ("app", "idp")}

    def __init__(self):
        self.on, self.held, self.count, self.paused = False, {}, 0, 0.0

    def hold(self, src, dst, title, fields):
        """Chờ đến khi được cho đi. Trả về nội dung (có thể đã bị sửa), hoặc None nếu bị hủy."""
        if not self.on:
            return fields
        self.count += 1
        item = {"id": self.count, "src": src, "dst": dst, "title": title, "fields": fields}
        done, start = threading.Event(), time.time()
        self.held[item["id"]] = (item, done)
        done.wait()
        self.paused += time.time() - start
        new = item["fields"]
        if new is None:
            log("x", src, dst, "Gói bị hủy: " + title, "")
        elif new != fields:
            changed = {k: new.get(k, "(đã xóa)") for k in {**fields, **new} if new.get(k) != fields.get(k)}
            log("x", src, dst, "Kẻ gian sửa " + ", ".join(changed), "", **changed)
        return new

    def release(self, number, fields):
        item, done = self.held.pop(number)
        item["fields"] = fields
        done.set()

    def switch(self, on):
        self.on = on
        if not on:
            for number, (item, _) in list(self.held.items()):
                self.release(number, item["fields"])


GATE = Gate()


def clock():
    """Đồng hồ của giao thức. Đứng yên khi đang giữ gói, để code 60 giây không hết hạn lúc thuyết trình."""
    return time.time() - GATE.paused


class Web(BaseHTTPRequestHandler):
    site = None      # đối tượng xử lý (IdP, App hoặc Monitor)

    def _run(self):
        url = urlsplit(self.path)
        self.route, self.query = url.path, dict(parse_qsl(url.query))
        size = min(int(self.headers.get("Content-Length") or 0), 65536)
        self.body = self.rfile.read(size).decode(errors="replace")
        self.form = dict(parse_qsl(self.body))
        self.cookies = {k: v.value for k, v in SimpleCookie(self.headers.get("Cookie", "")).items()}
        try:
            if self.gated() and not self.intercept():
                return self.reply(502, "Gói đã bị hủy ở cổng chặn.")
            self.site.handle(self)
        except ConnectionError:
            pass                                  # trình duyệt đã đóng kết nối, không cần trả lời

    def gated(self):
        return self.route in Gate.routes and (self.route != "/login" or self.command == "POST")

    def intercept(self):
        fields = self.form if self.command == "POST" else self.query
        new = GATE.hold(*Gate.routes[self.route], f"{self.command} {self.route}", fields)
        if self.command == "POST":
            self.form = new
        else:
            self.query = new
        return new is not None

    do_GET = do_POST = _run

    def log_message(self, *args):
        pass

    def reply(self, status, body, kind="text/html", headers=()):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")     # không lộ code qua Referer
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def json(self, data, status=200):
        if self.route == "/token" and status == 200:           # gói trả về có token cũng giữ lại được
            data = GATE.hold("idp", "app", "200 OK, gói trả token", data) or {"error": "gói đã bị hủy"}
        self.reply(status, json.dumps(data, ensure_ascii=False), "application/json")

    def redirect(self, url, headers=()):
        self.reply(302, "", headers=[("Location", url), *headers])

    def page(self, title, body, status=200, headers=(), cls=""):
        self.reply(status, f"""<!DOCTYPE html><html lang="vi"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title>
<style>{(HERE / "giao_dien.css").read_text() + (HERE / "trang.css").read_text()}</style><body class="{cls}">{body}</body></html>""", headers=headers)


def cookie(name, value, age=3600):
    # HttpOnly: JavaScript không đọc được. SameSite=Lax: giảm CSRF. Chạy thật phải thêm Secure.
    return "Set-Cookie", f"{name}={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax"


def serve(site, port):
    handler = type("Handler", (Web,), {"site": site})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)    # chỉ mở trên máy này
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Monitor:
    """Màn hình theo dõi: vẽ các thông điệp đang chạy và điều khiển cổng chặn gói."""
    pages = {"/": "mo_dau.html", "/theo-doi": "theo_doi.html", "/thuat-toan": "thuat_toan.html"}

    def __init__(self, links, key, group):
        self.links, self.key, self.group = links, key, group

    def handle(self, r):
        if r.route in self.pages:
            r.reply(200, (HERE / self.pages[r.route]).read_text())
        elif r.route == "/giao_dien.css":
            r.reply(200, (HERE / "giao_dien.css").read_text(), "text/css")
        elif r.route == "/info":
            r.json({"links": self.links, "key": f"{self.key:0512x}", "group": self.group})
        elif r.route == "/events":
            r.json({"events": EVENTS, "on": GATE.on, "held": [item for item, _ in list(GATE.held.values())]})
        # Bắt buộc JSON để trang web lạ không điều khiển được cổng chặn từ xa
        elif r.command == "POST" and r.headers.get("Content-Type") == "application/json":
            data = json.loads(r.body or "{}")
            if r.route == "/clear":
                EVENTS.clear()
            elif r.route == "/gate":
                GATE.switch(bool(data["on"]))
            elif r.route == "/release" and data["id"] in GATE.held:
                GATE.release(data["id"], data["fields"])
            r.json({})
        else:
            r.reply(404, "Không có trang này")
