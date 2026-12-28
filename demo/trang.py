"""Giao diện của hai ứng dụng và IdP. Chỉ có HTML, không có logic OIDC."""
from html import escape

LOGIN = '<a class="go" href="/login">Đăng nhập bằng IdP</a>'


def home(r, name, user):
    """Trang chủ: khách thấy nút đăng nhập, người đã đăng nhập thấy tên và ID Token của mình."""
    body = SHOP if name == "ShopVui" else FILM
    if user:
        who = escape(user["name"])
        account = f'<span class="who">{who}</span><a class="out" href="/logout">Thoát</a>'
        hello = f"<h1>Xin chào {who}</h1>"
        rows = "".join(f"<dt>{escape(k)}</dt><dd>{escape(str(v))}</dd>" for k, v in user.items())
        panel = f"""<aside class="token"><h2>Thẻ của bạn (ID Token)</h2>
<p>{name} chỉ biết chừng này. Chữ ký của IdP đã được kiểm tra.</p><dl>{rows}</dl></aside>"""
    else:
        account, panel = LOGIN, ""
        hello = "<h1>" + ("Đồ giấy in tay, giao trong ngày" if name == "ShopVui" else "Chuyến tàu 22:15") + "</h1>"
    r.page(name, body.replace("[account]", account).replace("[hello]", hello).replace("[panel]", panel),
           cls=("shop" if name == "ShopVui" else "film") + (" in" if user else ""))


def _goods(items, tag):
    return "".join(f'<li class="{cls}"><div class="art" aria-hidden="true"><b>{art}</b></div>'
                   f'<{tag}>{title}</{tag}><p>{note}</p></li>' for cls, art, title, note in items)


SHOP = f"""<header><a class="logo" href="/">ShopVui</a><nav>[account]</nav></header>
<main><section class="lead"><div>[hello]<p class="intro">Sổ tay và áp phích vẽ những thứ quen thuộc của Sài Gòn.</p></div>[panel]</section>
<ul class="goods">{_goods([
    ("sun", "Cà phê<br>sữa đá", "Áp phích Cà phê sữa đá", "85.000đ"),
    ("rain", "Mưa<br>tháng bảy", "Sổ tay Mưa tháng bảy", "62.000đ"),
    ("bus", "Xe buýt<br>số 56", "Áp phích Xe buýt số 56", "85.000đ"),
    ("lane", "Hẻm 47", "Sổ tay Hẻm 47", "58.000đ")], "h2")}</ul></main>"""

FILM = f"""<header><a class="logo" href="/">PhimHay</a><nav>[account]</nav></header>
<main><section class="lead"><div>[hello]<p class="intro">Một người soát vé tìm hành khách không có tên trên chuyến tàu cuối ngày.</p></div>[panel]</section>
<h2 class="row-title">Đang chiếu</h2>
<ul class="goods">{_goods([
    ("train", "22:15", "Chuyến tàu 22:15", "Trinh thám, 104 phút"),
    ("lamp", "Người<br>gác đèn", "Người gác đèn", "Tâm lý, 97 phút"),
    ("photo", "Tiệm ảnh<br>cuối phố", "Tiệm ảnh cuối phố", "Gia đình, 88 phút")], "h3")}</ul></main>"""


def login_form(r, rid, app_name, error=""):
    app_name = escape(app_name)
    r.page("Đăng nhập IdP", f"""<main><section class="ask"><p class="logo">IdP</p>
<h1>{app_name} muốn biết bạn là ai</h1>
<dl><dt>Sẽ nhận được</dt><dd>Tên và mã người dùng của bạn</dd><dt>Không bao giờ thấy</dt><dd>Mật khẩu của bạn</dd></dl></section>
<form method="post" action="/login"><h2>Đăng nhập</h2><input type="hidden" name="rid" value="{rid}">
<label for="u">Tài khoản</label><input id="u" name="username" value="an" autocomplete="username">
<label for="p">Mật khẩu</label><input id="p" name="password" type="password" autocomplete="current-password" autofocus>
<p class="error" role="alert">{error}</p><button>Đăng nhập và đồng ý</button>
<p class="hint">Tài khoản mẫu: an / matkhau123</p></form></main>""", 401 if error else 200, cls="idp")


def logged_out(r, headers):
    r.page("Đã đăng xuất", """<main class="one"><p class="logo">IdP</p><h1>Đã đăng xuất khỏi IdP</h1>
<p>Lần đăng nhập sau sẽ phải nhập mật khẩu. Phiên riêng ở từng ứng dụng vẫn còn cho đến khi bạn thoát ở đó.</p></main>""",
           headers=headers, cls="idp")


def stop(r, where, why):
    """Trang từ chối: nói rõ ai chặn và vì sao."""
    back = "" if where == "IdP" else '<a class="go" href="/">Về trang đầu</a>'
    r.page("Từ chối đăng nhập", f"""<main><p class="logo">{escape(where)}</p><h1>Từ chối đăng nhập</h1>
<p class="why">Lý do: {escape(why)}.</p>{back}</main>""", 400, cls="stop")
