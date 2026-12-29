import java.io.IOException;
import java.util.Map;

/** Giao diện của hai ứng dụng và IdP. Chỉ có HTML, không có logic OIDC. */
final class Trang {
    /** Đổi ký tự đặc biệt để dữ liệu người dùng không biến thành mã HTML (chống XSS). */
    static String escape(Object o) {
        return String.valueOf(o).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#x27;");
    }

    /** Bảng tên và giá trị. */
    static String dl(Map<String, ?> m) {
        StringBuilder s = new StringBuilder();
        m.forEach((k, v) -> s.append("<dt>").append(escape(k)).append("</dt><dd>").append(escape(v)).append("</dd>"));
        return s.toString();
    }

    /** Trang chủ: khách thấy nút đăng nhập, người đã đăng nhập thấy tên và ID Token của mình. */
    static void home(Web.YeuCau r, String name, Map<String, Object> user) throws IOException {
        boolean shop = name.equals("ShopVui");
        String account, hello, panel = "";
        if (user == null) {
            account = "<a class=\"go\" href=\"/login\">Đăng nhập bằng IdP</a>";
            hello = shop ? "Đồ giấy in tay, giao trong ngày" : "Chuyến tàu 22:15";
        } else {
            String who = escape(user.get("name"));
            account = "<span class=\"who\">" + who + "</span><a class=\"out\" href=\"/logout\">Thoát</a>";
            hello = "Xin chào " + who;
            panel = """
                    <aside class="token"><h2>Thẻ của bạn (ID Token)</h2>
                    <p>%s chỉ biết chừng này. Chữ ký của IdP đã được kiểm tra.</p><dl>%s</dl></aside>""".formatted(name, dl(user));
        }
        r.page(200, name, (shop ? "shop" : "film") + (user != null ? " in" : ""), (shop ? SHOP : FILM)
                .replace("[account]", account).replace("[hello]", "<h1>" + hello + "</h1>").replace("[panel]", panel));
    }

    static void loginForm(Web.YeuCau r, String rid, String appName, String error) throws IOException {
        r.page(error.isEmpty() ? 200 : 401, "Đăng nhập IdP", "idp", """
                <main><section class="ask"><p class="logo">IdP</p>
                <h1>%s muốn biết bạn là ai</h1>
                <dl><dt>Sẽ nhận được</dt><dd>Tên và mã người dùng của bạn</dd><dt>Không bao giờ thấy</dt><dd>Mật khẩu của bạn</dd></dl></section>
                <form method="post" action="/login"><h2>Đăng nhập</h2><input type="hidden" name="rid" value="%s">
                <label for="u">Tài khoản</label><input id="u" name="username" value="an" autocomplete="username">
                <label for="p">Mật khẩu</label><input id="p" name="password" type="password" autocomplete="current-password" autofocus>
                <p class="error" role="alert">%s</p><button>Đăng nhập và đồng ý</button>
                <p class="hint">Tài khoản mẫu: an / matkhau123</p></form></main>""".formatted(escape(appName), escape(rid), error));
    }

    static void loggedOut(Web.YeuCau r, String cookie) throws IOException {
        r.page(200, "Đã đăng xuất", "idp", """
                <main class="one"><p class="logo">IdP</p><h1>Đã đăng xuất khỏi IdP</h1>
                <p>Lần đăng nhập sau sẽ phải nhập mật khẩu. Phiên riêng ở từng ứng dụng vẫn còn cho đến khi bạn thoát ở đó.</p></main>""", cookie);
    }

    /** Trang từ chối: nói rõ ai chặn và vì sao. */
    static void stop(Web.YeuCau r, String where, String why) throws IOException {
        String back = where.equals("IdP") ? "" : "<a class=\"go\" href=\"/\">Về trang đầu</a>";
        r.page(400, "Từ chối đăng nhập", "stop", """
                <main><p class="logo">%s</p><h1>Từ chối đăng nhập</h1>
                <p class="why">Lý do: %s.</p>%s</main>""".formatted(escape(where), escape(why), back));
    }

    private static String hang(String tag, String[]... items) {
        StringBuilder s = new StringBuilder();
        for (String[] x : items) s.append("""
                <li class="%s"><div class="art" aria-hidden="true"><b>%s</b></div><%s>%s</%s><p>%s</p></li>"""
                .formatted(x[0], x[1], tag, x[2], tag, x[3]));
        return s.toString();
    }

    private static final String SHOP = """
            <header><a class="logo" href="/">ShopVui</a><nav>[account]</nav></header>
            <main><section class="lead"><div>[hello]<p class="intro">Sổ tay và áp phích vẽ những thứ quen thuộc của Sài Gòn.</p></div>[panel]</section>
            <ul class="goods">""" + hang("h2",
            new String[]{"sun", "Cà phê<br>sữa đá", "Áp phích Cà phê sữa đá", "85.000đ"},
            new String[]{"rain", "Mưa<br>tháng bảy", "Sổ tay Mưa tháng bảy", "62.000đ"},
            new String[]{"bus", "Xe buýt<br>số 56", "Áp phích Xe buýt số 56", "85.000đ"},
            new String[]{"lane", "Hẻm 47", "Sổ tay Hẻm 47", "58.000đ"}) + "</ul></main>";

    private static final String FILM = """
            <header><a class="logo" href="/">PhimHay</a><nav>[account]</nav></header>
            <main><section class="lead"><div>[hello]<p class="intro">Một người soát vé tìm hành khách không có tên trên chuyến tàu cuối ngày.</p></div>[panel]</section>
            <h2 class="row-title">Đang chiếu</h2>
            <ul class="goods">""" + hang("h3",
            new String[]{"train", "22:15", "Chuyến tàu 22:15", "Trinh thám, 104 phút"},
            new String[]{"lamp", "Người<br>gác đèn", "Người gác đèn", "Tâm lý, 97 phút"},
            new String[]{"photo", "Tiệm ảnh<br>cuối phố", "Tiệm ảnh cuối phố", "Gia đình, 88 phút"}) + "</ul></main>";
}
