import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Thử tấn công thật vào demo và xem cửa nào chặn: java -cp build TanCong
 *
 * Mọi máy chủ đều chạy trên chính máy này. File này cũng là bài kiểm thử:
 * nếu một kiểu tấn công lọt qua, chương trình báo lỗi và thoát với mã 1.
 */
public class TanCong {
    static int failed = 0, tong = 0;

    record TraLoi(int status, String location, String body) {}

    /** Kết quả của việc đi từ bước 1 đến bước 5: địa chỉ sang IdP và địa chỉ callback có chứa code. */
    record DenBuoc5(String toIdp, String back) {}

    /** Trình duyệt tối giản: tự giữ cookie theo tên miền, không tự chuyển hướng. */
    static final class TrinhDuyet {
        private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        final Map<String, Map<String, String>> jar = new HashMap<>();

        TraLoi open(String url) throws IOException, InterruptedException { return open(url, null); }

        TraLoi open(String url, Map<String, ?> form) throws IOException, InterruptedException {
            URI u = URI.create(url);
            Map<String, String> cookies = jar.computeIfAbsent(u.getHost(), k -> new LinkedHashMap<>());
            StringBuilder c = new StringBuilder();
            cookies.forEach((k, v) -> c.append(c.isEmpty() ? "" : "; ").append(k).append('=').append(v));
            String duong = u.getRawPath() + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + u.getPort() + duong))
                    .timeout(Duration.ofSeconds(20));
            if (!c.isEmpty()) b.header("Cookie", c.toString());
            if (form != null) b.header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(Web.urlencode(form)));
            HttpResponse<String> res = HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
            for (String dong : res.headers().allValues("Set-Cookie")) {
                String[] cap = dong.split(";")[0].split("=", 2);
                cookies.put(cap[0], cap[1]);
            }
            return new TraLoi(res.statusCode(), res.headers().firstValue("Location").orElse(""), res.body());
        }

        DenBuoc5 loginUntilCode(UngDung app) throws IOException, InterruptedException {
            String toIdp = open(app.url + "/login").location();
            TraLoi t = open(toIdp);
            if (t.status() == 200)                                   // IdP hiện form đăng nhập
                t = open(app.issuer + "/login", Map.of("rid", rid(t.body()), "username", "an", "password", "matkhau123"));
            return new DenBuoc5(toIdp, t.location());
        }

        static String rid(String trang) { return trang.split("name=\"rid\" value=\"")[1].split("\"")[0]; }
    }

    static void check(String ten, boolean biChan, Object chiTiet) {
        tong++;
        if (!biChan) failed++;
        System.out.printf("  %s  %-42s %s%n", biChan ? "BỊ CHẶN" : "LỌT QUA", ten, chiTiet);
    }

    static void phaiDung(boolean dung, String neuSai) {
        if (!dung) throw new IllegalStateException(neuSai);
    }

    static String param(String url, String key) { return Web.parse(URI.create(url).getRawQuery()).get(key); }

    static String pack(Map<String, Object> m) { return MatMa.b64url(MatMa.utf8(Json.write(m))); }

    /** Bản sao của `goc` với một trường bị đổi. */
    static Map<String, Object> doi(Map<String, Object> goc, String key, Object value) {
        Map<String, Object> m = new LinkedHashMap<>(goc);
        m.put(key, value);
        return m;
    }

    static Map<String, Object> redeem(Chay.HeThong h, String code, String verifier) throws IOException, InterruptedException {
        return Json.readObject(new TrinhDuyet().open(h.idp().issuer + "/token", Json.map("grant_type", "authorization_code",
                "code", code, "redirect_uri", h.shop().redirectUri, "client_id", h.shop().clientId,
                "client_secret", h.shop().secret, "code_verifier", verifier)).body());
    }

    public static void main(String[] args) {
        MatMa.inTiengViet();
        System.out.println("Đang bật IdP và hai ứng dụng...\n");
        try {
            Chay.HeThong h = Chay.start(9100, 0);
            doiChung(h);
            tanCongLuong(h);
            tanCongToken(h);
            phaiDung(tong == 11, "phải thử đủ 11 kiểu, mới thử " + tong);
        } catch (Exception e) {
            System.err.println("Bài thử bị hỏng: " + e);
            System.exit(1);
        }
        System.out.println(failed == 0 ? "\nTất cả 11 kiểu tấn công đều bị chặn." : "\nCÓ " + failed + " KIỂU LỌT QUA!");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** Đối chứng: người dùng thật phải đăng nhập được, và SSO không hỏi mật khẩu. */
    static void doiChung(Chay.HeThong h) throws Exception {
        TrinhDuyet user = new TrinhDuyet();
        user.open(user.loginUntilCode(h.shop()).back());
        phaiDung(user.open(h.shop().url + "/").body().contains("Xin chào Nguyễn An"), "đăng nhập bình thường bị hỏng");
        TraLoi sso = user.open(user.open(h.film().url + "/login").location());
        phaiDung(sso.status() == 302 && sso.location().contains("code="), "SSO bị hỏng");
        user.open(sso.location());
        phaiDung(user.open(h.film().url + "/").body().contains("Xin chào Nguyễn An"), "SSO bị hỏng");
        System.out.println("  THÀNH CÔNG  Đăng nhập ShopVui, sau đó vào PhimHay không cần mật khẩu\n");
    }

    static void tanCongLuong(Chay.HeThong h) throws Exception {
        System.out.println("Tấn công vào luồng đăng nhập");
        UngDung shop = h.shop();

        String code = param(new TrinhDuyet().loginUntilCode(shop).back(), "code");
        Map<String, Object> res = redeem(h, code, "ke-trom-doan-bua-mot-verifier-dai-du-43-ky-tu");
        check("Trộm code, không có verifier", "PKCE không khớp".equals(res.get("ly_do")), res);

        TrinhDuyet victim = new TrinhDuyet();
        code = param(victim.loginUntilCode(shop).back(), "code");
        String verifier = shop.logins.get(victim.jar.get("shopvui.localhost").get("app_login")).verifier();
        phaiDung(redeem(h, code, verifier).containsKey("id_token"), "đổi code lần đầu phải được");
        res = redeem(h, code, verifier);
        check("Dùng lại code lần thứ hai", "invalid_grant".equals(res.get("error")), res);

        String toIdp = new TrinhDuyet().loginUntilCode(shop).toIdp();
        String evil = toIdp.replace(Web.urlencode(Map.of("redirect_uri", shop.redirectUri)),
                Web.urlencode(Map.of("redirect_uri", "http://kegian.localhost/callback")));
        phaiDung(!evil.equals(toIdp), "chưa đổi được redirect_uri");
        TraLoi t = new TrinhDuyet().open(evil);
        check("Đổi redirect_uri sang trang kẻ gian", t.status() == 400 && t.location().isEmpty(),
                "HTTP " + t.status() + ", không chuyển hướng");

        String cuaKeGian = new TrinhDuyet().loginUntilCode(shop).back();
        victim = new TrinhDuyet();
        victim.open(shop.url + "/login");
        t = victim.open(cuaKeGian);
        check("CSRF: ép nạn nhân dùng code của kẻ gian", t.status() == 400 && t.body().contains("state không khớp"),
                "state không khớp");
    }

    static void tanCongToken(Chay.HeThong h) throws Exception {
        System.out.println("\nTấn công vào ID Token");
        IdP idp = h.idp();
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> good = Json.map("iss", idp.issuer, "sub", "24400320", "aud", "shopvui", "iat", now,
                "exp", now + 300, "nonce", "nonce-phien-nay", "name", "Nguyễn An");
        Map<String, Object> jwks = h.shop().callIdp("/jwks", null);
        String token = MatMa.jwtEncode(good, idp.key, idp.kid);
        phaiDung(kiemTra(token, jwks, idp).equals("hợp lệ"), "token thật phải hợp lệ");

        String[] p = token.split("\\.");
        Map<String, Object> admin = doi(good, "sub", "admin");
        String fakeHs = pack(Json.map("alg", "HS256", "kid", idp.kid)) + "." + pack(admin);
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(MatMa.utf8(Json.write(jwks)), "HmacSHA256"));

        thu("Sửa sub thành admin, giữ chữ ký cũ", p[0] + "." + pack(admin) + "." + p[2], "chữ ký sai", jwks, idp);
        thu("Khai alg = none, bỏ chữ ký", pack(Json.map("alg", "none")) + "." + pack(admin) + ".",
                "alg không phải RS256", jwks, idp);
        thu("Ký HS256 bằng khóa công khai", fakeHs + "." + MatMa.b64url(hmac.doFinal(MatMa.utf8(fakeHs))),
                "alg không phải RS256", jwks, idp);
        thu("Ký bằng khóa RSA của kẻ gian", MatMa.jwtEncode(admin, MatMa.rsaGenerate(), idp.kid), "chữ ký sai", jwks, idp);
        thu("Đem token của PhimHay sang ShopVui", MatMa.jwtEncode(doi(good, "aud", "phimhay"), idp.key, idp.kid),
                "aud không phải ứng dụng này", jwks, idp);
        thu("Token đã hết hạn", MatMa.jwtEncode(doi(good, "exp", now - 1), idp.key, idp.kid), "token hết hạn", jwks, idp);
        thu("Phát lại token của phiên cũ", MatMa.jwtEncode(doi(good, "nonce", "nonce-cu"), idp.key, idp.kid),
                "nonce không khớp phiên", jwks, idp);
    }

    static String kiemTra(String token, Map<String, Object> jwks, IdP idp) {
        try {
            UngDung.verifyIdToken(token, jwks, idp.issuer, "shopvui", "nonce-phien-nay");
            return "hợp lệ";
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
    }

    static void thu(String ten, String tokenGia, String lyDo, Map<String, Object> jwks, IdP idp) {
        MatMa.jwtParts(tokenGia);                                    // vẫn đọc được: Base64URL không che gì
        String ketQua = kiemTra(tokenGia, jwks, idp);
        check(ten, ketQua.equals(lyDo), ketQua);
    }
}
