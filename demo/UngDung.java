import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/** Ứng dụng (Relying Party): nhờ IdP xác thực, rồi tự kiểm tra ID Token. ShopVui và PhimHay đều là lớp này. */
final class UngDung implements Web.Site {
    /** Ba giá trị bí mật của một lần đăng nhập đang dở. */
    record LanDangNhap(String state, String nonce, String verifier) {}

    final String name, clientId, secret, url, issuer, redirectUri;
    private final boolean quaBurp;
    private final HttpClient http;
    final Map<String, LanDangNhap> logins = IdP.dongBo();              // cookie app_login -> lần đăng nhập đang dở
    private final Map<String, Map<String, Object>> sessions = IdP.dongBo();   // cookie app_session -> người đã đăng nhập

    /** congBurp = 0 nghĩa là không đi qua Burp Suite. */
    UngDung(String name, String clientId, String secret, String url, String issuer, int congBurp) {
        this.name = name;
        this.clientId = clientId;
        this.secret = secret;
        this.url = url;
        this.issuer = issuer;
        this.redirectUri = url + "/callback";
        this.quaBurp = congBurp > 0;
        HttpClient.Builder b = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1);
        if (quaBurp) b.proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", congBurp)));
        this.http = b.build();
    }

    // ---------- Bước 9: kiểm tra ID Token (OIDC Core 3.1.3.7) ----------
    /** Sáu cửa: alg, chữ ký, iss, aud, exp, nonce. Trượt một cửa là báo lỗi, không cửa nào được bỏ qua. */
    static Map<String, Object> verifyIdToken(String token, Map<String, Object> jwks, String issuer,
                                             String clientId, String nonce) {
        MatMa.Jwt jwt;
        try {
            jwt = MatMa.jwtParts(token);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("token sai định dạng");
        }
        Map<String, Object> claims = jwt.claims();

        if (!"RS256".equals(jwt.header().get("alg")))                  // chốt sẵn, không tin token tự khai
            throw new IllegalArgumentException("alg không phải RS256");

        Map<?, ?> key = timKhoa(jwks, jwt.header().get("kid"));
        BigInteger n = new BigInteger(1, MatMa.b64urlDecode(String.valueOf(key.get("n"))));
        BigInteger e = new BigInteger(1, MatMa.b64urlDecode(String.valueOf(key.get("e"))));
        if (!MatMa.rs256Verify(jwt.signedPart(), jwt.signature(), n, e))
            throw new IllegalArgumentException("chữ ký sai");

        if (!issuer.equals(claims.get("iss")))
            throw new IllegalArgumentException("iss không đúng IdP");

        Object aud = claims.get("aud");
        if (!clientId.equals(aud) && !List.of(clientId).equals(aud))   // aud có thể là chuỗi hoặc danh sách
            throw new IllegalArgumentException("aud không phải ứng dụng này");

        if (!(claims.get("exp") instanceof Number exp) || Web.clock() >= exp.doubleValue())
            throw new IllegalArgumentException("token hết hạn");

        if (!(claims.get("nonce") instanceof String daNhan) || !MatMa.bangNhau(daNhan, nonce))
            throw new IllegalArgumentException("nonce không khớp phiên");
        return claims;
    }

    /** Tìm trong bộ khóa công khai của IdP cái có đúng mã kid ghi trên token. */
    static Map<?, ?> timKhoa(Map<String, Object> jwks, Object kid) {
        if (kid != null && jwks.get("keys") instanceof List<?> ds)
            for (Object k : ds)
                if (k instanceof Map<?, ?> khoa && kid.equals(khoa.get("kid"))) return khoa;
        throw new IllegalArgumentException("không tìm thấy khóa công khai");
    }

    @Override public void handle(Web.YeuCau r) throws IOException {
        switch (r.route) {
            case "/" -> Trang.home(r, name, sessions.get(r.cookies.get("app_session")));
            case "/login" -> login(r);
            case "/callback" -> callback(r);
            case "/logout" -> logout(r);
            default -> r.reply(404, "Không có trang này", "text/html");
        }
    }

    // ---------- Bước 1 và 2: chuẩn bị rồi chuyển người dùng sang IdP ----------
    private void login(Web.YeuCau r) throws IOException {
        var tx = new LanDangNhap(MatMa.randomToken(16), MatMa.randomToken(16), MatMa.randomToken(32));
        String txId = MatMa.randomToken(32);
        logins.put(txId, tx);
        Web.log(1, "browser", "app", "Bấm “Đăng nhập bằng IdP”", name,
                Json.map("state", tx.state(), "nonce", tx.nonce(), "code_verifier", tx.verifier()));
        Map<String, Object> query = Json.map("response_type", "code", "scope", "openid profile", "client_id", clientId,
                "redirect_uri", redirectUri, "state", tx.state(), "nonce", tx.nonce(),
                "code_challenge", MatMa.pkceChallenge(tx.verifier()), "code_challenge_method", "S256");
        Web.log(2, "app", "browser", "302: chuyển sang IdP", name, query);
        r.redirect(issuer + "/authorize?" + Web.urlencode(query), Web.cookie("app_login", txId, 600));
    }

    // ---------- Bước 5 đến 10: nhận code, đổi token, kiểm tra, cho vào ----------
    private void callback(Web.YeuCau r) throws IOException {
        LanDangNhap tx = logins.remove(r.cookies.get("app_login"));    // mỗi lần đăng nhập chỉ dùng một lần
        if (tx == null || !MatMa.bangNhau(tx.state(), r.query.get("state"))) {
            fail(r, "state không khớp, có thể là tấn công CSRF");
            return;
        }
        String code = r.query.get("code");
        if (code == null) {
            fail(r, "IdP báo lỗi: " + r.query.getOrDefault("error", "không rõ"));
            return;
        }

        Web.log(6, "app", "idp", "POST /token: code + code_verifier", name,
                Json.map("code", code, "code_verifier", tx.verifier(), "client_secret", "(bí mật của ứng dụng)"));
        Map<String, Object> tokens = callIdp("/token", Json.map("grant_type", "authorization_code", "code", code,
                "redirect_uri", redirectUri, "client_id", clientId, "client_secret", secret,
                "code_verifier", tx.verifier()));
        if (!(tokens.get("id_token") instanceof String idToken)) {
            fail(r, "IdP từ chối đổi code: " + tokens.getOrDefault("ly_do", tokens.getOrDefault("error", "")));
            return;
        }
        Map<String, Object> claims;
        try {
            claims = verifyIdToken(idToken, callIdp("/jwks", null), issuer, clientId, tx.nonce());
        } catch (IllegalArgumentException e) {
            fail(r, "ID Token không hợp lệ: " + e.getMessage());
            return;
        }
        Web.log(9, "app", "app", "RS256: ID Token hợp lệ", name, Json.map("alg", "đạt", "chu_ky", "đạt",
                "iss", claims.get("iss"), "aud", claims.get("aud"), "exp", "còn hạn", "nonce", "khớp"));

        String sid = MatMa.randomToken(32);
        sessions.put(sid, claims);
        Web.log(10, "app", "browser", "Đăng nhập thành công", name,
                Json.map("iss", claims.get("iss"), "sub", claims.get("sub")));
        r.redirect("/", Web.cookie("app_session", sid, 3600), Web.cookie("app_login", "", 0));
    }

    /** Kênh sau: máy chủ gọi thẳng máy chủ, trình duyệt không thấy. Chạy thật phải là HTTPS. */
    Map<String, Object> callIdp(String path, Map<String, Object> form) {
        // Gọi thẳng 127.0.0.1 vì không phải máy nào cũng hiểu tên idp.localhost. Đi qua Burp thì để nguyên tên cho dễ đọc
        String goc = quaBurp ? issuer : "http://127.0.0.1:" + URI.create(issuer).getPort();
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(goc + path))
                .timeout(Duration.ofMinutes(10));                      // chờ lâu vì gói có thể đang bị giữ
        if (form != null) b.header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(Web.urlencode(form)));
        try {
            return Json.readObject(http.send(b.build(), HttpResponse.BodyHandlers.ofString()).body());
        } catch (IOException | IllegalArgumentException e) {
            return Json.map("error", "không gọi được IdP");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Json.map("error", "không gọi được IdP");
        }
    }

    private void fail(Web.YeuCau r, String why) throws IOException {
        Web.log("!", "app", "app", "TỪ CHỐI: " + why, name, Map.of());
        Trang.stop(r, name, why);
    }

    private void logout(Web.YeuCau r) throws IOException {
        sessions.remove(r.cookies.get("app_session"));
        r.redirect("/", Web.cookie("app_session", "", 0));
    }
}
