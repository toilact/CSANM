import java.io.IOException;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** IdP (OpenID Provider): giữ tài khoản, kiểm tra mật khẩu, ký ID Token. Đóng vai "Google" trong demo. */
final class IdP implements Web.Site {
    /** Ứng dụng đã đăng ký trước với IdP. */
    record Client(String name, String secret, String redirectUri) {}

    record User(String sub, String name, byte[] salt, byte[] hash) {}

    /** Những gì IdP nhớ kèm theo một code, để lúc đổi token còn đối chiếu. */
    record Grant(String clientId, String redirectUri, String challenge, String nonce, User user, double exp) {}

    record Access(User user, double exp) {}

    final String issuer;
    final Map<String, Client> clients;
    final int codeLife;                                    // code sống bao nhiêu giây
    final MatMa.KhoaRsa key = MatMa.rsaGenerate();
    final String kid = "khoa-1";

    // Nhiều luồng cùng dùng nên các Map phải đồng bộ
    private final Map<String, User> users = new HashMap<>();
    private final Map<String, Map<String, String>> pending = dongBo();   // yêu cầu đang chờ người dùng đăng nhập
    private final Map<String, User> sessions = dongBo();                 // cookie phiên của IdP -> người dùng (nền của SSO)
    private final Map<String, Grant> codes = dongBo();
    private final Map<String, Access> accessTokens = dongBo();

    static <V> Map<String, V> dongBo() { return Collections.synchronizedMap(new HashMap<>()); }

    IdP(String issuer, Map<String, Client> clients, int codeLife) {
        this.issuer = issuer;
        this.clients = clients;
        this.codeLife = codeLife;
        byte[] salt = new byte[16];
        MatMa.NGAU_NHIEN.nextBytes(salt);
        users.put("an", new User("24400320", "Nguyễn An", salt, MatMa.hashPassword("matkhau123", salt)));
    }

    @Override public void handle(Web.YeuCau r) throws IOException {
        switch (r.route) {
            case "/.well-known/openid-configuration" -> discovery(r);
            case "/jwks" -> jwks(r);
            case "/authorize" -> authorize(r);
            case "/login" -> login(r);
            case "/token" -> token(r);
            case "/userinfo" -> userinfo(r);
            case "/logout" -> logout(r);
            default -> r.reply(404, "Không có trang này", "text/html");
        }
    }

    // ----- Thông tin công khai -----
    private void discovery(Web.YeuCau r) throws IOException {
        r.json(200, Json.map("issuer", issuer, "authorization_endpoint", issuer + "/authorize",
                "token_endpoint", issuer + "/token", "userinfo_endpoint", issuer + "/userinfo",
                "jwks_uri", issuer + "/jwks", "response_types_supported", List.of("code"),
                "subject_types_supported", List.of("public"), "code_challenge_methods_supported", List.of("S256"),
                "id_token_signing_alg_values_supported", List.of("RS256")));
    }

    /** Khóa CÔNG KHAI: chỉ có n và e, tuyệt đối không có d. */
    private void jwks(Web.YeuCau r) throws IOException {
        r.json(200, jwks(key, kid));
    }

    static Map<String, Object> jwks(MatMa.KhoaRsa key, String kid) {
        return Json.map("keys", List.of(Json.map("kty", "RSA", "use", "sig", "alg", "RS256", "kid", kid,
                "n", so(key.n()), "e", so(key.e()))));
    }

    private static String so(BigInteger x) {
        return MatMa.b64url(MatMa.toBytes(x, (x.bitLength() + 7) / 8));
    }

    // ----- Bước 3: nhận yêu cầu đăng nhập -----
    private void authorize(Web.YeuCau r) throws IOException {
        Map<String, String> q = r.query;
        Client client = clients.get(q.get("client_id"));
        // redirect_uri sai thì KHÔNG chuyển hướng, vì có thể đang gửi code cho kẻ gian
        if (client == null || !client.redirectUri().equals(q.get("redirect_uri"))) {
            Web.log("!", "idp", "idp", "TỪ CHỐI: redirect_uri lạ", "",
                    Json.map("redirect_uri", q.getOrDefault("redirect_uri", "")));
            Trang.stop(r, "IdP", "client_id hoặc redirect_uri không trùng với thông tin đã đăng ký");
            return;
        }
        boolean hopLe = "code".equals(q.get("response_type"))
                && List.of(q.getOrDefault("scope", "").split(" ")).contains("openid")
                && "S256".equals(q.get("code_challenge_method"))
                && q.getOrDefault("code_challenge", "").length() == 43;
        if (!hopLe) {
            r.redirect(client.redirectUri() + "?" + Web.urlencode(
                    Json.map("error", "invalid_request", "state", q.getOrDefault("state", ""))));
            return;
        }
        Web.log(3, "browser", "idp", "GET /authorize", client.name(), q);

        User user = sessions.get(r.cookies.get("idp_session"));
        if (user != null) {                                // đã đăng nhập từ trước: SSO
            Web.log(4, "browser", "idp", "Cookie phiên còn hiệu lực, không hỏi mật khẩu", client.name(),
                    Json.map("idp_session", r.cookies.get("idp_session").substring(0, 8) + "...", "nguoi_dung", user.name()));
            issueCode(r, q, user);
            return;
        }
        String rid = MatMa.randomToken(16);
        pending.put(rid, q);
        Trang.loginForm(r, rid, client.name(), "");
    }

    // ----- Bước 4: kiểm tra mật khẩu -----
    private void login(Web.YeuCau r) throws IOException {
        String rid = r.form.get("rid");
        Map<String, String> q = pending.get(rid);
        if (q == null) {
            Trang.stop(r, "IdP", "phiên đã hết, hãy quay lại ứng dụng và bấm đăng nhập lại");
            return;
        }
        Client client = clients.get(q.get("client_id"));
        User user = users.get(r.form.get("username"));
        // ponytail: chưa giới hạn số lần thử; chạy thật phải thêm khóa tạm và xác thực hai lớp
        boolean dung = user != null && MessageDigest.isEqual(user.hash(),
                MatMa.hashPassword(r.form.getOrDefault("password", ""), user.salt()));
        if (!dung) {
            Trang.loginForm(r, rid, client.name(), "Sai tài khoản hoặc mật khẩu.");
            return;
        }
        pending.remove(rid);
        Web.log(4, "browser", "idp", "Nhập mật khẩu tại IdP", client.name(),
                Json.map("username", r.form.get("username"), "password", "(chỉ IdP thấy)"));
        String sid = MatMa.randomToken(32);
        sessions.put(sid, user);
        issueCode(r, q, user, Web.cookie("idp_session", sid, 3600));
    }

    // ----- Bước 5: phát code dùng một lần -----
    private void issueCode(Web.YeuCau r, Map<String, String> q, User user, String... cookies) throws IOException {
        String code = MatMa.randomToken(32);
        codes.put(code, new Grant(q.get("client_id"), q.get("redirect_uri"), q.get("code_challenge"),
                q.get("nonce"), user, Web.clock() + codeLife));
        String state = q.getOrDefault("state", "");
        Web.log(5, "idp", "app", "code + state, đi qua trình duyệt", clients.get(q.get("client_id")).name(),
                Json.map("code", code, "state", state));
        r.redirect(q.get("redirect_uri") + "?" + Web.urlencode(Json.map("code", code, "state", state)), cookies);
    }

    // ----- Bước 6, 7, 8: đổi code lấy token -----
    private void token(Web.YeuCau r) throws IOException {
        Map<String, String> f = r.form;
        String clientId = f.get("client_id");
        Client client = clients.get(clientId);
        if (client == null || !MatMa.bangNhau(client.secret(), f.get("client_secret"))) {
            r.json(401, Json.map("error", "invalid_client"));
            return;
        }
        Grant grant = codes.remove(f.get("code"));                         // lấy ra là xóa: chỉ dùng một lần
        if (!"authorization_code".equals(f.get("grant_type")) || grant == null || grant.exp() < Web.clock()
                || !grant.clientId().equals(clientId) || !grant.redirectUri().equals(f.get("redirect_uri"))) {
            r.json(400, Json.map("error", "invalid_grant", "ly_do", "code sai, hết hạn hoặc đã dùng"));
            return;
        }

        String computed = MatMa.pkceChallenge(f.getOrDefault("code_verifier", ""));   // PKCE: băm lại...
        boolean match = MatMa.bangNhau(computed, grant.challenge());                  // ...rồi so sánh
        Web.log(7, "idp", "idp", "PKCE: " + (match ? "khớp" : "KHÔNG khớp"), client.name(),
                Json.map("bam_lai_verifier", computed, "challenge_da_luu", grant.challenge()));
        if (!match) {
            r.json(400, Json.map("error", "invalid_grant", "ly_do", "PKCE không khớp"));
            return;
        }

        long now = (long) Web.clock();
        User user = grant.user();
        Map<String, Object> payload = Json.map("iss", issuer, "sub", user.sub(), "aud", clientId,
                "iat", now, "exp", now + 300, "nonce", grant.nonce(), "name", user.name());
        String idToken = MatMa.jwtEncode(payload, key, kid);               // ký bằng khóa bí mật d
        String access = MatMa.randomToken(32);
        accessTokens.put(access, new Access(user, now + 300));
        Web.log(8, "idp", "app", "ID Token (ký RS256) + Access Token", client.name(),
                Json.map("id_token", idToken, "access_token", access));
        r.json(200, Json.map("id_token", idToken, "access_token", access, "token_type", "Bearer", "expires_in", 300L));
    }

    private void userinfo(Web.YeuCau r) throws IOException {
        String the = Objects.requireNonNullElse(r.header("Authorization"), "");
        Access t = the.startsWith("Bearer ") ? accessTokens.get(the.substring(7)) : null;
        if (t == null || t.exp() < Web.clock()) r.json(401, Json.map("error", "invalid_token"));
        else r.json(200, Json.map("sub", t.user().sub(), "name", t.user().name()));
    }

    private void logout(Web.YeuCau r) throws IOException {
        sessions.remove(r.cookies.get("idp_session"));
        Trang.loggedOut(r, Web.cookie("idp_session", "", 0));
    }
}
