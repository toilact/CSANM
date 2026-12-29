import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManagerFactory;

/**
 * Demo thực tế: đăng nhập bằng Google thật (OIDC + PKCE + RS256), có thể đi qua Burp Suite.
 *
 * Chạy độc lập với Chay. Dùng lại đúng MatMa.rs256Verify và UngDung.verifyIdToken của demo
 * để kiểm tra ID Token thật do Google ký.
 *
 *   java -cp build GoogleSSO                               chạy trực tiếp
 *   java -cp build GoogleSSO --burp --burp-ca=burp.der     đi qua Burp Suite (--burp=8081 để đổi cổng)
 */
public class GoogleSSO implements Web.Site {
    static final String ISSUER = "https://accounts.google.com";
    static final String AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
    static final String TOKEN_URL = "https://oauth2.googleapis.com/token";
    static final String JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";

    /** Cách gọi Google. Bài kiểm thử thay bằng câu trả lời giả để không cần mạng. form = null nghĩa là GET. */
    interface Fetch { Map<String, Object> goi(String url, Map<String, Object> form) throws IOException; }

    record Phien(Map<String, Object> claims, Map<String, Object> header, Map<String, Object> khoa, String token) {}

    record CauHinh(String clientId, String clientSecret) {}

    private final CauHinh cauHinh;
    private final int congBurp;
    private final Fetch fetch;
    final String url, redirectUri;
    private final Map<String, UngDung.LanDangNhap> logins = IdP.dongBo();
    private final Map<String, Phien> sessions = IdP.dongBo();

    GoogleSSO(CauHinh cauHinh, int port, int congBurp, Fetch fetch) {
        this.cauHinh = cauHinh;
        this.congBurp = congBurp;
        this.fetch = fetch;
        url = "http://localhost:" + port;
        redirectUri = url + "/callback";
    }

    // ---------- Cấu hình ----------
    /** Đọc từ biến môi trường, thiếu thì đọc file JSON. Không ghi khóa bí mật vào mã nguồn. */
    static CauHinh loadConfig(Path file, Map<String, String> env) {
        String id = env.getOrDefault("GOOGLE_CLIENT_ID", "").strip();
        String secret = env.getOrDefault("GOOGLE_CLIENT_SECRET", "").strip();
        if ((chuaDien(id) || chuaDien(secret)) && Files.isRegularFile(file)) {
            try {
                Map<String, Object> m = Json.readObject(Files.readString(file));
                if (chuaDien(id)) id = String.valueOf(m.getOrDefault("GOOGLE_CLIENT_ID", "")).strip();
                if (chuaDien(secret)) secret = String.valueOf(m.getOrDefault("GOOGLE_CLIENT_SECRET", "")).strip();
            } catch (IOException | IllegalArgumentException e) {
                throw new IllegalStateException("Không đọc được file cấu hình " + file + ": " + e.getMessage());
            }
        }
        if (chuaDien(id) || chuaDien(secret)) throw new IllegalStateException("""
                Thiếu cấu hình Google OAuth (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET).
                Cách 1: đặt hai biến môi trường GOOGLE_CLIENT_ID và GOOGLE_CLIENT_SECRET.
                Cách 2: chép google_config.example.json thành %s rồi điền thông tin từ Google Cloud Console.
                Lưu ý: không đưa google_config.json vào bản nộp bài hoặc git.""".formatted(file));
        return new CauHinh(id, secret);
    }

    private static boolean chuaDien(String s) { return s.isEmpty() || s.startsWith("YOUR_"); }

    // ---------- Gọi Google qua HTTPS ----------
    static Fetch buildFetch(int congBurp, String burpCa) {
        HttpClient.Builder b = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1);
        if (congBurp > 0) b.proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", congBurp)));
        if (burpCa != null) b.sslContext(tinChungChi(Path.of(burpCa)));
        HttpClient http = b.build();
        return (url, form) -> {
            HttpRequest.Builder q = HttpRequest.newBuilder(URI.create(url)).header("Accept", "application/json")
                    .timeout(Duration.ofMinutes(10));                  // chờ lâu vì Burp có thể đang giữ gói
            if (form != null) q.header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(Web.urlencode(form)));
            HttpResponse<String> res;
            try {
                res = http.send(q.build(), HttpResponse.BodyHandlers.ofString());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("bị ngắt giữa chừng");
            }
            try {
                return Json.readObject(res.body());
            } catch (IllegalArgumentException e) {
                return Json.map("error", "HTTP " + res.statusCode() + ", nội dung không phải JSON");
            }
        };
    }

    /** Burp đứng giữa nên đưa ra chứng chỉ của nó. Phải khai báo tin chứng chỉ đó thì TLS mới chịu nối. */
    private static SSLContext tinChungChi(Path file) {
        try (InputStream in = Files.newInputStream(file)) {
            KeyStore kho = KeyStore.getInstance(KeyStore.getDefaultType());
            kho.load(null, null);
            kho.setCertificateEntry("burp", CertificateFactory.getInstance("X.509").generateCertificate(in));
            TrustManagerFactory tin = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tin.init(kho);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tin.getTrustManagers(), null);
            return ctx;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Không nạp được chứng chỉ từ --burp-ca (" + file + "): " + e
                    + "\nHãy kiểm tra đường dẫn và xuất lại chứng chỉ CA từ Burp.");
        }
    }

    // ---------- Các trang ----------
    @Override public void handle(Web.YeuCau r) throws IOException {
        switch (r.route) {
            case "/" -> home(r);
            case "/login" -> login(r);
            case "/callback" -> callback(r);
            case "/logout" -> {
                sessions.remove(r.cookies.get("g_session"));
                r.redirect("/", Web.cookie("g_session", "", 0));
            }
            default -> r.reply(404, "Không có trang này", "text/html");
        }
    }

    private void login(Web.YeuCau r) throws IOException {
        var tx = new UngDung.LanDangNhap(MatMa.randomToken(16), MatMa.randomToken(16), MatMa.randomToken(32));
        String txId = MatMa.randomToken(32);
        logins.put(txId, tx);
        r.redirect(AUTH_URL + "?" + Web.urlencode(Json.map("response_type", "code", "scope", "openid email profile",
                "client_id", cauHinh.clientId(), "redirect_uri", redirectUri, "state", tx.state(), "nonce", tx.nonce(),
                "code_challenge", MatMa.pkceChallenge(tx.verifier()), "code_challenge_method", "S256",
                "prompt", "select_account")), Web.cookie("g_login", txId, 600));
    }

    private void callback(Web.YeuCau r) throws IOException {
        UngDung.LanDangNhap tx = logins.remove(r.cookies.get("g_login"));
        if (tx == null || !MatMa.bangNhau(tx.state(), r.query.get("state"))) {
            fail(r, "state không khớp, có thể là tấn công CSRF hoặc phiên đăng nhập đã dùng rồi");
            return;
        }
        if (!r.query.containsKey("code")) {
            fail(r, "Google báo lỗi: " + r.query.getOrDefault("error", "thiếu code"));
            return;
        }
        try {
            Map<String, Object> tokens = fetch.goi(TOKEN_URL, Json.map("grant_type", "authorization_code",
                    "code", r.query.get("code"), "redirect_uri", redirectUri, "client_id", cauHinh.clientId(),
                    "client_secret", cauHinh.clientSecret(), "code_verifier", tx.verifier()));
            if (!(tokens.get("id_token") instanceof String token)) {
                fail(r, "Google từ chối đổi code, không có id_token: "
                        + tokens.getOrDefault("error_description", tokens.getOrDefault("error", "không rõ")));
                return;
            }
            Map<String, Object> jwks = fetch.goi(JWKS_URL, null);
            if (!(jwks.get("keys") instanceof List)) {
                fail(r, "Không tải được khóa công khai (JWKS) của Google: " + jwks.getOrDefault("error", "dữ liệu lạ"));
                return;
            }
            Map<String, Object> claims = UngDung.verifyIdToken(token, jwks, ISSUER, cauHinh.clientId(), tx.nonce());
            Map<String, Object> header = MatMa.jwtParts(token).header();
            Map<?, ?> khoa = UngDung.timKhoa(jwks, header.get("kid"));
            String n = String.valueOf(khoa.get("n"));
            String sid = MatMa.randomToken(32);
            sessions.put(sid, new Phien(claims, header, Json.map("lấy từ", JWKS_URL, "kid khớp", khoa.get("kid"),
                    "e", khoa.get("e"), "n (rút gọn)", n.substring(0, 28) + "..." + n.substring(n.length() - 12)), token));
            r.redirect("/", Web.cookie("g_session", sid, 3600), Web.cookie("g_login", "", 0));
        } catch (IllegalArgumentException e) {
            fail(r, "ID Token không hợp lệ: " + e.getMessage());
        } catch (SSLException e) {
            fail(r, congBurp > 0 ? "Không tin chứng chỉ TLS khi đi qua Burp Suite. Hãy xuất chứng chỉ CA của Burp"
                    + " và chạy kèm --burp-ca=burp.der (" + e.getMessage() + ")" : "Lỗi TLS khi nối tới Google: " + e.getMessage());
        } catch (IOException e) {
            fail(r, "Không gọi được Google (" + e + ")"
                    + (congBurp > 0 ? ". Kiểm tra Burp Suite đã mở ở cổng " + congBurp + " chưa" : ""));
        }
    }

    private void fail(Web.YeuCau r, String why) throws IOException { Trang.stop(r, "Google OIDC Demo", why); }

    private void home(Web.YeuCau r) throws IOException {
        String duong = congBurp > 0 ? "Đi qua Burp Suite, cổng " + congBurp : "Nối trực tiếp, không qua Burp";
        Phien p = sessions.get(r.cookies.get("g_session"));
        if (p == null) {
            r.page(200, "Google OIDC Demo", "shop", """
                    <header><a class="logo" href="/">Google OIDC Demo</a><nav><a class="go" href="/login">Đăng nhập bằng Google</a></nav></header>
                    <main><section class="lead"><div><h1>Đăng nhập bằng Google thật</h1>
                    <p class="intro">%s. Redirect URI: <code>%s</code></p>
                    <p class="intro">Chữ ký của Google sẽ được kiểm tra bằng hàm <code>rs256Verify</code> trong <code>MatMa.java</code>.</p>
                    </div></section></main>""".formatted(duong, redirectUri));
            return;
        }
        Object ten = p.claims().getOrDefault("name", p.claims().getOrDefault("email", p.claims().get("sub")));
        r.page(200, "Google OIDC Demo", "shop in", """
                <header><a class="logo" href="/">Google OIDC Demo</a><nav><span class="who">%1$s</span><a class="out" href="/logout">Thoát</a></nav></header>
                <main><section class="lead"><div><h1>Xin chào %1$s</h1>
                <p class="intro">%2$s. <strong>RS256 hợp lệ:</strong> ID Token do Google ký đã qua <code>rs256Verify</code> trong <code>MatMa.java</code>.</p></div>
                <aside class="token"><h2>Header và khóa công khai của Google</h2><dl>%3$s%4$s</dl></aside></section>
                <section class="token" style="margin-top:1.5rem"><h2>Nội dung ID Token</h2><dl>%5$s</dl>
                <details style="margin-top:1rem"><summary>Xem token gốc để đối chiếu với Burp Suite</summary>
                <pre style="white-space:pre-wrap;word-break:break-all;margin-top:.5rem">%6$s</pre></details></section></main>"""
                .formatted(Trang.escape(ten), duong, Trang.dl(p.header()), Trang.dl(p.khoa()), Trang.dl(p.claims()), Trang.escape(p.token())));
    }

    /** Lấy giá trị của "--ten=giatri" hoặc "--ten giatri". */
    private static String thamSo(String[] args, String ten) {
        for (int i = 0; i < args.length; i++) {
            if (args[i].startsWith(ten + "=")) return args[i].substring(ten.length() + 1);
            if (args[i].equals(ten) && i + 1 < args.length) return args[i + 1];
        }
        return null;
    }

    public static void main(String[] args) {
        MatMa.inTiengViet();
        int congBurp = Chay.congBurp(args);
        String burpCa = thamSo(args, "--burp-ca");
        try {
            CauHinh c = loadConfig(Web.THU_MUC.resolve("google_config.json"), System.getenv());
            GoogleSSO app = new GoogleSSO(c, 9005, congBurp, buildFetch(congBurp, burpCa));
            Web.serve(app, 9005);
            System.out.println("Google OIDC Demo: " + app.url + "\nRedirect URI:     " + app.redirectUri
                    + (congBurp > 0 ? "\nBurp Suite:       cổng " + congBurp + (burpCa == null ? " (chưa có --burp-ca, TLS sẽ bị từ chối)" : "") : "")
                    + "\nNhấn Ctrl+C để dừng.");
            if (!List.of(args).contains("--no-browser")) Chay.moTrinhDuyet(app.url);
        } catch (IllegalStateException e) {
            System.err.println(e.getMessage());
            System.exit(1);
        }
    }
}
