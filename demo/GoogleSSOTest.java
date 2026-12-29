import java.io.IOException;
import java.net.ConnectException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLHandshakeException;

/** Kiểm thử GoogleSSO không cần mạng: máy chủ chạy thật, chỉ câu trả lời của Google là giả. */
public class GoogleSSOTest {
    static final GoogleSSO.CauHinh CAU_HINH = new GoogleSSO.CauHinh("123456-test.apps.googleusercontent.com", "bi-mat-gia");
    static final MatMa.KhoaRsa KHOA = MatMa.rsaGenerate();
    static final String KID = "google-test-kid-1";
    static int cong = 9300;

    /** Một lần đăng nhập dở: đã bấm nút, đang chờ Google trả về. */
    static final class LanThu {
        final TanCong.TrinhDuyet trinhDuyet = new TanCong.TrinhDuyet();
        final TanCong.TraLoi sangGoogle;
        final Map<String, String> q;
        final String url;
        Map<String, Object> formToken;

        LanThu(int congBurp, UnaryOperator<Map<String, Object>> traToken, Map<String, Object> traKhoa, IOException loi) throws Exception {
            String[] nonce = new String[1];
            GoogleSSO app = new GoogleSSO(CAU_HINH, ++cong, congBurp, (u, form) -> {
                if (loi != null) throw loi;
                if (u.equals(GoogleSSO.JWKS_URL)) return traKhoa;
                formToken = form;
                return traToken.apply(claims(nonce[0]));
            });
            Web.serve(app, cong);
            url = app.url;
            sangGoogle = trinhDuyet.open(url + "/login");
            q = Web.parse(java.net.URI.create(sangGoogle.location()).getRawQuery());
            nonce[0] = q.get("nonce");
        }

        TanCong.TraLoi quayVe(String thamSo) throws Exception { return trinhDuyet.open(url + "/callback?" + thamSo); }

        TanCong.TraLoi quayVe() throws Exception { return quayVe("code=4%2F0Af-gia&state=" + q.get("state")); }
    }

    static Map<String, Object> claims(String nonce) {
        long now = System.currentTimeMillis() / 1000;
        return Json.map("iss", GoogleSSO.ISSUER, "aud", CAU_HINH.clientId(), "sub", "109876543210", "email", "sv@example.com",
                "email_verified", true, "name", "Nguyễn <b>A</b>", "nonce", nonce, "iat", now, "exp", now + 3600);
    }

    static Map<String, Object> that(Map<String, Object> c) { return Json.map("id_token", MatMa.jwtEncode(c, KHOA, KID)); }

    static void loiCauHinh(String ten, String phaiCo, Runnable viec) {
        try {
            viec.run();
            KiemThu.kiemTra(ten, false);
        } catch (IllegalStateException e) {
            KiemThu.kiemTra(ten, e.getMessage().contains(phaiCo));
        }
    }

    static void tuChoi(String ten, TanCong.TraLoi t, String phaiCo) {
        KiemThu.kiemTra(ten, t.status() == 400 && t.body().contains(phaiCo));
    }

    public static void main(String[] args) throws Exception {
        MatMa.inTiengViet();
        Map<String, Object> khoa = IdP.jwks(KHOA, KID);
        Path tam = Files.createTempFile("google_config", ".json");
        try {
            var env = Map.of("GOOGLE_CLIENT_ID", "id-env", "GOOGLE_CLIENT_SECRET", "bm-env");
            KiemThu.kiemTra("1. cấu hình từ biến môi trường",
                    GoogleSSO.loadConfig(Path.of("khong-co.json"), env).equals(new GoogleSSO.CauHinh("id-env", "bm-env")));
            Files.writeString(tam, "{\"GOOGLE_CLIENT_ID\":\"id-file\",\"GOOGLE_CLIENT_SECRET\":\"bm-file\"}");
            KiemThu.kiemTra("   cấu hình từ file", GoogleSSO.loadConfig(tam, Map.of()).clientId().equals("id-file"));
            Files.writeString(tam, "{\"GOOGLE_CLIENT_ID\":\"YOUR_ID\",\"GOOGLE_CLIENT_SECRET\":\"YOUR_SECRET\"}");
            loiCauHinh("   file mẫu chưa điền: báo hướng dẫn", "GOOGLE_CLIENT_ID", () -> GoogleSSO.loadConfig(tam, Map.of()));
            loiCauHinh("   không có gì: báo hướng dẫn", "GOOGLE_CLIENT_ID", () -> GoogleSSO.loadConfig(Path.of("khong-co.json"), Map.of()));
        } finally {
            Files.delete(tam);
        }

        LanThu a = new LanThu(0, GoogleSSOTest::that, khoa, null);
        KiemThu.kiemTra("2. nút đăng nhập chuyển sang Google đủ tham số", a.sangGoogle.status() == 302
                && a.sangGoogle.location().startsWith(GoogleSSO.AUTH_URL + "?") && "code".equals(a.q.get("response_type"))
                && "openid email profile".equals(a.q.get("scope")) && CAU_HINH.clientId().equals(a.q.get("client_id"))
                && (a.url + "/callback").equals(a.q.get("redirect_uri")) && "S256".equals(a.q.get("code_challenge_method"))
                && a.q.get("code_challenge").length() == 43 && !a.q.get("state").isEmpty() && !a.q.get("nonce").isEmpty()
                && "select_account".equals(a.q.get("prompt")));
        var ve = a.quayVe();
        String trang = a.trinhDuyet.open(a.url + "/").body();
        KiemThu.kiemTra("3. token thật: đăng nhập được, hiện email và kid", ve.status() == 302 && ve.location().equals("/")
                && MatMa.pkceChallenge((String) a.formToken.get("code_verifier")).equals(a.q.get("code_challenge"))
                && trang.contains("sv@example.com") && trang.contains(KID));
        KiemThu.kiemTra("   tên có mã HTML được làm sạch", trang.contains("Nguyễn &lt;b&gt;A") && !trang.contains("Nguyễn <b>"));

        tuChoi("4. sửa nội dung token: chữ ký sai", new LanThu(0, c -> {
            String[] p = MatMa.jwtEncode(c, KHOA, KID).split("\\.");
            return Json.map("id_token", p[0] + "." + TanCong.pack(TanCong.doi(c, "sub", "admin")) + "." + p[2]);
        }, khoa, null).quayVe(), "chữ ký sai");
        tuChoi("5. alg = none", new LanThu(0, c -> Json.map("id_token",
                TanCong.pack(Json.map("alg", "none")) + "." + TanCong.pack(c) + "."), khoa, null).quayVe(), "alg không phải RS256");

        LanThu b = new LanThu(0, GoogleSSOTest::that, khoa, null);
        tuChoi("6. state sai", b.quayVe("code=abc&state=sai"), "state không khớp");
        tuChoi("   dùng lại phiên đã hủy", b.quayVe(), "state không khớp");
        LanThu d = new LanThu(0, GoogleSSOTest::that, khoa, null);
        tuChoi("7. người dùng bấm Hủy ở Google", d.quayVe("error=access_denied&state=" + d.q.get("state")), "access_denied");
        tuChoi("8. chưa tin chứng chỉ Burp", new LanThu(8081, GoogleSSOTest::that, khoa,
                new SSLHandshakeException("PKIX path building failed")).quayVe(), "--burp-ca");
        tuChoi("   Burp chưa mở", new LanThu(8081, GoogleSSOTest::that, khoa, new ConnectException()).quayVe(), "cổng 8081");
        tuChoi("9. Google không trả bộ khóa", new LanThu(0, GoogleSSOTest::that, Json.map("error", "HTTP 502"), null).quayVe(), "JWKS");
        tuChoi("   id_token rỗng", new LanThu(0, c -> Json.map("id_token", null), khoa, null).quayVe(), "id_token");
        loiCauHinh("10. sai đường dẫn chứng chỉ Burp", "--burp-ca", () -> GoogleSSO.buildFetch(8080, "khong-co.pem"));

        System.out.println(KiemThu.hong == 0 ? "\nGoogleSSOTest: tất cả đều đạt" : "\nCÓ " + KiemThu.hong + " BÀI HỎNG");
        System.exit(KiemThu.hong == 0 ? 0 : 1);
    }
}
