import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Kiểm thử các đầu vào hỏng. Dành cho lúc sửa code, không cần thuộc khi vấn đáp. */
public class KiemThu {
    static int hong = 0;

    static void kiemTra(String ten, boolean dat) {
        System.out.println((dat ? "  ĐẠT   " : "  HỎNG  ") + ten);
        if (!dat) hong++;
    }

    interface Viec { void chay() throws Exception; }

    /** Đạt khi việc đó bị từ chối bằng đúng câu báo lỗi mong đợi (null: câu nào cũng được). */
    static void phaiTuChoi(String ten, String cauLoi, Viec viec) {
        try {
            viec.chay();
            kiemTra(ten + " (lại được chấp nhận)", false);
        } catch (IllegalArgumentException e) {
            kiemTra(ten, cauLoi == null || cauLoi.equals(e.getMessage()));
        } catch (Exception e) {
            kiemTra(ten + " (văng lỗi lạ: " + e + ")", false);
        }
    }

    static void json() {
        System.out.println("JSON");
        Map<String, Object> m = Json.readObject(" {\"ten\":\"Nguyễn \\u0041n\\n\",\"so\":-12,\"le\":1.5,\"ds\":[true,null,{}]} ");
        kiemTra("đọc tiếng Việt, ký tự thoát, số, mảng", m.get("ten").equals("Nguyễn An\n") && m.get("so").equals(-12L)
                && m.get("le").equals(1.5) && ((List<?>) m.get("ds")).size() == 3);
        Map<String, Object> goc = Json.map("z", "có \"nháy\" và \\ và \n", "a", 5, "b", List.of(1, "hai"), "c", null);
        kiemTra("ghi ra rồi đọc lại vẫn như cũ, giữ thứ tự", Json.write(goc).equals(Json.write(Json.read(Json.write(goc))))
                && Json.write(goc).startsWith("{\"z\":"));
        for (String xau : new String[]{"", "{\"a\":1,\"a\":2}", "{} x", "{\"a\":}", "{\"a\":1,}", "\"chưa đóng", "[1 2]", "01",
                "-", "\"\\u00zz\"", "tru", "[".repeat(1000)})
            phaiTuChoi("từ chối " + (xau.length() > 20 ? "1000 ngoặc lồng nhau" : "“" + xau + "”"), null, () -> Json.read(xau));
        phaiTuChoi("cần object mà nhận mảng", null, () -> Json.readObject("[]"));
    }

    static void tokenHong(Chay.HeThong h) {
        System.out.println("\nID Token méo mó");
        IdP idp = h.idp();
        Map<String, Object> jwks = IdP.jwks(idp.key, idp.kid);
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> tot = Json.map("iss", idp.issuer, "aud", "shopvui", "exp", now + 300, "nonce", "n");
        String dau = TanCong.pack(Json.map("alg", "RS256", "kid", idp.kid));
        for (String t : new String[]{"", "a.b", "a.b.c", "!!.!!.!!", "a.b.c.d", dau + ".W10.AAAA"})
            phaiTuChoi("“" + (t.length() > 20 ? "payload là mảng" : t) + "”", "token sai định dạng", () -> xacMinh(t, jwks, idp));
        phaiTuChoi("chữ ký rỗng", "chữ ký sai", () -> xacMinh(dau + "." + TanCong.pack(tot) + ".", jwks, idp));
        phaiTuChoi("không có kid", "không tìm thấy khóa công khai",
                () -> xacMinh(TanCong.pack(Json.map("alg", "RS256")) + "." + TanCong.pack(tot) + ".AAAA", jwks, idp));
        phaiTuChoi("IdP không trả khóa", "không tìm thấy khóa công khai",
                () -> xacMinh(MatMa.jwtEncode(tot, idp.key, idp.kid), Json.map("error", "hỏng"), idp));
        phaiTuChoi("iss của nơi khác", "iss không đúng IdP",
                () -> xacMinh(MatMa.jwtEncode(TanCong.doi(tot, "iss", "http://la"), idp.key, idp.kid), jwks, idp));
        phaiTuChoi("exp là chữ", "token hết hạn",
                () -> xacMinh(MatMa.jwtEncode(TanCong.doi(tot, "exp", "mãi mãi"), idp.key, idp.kid), jwks, idp));
        phaiTuChoi("nonce để trống", "nonce không khớp phiên",
                () -> xacMinh(MatMa.jwtEncode(TanCong.doi(tot, "nonce", null), idp.key, idp.kid), jwks, idp));
        kiemTra("aud là danh sách một phần tử thì nhận",
                xacMinh(MatMa.jwtEncode(TanCong.doi(tot, "aud", List.of("shopvui")), idp.key, idp.kid), jwks, idp) != null);
    }

    static Map<String, Object> xacMinh(String token, Map<String, Object> jwks, IdP idp) {
        return UngDung.verifyIdToken(token, jwks, idp.issuer, "shopvui", "n");
    }

    static void mayChu(Chay.HeThong h) throws Exception {
        System.out.println("\nMáy chủ");
        var b = new TanCong.TrinhDuyet();
        String form = b.open(b.open(h.shop().url + "/login").location()).body();
        var sai = b.open(h.idp().issuer + "/login", Map.of("rid", TanCong.TrinhDuyet.rid(form), "username", "an", "password", ""));
        kiemTra("mật khẩu rỗng: báo sai, không lỗi máy chủ", sai.status() == 401 && sai.body().contains("Sai tài khoản hoặc mật khẩu"));
        kiemTra("tài khoản lạ: báo sai", b.open(h.idp().issuer + "/login", Map.of("rid", TanCong.TrinhDuyet.rid(form),
                "username", "la", "password", "x")).status() == 401);
        kiemTra("gọi /callback khi chưa đăng nhập: từ chối", b.open(h.shop().url + "/callback").status() == 400);
        kiemTra("đường dẫn lạ: 404", b.open(h.shop().url + "/khong-co").status() == 404);
        try {
            Web.serve(h.idp(), 9200);
            kiemTra("cổng bận", false);
        } catch (IllegalStateException e) {
            kiemTra("cổng bận: báo đúng số cổng", e.getMessage().contains("9200"));
        }
    }

    /** Đăng nhập ở luồng riêng, vì cổng chặn sẽ giữ luồng đó lại. */
    static CompletableFuture<String> dangNhapNgam(Chay.HeThong h) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                var b = new TanCong.TrinhDuyet();
                b.open(b.loginUntilCode(h.shop()).back());
                return b.open(h.shop().url + "/").body();
            } catch (Exception e) {
                return e.toString();
            }
        });
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> choGoi() throws Exception {
        for (int i = 0; i < 100; i++) {
            // Đi qua JSON như trang theo dõi thật, để bắt lỗi số nguyên đổi kiểu
            var ds = (List<Object>) Json.readObject(Json.write(Web.GATE.trangThai())).get("held");
            if (!ds.isEmpty()) return (Map<String, Object>) ds.get(0);
            Thread.sleep(50);
        }
        throw new IllegalStateException("không có gói nào bị giữ");
    }

    @SuppressWarnings("unchecked")
    static void congChan(Chay.HeThong h) throws Exception {
        System.out.println("\nCổng chặn gói");
        Web.EVENTS.clear();
        Web.GATE.turn(true);
        var viec = dangNhapNgam(h);
        StringBuilder thuTu = new StringBuilder();
        for (int i = 0; i < 5; i++) {
            var goi = choGoi();
            thuTu.append(goi.get("title")).append(" | ");
            Web.GATE.release(((Long) goi.get("id")).intValue(), (Map<String, Object>) goi.get("fields"));
        }
        kiemTra("giữ đủ năm gói đúng thứ tự", thuTu.toString().equals(
                "GET /authorize | POST /login | GET /callback | POST /token | 200 OK, gói trả token | "));
        kiemTra("cho đi nguyên vẹn thì đăng nhập được", viec.get(20, TimeUnit.SECONDS).contains("Xin chào Nguyễn An"));
        kiemTra("cho đi nguyên vẹn không bị ghi là đã sửa", Web.EVENTS.stream().noneMatch(e -> "x".equals(e.get("step"))));

        viec = dangNhapNgam(h);
        choGoi();
        Web.GATE.turn(false);
        kiemTra("tắt cổng khi đang giữ: gói được thả, không treo", viec.get(20, TimeUnit.SECONDS).contains("Xin chào Nguyễn An"));
    }

    public static void main(String[] args) throws Exception {
        MatMa.inTiengViet();
        json();
        Chay.HeThong h = Chay.start(9200, 0);
        tokenHong(h);
        mayChu(h);
        congChan(h);
        System.out.println(hong == 0 ? "\nKiemThu: tất cả đều đạt" : "\nCÓ " + hong + " BÀI HỎNG");
        System.exit(hong == 0 ? 0 : 1);
    }
}
