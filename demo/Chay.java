import java.awt.Desktop;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Chạy toàn bộ demo (cần Java 17 trở lên, không cài thêm gì):
 *
 *   javac -encoding UTF-8 -d build *.java
 *   java -cp build Chay
 *
 * Thêm --burp để đưa cả lời gọi máy chủ tới máy chủ qua Burp Suite ở cổng 8080, hoặc --burp=8081 để đổi cổng.
 */
public class Chay {
    static final List<String> NHOM = List.of();   // điền tên để hiện ở trang mở đầu, ví dụ: List.of("Nguyễn Văn A", "Trần Thị B")

    record HeThong(IdP idp, UngDung shop, UngDung film) {}

    /** Bật một IdP và hai ứng dụng. TanCong và KiemThu cũng dùng hàm này. */
    static HeThong start(int base, int congBurp) {
        String issuer = "http://idp.localhost:" + base;
        UngDung shop = new UngDung("ShopVui", "shopvui", MatMa.randomToken(32),
                "http://shopvui.localhost:" + (base + 1), issuer, congBurp);
        UngDung film = new UngDung("PhimHay", "phimhay", MatMa.randomToken(32),
                "http://phimhay.localhost:" + (base + 2), issuer, congBurp);

        // Đăng ký ứng dụng với IdP: việc này làm một lần, trước khi có ai đăng nhập
        Map<String, IdP.Client> clients = new LinkedHashMap<>();
        for (UngDung a : List.of(shop, film)) clients.put(a.clientId, new IdP.Client(a.name, a.secret, a.redirectUri));
        IdP idp = new IdP(issuer, clients, congBurp > 0 ? 600 : 60);   // Burp giữ gói lâu nên code sống 10 phút

        Web.serve(idp, base);
        Web.serve(shop, base + 1);
        Web.serve(film, base + 2);
        return new HeThong(idp, shop, film);
    }

    /** "--burp" thành 8080, "--burp=8081" thành 8081, không có thì 0. */
    static int congBurp(String[] args) {
        for (String a : args) {
            if (a.equals("--burp")) return 8080;
            if (a.matches("--burp=\\d{1,5}")) return Integer.parseInt(a.substring(7));
        }
        return 0;
    }

    static void moTrinhDuyet(String url) {
        try {
            Desktop.getDesktop().browse(URI.create(url));
        } catch (Exception | Error e) {
            System.out.println("Hãy tự mở trình duyệt vào " + url);
        }
    }

    public static void main(String[] args) {
        MatMa.inTiengViet();
        System.out.println("Đang tạo khóa RSA 2048 bit...");
        try {
            HeThong h = start(9000, congBurp(args));
            Web.serve(new Web.Monitor(Json.map("ShopVui", h.shop().url, "PhimHay", h.film().url,
                    "Đăng xuất IdP", h.idp().issuer + "/logout"), h.idp().key.n(), NHOM), 9010);
            System.out.println("Trang mở đầu: http://localhost:9010\nShopVui: " + h.shop().url + "\nPhimHay: " + h.film().url
                    + "\nTài khoản mẫu: an / matkhau123\nNhấn Ctrl+C để dừng.");
        } catch (IllegalStateException e) {
            System.err.println(e.getMessage());
            System.exit(1);
        }
        if (!List.of(args).contains("--no-browser")) moTrinhDuyet("http://localhost:9010");
    }
}
