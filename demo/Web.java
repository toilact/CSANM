import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;

/** Phần HTTP dùng chung, nhật ký và cổng chặn gói. Không chứa logic OIDC. */
final class Web {
    /** Một trang web: IdP, ứng dụng hoặc màn hình theo dõi. */
    interface Site { void handle(YeuCau r) throws IOException; }

    static final Path THU_MUC = timThuMuc();                       // nơi để HTML và CSS
    static final List<Map<String, Object>> EVENTS = new CopyOnWriteArrayList<>();
    static final Gate GATE = new Gate();

    /** Ghi một bước lên màn hình theo dõi. src và dst là "browser", "app" hoặc "idp". */
    static void log(Object step, String src, String dst, String title, String app, Map<String, ?> data) {
        EVENTS.add(Json.map("step", step, "src", src, "dst", dst, "title", title, "app", app, "data", data));
    }

    /** Đồng hồ của giao thức, tính bằng giây. Đứng yên khi đang giữ gói, để code 60 giây không hết hạn lúc thuyết trình. */
    static double clock() {
        return System.currentTimeMillis() / 1000.0 - GATE.paused();
    }

    // ---------- Một yêu cầu HTTP và cách trả lời ----------
    static final class YeuCau {
        private final HttpExchange http;
        final String method, route, body;
        final Map<String, String> cookies = new LinkedHashMap<>();
        Map<String, String> query, form;                           // cổng chặn gói có thể thay nội dung

        YeuCau(HttpExchange http) throws IOException {
            this.http = http;
            method = http.getRequestMethod();
            route = http.getRequestURI().getPath();
            query = parse(http.getRequestURI().getRawQuery());
            body = new String(http.getRequestBody().readNBytes(65536), StandardCharsets.UTF_8);
            form = method.equals("POST") && !"application/json".equals(header("Content-Type")) ? parse(body) : Map.of();
            for (String doan : Objects.requireNonNullElse(header("Cookie"), "").split(";")) {
                String[] cap = doan.trim().split("=", 2);
                if (cap.length == 2) cookies.put(cap[0], cap[1]);
            }
        }

        String header(String ten) { return http.getRequestHeaders().getFirst(ten); }

        void reply(int status, String noiDung, String kieu, String... cookieMoi) throws IOException {
            byte[] raw = MatMa.utf8(noiDung);
            var h = http.getResponseHeaders();
            h.set("Content-Type", kieu + "; charset=utf-8");
            h.set("Cache-Control", "no-store");
            h.set("Referrer-Policy", "no-referrer");               // không lộ code qua Referer
            for (String c : cookieMoi) h.add("Set-Cookie", c);
            http.sendResponseHeaders(status, raw.length == 0 ? -1 : raw.length);
            if (raw.length > 0) http.getResponseBody().write(raw);
        }

        void json(int status, Map<String, Object> data) throws IOException {
            if (route.equals("/token") && status == 200) {         // gói trả về có token cũng giữ lại được
                data = GATE.hold("idp", "app", "200 OK, gói trả token", data);
                if (data == null) data = Json.map("error", "gói đã bị hủy");
            }
            reply(status, Json.write(data), "application/json");
        }

        void redirect(String url, String... cookieMoi) throws IOException {
            http.getResponseHeaders().set("Location", url);
            reply(302, "", "text/html", cookieMoi);
        }

        void page(int status, String title, String cls, String noiDung, String... cookieMoi) throws IOException {
            reply(status, """
                    <!DOCTYPE html><html lang="vi"><meta charset="utf-8">
                    <meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title>
                    <style>%s</style><body class="%s">%s</body></html>""".formatted(
                    Trang.escape(title), file("giao_dien.css") + file("trang.css"), cls, noiDung), "text/html", cookieMoi);
        }
    }

    /** "a=1&b=2" thành Map. Tên lặp lại thì lấy giá trị cuối. */
    static Map<String, String> parse(String chuoi) {
        Map<String, String> m = new LinkedHashMap<>();
        if (chuoi == null || chuoi.isEmpty()) return m;
        for (String doan : chuoi.split("&")) {
            String[] cap = doan.split("=", 2);
            m.put(URLDecoder.decode(cap[0], StandardCharsets.UTF_8),
                    cap.length == 2 ? URLDecoder.decode(cap[1], StandardCharsets.UTF_8) : "");
        }
        return m;
    }

    /** Map thành "a=1&b=2", mã hóa ký tự đặc biệt để ghép vào địa chỉ. */
    static String urlencode(Map<String, ?> m) {
        List<String> doan = new ArrayList<>();
        m.forEach((k, v) -> doan.add(URLEncoder.encode(k, StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(String.valueOf(v), StandardCharsets.UTF_8)));
        return String.join("&", doan);
    }

    static String cookie(String name, String value, int age) {
        // HttpOnly: JavaScript không đọc được. SameSite=Lax: giảm CSRF. Chạy thật phải thêm Secure.
        return name + "=" + value + "; Path=/; Max-Age=" + age + "; HttpOnly; SameSite=Lax";
    }

    // ---------- Bật máy chủ ----------
    static HttpServer serve(Site site, int port) {
        HttpServer server;
        try {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);      // chỉ mở trên máy này
        } catch (BindException e) {
            throw new IllegalStateException("Cổng " + port + " đang bận. Demo có đang chạy ở cửa sổ khác không?");
        } catch (IOException e) {
            throw new IllegalStateException("Không mở được cổng " + port + ": " + e.getMessage());
        }
        // Mỗi yêu cầu một luồng riêng: cổng chặn giữ một gói thì các gói khác vẫn chạy
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", http -> {
            try (http) {
                xuLy(site, http);
            } catch (IOException e) {
                // trình duyệt đã đóng kết nối, không cần trả lời
            }
        });
        server.start();
        return server;
    }

    private static void xuLy(Site site, HttpExchange http) throws IOException {
        YeuCau r = null;
        try {
            r = new YeuCau(http);
            if (GATE.intercept(r)) site.handle(r);
            else r.reply(502, "Gói đã bị hủy ở cổng chặn.", "text/html");
        } catch (RuntimeException e) {                             // lỗi lập trình: báo gọn cho người xem, chi tiết ra màn hình lệnh
            e.printStackTrace();
            if (r != null) r.reply(500, "Máy chủ gặp lỗi, xem màn hình lệnh.", "text/html");
            else http.sendResponseHeaders(400, -1);
        }
    }

    // ---------- Cổng chặn gói ----------
    /** Giữ thông điệp lại để người xem đọc, sửa, rồi mới cho đi (như Burp Intercept). */
    static final class Gate {
        private static final Map<String, String[]> DUONG = Map.of(
                "GET /authorize", new String[]{"browser", "idp"}, "POST /login", new String[]{"browser", "idp"},
                "GET /callback", new String[]{"browser", "app"}, "POST /token", new String[]{"app", "idp"});

        private record Goi(Map<String, Object> mota, Map<String, Object> goc, CompletableFuture<Map<String, Object>> cho) {}

        private final Map<Integer, Goi> held = new LinkedHashMap<>();
        private boolean on = false;
        private int count = 0;
        private double paused = 0;

        /** Chờ đến khi được cho đi. Trả về nội dung (có thể đã bị sửa), hoặc null nếu bị hủy. */
        Map<String, Object> hold(String src, String dst, String title, Map<String, Object> fields) {
            Goi goi;
            synchronized (this) {
                if (!on) return fields;
                count++;
                goi = new Goi(Json.map("id", count, "src", src, "dst", dst, "title", title, "fields", fields),
                        fields, new CompletableFuture<>());
                held.put(count, goi);
            }
            long dau = System.currentTimeMillis();
            Map<String, Object> moi = goi.cho.join();              // luồng này đứng ở đây cho tới khi có người bấm nút
            synchronized (this) { paused += (System.currentTimeMillis() - dau) / 1000.0; }

            if (moi == null) {
                log("x", src, dst, "Gói bị hủy: " + title, "", Map.of());
            } else if (!moi.equals(fields)) {
                Map<String, Object> doi = new LinkedHashMap<>();
                for (Map<String, Object> m : List.of(fields, moi))
                    for (String k : m.keySet())
                        if (!Objects.equals(moi.get(k), fields.get(k))) doi.put(k, moi.getOrDefault(k, "(đã xóa)"));
                log("x", src, dst, "Kẻ gian sửa " + String.join(", ", doi.keySet()), "", doi);
            }
            return moi;
        }

        /** Đưa yêu cầu qua cổng nếu là thông điệp của giao thức. Trả về false nếu bị hủy. */
        boolean intercept(YeuCau r) {
            String ten = r.method + " " + r.route;
            String[] duong = DUONG.get(ten);
            if (duong == null) return true;
            boolean post = r.method.equals("POST");
            Map<String, Object> moi = hold(duong[0], duong[1], ten, new LinkedHashMap<>(post ? r.form : r.query));
            if (moi == null) return false;
            Map<String, String> chu = new LinkedHashMap<>();
            moi.forEach((k, v) -> chu.put(k, String.valueOf(v)));
            if (post) r.form = chu; else r.query = chu;
            return true;
        }

        synchronized void release(int id, Map<String, Object> fields) {
            Goi goi = held.remove(id);
            if (goi != null) goi.cho.complete(fields);
        }

        /** Tắt cổng thì thả hết các gói đang giữ, giữ nguyên nội dung. */
        synchronized void turn(boolean bat) {
            on = bat;
            if (!bat) for (int id : new TreeSet<>(held.keySet())) release(id, held.get(id).goc);
        }

        synchronized double paused() { return paused; }

        synchronized Map<String, Object> trangThai() {
            List<Object> dangGiu = new ArrayList<>();
            for (Goi g : held.values()) dangGiu.add(g.mota);
            return Json.map("events", List.copyOf(EVENTS), "on", on, "held", dangGiu);
        }
    }

    // ---------- Màn hình theo dõi ----------
    /** Vẽ các thông điệp đang chạy và điều khiển cổng chặn gói. */
    static final class Monitor implements Site {
        private static final Map<String, String> PAGES =
                Map.of("/", "mo_dau.html", "/theo-doi", "theo_doi.html", "/thuat-toan", "thuat_toan.html");
        private final Map<String, Object> info;

        Monitor(Map<String, Object> links, BigInteger n, List<String> nhom) {
            info = Json.map("links", links, "key", String.format("%0512x", n), "group", nhom);
        }

        @Override public void handle(YeuCau r) throws IOException {
            if (PAGES.containsKey(r.route)) {
                r.reply(200, file(PAGES.get(r.route)), "text/html");
            } else if (r.route.equals("/giao_dien.css")) {
                r.reply(200, file("giao_dien.css"), "text/css");
            } else if (r.route.equals("/info")) {
                r.json(200, info);
            } else if (r.route.equals("/events")) {
                r.json(200, GATE.trangThai());
            // Bắt buộc JSON để trang web lạ không điều khiển được cổng chặn từ xa
            } else if (r.method.equals("POST") && "application/json".equals(r.header("Content-Type"))) {
                dieuKhien(r);
            } else {
                r.reply(404, "Không có trang này", "text/html");
            }
        }

        @SuppressWarnings("unchecked")
        private void dieuKhien(YeuCau r) throws IOException {
            try {
                Map<String, Object> d = Json.readObject(r.body);
                switch (r.route) {
                    case "/clear" -> EVENTS.clear();
                    case "/gate" -> GATE.turn((Boolean) d.get("on"));
                    case "/release" -> GATE.release(((Long) d.get("id")).intValue(), (Map<String, Object>) d.get("fields"));
                    default -> { }
                }
                r.json(200, Map.of());
            } catch (IllegalArgumentException | ClassCastException | NullPointerException e) {
                r.json(400, Json.map("error", "yêu cầu sai định dạng"));
            }
        }
    }

    // ---------- Đọc file giao diện ----------
    static String file(String ten) {
        try {
            return Files.readString(THU_MUC.resolve(ten));
        } catch (IOException e) {
            throw new IllegalStateException("Không đọc được " + THU_MUC.resolve(ten).toAbsolutePath(), e);
        }
    }

    /** Tìm thư mục demo dù chạy từ dòng lệnh hay bấm Run trong VS Code, nơi thư mục làm việc khác nhau. */
    private static Path timThuMuc() {
        List<Path> thu = new ArrayList<>(List.of(Path.of(""), Path.of("demo")));
        try {
            URI lop = Web.class.getProtectionDomain().getCodeSource().getLocation().toURI();
            thu.add(Path.of(lop).resolveSibling(""));
        } catch (Exception e) {
            // không biết nơi để file .class thì vẫn còn hai chỗ trên
        }
        for (Path p : thu) if (Files.exists(p.resolve("giao_dien.css"))) return p;
        throw new IllegalStateException("Không thấy giao_dien.css. Hãy chạy từ thư mục demo.");
    }
}
