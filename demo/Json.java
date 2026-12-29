import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Đọc và ghi JSON, vì Java không có sẵn. Đây là công cụ phụ, không thuộc giao thức OIDC.
 *
 * JSON object thành Map, mảng thành List, số nguyên thành Long.
 * Sai cú pháp thì báo IllegalArgumentException, vì chuỗi đưa vào có thể do kẻ gian gửi.
 */
final class Json {
    private static final int SAU_NHAT = 50;      // chặn kiểu gửi hàng nghìn ngoặc lồng nhau để làm tràn bộ nhớ

    private final String s;
    private int i = 0;

    private Json(String s) { this.s = s; }

    /** Tạo Map giữ đúng thứ tự: map("a", 1, "b", 2). */
    static Map<String, Object> map(Object... khoaVaGiaTri) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int k = 0; k < khoaVaGiaTri.length; k += 2) m.put((String) khoaVaGiaTri[k], khoaVaGiaTri[k + 1]);
        return m;
    }

    // ---------- Ghi ----------
    static String write(Object v) {
        StringBuilder out = new StringBuilder();
        write(v, out);
        return out.toString();
    }

    private static void write(Object v, StringBuilder out) {
        if (v == null || v instanceof Number || v instanceof Boolean) {
            out.append(v);
        } else if (v instanceof Map<?, ?> m) {
            String ngan = "";
            out.append('{');
            for (Map.Entry<?, ?> e : m.entrySet()) {
                out.append(ngan);
                writeString(e.getKey().toString(), out);
                out.append(':');
                write(e.getValue(), out);
                ngan = ",";
            }
            out.append('}');
        } else if (v instanceof Iterable<?> ds) {
            String ngan = "";
            out.append('[');
            for (Object x : ds) {
                out.append(ngan);
                write(x, out);
                ngan = ",";
            }
            out.append(']');
        } else {
            writeString(v.toString(), out);
        }
    }

    private static void writeString(String t, StringBuilder out) {
        out.append('"');
        for (char c : t.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        out.append('"');
    }

    // ---------- Đọc ----------
    static Object read(String text) {
        Json j = new Json(text);
        Object v = j.value(0);
        j.space();
        if (j.i != text.length()) throw j.error();
        return v;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> readObject(String text) {
        if (read(text) instanceof Map<?, ?> m) return (Map<String, Object>) m;
        throw new IllegalArgumentException("cần một JSON object");
    }

    private Object value(int sau) {
        if (sau > SAU_NHAT) throw error();
        space();
        switch (peek()) {
            case '{': return object(sau);
            case '[': return array(sau);
            case '"': return string();
            case 't': return word("true", true);
            case 'f': return word("false", false);
            case 'n': return word("null", null);
            default: return number();
        }
    }

    private Map<String, Object> object(int sau) {
        Map<String, Object> m = new LinkedHashMap<>();
        i++;
        space();
        if (peek() == '}') { i++; return m; }
        while (true) {
            space();
            String khoa = string();
            space();
            expect(':');
            if (m.containsKey(khoa)) throw error();       // trùng tên: hai bên có thể hiểu khác nhau, nên từ chối
            m.put(khoa, value(sau + 1));
            space();
            if (peek() == '}') { i++; return m; }
            expect(',');
        }
    }

    private List<Object> array(int sau) {
        List<Object> ds = new ArrayList<>();
        i++;
        space();
        if (peek() == ']') { i++; return ds; }
        while (true) {
            ds.add(value(sau + 1));
            space();
            if (peek() == ']') { i++; return ds; }
            expect(',');
        }
    }

    private String string() {
        expect('"');
        StringBuilder t = new StringBuilder();
        while (true) {
            char c = next();
            if (c == '"') return t.toString();
            if (c < 0x20) throw error();
            if (c != '\\') { t.append(c); continue; }
            c = next();
            switch (c) {
                case '"', '\\', '/' -> t.append(c);
                case 'b' -> t.append('\b');
                case 'f' -> t.append('\f');
                case 'n' -> t.append('\n');
                case 'r' -> t.append('\r');
                case 't' -> t.append('\t');
                case 'u' -> {
                    int ma = 0;
                    for (int k = 0; k < 4; k++) {
                        int so = Character.digit(next(), 16);
                        if (so < 0) throw error();
                        ma = ma * 16 + so;
                    }
                    t.append((char) ma);
                }
                default -> throw error();
            }
        }
    }

    private Object number() {
        int dau = i;
        while ("+-.eE0123456789".indexOf(peek()) >= 0) i++;
        String t = s.substring(dau, i);
        if (!t.matches("-?(0|[1-9]\\d*)(\\.\\d+)?([eE][+-]?\\d+)?")) throw error();
        if (t.matches("-?\\d{1,18}")) return Long.parseLong(t);
        return Double.parseDouble(t);
    }

    private Object word(String chu, Object giaTri) {
        if (!s.startsWith(chu, i)) throw error();
        i += chu.length();
        return giaTri;
    }

    private void space() { while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++; }

    /** Ký tự đang đứng, hoặc 0 nếu đã hết chuỗi. */
    private char peek() { return i < s.length() ? s.charAt(i) : 0; }

    private char next() {
        if (i >= s.length()) throw error();
        return s.charAt(i++);
    }

    private void expect(char c) { if (next() != c) throw error(); }

    private IllegalArgumentException error() {
        return new IllegalArgumentException("JSON sai ở ký tự " + i);
    }
}
