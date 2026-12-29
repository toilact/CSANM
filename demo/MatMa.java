import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Các thuật toán mật mã dùng trong demo: SHA-256, PKCE, RSA, RS256, JWT.
 *
 * Phần ký RSA tự viết để đọc được từng bước. Sản phẩm thật phải dùng thư viện đã được
 * kiểm định. Hàm main ở cuối file so kết quả của phần tự viết với thư viện có sẵn của Java.
 */
public class MatMa {
    // SecureRandom lấy số ngẫu nhiên không đoán được. Lớp Random thường thì đoán được.
    static final SecureRandom NGAU_NHIEN = new SecureRandom();

    // ---------- Base64URL: chỉ là cách viết byte thành chữ, KHÔNG phải mã hóa ----------
    static String b64url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    static byte[] b64urlDecode(String text) {
        return Base64.getUrlDecoder().decode(text);
    }

    static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** Chuỗi ngẫu nhiên dùng cho state, nonce, code, cookie... 32 byte thành 43 ký tự. */
    static String randomToken(int soByte) {
        byte[] b = new byte[soByte];
        NGAU_NHIEN.nextBytes(b);
        return b64url(b);
    }

    /** So hai chuỗi bí mật. Không dùng equals vì equals dừng ở chỗ sai đầu tiên, đo thời gian là đoán dần được. */
    static boolean bangNhau(String a, String b) {
        return a != null && b != null && MessageDigest.isEqual(utf8(a), utf8(b));
    }

    // ---------- SHA-256: băm một chiều, ra 32 byte ----------
    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);           // Java nào cũng có SHA-256, không xảy ra
        }
    }

    // ---------- PKCE (RFC 7636) ----------
    /** code_challenge = BASE64URL(SHA-256(code_verifier)) */
    static String pkceChallenge(String verifier) {
        return b64url(sha256(utf8(verifier)));
    }

    // ---------- RSA ----------
    /** n và e là khóa công khai, ai cũng xem được. d là khóa bí mật, chỉ IdP giữ. */
    record KhoaRsa(BigInteger n, BigInteger e, BigInteger d) {}

    static KhoaRsa rsaGenerate() {
        BigInteger e = BigInteger.valueOf(65537), mot = BigInteger.ONE;
        while (true) {
            BigInteger p = BigInteger.probablePrime(1024, NGAU_NHIEN);
            BigInteger q = BigInteger.probablePrime(1024, NGAU_NHIEN);
            BigInteger n = p.multiply(q);
            BigInteger phi = p.subtract(mot).multiply(q.subtract(mot));
            if (n.bitLength() == 2048 && !p.equals(q) && phi.gcd(e).equals(mot))
                return new KhoaRsa(n, e, e.modInverse(phi));          // d: e * d chia phi dư 1
        }
    }

    // ---------- RS256 = RSA + SHA-256 (RFC 8017, PKCS#1 v1.5) ----------
    private static final byte[] TEN_SHA256 = HexFormat.of().parseHex("3031300d060960864801650304020105000420");

    /** Khối đem đi ký: 00 01 FF..FF 00 | tên thuật toán SHA-256 | 32 byte băm, đủ `size` byte. */
    static byte[] pkcs1Pad(byte[] message, int size) {
        byte[] bam = sha256(message);
        byte[] khoi = new byte[size];
        int viTriTen = size - bam.length - TEN_SHA256.length;
        Arrays.fill(khoi, 2, viTriTen - 1, (byte) 0xFF);              // hai đầu của dãy FF vẫn là 0
        khoi[1] = 1;
        System.arraycopy(TEN_SHA256, 0, khoi, viTriTen, TEN_SHA256.length);
        System.arraycopy(bam, 0, khoi, size - bam.length, bam.length);
        return khoi;
    }

    /** Ký bằng khóa bí mật: s = m^d mod n */
    static byte[] rs256Sign(byte[] message, KhoaRsa khoa) {
        BigInteger m = new BigInteger(1, pkcs1Pad(message, 256));     // coi 256 byte là một số rất lớn
        BigInteger s = m.modPow(khoa.d(), khoa.n());
        return toBytes(s, 256);
    }

    /** Xác minh bằng khóa công khai: m = s^e mod n, rồi so với khối tự tính từ nội dung nhận được. */
    static boolean rs256Verify(byte[] message, byte[] signature, BigInteger n, BigInteger e) {
        int size = (n.bitLength() + 7) / 8;
        BigInteger s = new BigInteger(1, signature);
        if (n.bitLength() < 2048 || signature.length != size || s.compareTo(n) >= 0) return false;
        BigInteger m = s.modPow(e, n);
        return MessageDigest.isEqual(toBytes(m, size), pkcs1Pad(message, size));
    }

    /** Viết số thành đúng `size` byte. BigInteger có thể trả dư một byte 0 hoặc thiếu byte 0 ở đầu. */
    static byte[] toBytes(BigInteger so, int size) {
        byte[] b = so.toByteArray(), ra = new byte[size];
        int chep = Math.min(b.length, size);
        System.arraycopy(b, b.length - chep, ra, size - chep, chep);
        return ra;
    }

    // ---------- JWT: header.payload.signature ----------
    static String jwtEncode(Map<String, Object> payload, KhoaRsa khoa, String kid) {
        String header = Json.write(Json.map("alg", "RS256", "typ", "JWT", "kid", kid));
        String body = b64url(utf8(header)) + "." + b64url(utf8(Json.write(payload)));
        return body + "." + b64url(rs256Sign(utf8(body), khoa));
    }

    record Jwt(Map<String, Object> header, Map<String, Object> claims, byte[] signedPart, byte[] signature) {}

    /** Tách token thành ba phần. Hàm này CHƯA kiểm tra gì, chưa được tin nội dung. */
    static Jwt jwtParts(String token) {
        String[] p = token.split("\\.", -1);
        if (p.length != 3) throw new IllegalArgumentException("JWT phải có ba phần");
        return new Jwt(Json.readObject(new String(b64urlDecode(p[0]), StandardCharsets.UTF_8)),
                Json.readObject(new String(b64urlDecode(p[1]), StandardCharsets.UTF_8)),
                utf8(p[0] + "." + p[1]), b64urlDecode(p[2]));
    }

    // ---------- Lưu mật khẩu: băm chậm có muối, không lưu mật khẩu gốc ----------
    static byte[] hashPassword(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 600_000, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Màn hình lệnh của Windows không mặc định UTF-8, nên phải nói rõ để in được tiếng Việt. */
    static void inTiengViet() {
        System.setOut(new PrintStream(System.out, true, StandardCharsets.UTF_8));
        System.setErr(new PrintStream(System.err, true, StandardCharsets.UTF_8));
    }

    // ---------- Tự kiểm tra: java -cp build MatMa ----------
    private static void can(boolean dung, String dieu) {
        System.out.println((dung ? "  ĐẠT   " : "  HỎNG  ") + dieu);
        if (!dung) System.exit(1);
    }

    public static void main(String[] args) throws Exception {
        inTiengViet();
        can(pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
                .equals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"), "PKCE đúng với số mẫu in trong RFC 7636");
        BigInteger ba = BigInteger.valueOf(3), bon = BigInteger.valueOf(4), n33 = BigInteger.valueOf(33);
        BigInteger s16 = bon.modPow(BigInteger.valueOf(7), n33);
        can(s16.intValue() == 16 && s16.modPow(ba, n33).equals(bon), "ví dụ trong slide: 4^7 mod 33 = 16, 16^3 mod 33 = 4");

        KhoaRsa k = rsaGenerate();
        byte[] tin = utf8("xin chào"), chuKy = rs256Sign(tin, k);
        can(k.n().bitLength() == 2048, "khóa RSA dài đúng 2048 bit");
        can(rs256Verify(tin, chuKy, k.n(), k.e()), "ký rồi xác minh: hợp lệ");
        can(!rs256Verify(utf8("xin chàp"), chuKy, k.n(), k.e()), "sửa một chữ: không hợp lệ");

        // Đối chiếu với thư viện có sẵn của Java, theo cả hai chiều
        KeyFactory nhaMay = KeyFactory.getInstance("RSA");
        Signature java = Signature.getInstance("SHA256withRSA");
        java.initSign(nhaMay.generatePrivate(new RSAPrivateKeySpec(k.n(), k.d())));
        java.update(tin);
        byte[] chuKyJava = java.sign();
        can(Arrays.equals(chuKy, chuKyJava), "chữ ký tự viết giống thư viện Java từng byte");
        can(rs256Verify(tin, chuKyJava, k.n(), k.e()), "Java ký, hàm tự viết xác minh: hợp lệ");
        java.initVerify(nhaMay.generatePublic(new RSAPublicKeySpec(k.n(), k.e())));
        java.update(tin);
        can(java.verify(chuKy), "hàm tự viết ký, Java xác minh: hợp lệ");
        System.out.println("MatMa: tất cả kiểm tra đều đạt");
    }
}
