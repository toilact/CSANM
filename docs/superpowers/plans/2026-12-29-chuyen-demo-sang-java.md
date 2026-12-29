# Chuyển demo OIDC sang Java: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Thay toàn bộ demo Python bằng Java 17 thuần, giữ nguyên hành vi, kèm tài liệu để người mới giải thích được code.

**Architecture:** Mỗi file Python thành một file Java cùng vai trò, package mặc định, nằm ngay trong `demo/`. HTML và CSS dùng lại. Bản Python làm mẫu đối chiếu và chỉ bị xóa khi bản Java đạt hết kiểm tra.

**Tech Stack:** JDK 17 (`com.sun.net.httpserver`, `java.net.http`, `java.math.BigInteger`, `java.security`), không thư viện ngoài.

**Spec:** `docs/superpowers/specs/2026-12-29-chuyen-demo-sang-java-design.md`

## Global Constraints

- Java 17, chỉ JDK. Không Spring, Maven, JUnit.
- Biên dịch: `javac -encoding UTF-8 -d build *.java` trong `demo/`. Chạy: `java -cp build Chay`.
- Cổng 9000, 9001, 9002, 9005, 9010. Tài khoản `an` / `matkhau123`.
- Tên endpoint, trường, tiêu đề nhật ký, câu báo lỗi giữ y nguyên bản Python.
- Đọc, ghi, in ra đều UTF-8. Comment tiếng Việt, giải thích vì sao.
- Kiểm thử không dùng từ khóa `assert`.
- Không commit nếu user chưa yêu cầu. Không sửa slide công khai nếu user chưa đồng ý.

## Review Focus

1. Token hỏng (thiếu phần, Base64URL sai, JSON không phải object, `exp` là chữ, thiếu `kid`): từ chối bằng câu tiếng Việt, không lỗi 500.
2. Mật khẩu rỗng: “Sai tài khoản hoặc mật khẩu”, HTTP 401.
3. Đang giữ gói mà tắt Chặn gói: gói được thả, đăng nhập đi tiếp, không treo.
4. Cổng đang bận: báo số cổng, thoát mã 1, không stack trace.
5. Chạy từ thư mục khác (nút Run của VS Code): vẫn tìm thấy HTML, CSS.

---

### Task 1: Mật mã và JSON

**Files:** Create `demo/MatMa.java`, `demo/Json.java`, `demo/KiemThu.java`

**Interfaces (Produces):**
- `Json.write(Object) -> String`, `Json.read(String) -> Object`, `Json.readObject(String) -> Map<String,Object>`, `Json.map(Object... kv) -> Map<String,Object>` (giữ thứ tự). Số nguyên đọc thành `Long`. Lỗi: `IllegalArgumentException`.
- `MatMa.b64url(byte[])`, `b64urlDecode(String)`, `sha256(byte[])`, `pkceChallenge(String)`, `rsaGenerate() -> KhoaRsa(n, e, d)`, `rs256Sign(byte[], KhoaRsa)`, `rs256Verify(byte[], byte[], BigInteger n, BigInteger e)`, `jwtEncode(Map, KhoaRsa, String kid)`, `jwtParts(String) -> Jwt(header, claims, signedPart, signature)`, `hashPassword(String, byte[] salt)`, `randomToken(int bytes)`, `bangNhau(String, String)`.

- [x] Viết `MatMa.main`: mẫu RFC 7636 (`dBjftJeZ...` ra `E9Melhoa...`); 4^7 mod 33 = 16, 16^3 mod 33 = 4; `n` đúng 2048 bit; ký rồi xác minh đạt, sửa một chữ thì trượt; chữ ký giống từng byte với `Signature("SHA256withRSA")` và xác minh chéo hai chiều.
- [x] Viết phần JSON trong `KiemThu`: đọc lại đúng tiếng Việt, `\u0041`, số, lồng nhau; từ chối `{"a":1,"a":2}`, `{} x`, `{"a":}`, chuỗi chưa đóng, 1000 ngoặc `[`.
- [x] Cài đặt, biên dịch, chạy `java -cp build MatMa` và `java -cp build KiemThu`: đạt.

### Task 2: Máy chủ, IdP, ứng dụng

**Files:** Create `demo/Web.java`, `demo/Trang.java`, `demo/IdP.java`, `demo/UngDung.java`, `demo/Chay.java`; modify `demo/theo_doi.html:124`, `.gitignore`, `demo/KiemThu.java`

**Interfaces (Produces):**
- `Web.Site { void handle(YeuCau r) throws IOException; }`, `Web.serve(Site, int port) -> HttpServer`, `Web.cookie(name, value, age)`, `Web.log(step, src, dst, title, app, Object... kv)`, `Web.clock() -> double`, `Web.GATE`, `Web.Monitor`.
- `Web.YeuCau`: trường `method, route, query, form, cookies, body`; hàm `reply, json, redirect, page`.
- `UngDung.verifyIdToken(String token, Map jwks, String issuer, String clientId, String nonce) -> Map claims`, lỗi là `IllegalArgumentException`.
- `Chay.start(int base, String proxy) -> HeThong(idp, shop, film)`.

- [x] Thêm vào `KiemThu` các ca Review Focus 1 đến 4.
- [x] Cài đặt, biên dịch, chạy `KiemThu`: đạt.

### Task 3: Tấn công

**Files:** Create `demo/TanCong.java`

- [x] Chuyển đủ 11 ca trong `tan_cong.py` cùng phần đối chứng đăng nhập và SSO. Có ca lọt thì thoát mã 1.
- [x] Chạy `java -cp build TanCong`: 11/11 bị chặn. Phá thử: bỏ dòng kiểm tra `iss`/chữ ký tạm thời trong bản sao, phải thấy LỌT QUA.
- [x] Trình duyệt: ShopVui, SSO PhimHay, 5 nút sửa gói, tắt cổng khi đang giữ, chạy từ thư mục gốc (Review Focus 5).

### Task 4: Google SSO

**Files:** Create `demo/GoogleSSO.java`, `demo/GoogleSSOTest.java`

- [x] Chuyển 10 bài kiểm thử, gọi qua HTTP thật tới `GoogleSSO`, chỉ giả lập phản hồi Google qua `GoogleSSO.Fetch`.
- [x] Cài đặt, chạy `java -cp build GoogleSSOTest`: 10/10.

### Task 5: Dọn Python và viết tài liệu

**Files:** Delete `demo/*.py`; modify `WIKI-OpenID-Connect.md` (phần 16, 18, 23, 24), `demo/README.md`

- [x] Xóa Python khi Task 1 đến 4 đều đạt.
- [x] Viết lại phần 23 theo spec; mọi đoạn code trích phải khớp mã thật.
- [x] `grep -rniE 'python|\.py\b' demo WIKI-OpenID-Connect.md` không còn kết quả.
- [x] Biên dịch lại từ đầu, chạy đủ bốn chương trình kiểm tra.

### Task 6: Slide và video (chờ user đồng ý)

- [x] Sửa `kien-truc`, `ma-nguon`, `demo`, `phan-cong`, `ma-rsa`, lời nói `tan-cong`; rà 34 slide; thêm slide ẩn về refresh token và Keycloak.
- [ ] Quay lại video với bản Java.
