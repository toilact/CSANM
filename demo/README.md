# Demo OpenID Connect

Một IdP và hai ứng dụng viết bằng Java thuần, không dùng thư viện ngoài. Cần JDK 17 trở lên, không cần mạng.

```
cd demo
javac -encoding UTF-8 -d build *.java    # dịch, làm lại sau mỗi lần sửa code

java -cp build Chay       # bật mọi máy chủ và mở màn hình theo dõi
java -cp build TanCong    # thử 11 kiểu tấn công, dùng cổng riêng nên chạy song song được
java -cp build MatMa      # so phần ký tự viết với thư viện có sẵn của Java
```

Windows hiện sai dấu tiếng Việt thì gõ `chcp 65001` trước khi chạy.

Giải thích mã nguồn cho người mới: phần 23 trong `WIKI-OpenID-Connect.md`.

| Địa chỉ | Là gì |
|---|---|
| http://localhost:9010 | Trang mở đầu, bấm “Bắt đầu demo” để vào màn hình theo dõi |
| http://shopvui.localhost:9001 | Ứng dụng 1 |
| http://phimhay.localhost:9002 | Ứng dụng 2, dùng để xem SSO |
| http://idp.localhost:9000 | IdP |

Tài khoản mẫu: `an` / `matkhau123`. Dùng Chrome, Edge hoặc Firefox; nếu trình duyệt không mở được địa chỉ `*.localhost`, hãy đổi trình duyệt.

`bai_giang.html` là khóa học 13 bài cho người mới, có bài tập và thi thử vấn đáp. Mở trực tiếp bằng trình duyệt.

`thuat_toan.html` minh họa từng thuật toán, mở trực tiếp bằng trình duyệt, không cần chạy máy chủ.

Muốn hiện tên nhóm ở trang mở đầu: điền danh sách `NHOM` trong `Chay.java` rồi dịch lại.

## Chặn và sửa gói tin

Ở màn hình theo dõi, bấm “Chặn gói”. Từ đó mỗi thông điệp bị giữ lại để đọc, sửa hoặc hủy. Đồng hồ của giao thức dừng khi đang giữ gói, nên cứ thong thả giải thích. Trình duyệt có thể tự bỏ cuộc nếu giữ một gói quá vài phút.

| Đang giữ | Nút có sẵn | Ai phát hiện, bằng gì |
|---|---|---|
| `GET /authorize` | Đổi nơi nhận code | IdP: `redirect_uri` không trùng đăng ký |
| `GET /callback` | Giả mạo phiên (CSRF) | Ứng dụng: `state` không khớp |
| `POST /token` | Đoán bừa code_verifier | IdP: PKCE không khớp |
| `200 OK` có token | Đổi sub thành admin | Ứng dụng: chữ ký sai |
| `200 OK` có token | Khai alg = none | Ứng dụng: alg không phải RS256 |

## Dùng Burp Suite (tùy chọn)

1. Tải Burp Suite Community từ portswigger.net (miễn phí), mở một Temporary project.
2. Tắt demo đang chạy, bật lại bằng `java -cp build Chay --burp`. Cờ này đưa cả lời gọi từ ứng dụng tới IdP qua Burp ở cổng 8080, và cho code sống 10 phút thay vì 60 giây. Cổng 8080 đã có chương trình khác dùng (ví dụ Docker) thì đổi cổng trong Burp ở Proxy > Proxy settings, rồi chạy với `--burp=8081`.
3. Trong Burp, vào Proxy > Intercept, bấm Open Browser, rồi mở `http://shopvui.localhost:9001`.
4. Bật Intercept on để giữ từng request. Forward để cho đi.
5. Muốn sửa token IdP trả về: chuột phải vào request `POST /token`, chọn Do intercept > Response to this request, rồi Forward.

Đừng bật cùng lúc Chặn gói và Intercept, vì mỗi gói sẽ bị giữ hai lần. Khi chạy có `--burp` mà chưa mở Burp, đăng nhập sẽ báo “không gọi được IdP”.

## Demo thực tế với Google SSO + Burp Suite (`GoogleSSO.java`)

Màn demo bổ sung (chạy độc lập, cần mạng) nối ứng dụng Java với **Google IdP thật**, dùng đúng hàm `rs256Verify` tự viết trong `MatMa.java` để kiểm tra chữ ký của `ID Token` thật do Google cấp qua Google JWKS.

### 1. Tạo Google OAuth Client ID (miễn phí, ~3 phút)

1. Vào [Google Cloud Console](https://console.cloud.google.com/) → tạo Project mới (hoặc chọn sẵn).
2. Vào **Google Auth Platform / OAuth consent screen**: chọn **External**, điền tên app và thêm email Google của bạn vào mục **Test users**.
3. Vào **Clients / Credentials → Create OAuth client ID** → chọn **Web application**, thêm **Authorized redirect URI**: `http://localhost:9005/callback`.
4. Copy `demo/google_config.example.json` thành `demo/google_config.json` rồi điền `GOOGLE_CLIENT_ID` và `GOOGLE_CLIENT_SECRET` (hoặc đặt qua biến môi trường). **Không đưa `google_config.json` vào bản nộp bài.**

### 2. Chạy kèm Burp Suite

1. Mở Burp Suite Community (Temporary project, proxy mặc định `127.0.0.1:8080`).
2. Lấy chứng chỉ CA của Burp (chỉ cần làm một lần):
   ```
   curl -x http://127.0.0.1:8080 http://burp/cert -o burp.der
   ```
3. Chạy ứng dụng demo Google SSO:
   ```
   java -cp build GoogleSSO --burp --burp-ca=burp.der
   ```
4. Trong Burp: **Proxy → Intercept → Open Browser**, mở `http://localhost:9005`.

### 3. Kịch bản trình diễn 2 pha (~2 phút)

- **Pha 1 — Luồng thật:** Bật **Intercept on**, bấm *Đăng nhập bằng Google*.
  - Dừng ở `GET accounts.google.com/o/oauth2/v2/auth`: chỉ rõ `scope=openid email profile`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256` giống hệt lý thuyết.
  - Cho đi qua bước chọn tài khoản Google cho đến khi thấy `POST oauth2.googleapis.com/token`: chuột phải → **Do intercept → Response to this request** → **Forward**.
  - Cho xem gói `200 OK` chứa `id_token` thật do Google ký, rồi **Forward**. Trang kết quả hiển thị tên/email Google, Header (`alg=RS256`, `kid`), khóa công khai khớp trên `googleapis.com/oauth2/v3/certs`, và xác nhận **`MatMa.java` kiểm tra chữ ký hợp lệ**.
- **Pha 2 — Thử giả mạo ID Token thật:** Thoát ra và đăng nhập lại. Ở response của `POST oauth2.googleapis.com/token`, sửa 1 ký tự trong phần payload (giữa hai dấu `.`) của `id_token` rồi **Forward**. Ứng dụng lập tức chặn và báo `ID Token không hợp lệ: chữ ký sai`.

## Giới hạn có chủ ý

- Chạy HTTP vì mọi thứ nằm trên một máy. Triển khai thật bắt buộc HTTPS.
- Tự viết RSA để đọc được từng bước. Sản phẩm thật phải dùng thư viện đã kiểm định.
- Dữ liệu nằm trong bộ nhớ, tắt là mất. Chưa giới hạn số lần nhập sai mật khẩu.

## Dành cho lúc sửa code

```
java -cp build KiemThu          # token méo mó, mật khẩu rỗng, cổng bận, cổng chặn gói
java -cp build GoogleSSOTest    # luồng Google, dùng câu trả lời giả nên không cần mạng
```
