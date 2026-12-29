# Thiết kế: Chuyển demo OpenID Connect sang Java thuần

## Mục tiêu

- Môn học yêu cầu Java (user xác nhận 2026-12-29). Bài nộp cuối cùng không còn file Python nào.
- User chưa hiểu dự án, trong khi 35% điểm là vấn đáp nội dung và giải thích code. Code phải ngắn, đọc được từ trên xuống, và có tài liệu giải thích từ số 0.
- Giữ nguyên mọi thứ demo hiện tại làm được: một IdP, hai ứng dụng, SSO, màn hình theo dõi, Chặn gói, 11 kiểu tấn công, Google SSO, chế độ Burp.

## Không làm

- Không dùng Spring, Maven, JUnit hay thư viện ngoài.
- Không thêm tính năng giao thức mới. Refresh token và Keycloak chỉ nằm trong tài liệu và slide.
- Không thêm cơ sở dữ liệu, trang đăng ký, phân quyền admin như bài khóa trước: các phần đó không minh họa OIDC.
- Không viết báo cáo Word, vì ảnh yêu cầu của thầy chỉ ghi slide, video, code.
- Không chép câu chữ từ bài khóa trước.

**Coi là hỏng dù chạy được:** code chạy nhưng user không giải thích nổi một hàm khi thầy chỉ vào.

## Ràng buộc

- Java 17 (máy user có Temurin 17.0.19). Chỉ dùng JDK: `HttpServer`, `HttpClient`, `BigInteger`, `MessageDigest`, `SecretKeyFactory`, `SecureRandom`.
- Java 17 không chạy trực tiếp nhiều file nguồn, nên phải biên dịch trước:
  ```
  cd demo
  javac -encoding UTF-8 -d build *.java
  java -cp build Chay
  ```
- Chạy được trên cả macOS và Windows. Mọi chỗ đọc, ghi, in ra màn hình đều chỉ rõ UTF-8, vì Java 17 trên Windows không mặc định UTF-8.
- Giữ cổng 9000, 9001, 9002, 9005, 9010 và tài khoản `an` / `matkhau123`.
- Cổng 8080 trên máy user đang bị Docker chiếm. Burp phải đổi được cổng.

## Các cách đã cân nhắc

| Cách | Được | Mất |
|---|---|---|
| **A. Java thuần (user chọn)** | Chỉ được vào từng dòng của giao thức | Phải tự viết bộ đọc JSON nhỏ |
| B. Spring Boot | Giống dự án thật | Thư viện che gần hết giao thức, khó giải thích |
| C. Java + Keycloak | Giống hệ thống doanh nghiệp | Phần cấp code và ký token không phải code của nhóm |

## Thiết kế

### Các file trong `demo/`

| File mới | Thay cho | Nhiệm vụ |
|---|---|---|
| `MatMa.java` | `mat_ma.py` | Base64URL, SHA-256, PKCE, RSA, RS256, JWT, băm mật khẩu. Chạy riêng thì tự kiểm tra |
| `IdP.java` | `idp.py` | Mọi endpoint của IdP |
| `UngDung.java` | `app.py` | `login`, `callback`, `verifyIdToken` |
| `Web.java` | `web.py` | HTTP, nhật ký, cổng chặn gói, màn hình theo dõi |
| `Json.java` | module `json` | Đọc và ghi JSON |
| `Trang.java` | `trang.py` | HTML, không có logic bảo mật |
| `Chay.java` | `chay.py` | Bật mọi máy chủ, danh sách `NHOM` |
| `TanCong.java` | `tan_cong.py` | 11 kiểu tấn công |
| `KiemThu.java` | (mới) | Kiểm thử các đầu vào hỏng: JSON, token méo, mật khẩu rỗng, cổng bận, cổng chặn gói |
| `GoogleSSO.java`, `GoogleSSOTest.java` | `google_sso.py`, `test_google_sso.py` | Đăng nhập Google thật và 10 bài kiểm thử |

HTML, CSS và `google_config.example.json` giữ nguyên, trừ câu nhắc `python3 chay.py` trong `theo_doi.html`. Các lớp nằm ở package mặc định, cùng thư mục, để lệnh chạy ngắn. Comment tiếng Việt, giải thích vì sao.

### Hành vi phải giữ đúng

- Tên endpoint, tên trường, tên bước trong nhật ký và câu báo lỗi giữ y nguyên. `theo_doi.html` và tài liệu đang dựa vào chúng.
- `/events`, `/info`, `/gate`, `/release`, `/clear` trả cùng cấu trúc JSON. `expires_in` vẫn là số, vì trang theo dõi phân biệt số và chữ.
- Thứ tự kiểm tra ID Token: alg, khóa, chữ ký, iss, aud, exp, nonce.
- Code lấy ra là xóa, thao tác này phải an toàn khi nhiều luồng gọi cùng lúc (`remove` trên map đã đồng bộ: chỉ một luồng lấy được).
- Máy chủ dùng nhiều luồng. Cổng chặn giữ luồng lại, nên một luồng duy nhất sẽ làm treo cả demo.
- Lời gọi từ ứng dụng sang IdP dùng HTTP/1.1 để hiện gọn trong Burp.
- `--burp` mặc định dùng cổng 8080, `--burp=8081` để đổi. Áp dụng cho cả `Chay` và `GoogleSSO`.

### Phần mật mã

- Tự viết: đệm PKCS#1, ký `m^d mod n`, xác minh `s^e mod n` bằng `BigInteger.modPow`.
- Tìm số nguyên tố bằng `BigInteger.probablePrime`, không tự viết Miller-Rabin nữa. Đây không phải trọng tâm đề tài, và bớt được một hàm khó phải giải thích. Tạo lại đến khi `n` đủ 2048 bit.
- So sánh bí mật bằng `MessageDigest.isEqual`.
- **Cải tiến:** chữ ký tự viết được đối chiếu với `Signature("SHA256withRSA")` của Java theo cả hai chiều. RS256 cho kết quả cố định, nên hai chữ ký phải giống nhau từng byte.

### Bộ đọc JSON

Hỗ trợ object, mảng, chuỗi (gồm `\uXXXX`), số, `true`, `false`, `null`. Giữ thứ tự trường. Báo lỗi khi sai cú pháp, thừa ký tự ở cuối, trùng tên trường hoặc lồng quá sâu, vì đầu vào có thể là token do kẻ gian gửi.

### Các trường hợp dễ sai

- Mật khẩu rỗng phải ra “Sai tài khoản hoặc mật khẩu”, không phải lỗi máy chủ.
- Token hỏng (thiếu phần, Base64URL sai, JSON không phải object, `exp` không phải số) phải bị từ chối sạch, không văng lỗi Java ra trang.
- Cổng đang bận: báo rõ cổng nào, không in stack trace.
- Bài kiểm thử không dùng từ khóa `assert`, vì Java mặc định bỏ qua nó. Dùng hàm kiểm tra tự báo lỗi và thoát mã 1.

### Tài liệu để user hiểu bài

Viết lại phần 23 trong `WIKI-OpenID-Connect.md`, không tạo file mới:

1. Thứ tự đọc file, bắt đầu từ cái dễ nhất, kèm kiến thức Java tối thiểu cần biết.
2. Mỗi file: nó đóng vai ai trong câu chuyện, hàm nào quan trọng, giải thích từng dòng của hàm đó.
3. Bảng mười bước ứng với hàm Java.
4. Câu hỏi vấn đáp về code Java kèm câu trả lời ngắn, và một bài sửa thử tại chỗ.

Cập nhật mục 24 (phân công, kịch bản demo, Burp) và `demo/README.md`. Thêm vào phần 16 một đoạn ngắn về Keycloak.

### Slide và video

- Các slide đã thấy có nhắc Python hoặc tên file `.py`: `kien-truc`, `ma-nguon`, `demo`, `phan-cong`, `ma-rsa`, và lời nói của `tan-cong`. Rà lại toàn bộ 34 slide khi sửa.
- Thêm một slide dự phòng (ẩn) về refresh token và Keycloak, để không kéo dài phần nói.
- Slide đang công khai, nên chỉ sửa sau khi user đồng ý ở đúng bước đó.
- Quay lại video, vì video hiện tại quay bản Python. Giữ kịch bản và mốc thời gian gần như cũ.

## Thứ tự làm

1. `MatMa` và `Json`, kèm tự kiểm tra.
2. `Web`, `Trang`, `IdP`, `UngDung`, `Chay`.
3. `TanCong`, rồi chạy thử trên trình duyệt.
4. `GoogleSSO`.
5. Xóa các file Python khi bản Java đã đạt hết kiểm tra. Bản cũ vẫn còn trong lịch sử git (commit `b4bb167`).
6. Wiki và README.
7. Slide, rồi video.

## Thế nào là xong

- `java -cp build MatMa`: đạt, gồm số mẫu trong RFC 7636 và đối chiếu hai chiều với thư viện Java.
- `java -cp build TanCong`: đăng nhập và SSO chạy được, 11/11 bị chặn, thoát mã 0.
- `java -cp build GoogleSSOTest`: đủ 10 trường hợp như bản Python. Đăng nhập Google thật cần user tự tạo Client ID, nên ghi rõ nếu chưa thử.
- Trên trình duyệt: đăng nhập ShopVui, SSO sang PhimHay, và cả 5 nút sửa gói đều bị từ chối đúng lý do.
- Không còn chữ `python` hay `.py` trong `demo/`, wiki và slide.

## Người làm tự quyết

Tên biến và hàm phụ, cách chia nhỏ hàm, cách dựng chuỗi HTML, miễn là không đổi các hành vi ở trên.

## Còn chờ user

Hạn nộp, tên thành viên, MSSV, phân công, mẫu slide của thầy. Không chặn phần code.
