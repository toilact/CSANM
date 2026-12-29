# Wiki OpenID Connect từ A đến Z

> Đề tài 8: Authentication, OAuth 2.0, ID Token, SSO.
> Mở kèm [demo/thuat_toan.html](demo/thuat_toan.html) khi đọc phần 7 đến 11. Các số trong wiki và trang này dùng chung một ví dụ.
> Cần nộp bài và thi vấn đáp: đọc phần 22, 23, 24.

**Mục lục**

1. [Hiểu trong một phút](#1-hiểu-trong-một-phút)
2. [Vì sao cần OpenID Connect](#2-vì-sao-cần-openid-connect)
3. [Bốn khái niệm phải phân biệt](#3-bốn-khái-niệm-phải-phân-biệt)
4. [Các vai tham gia](#4-các-vai-tham-gia)
5. [OAuth 2.0 và chỗ còn thiếu](#5-oauth-20-và-chỗ-còn-thiếu)
6. [ID Token](#6-id-token)
7. [Luồng đăng nhập từng bước](#7-luồng-đăng-nhập-từng-bước)
8. [Thuật toán 1: SHA-256](#8-thuật-toán-1-sha-256)
9. [Thuật toán 2: PKCE](#9-thuật-toán-2-pkce)
10. [Thuật toán 3: RS256](#10-thuật-toán-3-rs256)
11. [Thuật toán kiểm tra ID Token](#11-thuật-toán-kiểm-tra-id-token)
12. [SSO và đăng xuất](#12-sso-và-đăng-xuất)
13. [Các kiểu tấn công và cách chặn](#13-các-kiểu-tấn-công-và-cách-chặn)
14. [Sự cố ngoài đời thật](#14-sự-cố-ngoài-đời-thật)
15. [So sánh với SAML và Kerberos](#15-so-sánh-với-saml-và-kerberos)
16. [Các luồng khác, Discovery, JWKS, refresh token](#16-các-luồng-khác-discovery-jwks-refresh-token)
17. [Hạn chế của OIDC](#17-hạn-chế-của-oidc)
18. [Câu hỏi thầy có thể hỏi](#18-câu-hỏi-thầy-có-thể-hỏi)
19. [Từ điển thuật ngữ](#19-từ-điển-thuật-ngữ)
20. [Lộ trình tự học](#20-lộ-trình-tự-học)
21. [Nguồn](#21-nguồn)
22. [Trao đổi dữ liệu bí mật và mã hóa](#22-trao-đổi-dữ-liệu-bí-mật-và-mã-hóa)
23. [Chương trình demo và giải thích mã nguồn](#23-chương-trình-demo-và-giải-thích-mã-nguồn)
24. [Bám thang điểm, phân công, video](#24-bám-thang-điểm-phân-công-video)

---

## 1. Hiểu trong một phút

Bạn vào một trang bán hàng và bấm **“Đăng nhập bằng Google”**. Trang bán hàng không biết mật khẩu Google của bạn, nhưng vẫn biết chắc bạn là ai. **OpenID Connect (OIDC)** là bộ quy tắc giúp việc đó diễn ra an toàn.

Hãy hình dung bạn vào một tòa nhà:

- Bảo vệ không giữ hồ sơ của bạn. Họ xem **căn cước** do nhà nước cấp.
- Bảo vệ tin thẻ vì thẻ có dấu hiệu chống giả mà chỉ nhà nước làm được.

Trong OIDC, nhà nước là **IdP** (Google, Microsoft…), bảo vệ là **ứng dụng**, còn căn cước là **ID Token**. Dấu hiệu chống giả là **chữ ký số RS256**.

**Câu định nghĩa nên thuộc:** *OpenID Connect là một lớp định danh đơn giản nằm trên giao thức OAuth 2.0. Nó cho phép ứng dụng xác minh danh tính người dùng dựa trên việc xác thực do một máy chủ ủy quyền thực hiện.* (dịch từ phần mở đầu của OIDC Core 1.0)

**Một điểm hay bị hỏi:** OIDC là **giao thức** (quy tắc các bên trao đổi với nhau), không phải thuật toán. Bên trong nó có các thuật toán: SHA-256, PKCE, RS256 và quy trình kiểm tra ID Token.

## 2. Vì sao cần OpenID Connect

**Trước đây:** mỗi website tự giữ mật khẩu.

- Người dùng có hàng chục mật khẩu nên hay dùng lại. Một trang bị lộ thì các trang khác cũng nguy hiểm.
- Mỗi website phải tự lo lưu mật khẩu, quên mật khẩu, xác thực hai lớp.

**Với OIDC:** chỉ IdP giữ mật khẩu. Các ứng dụng nhận một lời xác nhận có chữ ký.

**Ngoài đời dùng ở đâu?**

| Tình huống | IdP là ai | Được lợi gì |
|---|---|---|
| “Đăng nhập bằng Google” ở một trang mới | Google | Khỏi tạo mật khẩu mới. Trang đó bị trộm dữ liệu cũng không mất mật khẩu Google |
| “Đăng nhập bằng Apple” trên iPhone | Apple | Vào app bằng khuôn mặt, có thể giấu email thật |
| Nhân viên dùng email, lịch, chấm công của công ty | Entra ID, Okta hoặc Keycloak | Đăng nhập một lần. Người nghỉ việc: khóa một tài khoản là chặn được đăng nhập mới ở mọi nơi |
| GitHub Actions đưa phần mềm lên đám mây | GitHub | Máy tự chứng minh danh tính với máy khác, khỏi cất mật khẩu đám mây trong kho mã |

Cả bốn nơi Google, Microsoft, Apple, GitHub Actions đều công bố trang cấu hình OIDC và ghi `RS256` (kiểm tra ngày 29/12/2026).

| Mốc | Sự kiện |
|---|---|
| 2012 | OAuth 2.0 (RFC 6749): chuẩn hóa việc ủy quyền |
| 26/02/2014 | OpenID Foundation công bố OpenID Connect 1.0 |
| 2015 | RFC 7515 (JWS), RFC 7519 (JWT), RFC 7636 (PKCE) |
| 12/2023 | OIDC Core 1.0 bản đính chính errata set 2 |
| 2024 | OIDC Core trở thành chuẩn ISO/IEC 26131:2024 |
| 01/2025 | RFC 9700: khuyến nghị bảo mật hiện hành cho OAuth 2.0 |
| 2026 | OAuth 2.1 vẫn là bản nháp (tính đến lần tra cứu ngày 22/12/2026) |

OpenID Connect khác với **OpenID 1.0/2.0** trước đó. Tên gần giống nhưng thiết kế lại trên nền OAuth 2.0, JSON và JWT.

## 3. Bốn khái niệm phải phân biệt

| Khái niệm | Trả lời câu hỏi | Ví dụ |
|---|---|---|
| **Authentication** (xác thực) | Bạn là ai? | Nhập mật khẩu, vân tay |
| **Authorization** (ủy quyền) | Được làm gì? | Cho phép app đọc lịch của bạn |
| **OAuth 2.0** | Làm sao cấp quyền mà không đưa mật khẩu? | App nhận Access Token để đọc lịch |
| **OpenID Connect** | Làm sao app biết chắc người dùng là ai? | App nhận ID Token |

Và một khái niệm là **kết quả**: **SSO** (Single Sign-On), đăng nhập một lần rồi dùng nhiều ứng dụng.

**Cách nhớ:** OAuth 2.0 là *chìa khóa phòng* (mở được phòng nhưng không ghi tên bạn). OIDC là *căn cước* (ghi rõ bạn là ai).

## 4. Các vai tham gia

| Vai | Tên trong chuẩn | Trong ví dụ này | Việc chính |
|---|---|---|---|
| Người dùng | End-User | Nguyễn An | Đăng nhập, đồng ý chia sẻ |
| Trình duyệt | User Agent | Chrome | Chuyển thông điệp giữa hai bên |
| Ứng dụng | **RP** (Relying Party), OAuth gọi là *Client* | ShopVui (giả định) | Nhận và kiểm tra ID Token |
| Nơi giữ tài khoản | **OP** (OpenID Provider), hay gọi là **IdP** | `idp.example` (ngoài đời là Google, Microsoft…) | Xác thực người dùng, ký ID Token |

**Hai kênh truyền:**

- **Kênh trước (front-channel):** đi qua trình duyệt, nằm trên thanh địa chỉ. Dễ bị lộ qua lịch sử, log, tiện ích mở rộng.
- **Kênh sau (back-channel):** máy chủ ShopVui gọi thẳng máy chủ IdP qua TLS. Kín hơn nhiều.

Ý tưởng thiết kế của luồng chuẩn: *kênh trước chỉ chở mã dùng một lần, còn token thật đi kênh sau*.

## 5. OAuth 2.0 và chỗ còn thiếu

OAuth 2.0 cấp cho ứng dụng một **Access Token** để gọi API. Nó không quy định cách cho ứng dụng biết *ai* đã đăng nhập, *khi nào*, và token đó *dành cho ứng dụng nào*.

Nếu dùng tạm Access Token để đăng nhập thì có lỗ hổng:

1. Bạn đăng nhập vào một app xấu, app xấu có Access Token của bạn.
2. App xấu đem token đó đưa cho ShopVui.
3. ShopVui gọi API “token này của ai?”, nhận về tên bạn, rồi cho kẻ xấu vào tài khoản của bạn.

OIDC vá lỗ hổng này bằng ID Token có trường **`aud`** ghi rõ token dành cho ứng dụng nào.

| | Access Token | ID Token |
|---|---|---|
| Mục đích | Gọi API | Cho biết người dùng là ai |
| Ai đọc | Máy chủ API | Ứng dụng (RP) |
| Định dạng | Không bắt buộc, app coi như chuỗi mờ | Luôn là JWT |
| Dùng nhầm thì sao | Không dùng để đăng nhập | Không dùng để gọi API |

**OIDC thêm gì vào OAuth 2.0?**

- scope `openid` để báo “đây là yêu cầu OIDC”
- **ID Token**
- endpoint **UserInfo** để lấy thêm thông tin
- các scope chuẩn `profile`, `email`, `address`, `phone`
- tham số `nonce`, và cách tự khám phá cấu hình (Discovery)

## 6. ID Token

ID Token là một **JWT** (JSON Web Token) gồm ba phần, nối bằng dấu chấm:

```
eyJhbGciOiJSUzI1NiIs…  .  eyJpc3MiOiJodHRwczov…  .  JtSB02evKxuAWdZd…
      HEADER                    PAYLOAD                  SIGNATURE
 (thuật toán, khóa nào)    (thông tin danh tính)          (chữ ký)
```

Giải mã phần đầu và phần giữa:

```json
{ "alg": "RS256", "typ": "JWT", "kid": "k1" }

{
  "iss": "https://idp.example",
  "sub": "24400320",
  "aud": "shopvui-web",
  "exp": 1797949709,
  "iat": 1797949109,
  "nonce": "kmRXi0o2Pb-7",
  "name": "Nguyễn An"
}
```

| Trường | Nghĩa | Bắt buộc? | Để làm gì |
|---|---|---|---|
| `iss` | Ai cấp | Có | Chỉ tin IdP đã đăng ký |
| `sub` | Mã người dùng, không đổi, không cấp lại | Có | Nhận diện tài khoản |
| `aud` | Cấp cho app nào | Có | Chống đem token app khác sang dùng |
| `exp` | Hết hạn lúc nào | Có | Giới hạn thiệt hại nếu lộ |
| `iat` | Cấp lúc nào | Có | Loại token quá cũ |
| `nonce` | Số ngẫu nhiên app đã gửi | Có, nếu app đã gửi | Chống phát lại |
| `auth_time` | Đăng nhập thật lúc nào | Tùy trường hợp | Buộc đăng nhập lại nếu quá lâu |
| `at_hash` | Nửa trái bản băm của Access Token | Tùy chọn trong code flow | Gắn hai token với nhau |

**Hai hiểu lầm phổ biến**

- **Base64URL không phải mã hóa.** Ai cầm token cũng đọc được payload. Chữ ký chống *sửa*, không chống *đọc*. Không để bí mật trong payload.
- **Không dùng `email` làm khóa định danh.** Chuẩn ghi rõ chỉ cặp (`iss`, `sub`) mới là định danh ổn định duy nhất, còn `email`, `name`… không được dùng làm mã định danh duy nhất.

## 7. Luồng đăng nhập từng bước

Đây là **Authorization Code Flow kết hợp PKCE**, luồng nên dùng hiện nay.

**Ví dụ để dễ nhớ: An đăng ký phòng gym giá sinh viên.** Gym (ShopVui) không quen An, nên nhờ phòng đào tạo của trường (IdP) xác nhận. An đi lại giữa hai nơi, giống trình duyệt. Bản bấm từng bước nằm ở bài 5 của [bai_giang.html](demo/bai_giang.html).

| Bước | Ở phòng gym | Trong OIDC |
|---|---|---|
| 1 | An xin đăng ký. Gym mở hồ sơ, cất một chìa khóa mới vào ngăn kéo | Sinh `state`, `nonce`, `code_verifier` |
| 2 | Gym đưa giấy giới thiệu, kèm ảnh chụp chìa khóa | Chuyển hướng sang IdP, kèm `code_challenge` |
| 3 | Trường tra sổ: gym có đăng ký không, đúng địa chỉ không | Kiểm tra `client_id`, `redirect_uri` |
| 4 | An đưa thẻ sinh viên cho trường xem, gym không thấy. Trường cho An đeo thẻ khách | Nhập mật khẩu tại IdP. IdP đặt cookie phiên |
| 5 | An cầm phiếu hẹn dùng một lần về gym, gym so số hồ sơ | `code` qua trình duyệt, kiểm tra `state` |
| 6 | Gym tự đến trường, nộp phiếu hẹn và chìa thật | `POST /token` ở kênh sau |
| 7 | Trường xé phiếu, so chìa với ảnh | PKCE |
| 8 | Trường viết giấy xác nhận, đóng dấu | ID Token, ký RS256 |
| 9 | Gym soi dấu, tên trường, tên gym, hạn dùng, số phiếu | Sáu cửa kiểm tra |
| 10 | Gym làm thẻ hội viên riêng cho An | Phiên riêng của ứng dụng |

Sau đó An sang thư viện, lại được cử sang trường. An còn đeo thẻ khách nên trường không hỏi giấy tờ nữa: đó là **SSO**.

```mermaid
sequenceDiagram
    participant B as Trình duyệt
    participant R as ShopVui (RP)
    participant I as IdP
    B->>R: 1. Bấm "Đăng nhập bằng IdP"
    R->>B: 2. 302 kèm state, nonce, code_challenge
    B->>I: 3. GET /authorize
    B->>I: 4. Nhập mật khẩu, đồng ý
    I->>R: 5. code + state (qua trình duyệt)
    R->>I: 6. POST /token: code + code_verifier
    Note over I: 7. PKCE: băm verifier và so sánh
    I->>R: 8. ID Token (ký RS256) + Access Token
    Note over R: 9. Xác minh chữ ký và các trường
    R->>B: 10. Đăng nhập thành công
```

**Bước 1.** Bạn bấm nút. ShopVui tạo ba giá trị ngẫu nhiên: `state`, `nonce`, `code_verifier` và giữ lại trong phiên.

**Bước 2 và 3.** ShopVui chuyển trình duyệt sang IdP:

```http
GET https://idp.example/authorize
  ?response_type=code
  &scope=openid profile
  &client_id=shopvui-web
  &redirect_uri=https://shopvui.example/cb
  &state=…            ← chống CSRF
  &nonce=…            ← chống phát lại ID Token
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
  &code_challenge_method=S256
```

(Xuống dòng cho dễ đọc; thực tế là một dòng đã mã hóa URL.) IdP kiểm tra `redirect_uri` trùng chính xác với địa chỉ đã đăng ký.

**Bước 4.** Bạn đăng nhập *tại trang của IdP*. ShopVui không bao giờ thấy mật khẩu. IdP tạo cookie phiên cho chính nó, đây là mấu chốt của SSO.

**Bước 5.** IdP chuyển bạn về `https://shopvui.example/cb?code=…&state=…`. ShopVui kiểm tra `state` khớp với giá trị đã giữ.

**Bước 6.** Máy chủ ShopVui gọi thẳng IdP:

```http
POST https://idp.example/token
grant_type=authorization_code&code=…&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

App có máy chủ riêng còn phải tự xác thực, ví dụ bằng `client_secret`.

**Bước 7.** IdP chạy PKCE (phần 9).
**Bước 8.** IdP ký và trả ID Token (phần 10).
**Bước 9.** ShopVui kiểm tra ID Token (phần 11).
**Bước 10.** ShopVui tạo phiên đăng nhập *của riêng mình*. Từ đây ID Token đã xong nhiệm vụ.

**Ba giá trị ngẫu nhiên dễ nhầm:**

| | Ai kiểm tra | Kiểm tra lúc nào | Chặn điều gì |
|---|---|---|---|
| `state` | App | Bước 5 | CSRF: kẻ xấu ép bạn dùng phiên đăng nhập của họ |
| `code_verifier` | IdP | Bước 7 | Kẻ trộm code đem đổi lấy token |
| `nonce` | App | Bước 9 | Dùng lại ID Token của phiên khác |

## 8. Thuật toán 1: SHA-256

**Là gì?** Hàm băm mật mã: nhận dữ liệu dài bao nhiêu cũng được, trả ra đúng 256 bit (32 byte).

**Có tác dụng gì?** Tạo “dấu vân tay” cho dữ liệu.

**Đang làm gì trong OIDC?** Dùng ở hai chỗ: tạo `code_challenge` trong PKCE, và băm nội dung token trước khi ký RS256.

**Bốn tính chất cần nhớ**

1. Cùng đầu vào thì luôn cùng đầu ra.
2. **Một chiều:** có bản băm không tính ngược ra dữ liệu gốc được.
3. **Chống va chạm:** không tìm được trên thực tế hai dữ liệu có cùng bản băm.
4. **Hiệu ứng tuyết lở:** đổi một ký tự thì khoảng một nửa số bit đổi.

Ví dụ tính thật:

```
SHA-256("sub=an") = cda86091114c3bf36da06027863484c04281b05f6cdee2d16f433a722395963e
SHA-256("sub=am") = 9a7389cbe40e03fd62fd63a18483a722fbc9d4bbf5acd7da9046cb0c7b654eb3
                    khác nhau 127 trong 256 bit
```

**Bên trong chạy thế nào?**

1. **Đệm:** thêm bit 1, các bit 0, rồi độ dài gốc, sao cho tổng là bội số của 512 bit.
2. **Chia khối** 512 bit.
3. Với mỗi khối, mở rộng 16 từ 32 bit thành **64 từ**.
4. Có 8 thanh ghi a đến h, bắt đầu từ hằng số cố định. Chạy **64 vòng**, mỗi vòng trộn một từ và một hằng số bằng dịch bit, xoay bit, XOR, AND và cộng mod 2³².
5. Cộng kết quả vào trạng thái cũ rồi sang khối tiếp theo. Tám thanh ghi cuối cùng ghép lại thành 256 bit.

**Băm khác mã hóa:** mã hóa có khóa và giải ngược được; băm không có khóa và không giải ngược được.

## 9. Thuật toán 2: PKCE

Đọc là “pixy”, viết tắt của *Proof Key for Code Exchange* (RFC 7636).

**Là gì?** Cách để app chứng minh “tôi chính là người đã bắt đầu phiên đăng nhập này”.

**Có tác dụng gì?** Làm cho `code` bị trộm trở nên vô dụng.

**Đang làm gì?** App gửi *bản băm* của một bí mật ở bước 2, rồi đưa ra *bí mật gốc* ở bước 6.

**Ví von:** bạn gửi đồ và để lại ảnh chụp chiếc chìa khóa. Khi nhận đồ, bạn đưa chìa thật. Người nhìn thấy ảnh không có chìa.

**Thuật toán**

```
APP    1. code_verifier  = BASE64URL(32 byte ngẫu nhiên)
       2. code_challenge = BASE64URL(SHA-256(code_verifier))
       3. gửi code_challenge kèm yêu cầu /authorize
IdP    4. lưu code_challenge cùng với code
APP    5. gửi code + code_verifier tới /token
IdP    6. tính BASE64URL(SHA-256(code_verifier))
       7. bằng code_challenge đã lưu?  có → phát token, không → invalid_grant
```

**Ví dụ chính thức trong RFC 7636, phụ lục B**

```
code_verifier  = dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
code_challenge = E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
```

**Vì sao kẻ trộm thua?**

- Kẻ trộm thấy `code` và `code_challenge` vì chúng đi qua trình duyệt.
- Để đổi token, họ cần `code_verifier`. Muốn có nó phải đảo ngược SHA-256, hoặc đoán đúng một giá trị trong 2²⁵⁶ khả năng.

**Quy định hiện hành (RFC 9700)**

- App công khai (di động, chạy hoàn toàn trên trình duyệt) **bắt buộc** dùng PKCE.
- App có máy chủ riêng: **khuyến nghị** dùng.
- Máy chủ ủy quyền **bắt buộc** hỗ trợ PKCE.
- Dùng `S256`. Kiểu `plain` gửi thẳng verifier nên ai đọc được yêu cầu cũng có luôn bí mật.

**PKCE không làm được gì?** Nó không chứng minh app là app thật. Một app giả tự bắt đầu phiên vẫn tạo được verifier riêng. Việc đó phải nhờ `redirect_uri` và xác thực client.

## 10. Thuật toán 3: RS256

**RS256 = RSA (RSASSA-PKCS1-v1_5) + SHA-256.**

**Là gì?** Thuật toán chữ ký số dùng cặp khóa.

**Có tác dụng gì?** Chứng minh token đúng do IdP cấp và chưa ai sửa.

**Đang làm gì?** IdP dùng **khóa bí mật** để ký ở bước 8. App dùng **khóa công khai** để kiểm tra ở bước 9.

> Lưu ý chiều dùng khóa: chữ ký thì *ký bằng khóa bí mật, kiểm tra bằng khóa công khai*. Mã hóa thì ngược lại.

### 10.1. Tính tay với số nhỏ

**Tạo khóa**

| Bước | Tính | Kết quả |
|---|---|---|
| Chọn hai số nguyên tố | p = 3, q = 11 | |
| Tính n | 3 × 11 | **33** |
| Tính φ(n) | (3 − 1) × (11 − 1) | **20** |
| Chọn e nguyên tố cùng nhau với 20 | | **3** |
| Tìm d để e × d chia 20 dư 1 | 3 × 7 = 21 = 20 + 1 | **7** |

Khóa công khai là (33, 3). Khóa bí mật là 7.

**Ký.** Giả sử bản băm của nội dung (đã thu nhỏ) là h = 4.

```
s = h^d mod n = 4^7 mod 33

4^1 = 4
4^2 = 16
4^4 = 16 × 16 = 256 mod 33 = 25
4^7 = 4^4 × 4^2 × 4^1 = 25 × 16 × 4 = 1600 mod 33 = 16

→ chữ ký s = 16
```

**Xác minh.** App chỉ cần khóa công khai:

```
s^e mod n = 16^3 mod 33 = 4096 mod 33 = 4      (vì 33 × 124 = 4092)
App tự băm nội dung nhận được: 4
4 = 4 → HỢP LỆ
```

**Kẻ gian sửa nội dung.** Bản băm mới thành 5, chữ ký vẫn là 16:

```
16^3 mod 33 = 4, nhưng băm nội dung = 5
4 ≠ 5 → TỪ CHỐI
```

**Vì sao phép tính quay về đúng h?** Theo định lý Euler, h^(φ(n)) ≡ 1 (mod n) khi h và n nguyên tố cùng nhau. Do e × d = 1 + k·φ(n):

```
s^e = (h^d)^e = h^(ed) = h^(1 + k·φ(n)) = h × 1 = h   (mod n)
```

(Kết quả vẫn đúng cả khi h không nguyên tố cùng nhau với n, chứng minh bằng định lý phần dư Trung Hoa.)

### 10.2. Vì sao không giả được chữ ký?

Kẻ gian biết n và e nhưng thiếu d. Cách trực tiếp để tính d là biết φ(n), tức là phải phân tích n thành p × q. Với n = 33 thì quá dễ. Với n dài **2048 bit** (617 chữ số), chưa ai công bố cách làm được bằng máy tính hiện nay.

### 10.3. RS256 thật khác bản số nhỏ ở đâu?

```
1. message = BASE64URL(header) + "." + BASE64URL(payload)
2. H  = SHA-256(message)                                  32 byte
3. EM = 00 01 FF FF … FF 00 ‖ DigestInfo(SHA-256) ‖ H     256 byte
4. s  = EM^d mod n                                        256 byte
5. token = message + "." + BASE64URL(s)
```

- Bước 3 là **đệm PKCS#1 v1.5**: ghép thêm byte để đủ 256 byte và ghi rõ đã dùng SHA-256. Bỏ qua đệm hoặc kiểm tra đệm cẩu thả sẽ tạo ra lỗ hổng giả chữ ký.
- Khi xác minh, app tính `s^e mod n` rồi so với EM do chính app tự dựng lại.
- e thường là 65537, có ít bit 1 nên xác minh nhanh hơn ký rất nhiều.

### 10.4. RS256, HS256, ES256

| | Khóa | Ai tạo được chữ ký | Ghi chú |
|---|---|---|---|
| **RS256** | Cặp khóa RSA | Chỉ IdP | Mặc định của ID Token |
| **HS256** | Một khóa chung | Cả IdP lẫn app | App cũng tự tạo được token hợp lệ |
| **ES256** | Cặp khóa đường cong elliptic P-256 | Chỉ IdP | Chữ ký 64 byte, ngắn hơn RSA |

## 11. Thuật toán kiểm tra ID Token

Chữ ký đúng **chưa đủ**. OIDC Core mục 3.1.3.7 liệt kê các bước. Rút gọn thành phần cốt lõi:

```
HÀM kiểm_tra(token, phiên):
    tách token thành header, payload, chữ_ký
    nếu header.alg ≠ "RS256" đã cấu hình       → TỪ CHỐI
    lấy khóa công khai của IdP theo header.kid
    nếu chữ ký không đúng                       → TỪ CHỐI   (token bị sửa)
    nếu payload.iss ≠ IdP đã đăng ký            → TỪ CHỐI   (sai người cấp)
    nếu payload.aud không chứa client_id của tôi → TỪ CHỐI  (cấp cho app khác)
    nếu bây giờ ≥ payload.exp                   → TỪ CHỐI   (hết hạn)
    nếu payload.nonce ≠ phiên.nonce             → TỪ CHỐI   (token của phiên khác)
    trả về (payload.iss, payload.sub)
```

**Chi tiết ít người biết:** trong code flow, app nhận ID Token trực tiếp từ IdP qua TLS. Chuẩn cho phép (*MAY*) dùng việc kiểm tra chứng chỉ TLS thay cho kiểm tra chữ ký ở trường hợp này. Trong thực tế nên kiểm tra cả hai, và các thư viện thường làm sẵn. Token nhận bằng đường khác thì *bắt buộc* kiểm tra chữ ký.

## 12. SSO và đăng xuất

**SSO hoạt động nhờ cookie phiên tại IdP**, không phải nhờ các app chia sẻ token cho nhau.

1. Bạn đăng nhập ShopVui. IdP đặt cookie phiên trên tên miền `idp.example`.
2. Bạn mở PhimHay và bấm đăng nhập. PhimHay chuyển trình duyệt sang IdP.
3. Trình duyệt tự gửi kèm cookie của IdP. IdP thấy bạn đã đăng nhập nên không hỏi mật khẩu.
4. IdP cấp `code` mới, rồi ID Token **mới** với `aud = phimhay-web`.

Mỗi app có ID Token và phiên riêng. App muốn buộc nhập lại mật khẩu thì gửi `prompt=login` hoặc `max_age`.

**Đăng xuất khó hơn đăng nhập** vì có nhiều phiên: một ở IdP và một ở mỗi app. OIDC có các chuẩn riêng:

- **RP-Initiated Logout:** app chuyển người dùng đến IdP để đăng xuất.
- **Front-Channel Logout:** IdP báo các app qua trình duyệt.
- **Back-Channel Logout:** IdP gọi thẳng máy chủ từng app, gửi một *logout token* có chữ ký. Tin cậy hơn vì không phụ thuộc trình duyệt còn mở hay không.

## 13. Các kiểu tấn công và cách chặn

| Tấn công | Kẻ gian làm gì | Chặn bằng |
|---|---|---|
| Trộm authorization code | Lấy code từ URL, log, app độc hại trên điện thoại | **PKCE**, code ngắn hạn dùng một lần |
| CSRF đăng nhập | Ép bạn hoàn tất phiên của kẻ gian | `state` (hoặc PKCE, khi IdP có hỗ trợ) |
| Sửa ID Token | Đổi `sub` thành người khác | **Chữ ký RS256** |
| `alg: none` | Khai rằng token không cần ký | Chốt sẵn danh sách `alg` cho phép |
| Nhầm thuật toán RS256/HS256 | Ký bằng HMAC, lấy khóa *công khai* làm khóa chung | Chốt sẵn `alg`, không tin header |
| Tráo token giữa các app | Đưa token của app khác | Kiểm tra `aud` |
| Phát lại | Dùng lại ID Token cũ | `nonce`, `exp` |
| Mã chuyển hướng tùy ý | Đổi `redirect_uri` sang trang kẻ gian | So khớp chính xác với địa chỉ đã đăng ký |
| Mix-up | App dùng nhiều IdP bị lừa gửi code sang IdP xấu | Kiểm tra tham số `iss` (RFC 9207), hoặc `redirect_uri` riêng cho từng IdP |
| Trang IdP giả | Dụ nhập mật khẩu vào trang giống Google | Passkey, kiểm tra tên miền. **OIDC không tự chặn được** |

## 14. Sự cố ngoài đời thật

**Sign in with Apple (2020).** Nhà nghiên cứu Bhavuk Jain phát hiện máy chủ Apple không kiểm tra người *yêu cầu* token có đúng là người *đã đăng nhập*. Kẻ gian xin được token hợp lệ, có chữ ký thật của Apple, cho email của nạn nhân. Apple trả thưởng 100.000 USD và đã vá. Aaron Parecki phân tích rằng lỗi nằm ở phần cài đặt của Apple, không phải ở JWT hay chuẩn OIDC.
*Bài học: chữ ký chỉ chứng minh “IdP đã ký”, không chứng minh “IdP đã kiểm tra đúng”.*

**nOAuth (công bố 06/2023).** Descope phát hiện nhiều app dùng nút “Đăng nhập bằng Microsoft” nhận diện người dùng qua trường `email`. Trong Entra ID, kẻ gian có thể đặt email chưa xác minh trùng với nạn nhân. Năm 2025, Semperis thử hơn 100 ứng dụng SaaS và thấy gần 10% vẫn mắc lỗi.
*Bài học: nhận diện bằng (`iss`, `sub`), không bằng `email`.*

**Lỗi thư viện JWT.** Auth0 từng công bố một số thư viện chấp nhận token `alg: none` hoặc nhầm RS256 với HS256.
*Bài học: không để dữ liệu do người ngoài gửi quyết định cách kiểm tra chính nó.*

## 15. So sánh với SAML và Kerberos

| | OpenID Connect | SAML 2.0 | Kerberos |
|---|---|---|---|
| Ra đời | 2014 | 2005 | Thập niên 1980, bản 5 năm 1993 |
| Định dạng | JSON / JWT | XML | Vé nhị phân (ticket) |
| Mật mã chính | Chữ ký số (RS256…) | Chữ ký XML | Khóa đối xứng |
| Bên tin cậy | IdP | IdP | KDC (AS + TGS) |
| Hợp với | Web, di động, SPA, API | Web doanh nghiệp | Mạng nội bộ, Windows domain |
| Điểm yếu hay gặp | App kiểm tra token thiếu bước | XML phức tạp, khó làm đúng | Cần đồng bộ giờ, khó dùng qua Internet |

Điểm giống nhau: cả ba đều có **một bên thứ ba đáng tin** xác nhận danh tính và đều hỗ trợ SSO.

## 16. Các luồng khác, Discovery, JWKS, refresh token

**Ba luồng trong OIDC Core**

| Luồng | `response_type` | Token đi đường nào | Nên dùng? |
|---|---|---|---|
| Authorization Code | `code` | Kênh sau | **Có, kèm PKCE** |
| Implicit | `id_token`, `id_token token` | Kênh trước | Tránh: Access Token lộ qua URL |
| Hybrid | `code id_token`… | Cả hai | Chỉ khi có nhu cầu đặc biệt |

**Discovery:** app đọc `https://idp.example/.well-known/openid-configuration` để biết địa chỉ các endpoint và thuật toán hỗ trợ. Thử mở thật: <https://accounts.google.com/.well-known/openid-configuration>.

**JWKS:** danh sách khóa công khai của IdP dạng JSON. Trường `kid` trong header token cho biết dùng khóa nào. Nhờ đó IdP thay khóa định kỳ mà không phải báo từng app.

**Refresh token:** dùng để xin Access Token mới khi hết hạn mà không bắt đăng nhập lại. Có giá trị lâu nên phải giữ kỹ: chỉ để ở máy chủ, và nên đổi refresh token mới sau mỗi lần dùng để phát hiện bản bị trộm. Demo không cài, vì Access Token ở đây chỉ sống 5 phút và không gọi API nào.

**Phần mềm IdP có sẵn:** ngoài đời hiếm khi tự viết IdP như demo. Keycloak là phần mềm mã nguồn mở, cài trên máy chủ của mình, có sẵn OIDC, SSO, xác thực hai lớp. Auth0, Okta, Microsoft Entra ID là dịch vụ thuê. Nhóm tự viết IdP để thấy được bên trong nó làm gì.

**UserInfo:** API trả thêm thông tin người dùng, gọi bằng Access Token. App phải kiểm tra `sub` trả về trùng với `sub` trong ID Token.

## 17. Hạn chế của OIDC

- **Phụ thuộc IdP.** IdP sập thì không đăng nhập mới được. Mất tài khoản IdP là mất quyền vào nhiều app.
- **Riêng tư.** IdP biết bạn dùng app nào và lúc nào. Chuẩn có `sub` theo cặp (pairwise) để các app khó đối chiếu người dùng với nhau, nhưng IdP vẫn biết.
- **Đăng xuất đồng bộ khó.**
- **An toàn phụ thuộc cách cài đặt.** Bỏ sót một bước kiểm tra là đủ tạo lỗ hổng. Nên dùng thư viện đã được OpenID Foundation chứng nhận.
- **Không chặn lừa đảo** nhập mật khẩu vào trang giả.
- **Máy tính lượng tử.** Máy đủ lớn chạy thuật toán Shor sẽ phá được RSA và ECDSA. Hướng đi là chuyển sang chữ ký hậu lượng tử.

## 18. Câu hỏi thầy có thể hỏi

**1. OIDC là thuật toán gì?**
Là giao thức, không phải thuật toán. Bên trong dùng SHA-256, PKCE và chữ ký RS256.

**2. OIDC khác OAuth 2.0 thế nào?**
OAuth 2.0 lo ủy quyền: app được làm gì. OIDC thêm xác thực: người dùng là ai, bằng ID Token.

**3. ID Token khác Access Token thế nào?**
ID Token cho app đọc để biết người dùng. Access Token để gọi API, app không cần hiểu nội dung.

**4. ID Token có được mã hóa không?**
Mặc định chỉ được ký, ai cũng đọc được. Muốn che nội dung thì ký rồi mã hóa thêm bằng JWE.

**5. Vì sao không trả token thẳng về trình duyệt cho nhanh?**
Đó là luồng Implicit. Token nằm trên URL nên dễ lộ. Trả code trước, đổi token ở kênh sau thì kín hơn.

**6. Đã có `client_secret`, cần PKCE làm gì?**
App di động hay SPA không giữ được bí mật cố định vì ai cũng mở mã ra xem được. PKCE tạo bí mật mới cho mỗi phiên. Với app có máy chủ, PKCE còn chặn việc chèn code của người khác.

**7. Kẻ gian chặn được cả `code_challenge` thì sao?**
Vẫn vô dụng. Cần verifier, mà SHA-256 là hàm một chiều.

**8. Vì sao phải băm trước khi ký?**
RSA chỉ xử lý được số nhỏ hơn n, còn nội dung dài tùy ý. Băm đưa về 32 byte. Ngoài ra, RSA “trần” không băm có thể bị ghép chữ ký để giả chữ ký mới.

**9. Ký và mã hóa RSA khác gì?**
Ký dùng khóa bí mật, kiểm tra bằng khóa công khai. Mã hóa dùng khóa công khai, giải mã bằng khóa bí mật.

**10. App lấy khóa công khai ở đâu, làm sao biết không bị giả?**
Từ JWKS của IdP, tải qua HTTPS. Lòng tin dựa vào chứng chỉ TLS và địa chỉ IdP đã cấu hình trước.

**11. Chữ ký đúng rồi, sao còn kiểm tra `aud`?**
Token của app khác cũng có chữ ký đúng. `aud` cho biết token có dành cho mình không.

**12. `state` khác `nonce` thế nào?**
`state` bảo vệ lượt chuyển hướng về app (chống CSRF). `nonce` nằm trong ID Token và gắn token với phiên (chống phát lại).

**13. SSO có phải các app dùng chung token không?**
Không. Các app dùng chung *phiên tại IdP*. Mỗi app nhận token riêng.

**14. Đăng xuất Google thì ShopVui có tự thoát không?**
Không chắc. ShopVui có phiên riêng, chỉ thoát theo nếu hai bên cài chuẩn logout.

**15. Vì sao dùng `sub` mà không dùng email?**
Email có thể đổi, cấp lại cho người khác, hoặc chưa xác minh. Vụ nOAuth là ví dụ.

**16. Lộ ID Token thì sao?**
Lộ thông tin cá nhân trong payload. Khó dùng để đăng nhập nơi khác nhờ `aud`, `exp`, `nonce`. Lộ Access Token nguy hiểm hơn vì gọi được API đến khi hết hạn.

**17. Lộ khóa bí mật của IdP thì sao?**
Kẻ gian giả được token của mọi người dùng. IdP phải gỡ khóa khỏi JWKS và thay khóa ngay. Vì vậy khóa thường được cất trong thiết bị chuyên dụng (HSM).

**18. Vì sao e hay là 65537?**
Là số nguyên tố, dạng nhị phân chỉ có hai bit 1 nên tính nhanh, và đủ lớn để tránh vài kiểu tấn công nhắm vào e quá nhỏ.

**19. Vì sao RSA 2048 bit an toàn còn ví dụ n = 33 thì không?**
An toàn dựa vào độ khó phân tích n. 33 = 3 × 11 nhẩm ra ngay, còn số 617 chữ số thì chưa có cách khả thi.

**20. Đề tài này liên quan gì đến các nhóm khác?**
OIDC chạy trên TLS (nhóm 2), cùng mục tiêu SSO với Kerberos (nhóm 7), cùng dùng chữ ký số như DNSSEC, PGP và Blockchain (nhóm 4, 5, 10).

## 19. Từ điển thuật ngữ

| Thuật ngữ | Nghĩa |
|---|---|
| Access Token | Token để gọi API |
| Authorization Code | Mã dùng một lần, đổi lấy token |
| Base64URL | Cách viết byte thành chữ an toàn cho URL, không phải mã hóa |
| Claim | Một thông tin trong token, ví dụ `sub` |
| Client | Tên OAuth gọi ứng dụng |
| CSRF | Lừa trình duyệt nạn nhân gửi yêu cầu ngoài ý muốn |
| Discovery | Cách app tự tìm cấu hình IdP |
| IdP / OP | Nơi xác thực người dùng và cấp ID Token |
| JWT / JWS / JWE | Token JSON / token có chữ ký / token được mã hóa |
| JWKS | Danh sách khóa công khai của IdP |
| MFA | Xác thực nhiều lớp |
| Nonce | Số dùng một lần |
| PKCE | Chứng minh đúng app đã bắt đầu phiên |
| Redirect URI | Địa chỉ IdP trả người dùng về |
| RP | Ứng dụng tin vào IdP |
| Scope | Phạm vi thông tin hoặc quyền xin cấp |
| SPA | Ứng dụng chạy hoàn toàn trên trình duyệt |
| SSO | Đăng nhập một lần, dùng nhiều ứng dụng |
| TLS | Lớp mã hóa đường truyền, nền của HTTPS |

## 20. Lộ trình tự học

**Nên bắt đầu ở đây:** mở [bai_giang.html](demo/bai_giang.html) bằng trình duyệt, không cần mạng. Đó là khóa 13 bài chia 6 buổi, có câu hỏi, bài tập tính tay, trò chơi và thi thử vấn đáp. Bảng dưới là phần đọc thêm trong wiki.

| Buổi | Đọc | Tự kiểm tra |
|---|---|---|
| 1 | Phần 1 đến 5 | Kể lại OIDC khác OAuth 2.0 trong 1 phút, không nhìn tài liệu |
| 2 | Phần 6, 7 và tab “Luồng đăng nhập” | Vẽ lại 10 bước ra giấy |
| 3 | Phần 8, 9 và tab “PKCE” | Giải thích vì sao kẻ trộm code thua |
| 4 | Phần 10 và tab “RSA số nhỏ” | Tự tính lại ví dụ n = 33, sau đó thử h = 5 (đáp án s = 14) |
| 5 | Phần 11 đến 17 và tab “Kiểm tra ID Token” | Với mỗi kiểu tấn công, chỉ ra bước nào chặn |
| 6 | Phần 18 | Nhờ bạn hỏi ngẫu nhiên 10 câu |

## 21. Nguồn

**Chuẩn gốc** (ưu tiên trích dẫn khi báo cáo)

- [OpenID Connect Core 1.0, errata set 2](https://openid.net/specs/openid-connect-core-1_0.html): mục 2 (ID Token), 3.1.3.7 (kiểm tra), 5.7 (định danh ổn định)
- [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)
- [RFC 6749: OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749)
- [RFC 7515: JWS](https://www.rfc-editor.org/rfc/rfc7515), [RFC 7519: JWT](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 7636: PKCE](https://www.rfc-editor.org/rfc/rfc7636)
- [RFC 8017: PKCS #1 (RSA)](https://www.rfc-editor.org/rfc/rfc8017)
- [RFC 9207: tham số iss chống mix-up](https://www.rfc-editor.org/rfc/rfc9207)
- [RFC 9700: khuyến nghị bảo mật OAuth 2.0](https://www.rfc-editor.org/rfc/rfc9700)
- [Bản nháp OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/)
- [ISO/IEC 26131:2024](https://www.iso.org/standard/89056.html)

**Lịch sử và giải thích**

- [OpenID Foundation công bố OIDC (26/02/2014)](https://openid.net/the-openid-foundation-launches-the-openid-connect-standard/)
- [Microsoft: OpenID Connect là gì (tiếng Việt)](https://www.microsoft.com/vi-vn/security/business/security-101/what-is-openid-connect-oidc)
- [Fett và cộng sự: phân tích hình thức bảo mật của OIDC](https://arxiv.org/pdf/1704.08539)

**Sự cố và tấn công**

- [Aaron Parecki: nguyên nhân thật của lỗi Sign in with Apple](https://aaronparecki.com/2020/05/31/30/the-real-cause-of-the-sign-in-with-apple-zero-day)
- [Descope: nOAuth](https://descope.com/blog/post/noauth), [Semperis: nOAuth năm 2025](https://www.semperis.com/blog/noauth-abuse-alert-full-account-takeover/)
- [Auth0: lỗi nghiêm trọng trong thư viện JWT](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries)
- [PortSwigger: tấn công nhầm thuật toán](https://portswigger.net/web-security/jwt/algorithm-confusion)

## 22. Trao đổi dữ liệu bí mật và mã hóa

Câu trả lời ngắn: **TLS mã hóa đường truyền, PKCE bảo vệ code, RS256 ký token.** OIDC không tự mã hóa nội dung ID Token.

| Dữ liệu | Đường đi | Bảo vệ bằng |
|---|---|---|
| Mật khẩu | Trình duyệt tới IdP, app không thấy | TLS. IdP chỉ lưu bản băm có muối (demo: PBKDF2, 600.000 vòng) |
| `code` | Qua thanh địa chỉ trình duyệt | PKCE, ngắn hạn (demo: 60 giây), dùng một lần |
| `code_verifier`, `client_secret` | Máy chủ app tới máy chủ IdP | TLS, trình duyệt không thấy |
| ID Token, Access Token | Máy chủ IdP về máy chủ app | TLS. ID Token có thêm chữ ký RS256 |
| Khóa bí mật `d` | Không rời IdP | Chỉ công bố khóa công khai (n, e) ở `/jwks` |

**TLS 1.3 làm ba việc:**

1. **ECDHE:** hai bên trao đổi giá trị công khai, mỗi bên tự tính ra cùng một khóa chung. Khóa này không bao giờ đi qua mạng.
2. **Chứng chỉ:** máy chủ ký lên quá trình bắt tay, chứng minh nó đúng là chủ tên miền của IdP.
3. **AES-GCM** (hoặc ChaCha20-Poly1305): mã hóa dữ liệu bằng khóa chung và phát hiện nếu dữ liệu bị sửa.

**Đã có TLS, sao còn phải ký token?** TLS chỉ bảo vệ trên đường đi. Chữ ký đi theo token, nên kiểm tra được cả sau khi token đã rời đường truyền.

**Muốn giấu nội dung token:** ký trước (JWS) rồi mã hóa bằng JWE. Đây là phần tùy chọn, demo không cài.

## 23. Chương trình demo và giải thích mã nguồn

Viết bằng **Java 17 thuần**, không dùng Spring hay thư viện ngoài. Lý do: thư viện sẽ làm giúp gần hết giao thức, khi đó không còn dòng nào để chỉ vào mà giải thích.

### 23.1. Chạy

```
cd demo
javac -encoding UTF-8 -d build *.java     # dịch mã nguồn, làm một lần và sau mỗi lần sửa code
java -cp build Chay                       # mở http://localhost:9010
java -cp build TanCong                    # cửa sổ thứ hai: 11 kiểu tấn công
```

Tài khoản mẫu: `an` / `matkhau123`. Trong demo `client_id` là `shopvui`; ví dụ trong wiki và slide ghi `shopvui-web`.

### 23.2. Câu chuyện trong một phút

Có **ba máy chủ** cùng chạy trên máy bạn. Mỗi máy chủ là một nhân vật:

| Nhân vật | Ngoài đời giống | Việc của nó | File |
|---|---|---|---|
| **IdP** | Google | Giữ mật khẩu. Kiểm tra người dùng rồi cấp “thẻ” có chữ ký (ID Token) | `IdP.java` |
| **ShopVui** | Trang bán hàng có nút “Đăng nhập bằng Google” | Không giữ mật khẩu. Nhận thẻ, kiểm tra chữ ký, cho vào | `UngDung.java` |
| **PhimHay** | Một trang khác cũng dùng Google | Giống hệt ShopVui, để thấy SSO | `UngDung.java` |

ShopVui và PhimHay dùng chung một lớp, chỉ khác tên và cổng. Vì vậy hiểu `UngDung.java` là hiểu cả hai.

### 23.3. Nên đọc file nào trước

Chỉ cần thuộc **ba file đầu**. Các file còn lại biết để làm gì là đủ.

| Thứ tự | File | Nó làm gì | Hàm cần thuộc |
|---|---|---|---|
| 1 | [MatMa.java](demo/MatMa.java) | Mật mã: băm, ký, kiểm tra chữ ký | `pkceChallenge`, `rsaGenerate`, `rs256Sign`, `rs256Verify` |
| 2 | [UngDung.java](demo/UngDung.java) | ShopVui và PhimHay | `login`, `callback`, `verifyIdToken` |
| 3 | [IdP.java](demo/IdP.java) | Nơi giữ mật khẩu và ký token | `authorize`, `login`, `issueCode`, `token` |
| 4 | [TanCong.java](demo/TanCong.java) | Đóng vai kẻ gian, thử 11 kiểu tấn công | Biết mỗi kiểu bị cửa nào chặn |
| 5 | [Chay.java](demo/Chay.java) | Bật mọi máy chủ | `start` |
| 6 | [Web.java](demo/Web.java) | Nhận và trả HTTP, ghi nhật ký, chặn gói | Biết `Gate.hold` giữ gói lại |
| | [Json.java](demo/Json.java), [Trang.java](demo/Trang.java) | Đọc JSON; vẽ HTML | Không cần thuộc |
| | [GoogleSSO.java](demo/GoogleSSO.java) | Đăng nhập bằng Google thật (tùy chọn) | Dùng lại `verifyIdToken` |
| | [KiemThu.java](demo/KiemThu.java), [GoogleSSOTest.java](demo/GoogleSSOTest.java) | Bài kiểm thử | Không cần thuộc |

**Java tối thiểu cần biết để đọc:**

- `Map<String, Object>`: bảng tra cứu “tên → giá trị”. `m.get("iss")` lấy giá trị có tên `iss`. JSON và token đọc vào đều thành `Map`.
- `byte[]`: dãy byte. Mật mã làm việc trên byte, không làm trên chữ.
- `record KhoaRsa(BigInteger n, BigInteger e, BigInteger d) {}`: một hộp chứa ba giá trị, lấy ra bằng `khoa.n()`.
- `BigInteger`: số nguyên dài tùy ý. `long` chỉ chứa 64 bit, còn khóa RSA dài 2048 bit.
- `throw new IllegalArgumentException("chữ ký sai")`: dừng ngay và báo lỗi. Nơi gọi hàm bắt lỗi bằng `catch` rồi hiện trang từ chối.

### 23.4. Mười bước ứng với hàm nào

| Bước | Hàm | Điều đang xảy ra |
|---|---|---|
| 1, 2 | `UngDung.login` | Sinh `state`, `nonce`, `verifier`; giữ ở máy chủ; gửi `challenge` sang IdP |
| 3 | `IdP.authorize` | Kiểm tra `client_id`, `redirect_uri`, PKCE; có cookie phiên thì bỏ qua mật khẩu (SSO) |
| 4 | `IdP.login` | Băm mật khẩu vừa nhập, so với bản băm đã lưu |
| 5 | `IdP.issueCode` | Tạo code, nhớ kèm `challenge` và `nonce` |
| 6 | `UngDung.callback` | So `state`, rồi gửi code và `verifier` cho IdP |
| 7, 8 | `IdP.token` | Băm lại `verifier`, so với `challenge`; khớp thì ký ID Token |
| 9 | `UngDung.verifyIdToken` | Sáu cửa: alg, chữ ký, iss, aud, exp, nonce |
| 10 | `UngDung.callback` | Tạo phiên riêng của ứng dụng |

### 23.5. Giải thích từng dòng các đoạn quan trọng

**Đoạn 1. PKCE: băm bí mật trước khi gửi** (`MatMa.java`)

```java
static String pkceChallenge(String verifier) {
    return b64url(sha256(utf8(verifier)));
}
```

Đọc từ trong ra ngoài. `utf8` đổi chữ thành byte. `sha256` băm ra 32 byte, không đi ngược lại được. `b64url` viết 32 byte đó thành 43 ký tự để gắn vào địa chỉ web. ShopVui gửi bản băm này đi trước và giữ `verifier` lại.

**Đoạn 2. IdP kiểm tra code và PKCE** (`IdP.java`, hàm `token`)

```java
Grant grant = codes.remove(f.get("code"));                         // lấy ra là xóa: chỉ dùng một lần
String computed = MatMa.pkceChallenge(f.getOrDefault("code_verifier", ""));   // PKCE: băm lại...
boolean match = MatMa.bangNhau(computed, grant.challenge());                  // ...rồi so sánh
```

- Dòng 1: tìm code trong bảng và xóa luôn. Gửi lại code đó lần hai sẽ nhận `null`, nên bị từ chối.
- Dòng 2: băm `verifier` vừa nhận.
- Dòng 3: so với bản băm đã nhận ở bước 3. Kẻ trộm chỉ có code, không có `verifier`, nên không khớp.

Trong file, giữa dòng 1 và dòng 2 còn một đoạn `if` kiểm tra code còn hạn, đúng ứng dụng và đúng `redirect_uri`.

**Đoạn 3. IdP ký** (`MatMa.java`, hàm `rs256Sign`)

```java
BigInteger m = new BigInteger(1, pkcs1Pad(message, 256));     // coi 256 byte là một số rất lớn
BigInteger s = m.modPow(khoa.d(), khoa.n());
return toBytes(s, 256);
```

- `pkcs1Pad` băm nội dung bằng SHA-256 rồi thêm đệm cho đủ 256 byte. `new BigInteger(1, ...)` coi 256 byte đó là một số dương `m`.
- `modPow(d, n)` tính `m^d mod n`. Đây chính là phép `4^7 mod 33 = 16` trong slide, chỉ khác là số dài 2048 bit.
- `toBytes` viết kết quả lại thành đúng 256 byte. Đó là chữ ký. Chỉ IdP có `d`, nên chỉ IdP ký được.

**Đoạn 4. Ứng dụng kiểm tra chữ ký** (`MatMa.java`, hàm `rs256Verify`)

```java
BigInteger m = s.modPow(e, n);
return MessageDigest.isEqual(toBytes(m, size), pkcs1Pad(message, size));
```

Dùng khóa công khai để “mở” chữ ký, ra lại khối 256 byte mà IdP đã ký. Ứng dụng tự băm và đệm nội dung nhận được, rồi so hai khối. Sửa nội dung một chữ thì bản băm khác, hai khối lệch nhau.

**Đoạn 5. Sáu cửa kiểm tra ID Token** (`UngDung.java`, hàm `verifyIdToken`)

| Cửa | Dòng kiểm tra | Bỏ cửa này thì sao |
|---|---|---|
| alg | `if (!"RS256".equals(jwt.header().get("alg")))` | Kẻ gian khai `none` để khỏi cần chữ ký |
| Chữ ký | `if (!MatMa.rs256Verify(jwt.signedPart(), jwt.signature(), n, e))` | Ai cũng sửa được `sub` thành `admin` |
| iss | `if (!issuer.equals(claims.get("iss")))` | Nhận nhầm token của IdP khác |
| aud | `if (!clientId.equals(aud) && !List.of(clientId).equals(aud))` | Token của PhimHay dùng được ở ShopVui |
| exp | `if (!(claims.get("exp") instanceof Number exp) \|\| Web.clock() >= exp.doubleValue())` | Token cũ dùng được mãi |
| nonce | `if (!(claims.get("nonce") instanceof String daNhan) \|\| !MatMa.bangNhau(daNhan, nonce))` | Token của phiên trước bị phát lại |

**Đoạn 6. SSO nằm ở đâu** (`IdP.java`, hàm `authorize`)

```java
User user = sessions.get(r.cookies.get("idp_session"));
if (user != null) {                                // đã đăng nhập từ trước: SSO
```

Khi bạn đăng nhập ShopVui, IdP đặt cookie `idp_session` vào trình duyệt. Lúc PhimHay chuyển bạn sang IdP, trình duyệt gửi kèm cookie đó. IdP nhận ra bạn, bỏ qua form mật khẩu và phát code luôn.

### 23.6. Câu hỏi về mã nguồn

Che phần trả lời, tự nói thành tiếng trước rồi mới đọc.

**1. Sao em biết hàm ký tự viết là đúng?** Chạy `java -cp build MatMa`. Chương trình ký cùng một nội dung bằng hàm của nhóm và bằng `Signature("SHA256withRSA")` có sẵn của Java. Hai chữ ký giống nhau từng byte, và bên này xác minh được chữ ký của bên kia.

**2. Đã có sẵn `Signature`, sao còn tự viết?** Để thấy và giải thích được phép tính `m^d mod n`. Sản phẩm thật phải dùng thư viện, vì bản tự viết chưa chống được tấn công đo thời gian khi ký.

**3. `modPow` có tính ra số khổng lồ không?** Không. Nó lấy dư ngay sau mỗi phép nhân, giống cách tính tay ở phần 10.1.

**4. Vì sao so sánh bằng `MessageDigest.isEqual` mà không dùng `equals`?** `equals` có thể dừng ở chỗ sai đầu tiên. Kẻ gian đo thời gian có thể đoán dần. `isEqual` không phụ thuộc vị trí sai. Hàm `bangNhau` gọi lại nó cho kiểu chuỗi.

**5. Vì sao dùng `SecureRandom` mà không dùng `Random`?** `Random` đoán được nếu biết vài kết quả trước. `SecureRandom` lấy số ngẫu nhiên an toàn từ hệ điều hành.

**6. Dòng nào khiến code chỉ dùng được một lần?** `codes.remove(...)` trong `IdP.token`: lấy ra là xóa.

**7. `e.modInverse(phi)` là gì?** Tìm `d` sao cho `e × d` chia `phi` dư 1. Với số nhỏ: 3 × 7 = 21, chia 20 dư 1.

**8. Hai số nguyên tố lấy ở đâu?** `BigInteger.probablePrime(1024, ...)` của Java. Nó chọn số ngẫu nhiên rồi kiểm tra bằng thuật toán xác suất. Xác suất nhầm không quá 1/2¹⁰⁰.

**9. SSO nằm ở dòng nào?** Đoạn 6 ở trên.

**10. Vì sao `redirect_uri` sai thì không chuyển hướng về báo lỗi?** Địa chỉ đó có thể của kẻ gian.

**11. Mật khẩu lưu thế nào?** Không lưu mật khẩu gốc. `hashPassword` băm bằng PBKDF2 với muối ngẫu nhiên, lặp 600.000 vòng để kẻ trộm được dữ liệu cũng dò rất chậm.

**12. Nhiều người đăng nhập cùng lúc thì sao?** Mỗi yêu cầu chạy trên một luồng riêng. Các `Map` dùng chung được bọc bằng `Collections.synchronizedMap`, nên hai luồng cùng gửi một code thì chỉ một luồng lấy được.

**13. Demo khác hệ thống thật ở đâu?** Chạy HTTP trên một máy, dữ liệu nằm trong bộ nhớ, tự viết RSA để học, chưa giới hạn số lần nhập sai mật khẩu. Hệ thống thật cần HTTPS, cơ sở dữ liệu, thư viện mật mã đã kiểm định và khóa cất trong HSM.

**14. Sửa thử tại chỗ.** Nếu thầy yêu cầu, mở `UngDung.java`, xóa dấu `!` ở dòng `if (!issuer.equals(claims.get("iss")))`. Nhấn Ctrl+C để dừng demo, dịch lại rồi chạy lại. Đăng nhập sẽ bị từ chối với lý do “iss không đúng IdP”. Nhớ sửa lại như cũ.

## 24. Bám thang điểm, phân công, video

| Yêu cầu của thầy | Điểm | Nằm ở đâu |
|---|---|---|
| Khái niệm, cách giao thức làm việc, mã hóa, trao đổi dữ liệu bí mật | 4 | Slide “OAuth 2.0: được làm gì” đến “SSO”; wiki phần 3 đến 12 và 22 |
| Phân tích vấn đề bảo mật | 1 | Slide “Đã thử 11 kiểu tấn công”, “Lỗi ngoài đời”, “không giải quyết được mọi thứ”; wiki phần 13, 14, 17 |
| Chương trình minh họa giao thức | 5 | Thư mục `demo`; wiki phần 23 |
| Vấn đáp cá nhân (35% điểm môn) | | Wiki phần 18 và 23.6 |

### Bảng phân công (điền tên thật, sửa theo việc thật)

| Thành viên | Thuyết trình | Chuẩn bị |
|---|---|---|
| [Họ tên 1], [MSSV] | Khái niệm, luồng đăng nhập, dữ liệu bí mật | Slide, `IdP.java` |
| [Họ tên 2], [MSSV] | SHA-256, PKCE, RS256 | `MatMa.java`, `thuat_toan.html` |
| [Họ tên 3], [MSSV] | SSO, chạy demo, bảo mật | `UngDung.java`, `TanCong.java`, video |

Thầy hỏi mã nguồn từng người, nên ai cũng phải đọc phần 23.

### Kịch bản demo trước lớp (khoảng 5 phút)

Chuẩn bị: dịch sẵn mã nguồn, chạy `java -cp build Chay`, đặt hai cửa sổ trình duyệt cạnh nhau. Bên trái là ShopVui, bên phải là màn hình theo dõi.

1. **Mở đầu.** Để sẵn trang `localhost:9010` lúc thầy và lớp ổn định. Nói: hoa văn này là khóa công khai RSA 2048 bit vừa sinh, mỗi ô là một bit.
2. **Đăng nhập bình thường.** ShopVui, đăng nhập, chỉ vào thanh địa chỉ đã đổi sang IdP. Quay sang màn hình theo dõi, bấm bước 7 và 9.
3. **SSO.** Mở PhimHay, bấm đăng nhập: vào thẳng.
4. **Đóng vai kẻ gian.** Thoát ShopVui, bấm Xóa màn hình, bật Chặn gói, đăng nhập lại. Bấm “Cho đi nguyên vẹn” đến khi giữ được gói “200 OK, gói trả token”. Bấm “Đổi sub thành admin”: nội dung bên dưới đổi thành `admin`. Gửi đi: ShopVui hiện trang đỏ, lý do “chữ ký sai”.
5. **Mời thầy chọn.** Hỏi thầy muốn sửa trường nào, rồi sửa trực tiếp vào ô. Trường nào trong ID Token bị sửa thì chữ ký cũng sai.
6. **Chốt.** Tắt Chặn gói, chạy `java -cp build TanCong`: 11 kiểu đều bị chặn.

**Hai điều phải nói đúng.** Ngoài đời, bước 6 và 8 nằm trong TLS giữa hai máy chủ nên kẻ gian bình thường không giữ được; demo giả định kẻ gian đã vượt qua được TLS để thấy chữ ký vẫn chặn. Còn riêng `access_token` không có chữ ký trong demo này: sửa nó thì đăng nhập vẫn thành công, vì ứng dụng nhận diện người dùng bằng ID Token.

### Dùng Burp Suite thay cho nút Chặn gói

Không bắt buộc. Dùng khi thầy muốn thấy công cụ quen thuộc.

1. Tải Burp Suite Community từ portswigger.net (miễn phí), mở một Temporary project.
2. Tắt demo đang chạy, bật lại bằng `java -cp build Chay --burp`. Cờ này đưa cả lời gọi từ ứng dụng tới IdP qua Burp ở cổng 8080, và cho code sống 10 phút thay vì 60 giây. Nếu cổng 8080 đã có chương trình khác dùng (ví dụ Docker), đổi cổng trong Burp ở Proxy > Proxy settings, rồi chạy `java -cp build Chay --burp=8081`.
3. Trong Burp, vào Proxy > Intercept, bấm Open Browser, rồi mở `http://shopvui.localhost:9001`.
4. Bật Intercept on để giữ từng request. Forward để cho đi.
5. Muốn sửa token IdP trả về: chuột phải vào request `POST /token`, chọn Do intercept > Response to this request, rồi Forward.

Đừng bật cùng lúc Chặn gói và Intercept, vì mỗi gói sẽ bị giữ hai lần. Khi chạy có `--burp` mà chưa mở Burp, đăng nhập sẽ báo “không gọi được IdP”.

### Lời đọc cho video

[video-demo.mp4](video-demo.mp4) dài 2 phút 20 giây, có phụ đề, chưa có tiếng. Đọc theo mốc thời gian:

| Lúc | Lời đọc |
|---|---|
| 0:00 | Đây là demo giao thức OpenID Connect. Hoa văn bên phải là khóa công khai RSA vừa sinh. |
| 0:07 | ShopVui không có ô mật khẩu. Bấm đăng nhập thì được chuyển sang IdP. |
| 0:16 | Đăng nhập xong, ShopVui biết tên người dùng nhờ ID Token, không biết mật khẩu. |
| 0:23 | Đây là mười thông điệp vừa trao đổi, với giá trị thật. |
| 0:32 | Bước 5, code đi qua trình duyệt nên có thể bị lộ. |
| 0:37 | Bước 7, IdP băm lại verifier và thấy trùng khớp. Bước 9, ShopVui kiểm tra chữ ký và các trường. |
| 0:50 | Mở PhimHay, bấm đăng nhập là vào thẳng. Đó là SSO. |
| 1:00 | Giờ đóng vai kẻ gian, bật chặn gói để giữ từng thông điệp lại. |
| 1:19 | Đã giữ được ID Token. Nội dung ai cũng đọc được. Đổi người dùng thành admin rồi gửi đi. |
| 1:32 | ShopVui kiểm tra chữ ký, thấy không khớp và từ chối. |
| 1:47 | Lần này kẻ trộm có code nhưng không có code_verifier, nên đoán bừa. |
| 2:06 | PKCE không khớp. Code bị trộm trở thành vô dụng. |
| 2:11 | Cuối cùng là 11 kiểu tấn công chạy tự động, tất cả đều bị chặn. |
