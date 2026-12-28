# Thiết kế: Màn demo Google SSO + Burp Suite (`demo/google_sso.py`)

## Mục tiêu
- Chứng minh kiến thức OIDC áp dụng được vào **Google IdP thật**, không chỉ demo nội bộ.
- Cho phép bắt gói bằng Burp Suite trên luồng OIDC thật (`GET /o/oauth2/v2/auth`, `GET /callback`, `POST /token` và response chứa `id_token` thật của Google).
- Dùng trực tiếp `rs256_verify` trong `demo/mat_ma.py` và `verify_id_token` trong `demo/app.py` để xác minh ID Token thật do Google ký bằng khóa công khai tải từ Google JWKS (`https://www.googleapis.com/oauth2/v3/certs`), và chặn ngay khi sửa payload trong Burp.

## Không làm (Non-goals & Anti-goals)
- Không sửa code demo offline cũ (`demo/chay.py`, `demo/app.py`, `demo/idp.py`, `demo/tan_cong.py`) để bảo toàn phương án dự phòng không cần mạng.
- Không gắn cứng `GOOGLE_CLIENT_ID` hoặc `GOOGLE_CLIENT_SECRET` trong mã nguồn.
- Không cài thêm thư viện ngoài (chỉ dùng thư viện chuẩn Python 3.9+).

## Ràng buộc
- Python 3.9+, stdlib only.
- Chạy trên `http://localhost:9005` (`redirect_uri = http://localhost:9005/callback`).
- Tái sử dụng `mat_ma.py` (`pkce_challenge`, `jwt_parts`, `rs256_verify`), `app.py` (`verify_id_token`), và `web.py` (`serve`, `cookie`).
- Hỗ trợ Burp Suite proxy qua `--burp` (`http://127.0.0.1:8080`) và chứng chỉ CA của Burp qua `--burp-ca <path/to/burp.pem>` để xác thực TLS đúng chuẩn.

## Phương án đã cân nhắc
- **Cách A (Đã chọn):** File độc lập `demo/google_sso.py` chạy cổng `9005`. Cô lập hoàn toàn rủi ro với bản demo offline, dùng `http://localhost:9005/callback` hợp lệ ngay với Google Cloud OAuth.
- **Cách B (Loại):** Gắn nút Google vào `ShopVui` hiện tại. Đụng code lõi đang ổn định và tên miền `shopvui.localhost` dễ gặp trục trặc khi khai báo Authorized Redirect URI trên Google Cloud.

## Thiết kế chi tiết
- **Cấu hình:** Đọc `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` từ biến môi trường, dự phòng đọc `demo/google_config.json` (có file mẫu `demo/google_config.example.json` không chứa secret thật). Thiếu cấu hình thì báo hướng dẫn rõ ràng và thoát sạch.
- **Endpoints Google:**
  - Authorize: `https://accounts.google.com/o/oauth2/v2/auth` (`response_type=code`, `scope=openid email profile`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`, `prompt=select_account`)
  - Token: `https://oauth2.googleapis.com/token`
  - JWKS: `https://www.googleapis.com/oauth2/v3/certs`
  - Issuer: `https://accounts.google.com`
- **Routes của `GoogleSSOApp`:**
  - `GET /`: Trang chủ (nút đăng nhập Google, trạng thái proxy Burp; nếu đã đăng nhập thì hiện tên, email, bảng Header, Payload, `kid` & một phần modulus `n` của khóa công khai Google khớp trong JWKS, xác nhận `RS256 hợp lệ bằng mat_ma.py`).
  - `GET /login`: Sinh `state`, `nonce`, `code_verifier`, lưu phiên tạm, set cookie `g_login`, redirect 302 sang Google.
  - `GET /callback`: Kiểm tra `state` (chống CSRF), đổi `code` + `code_verifier` lấy token tại Google, tải Google JWKS, gọi `verify_id_token(...)`, lưu phiên đăng nhập hoặc hiện trang từ chối nêu rõ lỗi.
  - `GET /logout`: Xóa phiên cục bộ và quay về `/`.
- **Tài liệu:** Cập nhật `demo/README.md` thêm mục Google SSO + Burp Suite (4 bước tạo OAuth Client ID trên Google Cloud, cách xuất Burp CA cert, kịch bản demo 2 pha).
