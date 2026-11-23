# Thiết kế bảo mật và mô hình đe dọa

## 1. Hai loại đối tượng, hai kiểu xác thực

| Đối tượng | Là gì | Xác thực bằng | Lý do |
|---|---|---|---|
| Agent | Máy, chạy tự động, không có người nhập | Chữ ký số Ed25519 trên từng gói | Không thể nhập mật khẩu/OTP, khóa riêng không rời khỏi máy |
| Admin/Viewer | Con người | Mật khẩu → TOTP → khuôn mặt | Nhiều yếu tố: biết (mật khẩu), có (điện thoại), là (khuôn mặt) |

## 2. Luồng agent

1. Agent sinh cặp khóa Ed25519, lưu private key cục bộ.
2. `POST /api/agent/register` gửi `agent_id`, public key, tên máy, **enroll key** (mã chia sẻ có kiểm soát, chống đăng ký bừa).
3. Server lưu trạng thái `pending`. Admin duyệt (có xác thực lại) thì mới thành `approved`.
4. Mỗi 5 giây agent gửi `POST /api/agent/metrics`:
   - body JSON: số liệu + `ts` + `seq`
   - header `X-Signature` = Ed25519(body), `X-Agent-Id`
5. Server kiểm tra theo thứ tự: agent tồn tại → đã duyệt → **chữ ký hợp lệ trên đúng byte body** → `|now - ts| ≤ 30s` →
   `seq` lớn hơn `last_seq` (cập nhật nguyên tử bằng `UPDATE ... WHERE last_seq < seq`).
6. Danh sách tiến trình được mã hóa AES-GCM (AAD = `agent_id`) trước khi lưu.

`seq` khởi tạo bằng thời gian (ms) nên khởi động lại agent không bị coi là replay.

## 3. Luồng đăng nhập người dùng

```
POST /login  (mật khẩu bcrypt)   → challenge "pw_ok"   (5 phút)
POST /totp   (mã 6 số)           → challenge "totp_ok" (nếu đã đăng ký khuôn mặt) hoặc token phiên
POST /face   (ảnh webcam)        → token phiên (8 giờ)
```

Mỗi bước dùng token khác loại (`pw_ok`, `totp_ok`, `session`), không thể nhảy cóc bước.
Sai mật khẩu/TOTP/khuôn mặt cộng vào bộ đếm chung, 5 lần thì khóa 5 phút.

Thao tác nhạy cảm (duyệt, xóa máy) cần header `X-Stepup`: token dùng 1 lần, gắn với đúng phiên, sống 2 phút,
lấy được sau khi xác thực lại bằng khuôn mặt (hoặc TOTP). Vì vậy token phiên bị đánh cắp vẫn chưa đủ để duyệt agent lạ.

## 4. Mô hình đe dọa

| Mối đe dọa | Biện pháp | Kiểm chứng |
|---|---|---|
| Nghe lén đường truyền | TLS; agent ghim chứng chỉ server | smoke test dùng cert pinning |
| Giả mạo agent (gửi số liệu giả) | Chữ ký Ed25519, khóa riêng nằm trên máy | test "sai khóa ký" → 401 |
| Sửa dữ liệu trên đường đi | Chữ ký phủ toàn bộ byte body | test "sửa sau khi ký" → 401 |
| Phát lại gói cũ (replay) | `ts` trong ±30s và `seq` tăng dần | test replay → 409, timestamp cũ → 400 |
| Đăng ký agent trái phép | Enroll key + admin duyệt có xác thực lại | test sai enroll key → 403 |
| Đoán/brute force mật khẩu | bcrypt cost 12, khóa tài khoản sau 5 lần sai | test khóa → 429 |
| Lộ bảng user trong DB | Mật khẩu chỉ lưu hash; secret TOTP và vector khuôn mặt mã hóa AES-GCM | `security.encrypt` |
| Dùng lại mã TOTP bị nhìn trộm | Mỗi mã chỉ dùng được 1 lần | `test_totp_and_replay` |
| Dò tài khoản qua thời gian phản hồi | Luôn chạy bcrypt, thông báo lỗi chung | `verify_password` |
| Chiếm phiên rồi duyệt máy lạ | Step-up dùng 1 lần cho thao tác nhạy cảm | test approve không step-up → 403 |
| XSS trên dashboard | Dựng DOM bằng `textContent`, CSP không cho script ngoài/inline | `app.js`, `security_headers` |
| Clickjacking | `X-Frame-Options: DENY` | `security_headers` |

## 5. Quản lý khóa

| Khóa | Nơi lưu | Ghi chú |
|---|---|---|
| Private key agent | `agent/agent_data/private.pem` (0600) | Không bao giờ gửi đi |
| Master key AES-256 | `data/master.key` (0600) | Mất là mất dữ liệu mã hóa, nên sao lưu riêng |
| Enroll key | `data/enroll.key` | Xoay vòng bằng cách xóa file và khởi động lại |
| TLS private key | `certs/server.key` (0600) | Chứng chỉ tự ký, SAN gồm localhost và các host truyền vào |

## 6. Ngoài phạm vi (nên nêu trong báo cáo)

- Liveness cho nhận diện khuôn mặt (chống ảnh in/video).
- Chống tấn công từ chối dịch vụ ở tầng mạng (rate limit theo IP).
- Xoay vòng khóa tự động, HSM/TPM.
- Chứng chỉ do CA tin cậy (Let's Encrypt) thay cho tự ký.
