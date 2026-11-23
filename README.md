# SecureMonitor

Hệ thống giám sát máy tính từ xa (client-server, nhiều client) có bảo mật nhiều lớp:
TLS, chữ ký số Ed25519, mã hóa AES-256-GCM, mật khẩu bcrypt, 2FA TOTP, sinh trắc học khuôn mặt,
chống replay, phân quyền và audit log.

```
Agent 1 ─┐
Agent 2 ─┼── HTTPS/TLS ──► Server (FastAPI) ──► SQLite
Agent N ─┘                     │ WebSocket (realtime)
                               ▼
                    Dashboard (trình duyệt)
        Admin: mật khẩu → TOTP → khuôn mặt → token phiên
```

## Cấu trúc thư mục

```
securemonitor/
├── run_server.py            # khởi động server (HTTPS)
├── requirements.txt
├── server/
│   ├── main.py              # API, WebSocket, xác thực, cảnh báo
│   ├── security.py          # bcrypt, TOTP, AES-GCM, Ed25519, token
│   ├── face.py              # nhận diện khuôn mặt (tùy chọn)
│   ├── db.py, config.py
│   └── static/              # dashboard (index.html, app.js, style.css, chart.umd.js)
├── agent/agent.py           # agent chạy trên máy cần giám sát
├── scripts/
│   ├── gen_cert.py          # tạo chứng chỉ TLS tự ký
│   └── create_user.py       # tạo tài khoản + mã QR cho 2FA
├── tests/test_security.py   # unit test phần mật mã
└── docs/SECURITY.md         # mô hình đe dọa và giải thích thiết kế
```

## Cài đặt

Yêu cầu Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

**Sinh trắc học khuôn mặt (tùy chọn):** cần `face_recognition` (dlib, cần cmake và trình biên dịch C++).
Bỏ comment 2 dòng cuối trong `requirements.txt` rồi `pip install -r requirements.txt`.
Không cài thì hệ thống vẫn chạy với mật khẩu + TOTP.

## Chạy thử

**1. Tạo tài khoản admin** (quét mã QR bằng Google Authenticator hoặc Authy):

```bash
python scripts/create_user.py admin --role admin
```

Có thể tạo thêm `--role viewer` (chỉ xem, không duyệt/xóa máy, không xem audit log).

**2. Chạy server** (tự tạo chứng chỉ TLS lần đầu, in ra enroll key cho agent):

```bash
python run_server.py
# máy khác trong mạng LAN cần kết nối:
python scripts/gen_cert.py --hosts 192.168.1.10
python run_server.py --host 0.0.0.0
```

**3. Chạy agent** trên máy cần giám sát (có thể cùng máy với server):

```bash
python agent/agent.py --server https://localhost:8443 \
    --cert certs/server.crt --enroll-key <ENROLL_KEY> --name "May-cua-Lap"
```

Với máy khác, copy `certs/server.crt` sang và đổi `--server` thành `https://<IP-server>:8443`.

**4. Mở dashboard** `https://localhost:8443`. Trình duyệt sẽ cảnh báo chứng chỉ tự ký, chọn tiếp tục (hoặc
import `server.crt` vào trust store). Đăng nhập, rồi **duyệt agent** đang ở mục "Chờ duyệt".
Thao tác duyệt/xóa yêu cầu xác thực lại (khuôn mặt, hoặc mã TOTP mới nếu chưa đăng ký khuôn mặt;
mã TOTP vừa dùng để đăng nhập sẽ bị từ chối, hãy đợi mã kế tiếp).

**5. (Tùy chọn) Đăng ký khuôn mặt:** nút "Đăng ký khuôn mặt" trên dashboard. Từ lần sau, đăng nhập có bước 3.

## Chức năng

| # | Chức năng | Chi tiết |
|---|---|---|
| 1 | Đăng ký agent | Agent tự sinh cặp khóa Ed25519, gửi public key + enroll key, chờ admin duyệt |
| 2 | Thu thập số liệu | CPU, RAM, ổ đĩa, tốc độ mạng, top 5 tiến trình (`psutil`), mỗi 5 giây |
| 3 | Dashboard realtime | Danh sách máy online/offline, biểu đồ 60 phút, cập nhật qua WebSocket |
| 4 | Cảnh báo | CPU/RAM/đĩa vượt 90% hoặc máy mất kết nối, tự đóng khi hết |
| 5 | Quản lý người dùng | admin / viewer, mật khẩu + TOTP + khuôn mặt |
| 6 | Audit log | Đăng nhập, duyệt/xóa máy, chữ ký sai, replay... (chỉ admin xem) |

## Bảo mật (tóm tắt)

| Yêu cầu | Cách làm | Nằm ở |
|---|---|---|
| Mã hóa đường truyền | TLS (agent ghim `server.crt`) | `run_server.py`, `agent.py` |
| Chữ ký số | Ed25519 ký từng gói số liệu | `agent.py`, `security.verify_signature` |
| Chống replay | `ts` (lệch tối đa 30s) + `seq` tăng dần | `main.agent_metrics` |
| Mật khẩu | bcrypt (cost 12), so sánh thời gian không đổi | `security.py` |
| 2FA | TOTP, chặn dùng lại mã | `security.verify_totp` |
| Sinh trắc học | Khuôn mặt, vector mã hóa AES-GCM trong DB | `face.py`, `main.py` |
| Mã hóa dữ liệu lưu trữ | AES-256-GCM cho secret TOTP, khuôn mặt, danh sách tiến trình | `security.encrypt` |
| Xác thực lại thao tác nhạy cảm | Token step-up dùng 1 lần, hạn 2 phút | `main.require_stepup` |
| Chống brute force | Khóa tài khoản 5 phút sau 5 lần sai | `main.register_failure` |
| Phân quyền, audit | admin/viewer, nhật ký đầy đủ | `main.py` |
| Header an toàn | CSP, HSTS, X-Frame-Options... | `main.security_headers` |

Chi tiết và mô hình đe dọa xem [docs/SECURITY.md](docs/SECURITY.md).

## Chạy test

```bash
python -m unittest discover -s tests -v
```

## Cấu hình (biến môi trường)

`SM_HOST`, `SM_PORT`, `SM_DATA_DIR`, `SM_CERT_DIR`, `SM_CPU_THRESHOLD`, `SM_RAM_THRESHOLD`,
`SM_DISK_THRESHOLD`, `SM_FACE_TOLERANCE` (mặc định 0.5, nhỏ hơn thì chặt hơn). Các hằng số khác trong `server/config.py`.

## Dữ liệu sinh ra khi chạy (không commit)

- `data/securemonitor.db`: cơ sở dữ liệu SQLite
- `data/master.key`: khóa AES-256 của hệ thống, **mất file này là không đọc lại được dữ liệu mã hóa**
- `data/enroll.key`: mã đăng ký agent
- `certs/`: chứng chỉ TLS
- `agent/agent_data/`: định danh và private key của agent

## Hạn chế đã biết

- Nhận diện khuôn mặt chưa có kiểm tra "người thật" (liveness), đưa ảnh in/ảnh điện thoại có thể qua mặt.
  Nên nói rõ khi báo cáo, hướng cải tiến là thêm liveness (chớp mắt, quay đầu).
- Private key agent lưu file PEM không mã hóa (quyền 600). Hướng cải tiến: TPM/Keychain/passphrase.
- Token phiên lưu trong bộ nhớ server: khởi động lại server thì mọi người phải đăng nhập lại.
- Một server, một SQLite: phù hợp quy mô vài chục máy, không phải hệ thống production.
- Chưa có xoay vòng khóa master và thu hồi/đổi khóa agent (xóa agent rồi đăng ký lại).
