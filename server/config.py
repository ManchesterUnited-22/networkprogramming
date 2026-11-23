"""Cấu hình chung của server (có thể ghi đè bằng biến môi trường SM_*)."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("SM_DATA_DIR", BASE_DIR / "data"))
CERT_DIR = Path(os.getenv("SM_CERT_DIR", BASE_DIR / "certs"))
STATIC_DIR = Path(__file__).resolve().parent / "static"

DB_PATH = DATA_DIR / "securemonitor.db"
MASTER_KEY_PATH = DATA_DIR / "master.key"      # khóa AES-256 mã hóa dữ liệu nhạy cảm trong DB
ENROLL_KEY_PATH = DATA_DIR / "enroll.key"      # mã đăng ký agent (chia sẻ có kiểm soát)

HOST = os.getenv("SM_HOST", "127.0.0.1")
PORT = int(os.getenv("SM_PORT", "8443"))

# --- Agent ---
MAX_CLOCK_SKEW = 30          # giây: lệch thời gian tối đa giữa agent và server
OFFLINE_AFTER = 20           # giây: quá thời gian này không có dữ liệu => offline
RETENTION_DAYS = 7           # số ngày giữ lịch sử số liệu
MAX_BODY_BYTES = 200_000

# --- Ngưỡng cảnh báo (%) ---
CPU_THRESHOLD = float(os.getenv("SM_CPU_THRESHOLD", 90))
RAM_THRESHOLD = float(os.getenv("SM_RAM_THRESHOLD", 90))
DISK_THRESHOLD = float(os.getenv("SM_DISK_THRESHOLD", 90))

# --- Xác thực người dùng ---
SESSION_TTL = 8 * 3600       # phiên đăng nhập hợp lệ 8 giờ
CHALLENGE_TTL = 300          # mỗi bước đăng nhập trung gian có 5 phút
STEPUP_TTL = 120             # token xác thực lại (thao tác nhạy cảm) sống 2 phút
MAX_FAILED = 5               # sai quá 5 lần thì khóa tài khoản
LOCK_SECONDS = 300
FACE_TOLERANCE = float(os.getenv("SM_FACE_TOLERANCE", 0.5))  # càng nhỏ càng chặt
MAX_IMAGE_BYTES = 2_000_000
