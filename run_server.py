#!/usr/bin/env python3
"""Khởi động server SecureMonitor qua HTTPS (TLS)."""
import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from server import config  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="SecureMonitor server")
    ap.add_argument("--host", default=config.HOST, help="0.0.0.0 để cho máy khác kết nối")
    ap.add_argument("--port", type=int, default=config.PORT)
    args = ap.parse_args()

    cert, key = config.CERT_DIR / "server.crt", config.CERT_DIR / "server.key"
    if not (cert.exists() and key.exists()):
        print("Chưa có chứng chỉ TLS, đang tạo chứng chỉ tự ký...")
        subprocess.check_call([sys.executable, str(ROOT / "scripts" / "gen_cert.py")])

    from server import security
    print(f"Enroll key cho agent: {security.enroll_key()}")
    print(f"Dashboard: https://{'localhost' if args.host in ('0.0.0.0', '127.0.0.1') else args.host}:{args.port}")

    import uvicorn
    uvicorn.run("server.main:app", host=args.host, port=args.port,
                ssl_certfile=str(cert), ssl_keyfile=str(key), log_level="info")


if __name__ == "__main__":
    main()
