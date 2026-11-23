#!/usr/bin/env python3
"""Tạo tài khoản dashboard (admin/viewer) và sinh mã QR cho Google Authenticator.

Ví dụ: python scripts/create_user.py admin --role admin
"""
import argparse
import getpass
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from server import config, db, security  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("username")
    ap.add_argument("--role", choices=["admin", "viewer"], default="viewer")
    ap.add_argument("--password", help="(không khuyến khích) bỏ trống để nhập ẩn")
    args = ap.parse_args()

    db.init()
    if db.one("SELECT id FROM users WHERE username=?", (args.username,)):
        sys.exit(f"Tài khoản '{args.username}' đã tồn tại")

    password = args.password
    if not password:
        password = getpass.getpass("Mật khẩu (>= 8 ký tự): ")
        if password != getpass.getpass("Nhập lại: "):
            sys.exit("Hai mật khẩu không khớp")
    if len(password) < 8 or len(password.encode()) > 72:
        sys.exit("Mật khẩu phải từ 8 đến 72 byte")

    secret = security.new_totp_secret()
    db.x("INSERT INTO users(username, pw_hash, role, totp_secret_enc, created_at) VALUES (?,?,?,?,?)",
         (args.username, security.hash_password(password), args.role,
          security.encrypt(secret.encode()), time.time()))
    uri = security.totp_uri(secret, args.username)
    print(f"\nĐã tạo '{args.username}' (role: {args.role}).")
    print("Quét mã QR bằng Google Authenticator / Authy:\n")
    try:
        import qrcode
        qr = qrcode.QRCode(border=1)
        qr.add_data(uri)
        qr.make()
        qr.print_ascii(invert=True)
    except ImportError:
        print("(chưa cài qrcode, thêm thủ công)")
    print("\nHoặc nhập khóa thủ công:", secret)
    print("URI:", uri)
    print("\nLưu ý: khóa này chỉ hiển thị một lần.")


if __name__ == "__main__":
    main()
