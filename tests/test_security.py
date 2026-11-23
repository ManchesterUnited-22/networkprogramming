"""Unit test cho các thành phần bảo mật. Chạy: python -m unittest discover -s tests -v"""
import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["SM_DATA_DIR"] = tempfile.mkdtemp()

import pyotp  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from server import security  # noqa: E402


class TestSecurity(unittest.TestCase):
    def test_password_hash(self):
        h = security.hash_password("matkhau-manh-123")
        self.assertTrue(security.verify_password("matkhau-manh-123", h))
        self.assertFalse(security.verify_password("sai-mat-khau", h))
        self.assertFalse(security.verify_password("bat-ky", None))  # user không tồn tại

    def test_aes_gcm_roundtrip_and_tamper(self):
        blob = security.encrypt(b"du lieu nhay cam", aad=b"a")
        self.assertEqual(security.decrypt(blob, aad=b"a"), b"du lieu nhay cam")
        with self.assertRaises(Exception):
            security.decrypt(blob, aad=b"b")                      # sai AAD
        with self.assertRaises(Exception):
            security.decrypt(blob[:-1] + bytes([blob[-1] ^ 1]), aad=b"a")  # bị sửa

    def test_signature(self):
        key = Ed25519PrivateKey.generate()
        pub = base64.b64encode(key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        msg = b'{"cpu":10,"seq":1}'
        sig = base64.b64encode(key.sign(msg)).decode()
        self.assertTrue(security.verify_signature(pub, msg, sig))
        self.assertFalse(security.verify_signature(pub, msg + b" ", sig))   # dữ liệu bị sửa
        self.assertFalse(security.verify_signature(pub, msg, "khong-phai-base64!"))
        other = Ed25519PrivateKey.generate()
        self.assertFalse(security.verify_signature(
            pub, msg, base64.b64encode(other.sign(msg)).decode()))          # sai khóa
        self.assertTrue(security.valid_public_key(pub))
        self.assertFalse(security.valid_public_key("abc"))

    def test_totp_and_replay(self):
        secret = security.new_totp_secret()
        code = pyotp.TOTP(secret).now()
        self.assertTrue(security.verify_totp("u1", secret, code))
        self.assertFalse(security.verify_totp("u1", secret, code))          # dùng lại bị chặn
        self.assertFalse(security.verify_totp("u1", secret, "abcdef"))
        self.assertFalse(security.verify_totp("u1", secret, "12345"))

    def test_tokens(self):
        t = security.create_token("pw_ok", "u", "admin", 60)
        self.assertIsNotNone(security.get_token(t, "pw_ok"))
        self.assertIsNone(security.get_token(t, "session"))                 # sai loại
        security.revoke(t)
        self.assertIsNone(security.get_token(t, "pw_ok"))
        expired = security.create_token("session", "u", "admin", -1)
        self.assertIsNone(security.get_token(expired, "session"))


if __name__ == "__main__":
    unittest.main()
