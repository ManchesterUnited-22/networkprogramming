"""Các hàm mật mã và xác thực: bcrypt, TOTP, AES-GCM, Ed25519, token phiên."""
import base64
import os
import secrets
import threading
import time

import bcrypt
import pyotp
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

# ---------------------------------------------------------------- khóa hệ thống


def _load_or_create(path, make):
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_bytes()
    data = make()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return data


def master_key() -> bytes:
    return _load_or_create(config.MASTER_KEY_PATH, lambda: AESGCM.generate_key(bit_length=256))


def enroll_key() -> str:
    return _load_or_create(config.ENROLL_KEY_PATH, lambda: secrets.token_hex(16).encode()).decode()


# ---------------------------------------------------------------- AES-256-GCM


def encrypt(plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(master_key()).encrypt(nonce, plaintext, aad)


def decrypt(blob: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(master_key()).decrypt(blob[:12], blob[12:], aad)


# ---------------------------------------------------------------- mật khẩu

_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(rounds=12)).decode()


def hash_password(password: str) -> str:
    pw = password.encode()
    if len(pw) > 72:
        raise ValueError("Mật khẩu tối đa 72 byte")
    return bcrypt.hashpw(pw, bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, pw_hash) -> bool:
    """Luôn chạy bcrypt (kể cả khi user không tồn tại) để tránh lộ thông tin qua thời gian."""
    pw = password.encode()[:72]
    ok = bcrypt.checkpw(pw, (pw_hash or _DUMMY_HASH).encode())
    return ok and pw_hash is not None


# ---------------------------------------------------------------- TOTP (2FA)

_used_codes = {}
_used_lock = threading.Lock()


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="SecureMonitor")


def verify_totp(username: str, secret: str, code: str) -> bool:
    """Kiểm tra mã 6 số (cho phép lệch ±30s) và chặn dùng lại cùng một mã."""
    code = (code or "").strip()
    if not (code.isdigit() and len(code) == 6):
        return False
    if not pyotp.TOTP(secret).verify(code, valid_window=1):
        return False
    now = time.time()
    with _used_lock:
        for k in [k for k, t in _used_codes.items() if now - t > 120]:
            del _used_codes[k]
        if (username, code) in _used_codes:
            return False
        _used_codes[(username, code)] = now
    return True


# ---------------------------------------------------------------- chữ ký số Ed25519


def verify_signature(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
        pub.verify(base64.b64decode(signature_b64, validate=True), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def valid_public_key(public_key_b64: str) -> bool:
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
        Ed25519PublicKey.from_public_bytes(raw)
        return len(raw) == 32
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------- token phiên
# kind: pw_ok -> totp_ok -> session ; stepup (dùng 1 lần cho thao tác nhạy cảm)

_tokens = {}
_tlock = threading.Lock()


def create_token(kind: str, username: str, role: str, ttl: int, extra=None) -> str:
    token = secrets.token_urlsafe(32)
    with _tlock:
        _tokens[token] = {
            "kind": kind, "username": username, "role": role,
            "exp": time.time() + ttl, "extra": extra or {},
        }
    return token


def get_token(token: str, kind: str):
    with _tlock:
        t = _tokens.get(token)
        if not t or t["kind"] != kind or t["exp"] < time.time():
            return None
        return dict(t)


def revoke(token: str):
    with _tlock:
        _tokens.pop(token, None)


def revoke_user_tokens(username: str, kind: str):
    with _tlock:
        for token in [
            token for token, value in _tokens.items()
            if value["username"] == username and value["kind"] == kind
        ]:
            del _tokens[token]


def purge_tokens():
    now = time.time()
    with _tlock:
        for k in [k for k, t in _tokens.items() if t["exp"] < now]:
            del _tokens[k]
