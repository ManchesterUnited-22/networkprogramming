"""Sinh trắc học khuôn mặt (tùy chọn). Cần thư viện `face_recognition` (dlib).

Nếu chưa cài, AVAILABLE = False và hệ thống vẫn chạy với mật khẩu + TOTP.
"""
import io

try:
    import face_recognition
    import numpy as np
    AVAILABLE = True
except Exception:  # ImportError hoặc lỗi nạp dlib
    AVAILABLE = False


def encode(image_bytes: bytes):
    """Trả về vector 128 chiều nếu ảnh có đúng 1 khuôn mặt, ngược lại None."""
    img = face_recognition.load_image_file(io.BytesIO(image_bytes))
    locations = face_recognition.face_locations(img)
    if len(locations) != 1:
        return None
    return face_recognition.face_encodings(img, locations)[0].tolist()


def verify(known, image_bytes: bytes, tolerance: float = 0.5) -> bool:
    enc = encode(image_bytes)
    if enc is None:
        return False
    distance = face_recognition.face_distance([np.array(known)], np.array(enc))[0]
    return bool(distance <= tolerance)
