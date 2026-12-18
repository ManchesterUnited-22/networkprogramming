"""SecureMonitor Server
- Admin dashboard: truy cập local, không yêu cầu đăng nhập.
- Agent: xác thực bằng Ed25519 signature + timestamp + sequence.
- Client: tự đăng ký, đăng nhập, chat riêng và WebSocket.
- Tin nhắn Client được mã hóa AES-GCM trước khi lưu SQLite.
"""

import asyncio
import base64
import ipaddress
import json
import re
import secrets
import time

from contextlib import asynccontextmanager
from typing import Optional
from urllib.parse import urlsplit

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import config, db, face, moderation, security


# ============================================================
# CẤU HÌNH CHUNG
# ============================================================

AGENT_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

CLIENT_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
CLIENT_TOKEN_HEADER = "X-Client-Token"


def ip_of(request: Request) -> str:
    return request.client.host if request.client else ""


def is_loopback(host: str) -> bool:
    """Chỉ cho phép bỏ qua đăng nhập Admin từ chính máy chủ."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_local_admin_request(request: Request) -> bool:
    return False  # luôn bắt đăng nhập, kể cả khi mở trên máy chủ


def audit(actor: str, action: str, detail: str = "", ip: str = ""):
    db.x(
        """
        INSERT INTO audit(ts, actor, action, detail, ip)
        VALUES (?, ?, ?, ?, ?)
        """,
        (time.time(), actor, action, detail[:300], ip),
    )


def decode_image(data_url: str) -> bytes:
    """Giải mã ảnh base64, có thể kèm tiền tố data:image/..."""
    if "," in data_url:
        data_url = data_url.split(",", 1)[1]

    try:
        raw = base64.b64decode(data_url, validate=True)
    except Exception:
        raise HTTPException(400, "Ảnh không hợp lệ")

    if not raw or len(raw) > config.MAX_IMAGE_BYTES:
        raise HTTPException(400, "Ảnh rỗng hoặc quá lớn")

    return raw


def clamp(value, lo=0.0, hi=100.0) -> float:
    return max(lo, min(hi, float(value)))


# ============================================================
# DATABASE CHAT
# ============================================================

def init_chat_tables():
    """Tạo bảng Client nếu chưa tồn tại, không ảnh hưởng dữ liệu cũ."""

    db.x(
        """
        CREATE TABLE IF NOT EXISTS chat_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            pw_hash TEXT NOT NULL,
            created_at REAL NOT NULL,
            last_seen REAL NOT NULL DEFAULT 0,
            failed_count INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0
        )
        """
    )

    db.x(
        """
        CREATE TABLE IF NOT EXISTS chat_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            body_enc BLOB NOT NULL,
            created_at REAL NOT NULL
        )
        """
    )

    db.x(
        """
        CREATE INDEX IF NOT EXISTS idx_chat_messages_pair
        ON chat_messages(sender, recipient, id)
        """
    )

    db.x(
        """
        CREATE INDEX IF NOT EXISTS idx_chat_messages_recipient
        ON chat_messages(recipient, id)
        """
    )


# ============================================================
# WEBSOCKET HUB - ADMIN
# ============================================================

class Hub:
    def __init__(self):
        self.clients = set()

    async def broadcast(self, message: dict):
        for ws in list(self.clients):
            try:
                await ws.send_json(message)
            except Exception:
                self.clients.discard(ws)


hub = Hub()


# ============================================================
# WEBSOCKET HUB - CLIENT CHAT
# ============================================================

class ClientHub:
    def __init__(self):
        self.connections = {}

    async def connect(self, username: str, ws: WebSocket):
        await ws.accept(subprotocol="sm-chat")

        self.connections.setdefault(username, set()).add(ws)

        await self.broadcast_presence(username, True)

    def disconnect(self, username: str, ws: WebSocket):
        sockets = self.connections.get(username)

        if sockets:
            sockets.discard(ws)

            if not sockets:
                self.connections.pop(username, None)

    def is_online(self, username: str) -> bool:
        return bool(self.connections.get(username))

    async def send_user(self, username: str, message: dict):
        sockets = list(self.connections.get(username, set()))

        for ws in sockets:
            try:
                await ws.send_json(message)
            except Exception:
                self.disconnect(username, ws)

    async def broadcast_presence(self, username: str, online: bool):
        await hub.broadcast({"type": "chat_activity"})

        message = {
            "type": "presence",
            "username": username,
            "online": online,
        }

        for sockets in list(self.connections.values()):
            for ws in list(sockets):
                try:
                    await ws.send_json(message)
                except Exception:
                    pass

    async def send_message(self, sender: str, recipient: str, message: dict):
        await self.send_user(sender, message)
        await self.send_user(recipient, message)


client_hub = ClientHub()


# ============================================================
# CẢNH BÁO AGENT
# ============================================================

def open_alert(agent_id: str, kind: str, message: str):
    exists = db.one(
        """
        SELECT id FROM alerts
        WHERE agent_id=? AND kind=? AND resolved=0
        """,
        (agent_id, kind),
    )

    if exists:
        return None

    cur = db.x(
        """
        INSERT INTO alerts(agent_id, kind, message, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (agent_id, kind, message, time.time()),
    )

    return {
        "type": "alert",
        "id": cur.lastrowid,
        "agent_id": agent_id,
        "kind": kind,
        "message": message,
    }


def close_alert(agent_id: str, kind: str):
    row = db.one(
        """
        SELECT id FROM alerts
        WHERE agent_id=? AND kind=? AND resolved=0
        """,
        (agent_id, kind),
    )

    if not row:
        return None

    db.x(
        "UPDATE alerts SET resolved=1, resolved_at=? WHERE id=?",
        (time.time(), row["id"]),
    )

    return {
        "type": "alert_resolved",
        "id": row["id"],
        "agent_id": agent_id,
        "kind": kind,
    }


def check_thresholds(agent: dict, cpu: float, ram: float, disk: float):
    events = []

    thresholds = (
        ("cpu", "CPU", cpu, config.CPU_THRESHOLD),
        ("ram", "RAM", ram, config.RAM_THRESHOLD),
        ("disk", "Ổ đĩa", disk, config.DISK_THRESHOLD),
    )

    for kind, label, value, limit in thresholds:
        if value > limit:
            event = open_alert(
                agent["agent_id"],
                kind,
                f"{agent['name']}: {label} {value:.0f}% vượt ngưỡng {limit:.0f}%",
            )
        else:
            event = close_alert(agent["agent_id"], kind)

        if event:
            events.append(event)

    event = close_alert(agent["agent_id"], "offline")

    if event:
        events.append(event)

    return events


# ============================================================
# VÒNG LẶP BẢO TRÌ
# ============================================================

async def maintenance_loop():
    last_purge = 0.0

    while True:
        try:
            now = time.time()

            agents = db.q(
                """
                SELECT * FROM agents
                WHERE status='approved' AND last_seen>0
                """
            )

            for agent in agents:
                if now - agent["last_seen"] > config.OFFLINE_AFTER:
                    event = open_alert(
                        agent["agent_id"],
                        "offline",
                        f"{agent['name']}: mất kết nối",
                    )

                    if event:
                        await hub.broadcast(event)
                        await hub.broadcast({"type": "agent_status"})

            security.purge_tokens()

            if now - last_purge > 3600:
                db.x(
                    "DELETE FROM metrics WHERE ts < ?",
                    (now - config.RETENTION_DAYS * 86400,),
                )
                last_purge = now

        except Exception as exc:
            print("maintenance error:", exc)

        await asyncio.sleep(10)


# ============================================================
# KHỞI TẠO FASTAPI
# ============================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    init_chat_tables()

    security.master_key()
    security.enroll_key()

    task = asyncio.create_task(maintenance_loop())

    try:
        yield
    finally:
        task.cancel()


app = FastAPI(
    title="SecureMonitor",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


# ============================================================
# MIDDLEWARE BẢO MẬT
# ============================================================

@app.middleware("http")
async def security_headers(request: Request, call_next):

    if (
        request.method in {"POST", "PUT", "PATCH", "DELETE"}
        and not request.url.path.startswith("/api/agent/")
    ):
        origin = request.headers.get("origin")

        if origin:
            try:
                origin_host = urlsplit(origin).netloc
            except ValueError:
                origin_host = ""

            if not origin_host or origin_host != request.headers.get("host"):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Nguồn yêu cầu không hợp lệ"},
                )

    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=()"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' wss: ws:; "
        "media-src 'self' blob:"
    )

    return response


# ============================================================
# PHÂN QUYỀN ADMIN
# ============================================================

def current_session(request: Request):
    token = request.cookies.get("sm_session")

    if token:
        session = security.get_token(token, "session")

        if session:
            session["token"] = token
            return session

    # Admin không đăng nhập, chỉ hoạt động trên chính máy chủ.
    if is_local_admin_request(request):
        return {
            "username": "local-admin",
            "role": "admin",
            "token": "local-admin",
            "local_admin": True,
        }

    if not token:
        raise HTTPException(401, "Bạn chưa đăng nhập")

    raise HTTPException(401, "Phiên đăng nhập đã hết hạn")


def require_admin(s=Depends(current_session)):
    if s.get("role") != "admin":
        raise HTTPException(403, "Cần quyền admin")

    return s


def require_stepup(
    x_stepup: str = Header(default=""),
    s=Depends(require_admin),
):
    # Local Admin đã được giới hạn bằng địa chỉ loopback.
    if s.get("local_admin"):
        if x_stepup != "local-admin-stepup":
            raise HTTPException(403, "Thiếu xác thực thao tác")

        return s

    token = security.get_token(x_stepup, "stepup")

    if not token or token["extra"].get("session") != s["token"]:
        raise HTTPException(403, "Cần xác thực lại (khuôn mặt/TOTP)")

    security.revoke(x_stepup)

    return s


# ============================================================
# ADMIN AUTH - GIỮ API CŨ ĐỂ TƯƠNG THÍCH
# ============================================================

class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)


class TotpIn(BaseModel):
    challenge: str
    code: str = Field(max_length=10)


class FaceIn(BaseModel):
    challenge: str
    image: str


class StepupIn(BaseModel):
    image: Optional[str] = None
    code: Optional[str] = Field(default=None, max_length=10)


class EnrollFaceIn(BaseModel):
    image: str


def register_failure(user: dict, request: Request, what: str):
    failed = user["failed_count"] + 1
    locked = 0.0

    if failed >= config.MAX_FAILED:
        locked = time.time() + config.LOCK_SECONDS
        failed = 0

        audit(
            user["username"],
            "ACCOUNT_LOCKED",
            what,
            ip_of(request),
        )

    db.x(
        """
        UPDATE users
        SET failed_count=?, locked_until=?
        WHERE id=?
        """,
        (failed, locked, user["id"]),
    )

    audit(user["username"], "LOGIN_FAIL", what, ip_of(request))


def check_not_locked(user: dict):
    if not user:
        raise HTTPException(401, "Tài khoản không tồn tại")

    if user["locked_until"] > time.time():
        raise HTTPException(
            429,
            "Tài khoản tạm khóa do nhập sai nhiều lần",
        )


def issue_session(user: dict, request: Request, response: Response):
    db.x(
        "UPDATE users SET failed_count=0 WHERE id=?",
        (user["id"],),
    )

    token = security.create_token(
        "session",
        user["username"],
        user["role"],
        config.SESSION_TTL,
    )

    response.set_cookie(
        key="sm_session",
        value=token,
        max_age=config.SESSION_TTL,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )

    audit(user["username"], "LOGIN_OK", "", ip_of(request))

    return {
        "username": user["username"],
        "role": user["role"],
        "face_available": face.AVAILABLE,
        "face_enrolled": bool(user["face_enc"]),
    }


@app.post("/api/auth/login")
async def login(body: LoginIn, request: Request):
    throttle(f"admin-ip:{ip_of(request)}", 30)
    user = db.one(
        "SELECT * FROM users WHERE username=?",
        (body.username,),
    )

    if user:
        check_not_locked(user)

    password_ok = await run_in_threadpool(
        security.verify_password,
        body.password,
        user["pw_hash"] if user else None,
    )

    if not user or not password_ok:
        if user:
            register_failure(user, request, "sai mật khẩu")
        else:
            audit(
                body.username[:64],
                "LOGIN_FAIL",
                "user không tồn tại",
                ip_of(request),
            )

        raise HTTPException(401, "Sai tên đăng nhập hoặc mật khẩu")

    token = security.create_token(
        "pw_ok",
        user["username"],
        user["role"],
        config.CHALLENGE_TTL,
    )

    return {"challenge": token, "next": "totp"}


@app.post("/api/auth/totp")
async def totp(
    body: TotpIn,
    request: Request,
    response: Response,
):
    challenge = security.get_token(body.challenge, "pw_ok")

    if not challenge:
        raise HTTPException(
            401,
            "Phiên xác thực hết hạn. Vui lòng đăng nhập lại.",
        )

    user = db.one(
        "SELECT * FROM users WHERE username=?",
        (challenge["username"],),
    )

    check_not_locked(user)

    secret = security.decrypt(user["totp_secret_enc"]).decode()

    if not security.verify_totp(user["username"], secret, body.code):
        register_failure(user, request, "sai mã TOTP")
        raise HTTPException(401, "Mã TOTP không đúng")

    security.revoke(body.challenge)

    return {
        "next": "done",
        **issue_session(user, request, response),
    }


@app.post("/api/auth/face")
async def face_login(
    body: FaceIn,
    request: Request,
    response: Response,
):
    token_data = security.get_token(body.challenge, "totp_ok")

    if not token_data:
        raise HTTPException(
            401,
            "Phiên đăng nhập đã hết hạn, hãy đăng nhập lại",
        )

    user = db.one(
        "SELECT * FROM users WHERE username=?",
        (token_data["username"],),
    )

    check_not_locked(user)

    known = json.loads(
        security.decrypt(
            user["face_enc"],
            aad=user["username"].encode(),
        )
    )

    ok = await run_in_threadpool(
        face.verify,
        known,
        decode_image(body.image),
        config.FACE_TOLERANCE,
    )

    if not ok:
        register_failure(user, request, "khuôn mặt không khớp")
        raise HTTPException(401, "Khuôn mặt không khớp")

    security.revoke(body.challenge)

    return {
        "next": "done",
        **issue_session(user, request, response),
    }


@app.post("/api/auth/logout")
async def logout(request: Request, response: Response):
    token = request.cookies.get("sm_session")

    if token:
        session = security.get_token(token, "session")

        if session:
            security.revoke(token)

            audit(
                session["username"],
                "LOGOUT",
                "",
                ip_of(request),
            )

    response.delete_cookie(
        key="sm_session",
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )

    return {"ok": True}


@app.get("/api/auth/me")
async def get_current_user(
    s=Depends(current_session),
):
    if s.get("local_admin"):
        return {
            "username": "local-admin",
            "role": "admin",
            "face_available": face.AVAILABLE,
            "face_enrolled": False,
        }

    user = db.one(
        """
        SELECT username, role, face_enc
        FROM users
        WHERE username=?
        """,
        (s["username"],),
    )

    if not user:
        raise HTTPException(401, "Tài khoản không tồn tại")

    return {
        "username": user["username"],
        "role": user["role"],
        "face_available": face.AVAILABLE,
        "face_enrolled": bool(user["face_enc"]),
    }


@app.post("/api/auth/stepup")
async def stepup(
    body: StepupIn,
    request: Request,
    s=Depends(require_admin),
):
    if s.get("local_admin"):
        return {"stepup": "local-admin-stepup"}

    user = db.one(
        "SELECT * FROM users WHERE username=?",
        (s["username"],),
    )

    check_not_locked(user)

    if face.AVAILABLE and user["face_enc"]:
        if not body.image:
            raise HTTPException(400, "Cần ảnh khuôn mặt")

        known = json.loads(
            security.decrypt(
                user["face_enc"],
                aad=user["username"].encode(),
            )
        )

        ok = await run_in_threadpool(
            face.verify,
            known,
            decode_image(body.image),
            config.FACE_TOLERANCE,
        )

    else:
        secret = security.decrypt(
            user["totp_secret_enc"]
        ).decode()

        ok = security.verify_totp(
            user["username"],
            secret,
            body.code or "",
        )

    if not ok:
        register_failure(
            user,
            request,
            "xác thực lại thất bại",
        )

        raise HTTPException(400, "Xác thực lại không đúng")

    token = security.create_token(
        "stepup",
        s["username"],
        s["role"],
        config.STEPUP_TTL,
        {"session": s["token"]},
    )

    return {"stepup": token}


@app.post("/api/me/face/enroll")
async def enroll_face(
    body: EnrollFaceIn,
    request: Request,
    s=Depends(current_session),
):
    if s.get("local_admin"):
        raise HTTPException(
            400,
            "Admin local không cần đăng ký khuôn mặt",
        )

    if not face.AVAILABLE:
        raise HTTPException(
            501,
            "Server chưa cài thư viện face_recognition",
        )

    encoding = await run_in_threadpool(
        face.encode,
        decode_image(body.image),
    )

    if encoding is None:
        raise HTTPException(
            400,
            "Ảnh phải có đúng 1 khuôn mặt, rõ nét",
        )

    encrypted = security.encrypt(
        json.dumps(encoding).encode(),
        aad=s["username"].encode(),
    )

    db.x(
        "UPDATE users SET face_enc=? WHERE username=?",
        (encrypted, s["username"]),
    )

    audit(
        s["username"],
        "FACE_ENROLLED",
        "",
        ip_of(request),
    )

    return {"ok": True}


# ============================================================
# AGENT API
# ============================================================

class RegisterIn(BaseModel):
    agent_id: str
    name: str = Field(min_length=1, max_length=64)
    public_key: str = Field(max_length=100)
    enroll_key: str = Field(max_length=100)
    os: str = Field(default="", max_length=100)


@app.post("/api/agent/register")
async def agent_register(
    body: RegisterIn,
    request: Request,
):
    ip = ip_of(request)

    if not secrets.compare_digest(
        body.enroll_key,
        security.enroll_key(),
    ):
        audit(
            "agent",
            "REGISTER_DENIED",
            f"sai enroll key ({body.agent_id[:36]})",
            ip,
        )

        raise HTTPException(403, "Enroll key không đúng")

    if (
        not AGENT_ID_RE.match(body.agent_id)
        or not security.valid_public_key(body.public_key)
    ):
        raise HTTPException(
            400,
            "agent_id hoặc public_key không hợp lệ",
        )

    existing = db.one(
        "SELECT * FROM agents WHERE agent_id=?",
        (body.agent_id,),
    )

    if existing:
        if existing["public_key"] != body.public_key:
            audit(
                "agent",
                "REGISTER_CONFLICT",
                body.agent_id,
                ip,
            )

            raise HTTPException(
                409,
                "agent_id đã tồn tại với khóa khác",
            )

        return {"status": existing["status"]}

    db.x(
        """
        INSERT INTO agents(
            agent_id, name, os, public_key,
            status, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            body.agent_id,
            body.name,
            body.os,
            body.public_key,
            "pending",
            time.time(),
        ),
    )

    audit(
        "agent",
        "REGISTER",
        f"{body.name} ({body.agent_id})",
        ip,
    )

    await hub.broadcast({"type": "agent_status"})

    return {"status": "pending"}


@app.post("/api/agent/metrics")
async def agent_metrics(
    request: Request,
    x_agent_id: str = Header(default=""),
    x_signature: str = Header(default=""),
):
    ip = ip_of(request)
    raw = await request.body()

    if len(raw) > config.MAX_BODY_BYTES:
        raise HTTPException(413, "Gói quá lớn")

    agent = (
        db.one(
            "SELECT * FROM agents WHERE agent_id=?",
            (x_agent_id,),
        )
        if AGENT_ID_RE.match(x_agent_id)
        else None
    )

    if not agent:
        raise HTTPException(401, "Agent không xác định")

    if agent["status"] != "approved":
        raise HTTPException(403, "pending")

    if not security.verify_signature(
        agent["public_key"],
        raw,
        x_signature,
    ):
        audit(
            "agent",
            "BAD_SIGNATURE",
            agent["agent_id"],
            ip,
        )

        raise HTTPException(401, "Chữ ký không hợp lệ")

    try:
        data = json.loads(raw)

        ts = float(data["ts"])
        seq = int(data["seq"])

        cpu = clamp(data["cpu"])
        ram = clamp(data["ram"])
        disk = clamp(data["disk"])

        up = max(0.0, float(data["net_sent_bps"]))
        down = max(0.0, float(data["net_recv_bps"]))

        processes = data.get("processes", [])[:10]

        processes = [
            {
                "pid": int(process["pid"]),
                "name": str(process["name"])[:60],
                "cpu": round(float(process["cpu"]), 1),
                "mem": round(float(process["mem"]), 1),
            }
            for process in processes
        ]

    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, "Dữ liệu không hợp lệ")

    now = time.time()

    if abs(now - ts) > config.MAX_CLOCK_SKEW:
        audit(
            "agent",
            "STALE_TIMESTAMP",
            agent["agent_id"],
            ip,
        )

        raise HTTPException(400, "Timestamp lệch quá lớn")

    cur = db.x(
        """
        UPDATE agents
        SET last_seq=?, last_seen=?
        WHERE agent_id=? AND last_seq<?
        """,
        (
            seq,
            now,
            agent["agent_id"],
            seq,
        ),
    )

    if cur.rowcount != 1:
        audit(
            "agent",
            "REPLAY_DETECTED",
            f"{agent['agent_id']} seq={seq}",
            ip,
        )

        raise HTTPException(
            409,
            "seq cũ hoặc trùng (replay)",
        )

    details = security.encrypt(
        json.dumps(processes).encode(),
        aad=agent["agent_id"].encode(),
    )

    db.x(
        """
        INSERT INTO metrics(
            agent_id, ts, cpu, ram, disk,
            net_sent_bps, net_recv_bps, details_enc
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            agent["agent_id"],
            now,
            cpu,
            ram,
            disk,
            up,
            down,
            details,
        ),
    )

    await hub.broadcast(
        {
            "type": "metrics",
            "agent_id": agent["agent_id"],
            "ts": now,
            "cpu": cpu,
            "ram": ram,
            "disk": disk,
            "net_sent_bps": up,
            "net_recv_bps": down,
            "processes": processes,
        }
    )

    events = check_thresholds(
        agent,
        cpu,
        ram,
        disk,
    )

    for event in events:
        await hub.broadcast(event)

    return {"ok": True}


# ============================================================
# ADMIN DASHBOARD API
# ============================================================

def latest_metrics(agent_id: str):
    row = db.one(
        """
        SELECT * FROM metrics
        WHERE agent_id=?
        ORDER BY ts DESC
        LIMIT 1
        """,
        (agent_id,),
    )

    if not row:
        return None

    try:
        processes = json.loads(
            security.decrypt(
                row["details_enc"],
                aad=agent_id.encode(),
            )
        )
    except Exception:
        processes = []

    return {
        "ts": row["ts"],
        "cpu": row["cpu"],
        "ram": row["ram"],
        "disk": row["disk"],
        "net_sent_bps": row["net_sent_bps"],
        "net_recv_bps": row["net_recv_bps"],
        "processes": processes,
    }


@app.get("/api/agents")
async def list_agents(
    s=Depends(current_session),
):
    now = time.time()
    output = []

    agents = db.q(
        """
        SELECT agent_id, name, os, status,
               last_seen, created_at
        FROM agents
        ORDER BY name
        """
    )

    for agent in agents:
        agent["online"] = (
            agent["status"] == "approved"
            and agent["last_seen"] > 0
            and now - agent["last_seen"] <= config.OFFLINE_AFTER
        )

        agent["latest"] = (
            latest_metrics(agent["agent_id"])
            if agent["status"] == "approved"
            else None
        )

        output.append(agent)

    return output


@app.get("/api/agents/{agent_id}/metrics")
async def agent_history(
    agent_id: str,
    minutes: int = 60,
    s=Depends(current_session),
):
    minutes = max(1, min(minutes, 1440))

    rows = db.q(
        """
        SELECT ts, cpu, ram, disk,
               net_sent_bps, net_recv_bps
        FROM metrics
        WHERE agent_id=? AND ts>?
        ORDER BY ts
        """,
        (
            agent_id,
            time.time() - minutes * 60,
        ),
    )

    if len(rows) > 600:
        step = len(rows) // 600 + 1
        rows = rows[::step]

    return rows


@app.post("/api/agents/{agent_id}/approve")
async def approve_agent(
    agent_id: str,
    request: Request,
    s=Depends(require_stepup),
):
    cur = db.x(
        """
        UPDATE agents
        SET status='approved'
        WHERE agent_id=? AND status='pending'
        """,
        (agent_id,),
    )

    if cur.rowcount != 1:
        raise HTTPException(
            404,
            "Không có Agent đang chờ duyệt",
        )

    audit(
        s["username"],
        "AGENT_APPROVED",
        agent_id,
        ip_of(request),
    )

    await hub.broadcast({"type": "agent_status"})

    return {"ok": True}


@app.delete("/api/agents/{agent_id}")
async def delete_agent(
    agent_id: str,
    request: Request,
    s=Depends(require_stepup),
):
    cur = db.x(
        "DELETE FROM agents WHERE agent_id=?",
        (agent_id,),
    )

    if cur.rowcount != 1:
        raise HTTPException(404, "Không tìm thấy Agent")

    db.x(
        "DELETE FROM metrics WHERE agent_id=?",
        (agent_id,),
    )

    db.x(
        "DELETE FROM alerts WHERE agent_id=?",
        (agent_id,),
    )

    audit(
        s["username"],
        "AGENT_DELETED",
        agent_id,
        ip_of(request),
    )

    await hub.broadcast({"type": "agent_status"})

    return {"ok": True}


@app.get("/api/alerts")
async def list_alerts(
    s=Depends(current_session),
):
    return db.q(
        """
        SELECT a.id, a.agent_id, a.kind, a.message,
               a.created_at, a.resolved, a.resolved_at
        FROM alerts a
        ORDER BY a.id DESC
        LIMIT 100
        """
    )


@app.get("/api/audit")
async def list_audit(
    limit: int = 100,
    s=Depends(require_admin),
):
    return db.q(
        """
        SELECT ts, actor, action, detail, ip
        FROM audit
        ORDER BY id DESC
        LIMIT ?
        """,
        (max(1, min(limit, 500)),),
    )


# ============================================================
# ADMIN WEBSOCKET
# ============================================================

@app.websocket("/ws")
async def ws_dashboard(ws: WebSocket):
    token = ws.cookies.get("sm_session")
    session = security.get_token(token or "", "session")

    # Admin local được phép kết nối không cần cookie.
    local_admin = False

    if not session and not local_admin:
        await ws.close(code=1008)
        return

    origin = ws.headers.get("origin")

    if origin:
        try:
            origin_host = urlsplit(origin).netloc
        except ValueError:
            origin_host = ""

        if origin_host != ws.headers.get("host"):
            await ws.close(code=1008)
            return

    await ws.accept()
    hub.clients.add(ws)

    try:
        while True:
            await ws.receive_text()

    except WebSocketDisconnect:
        pass

    finally:
        hub.clients.discard(ws)


# ============================================================
# CLIENT - MODEL
# ============================================================

class ClientRegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=10, max_length=128)


class ClientLoginIn(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=1, max_length=128)


class ClientSendIn(BaseModel):
    recipient: str = Field(min_length=3, max_length=32)
    message: str = Field(min_length=1, max_length=20000)


# ============================================================
# CLIENT - AUTHENTICATION
# ============================================================

def get_client(request: Request):
    token = request.headers.get(CLIENT_TOKEN_HEADER)

    if not token:
        raise HTTPException(401, "Bạn chưa đăng nhập Client")

    session = security.get_token(token, "client_session")

    if not session:
        raise HTTPException(401, "Phiên Client đã hết hạn")

    user = db.one(
        "SELECT * FROM chat_users WHERE username=?",
        (session["username"],),
    )

    if not user:
        raise HTTPException(401, "Tài khoản không tồn tại")

    if user["locked_until"] >= BLOCKED:
        raise HTTPException(403, "Tài khoản đã bị Admin khóa")

    return {
        "username": user["username"],
        "id": user["id"],
        "token": token,
    }


moderation.setup(app, require_admin, audit)


@app.post("/api/client/register")
async def client_register(
    body: ClientRegisterIn,
    request: Request,
):
    throttle(f"reg:{ip_of(request)}", 10, 600)
    username = body.username.strip()

    if not CLIENT_USERNAME_RE.fullmatch(username):
        raise HTTPException(400, "Tên tài khoản gồm chữ, số, . _ - và dài 3-32 ký tự")

    if len(body.password.encode()) > 72:
        raise HTTPException(400, "Mật khẩu tối đa 72 byte")

    if db.one("SELECT id FROM chat_users WHERE username=?", (username,)):
        raise HTTPException(409, "Tên tài khoản đã tồn tại")

    password_hash = await run_in_threadpool(security.hash_password, body.password)

    try:
        db.x(
            "INSERT INTO chat_users(username, pw_hash, created_at, locked_until) VALUES (?,?,?,?)",
            (username, password_hash, time.time(), 0),
        )
    except Exception:
        raise HTTPException(409, "Không thể tạo tài khoản")

    audit(username, "CLIENT_REGISTER", "Tạo tài khoản", ip_of(request))
    await hub.broadcast({"type": "chat_activity"})

    return {"ok": True, "message": "Đăng ký thành công. Hãy đăng nhập."}


@app.post("/api/client/login")
async def client_login(
    body: ClientLoginIn,
    request: Request,
):
    username = body.username.strip()
    ip = ip_of(request)
    user_key = f"user:{username.lower()}"

    try:
        throttle(f"ip:{ip}", 30)
        throttle(user_key, config.MAX_FAILED, config.LOCK_SECONDS)
    except HTTPException:
        audit(username[:64], "CLIENT_LOGIN_BLOCKED", "Thử quá nhiều lần", ip)
        raise

    user = db.one("SELECT * FROM chat_users WHERE username=?", (username,))

    # Luôn chạy bcrypt, kể cả khi không có tài khoản, để không lộ qua thời gian phản hồi.
    password_ok = await run_in_threadpool(
        security.verify_password,
        body.password,
        user["pw_hash"] if user else None,
    )

    if not password_ok:
        audit(username[:64], "CLIENT_LOGIN_FAIL", "Sai tên hoặc mật khẩu", ip)
        raise HTTPException(401, "Sai tên đăng nhập hoặc mật khẩu")

    _hits.pop(user_key, None)

    # Chỉ báo trạng thái tài khoản sau khi mật khẩu đã đúng.
    if user["locked_until"] >= PENDING:
        raise HTTPException(403, "Tài khoản đang chờ Admin duyệt")

    if user["locked_until"] >= BLOCKED:
        raise HTTPException(403, "Tài khoản đã bị Admin khóa")

    db.x("UPDATE chat_users SET last_seen=? WHERE id=?", (time.time(), user["id"]))

    token = security.create_token("client_session", username, "client", config.SESSION_TTL)

    audit(username, "CLIENT_LOGIN_OK", "", ip)

    return {
        "ok": True,
        "username": username,
        "token": token,
    }


@app.get("/api/client/me")
async def client_me(
    client=Depends(get_client),
):
    return {
        "username": client["username"],
        "online": True,
    }


@app.post("/api/client/logout")
async def client_logout(
    request: Request,
):
    token = request.headers.get(CLIENT_TOKEN_HEADER)

    if token:
        session = security.get_token(
            token,
            "client_session",
        )

        if session:
            security.revoke(token)

            audit(
                session["username"],
                "CLIENT_LOGOUT",
                "",
                ip_of(request),
            )

    return {"ok": True}


# ============================================================
# CLIENT - CONTACTS
# ============================================================

@app.get("/api/client/contacts")
async def client_contacts(
    client=Depends(get_client),
):
    users = db.q(
        """
        SELECT username, created_at, last_seen
        FROM chat_users
        WHERE username != ?
        ORDER BY username COLLATE NOCASE
        """,
        (client["username"],),
    )

    result = []

    for user in users:
        username = user["username"]

        last_message = db.one(
            """
            SELECT id, sender, recipient, created_at
            FROM chat_messages
            WHERE
                (sender=? AND recipient=?)
                OR
                (sender=? AND recipient=?)
            ORDER BY id DESC
            LIMIT 1
            """,
            (
                client["username"],
                username,
                username,
                client["username"],
            ),
        )

        result.append(
            {
                "username": username,
                "online": client_hub.is_online(username),
                "last_message_at": (
                    last_message["created_at"]
                    if last_message
                    else None
                ),
            }
        )

    return result


# ============================================================
# CLIENT - PRIVATE MESSAGE HISTORY
# ============================================================

@app.get("/api/client/messages/{peer}")
async def client_messages(
    peer: str,
    limit: int = 100,
    client=Depends(get_client),
):
    if not CLIENT_USERNAME_RE.fullmatch(peer):
        raise HTTPException(400, "Tên tài khoản không hợp lệ")

    peer_user = db.one(
        "SELECT id FROM chat_users WHERE username=?",
        (peer,),
    )

    if not peer_user:
        raise HTTPException(404, "Không tìm thấy người dùng")

    limit = max(1, min(limit, 200))

    rows = db.q(
        """
        SELECT id, sender, recipient, body_enc, created_at
        FROM chat_messages
        WHERE
            (sender=? AND recipient=?)
            OR
            (sender=? AND recipient=?)
        ORDER BY id DESC
        LIMIT ?
        """,
        (
            client["username"],
            peer,
            peer,
            client["username"],
            limit,
        ),
    )

    rows.reverse()

    messages = []

    for row in rows:
        aad = (
            f"{row['id']}:{row['sender']}:{row['recipient']}"
        ).encode()

        try:
            plaintext = security.decrypt(
                row["body_enc"],
                aad=aad,
            ).decode()
        except Exception:
            plaintext = "[Không thể giải mã tin nhắn]"

        messages.append(
            {
                "id": row["id"],
                "sender": row["sender"],
                "recipient": row["recipient"],
                "message": plaintext,
                "created_at": row["created_at"],
            }
        )

    return messages


# ============================================================
# CLIENT - SEND PRIVATE MESSAGE
# ============================================================

@app.post("/api/client/send")
async def client_send(
    body: ClientSendIn,
    client=Depends(get_client),
):
    sender = client["username"]
    recipient = body.recipient.strip()
    message = body.message.strip()

    if not message:
        raise HTTPException(400, "Tin nhắn không được để trống")

    if sender == recipient:
        raise HTTPException(
            400,
            "Không thể gửi tin nhắn cho chính mình",
        )

    target = db.one(
        "SELECT id FROM chat_users WHERE username=?",
        (recipient,),
    )

    if not target:
        raise HTTPException(404, "Người nhận không tồn tại")

    try:
        await run_in_threadpool(moderation.check, sender, recipient, message)
    except HTTPException:
        await hub.broadcast({"type": "chat_activity"})
        raise

    # Tạo bản ghi trước để lấy ID, sau đó mã hóa với AAD.
    cur = db.x(
        """
        INSERT INTO chat_messages(
            sender, recipient, body_enc, created_at
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            sender,
            recipient,
            b"",
            time.time(),
        ),
    )

    message_id = cur.lastrowid
    created_at = time.time()

    aad = f"{message_id}:{sender}:{recipient}".encode()

    encrypted = security.encrypt(
        message.encode(),
        aad=aad,
    )

    db.x(
        """
        UPDATE chat_messages
        SET body_enc=?, created_at=?
        WHERE id=?
        """,
        (
            encrypted,
            created_at,
            message_id,
        ),
    )

    result = {
        "type": "message",
        "id": message_id,
        "sender": sender,
        "recipient": recipient,
        "message": message,
        "created_at": created_at,
    }

    await client_hub.send_message(
        sender,
        recipient,
        result,
    )

    await hub.broadcast({"type": "chat_activity"})

    return {
        "ok": True,
        "message": result,
    }


# ============================================================
# CLIENT - WEBSOCKET
# ============================================================

@app.websocket("/ws/client")
async def ws_client(ws: WebSocket):
    # Trình duyệt gửi: Sec-WebSocket-Protocol: sm-chat, <token>
    protocols = ws.scope.get("subprotocols", [])
    token = protocols[1] if len(protocols) == 2 else ""

    session = security.get_token(
        token,
        "client_session",
    )

    if not session:
        await ws.close(code=1008)
        return

    username = session["username"]

    user = db.one(
        "SELECT id FROM chat_users WHERE username=?",
        (username,),
    )

    if not user:
        await ws.close(code=1008)
        return

    origin = ws.headers.get("origin")

    if origin:
        try:
            origin_host = urlsplit(origin).netloc
        except ValueError:
            origin_host = ""

        if origin_host != ws.headers.get("host"):
            await ws.close(code=1008)
            return

    await client_hub.connect(username, ws)

    db.x(
        "UPDATE chat_users SET last_seen=? WHERE username=?",
        (time.time(), username),
    )

    try:
        while True:
            # Client không gửi lệnh quản trị qua WebSocket.
            # Kết nối chỉ dùng để nhận tin nhắn và presence.
            await ws.receive_text()

    except WebSocketDisconnect:
        pass

    finally:
        client_hub.disconnect(username, ws)

        if not client_hub.is_online(username):
            db.x(
                """
                UPDATE chat_users
                SET last_seen=?
                WHERE username=?
                """,
                (time.time(), username),
            )

            await client_hub.broadcast_presence(
                username,
                False,
            )


# ============================================================
# ADMIN - GIÁM SÁT CHAT
# ============================================================

BLOCKED = 10**12  # locked_until >= BLOCKED nghĩa là bị admin khóa
PENDING = 2 * BLOCKED  # tài khoản mới, chờ admin duyệt

_hits = {}


def throttle(key: str, limit: int, window: int = 300):
    """Cho tối đa `limit` lần thử trong `window` giây, áp dụng cả với tên không tồn tại."""
    now = time.time()
    recent = [t for t in _hits.get(key, []) if now - t < window]

    if len(recent) >= limit:
        raise HTTPException(429, "Thử quá nhiều lần, hãy đợi 5 phút")

    _hits[key] = recent + [now]


@app.get("/api/admin/chat-monitor")
async def chat_monitor(s=Depends(require_admin)):
    since = time.time() - 86400
    messages = []

    for row in db.q("SELECT * FROM chat_messages ORDER BY id DESC LIMIT 100"):
        blob = bytes(row["body_enc"])
        aad = f"{row['id']}:{row['sender']}:{row['recipient']}"

        try:
            security.decrypt(blob, aad=aad.encode())  # chỉ kiểm tra, không trả nội dung
            ok = True
        except Exception:
            ok = False

        cipher = blob[12:-16]
        messages.append({
            "id": row["id"],
            "sender": row["sender"],
            "recipient": row["recipient"],
            "created_at": row["created_at"],
            "size": len(blob),
            "nonce": blob[:12].hex(),
            "cipher": cipher[:64].hex(),
            "truncated": len(cipher) > 64,
            "tag": blob[-16:].hex(),
            "aad": aad,
            "ok": ok,
        })

    clients = [
        {
            "username": u["username"],
            "online": client_hub.is_online(u["username"]),
            "locked": u["locked_until"] >= BLOCKED,
            "pending": u["locked_until"] >= PENDING,
            "sent": u["sent"],
        }
        for u in db.q(
            "SELECT username, locked_until, "
            "(SELECT COUNT(*) FROM chat_messages m WHERE m.sender=u.username) AS sent "
            "FROM chat_users u ORDER BY username COLLATE NOCASE"
        )
    ]

    return {
        "messages": messages,
        "clients": clients,
        "total": db.one("SELECT COUNT(*) AS n FROM chat_messages")["n"],
        "last_24h": db.one("SELECT COUNT(*) AS n FROM chat_messages WHERE created_at>?", (since,))["n"],
        "failed_24h": db.one(
            "SELECT COUNT(*) AS n FROM audit WHERE action='CLIENT_LOGIN_FAIL' AND ts>?", (since,)
        )["n"],
        "events": db.q(
            "SELECT ts, actor, action, ip FROM audit WHERE action LIKE 'CLIENT_%' ORDER BY id DESC LIMIT 30"
        ),
    }
@app.get("/api/admin/chat-monitor/{message_id}/tamper")
async def chat_tamper(message_id: int, mode: str, s=Depends(require_admin)):
    """Demo: sửa trên BẢN SAO trong bộ nhớ rồi thử giải mã. Database không đổi."""
    row = db.one("SELECT * FROM chat_messages WHERE id=?", (message_id,))

    if not row:
        raise HTTPException(404, "Không tìm thấy tin")

    blob = bytearray(row["body_enc"])
    recipient = row["recipient"]

    if mode == "cipher":
        blob[12] ^= 1  # lật 1 bit của bản mã (sau 12 byte nonce)
    elif mode == "recipient":
        recipient = "ke-gian"

    try:
        security.decrypt(bytes(blob), aad=f"{row['id']}:{row['sender']}:{recipient}".encode())
        return {"ok": True}
    except Exception:
        return {"ok": False}

@app.get("/api/admin/chat-accounts")
async def chat_accounts(s=Depends(require_admin)):
    rows = db.q("SELECT username, locked_until FROM chat_users ORDER BY username COLLATE NOCASE")
    return [{"username": r["username"], "active": r["locked_until"] < BLOCKED} for r in rows]


@app.post("/api/admin/chat-accounts")
async def chat_account_create(body: ClientRegisterIn, request: Request, s=Depends(require_admin)):
    result = await client_register(body, request)
    # Tài khoản do Admin tạo thì không cần duyệt.
    db.x("UPDATE chat_users SET locked_until=0 WHERE username=?", (body.username.strip(),))
    await hub.broadcast({"type": "chat_activity"})
    return result


async def set_chat_lock(username: str, locked: bool, actor: str, ip: str):
    if not db.one("SELECT id FROM chat_users WHERE username=?", (username,)):
        raise HTTPException(404, "Không tìm thấy tài khoản")

    db.x(
        "UPDATE chat_users SET locked_until=?, failed_count=0 WHERE username=?",
        (BLOCKED if locked else 0, username),
    )

    if locked:
        for ws in list(client_hub.connections.get(username, set())):
            await ws.close(code=1008)

    audit(actor, "CLIENT_LOCKED" if locked else "CLIENT_UNLOCKED", username, ip)
    await hub.broadcast({"type": "chat_activity"})
    return {"ok": True}


@app.delete("/api/admin/chat-accounts/{username}")
async def chat_account_lock(username: str, request: Request, s=Depends(require_admin)):
    return await set_chat_lock(username, True, s["username"], ip_of(request))


@app.post("/api/admin/chat-accounts/{username}/unlock")
async def chat_account_unlock(username: str, request: Request, s=Depends(require_admin)):
    return await set_chat_lock(username, False, s["username"], ip_of(request))


# ============================================================
# GIAO DIỆN
# ============================================================

app.mount(
    "/static",
    StaticFiles(directory=config.STATIC_DIR),
    name="static",
)


@app.get("/")
async def index():
    return FileResponse(
        config.STATIC_DIR / "index.html"
    )


@app.get("/client")
async def client_page():
    return FileResponse(
        config.STATIC_DIR / "client.html"
    )