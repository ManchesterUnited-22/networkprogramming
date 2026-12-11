"""SecureMonitor - server (FastAPI).

Hai kiểu xác thực:
  * Agent (máy): chữ ký số Ed25519 trên từng gói số liệu + timestamp + seq tăng dần.
  * Admin/Viewer (người): mật khẩu bcrypt -> TOTP -> cookie phiên HttpOnly.
"""
import asyncio
import base64
import json
import re
import secrets
import time
from contextlib import asynccontextmanager
from typing import Optional
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import config, db, face, security

AGENT_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


# ====================================================================== tiện ích

def ip_of(request: Request) -> str:
    return request.client.host if request.client else ""


def audit(actor: str, action: str, detail: str = "", ip: str = ""):
    db.x("INSERT INTO audit(ts, actor, action, detail, ip) VALUES (?,?,?,?,?)",
         (time.time(), actor, action, detail[:300], ip))


def decode_image(data_url: str) -> bytes:
    """Nhận ảnh base64 (có thể kèm tiền tố data:image/jpeg;base64,)."""
    if "," in data_url:
        data_url = data_url.split(",", 1)[1]
    try:
        raw = base64.b64decode(data_url, validate=True)
    except ValueError:
        raise HTTPException(400, "Ảnh không hợp lệ")
    if not raw or len(raw) > config.MAX_IMAGE_BYTES:
        raise HTTPException(400, "Ảnh rỗng hoặc quá lớn")
    return raw


class Hub:
    """Quản lý các kết nối WebSocket của dashboard."""

    def __init__(self):
        self.clients = set()

    async def broadcast(self, message: dict):
        for ws in list(self.clients):
            try:
                await ws.send_json(message)
            except Exception:
                self.clients.discard(ws)


hub = Hub()


def clamp(value, lo=0.0, hi=100.0) -> float:
    return max(lo, min(hi, float(value)))


# ====================================================================== cảnh báo

def open_alert(agent_id: str, kind: str, message: str):
    if db.one("SELECT id FROM alerts WHERE agent_id=? AND kind=? AND resolved=0", (agent_id, kind)):
        return None
    cur = db.x("INSERT INTO alerts(agent_id, kind, message, created_at) VALUES (?,?,?,?)",
               (agent_id, kind, message, time.time()))
    return {"type": "alert", "id": cur.lastrowid, "agent_id": agent_id, "kind": kind, "message": message}


def close_alert(agent_id: str, kind: str):
    row = db.one("SELECT id FROM alerts WHERE agent_id=? AND kind=? AND resolved=0", (agent_id, kind))
    if not row:
        return None
    db.x("UPDATE alerts SET resolved=1, resolved_at=? WHERE id=?", (time.time(), row["id"]))
    return {"type": "alert_resolved", "id": row["id"], "agent_id": agent_id, "kind": kind}


def check_thresholds(agent: dict, cpu: float, ram: float, disk: float):
    events = []
    for kind, label, value, limit in (
        ("cpu", "CPU", cpu, config.CPU_THRESHOLD),
        ("ram", "RAM", ram, config.RAM_THRESHOLD),
        ("disk", "Ổ đĩa", disk, config.DISK_THRESHOLD),
    ):
        if value > limit:
            ev = open_alert(agent["agent_id"], kind,
                            f"{agent['name']}: {label} {value:.0f}% vượt ngưỡng {limit:.0f}%")
        else:
            ev = close_alert(agent["agent_id"], kind)
        if ev:
            events.append(ev)
    ev = close_alert(agent["agent_id"], "offline")
    if ev:
        events.append(ev)
    return events


async def maintenance_loop():
    last_purge = 0.0
    while True:
        try:
            now = time.time()
            for a in db.q("SELECT * FROM agents WHERE status='approved' AND last_seen>0"):
                if now - a["last_seen"] > config.OFFLINE_AFTER:
                    ev = open_alert(a["agent_id"], "offline", f"{a['name']}: mất kết nối")
                    if ev:
                        await hub.broadcast(ev)
                        await hub.broadcast({"type": "agent_status"})
            security.purge_tokens()
            if now - last_purge > 3600:
                db.x("DELETE FROM metrics WHERE ts < ?", (now - config.RETENTION_DAYS * 86400,))
                last_purge = now
        except Exception as exc:  # không để vòng lặp nền chết
            print("maintenance error:", exc)
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    security.master_key()
    security.enroll_key()
    task = asyncio.create_task(maintenance_loop())
    yield
    task.cancel()


app = FastAPI(title="SecureMonitor", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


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
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(self), microphone=()"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; connect-src 'self' wss: ws:; media-src 'self' blob:"
    )
    return resp


# ====================================================================== phân quyền

def current_session(request: Request):
    token = request.cookies.get("sm_session")
    if not token:
        raise HTTPException(401, "Bạn chưa đăng nhập")
    session = security.get_token(token, "session")
    if not session:
        raise HTTPException(401, "Phiên đăng nhập đã hết hạn")
    session["token"] = token
    return session


def require_admin(s=Depends(current_session)):
    if s["role"] != "admin":
        raise HTTPException(403, "Cần quyền admin")
    return s


def require_stepup(x_stepup: str = Header(default=""), s=Depends(require_admin)):
    """Thao tác nhạy cảm cần xác thực lại (khuôn mặt hoặc TOTP), token dùng 1 lần."""
    t = security.get_token(x_stepup, "stepup")
    if not t or t["extra"].get("session") != s["token"]:
        raise HTTPException(403, "Cần xác thực lại (khuôn mặt/TOTP)")
    security.revoke(x_stepup)
    return s


# ====================================================================== xác thực người dùng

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
        locked, failed = time.time() + config.LOCK_SECONDS, 0
        audit(user["username"], "ACCOUNT_LOCKED", what, ip_of(request))
    db.x("UPDATE users SET failed_count=?, locked_until=? WHERE id=?", (failed, locked, user["id"]))
    audit(user["username"], "LOGIN_FAIL", what, ip_of(request))


def check_not_locked(user: dict):
    if user["locked_until"] > time.time():
        raise HTTPException(429, "Tài khoản tạm khóa do nhập sai nhiều lần")


def issue_session(user: dict, request: Request, response: Response):
    db.x("UPDATE users SET failed_count=0 WHERE id=?", (user["id"],))
    token = security.create_token("session", user["username"], user["role"], config.SESSION_TTL)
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
        "username": user["username"], "role": user["role"],
        "face_available": face.AVAILABLE, "face_enrolled": bool(user["face_enc"]),
    }


@app.post("/api/auth/login")
async def login(body: LoginIn, request: Request):
    user = db.one("SELECT * FROM users WHERE username=?", (body.username,))
    if user:
        check_not_locked(user)
    ok = await run_in_threadpool(security.verify_password, body.password, user["pw_hash"] if user else None)
    if not user or not ok:
        if user:
            register_failure(user, request, "sai mật khẩu")
        else:
            audit(body.username[:64], "LOGIN_FAIL", "user không tồn tại", ip_of(request))
        raise HTTPException(401, "Sai tên đăng nhập hoặc mật khẩu")
    token = security.create_token("pw_ok", user["username"], user["role"], config.CHALLENGE_TTL)
    return {"challenge": token, "next": "totp"}


@app.post("/api/auth/totp")
async def totp(body: TotpIn, request: Request, response: Response):
    challenge = security.get_token(body.challenge, "pw_ok")
    if not challenge:
        raise HTTPException(401, "Phiên xác thực hết hạn. Vui lòng đăng nhập lại.")
    user = db.one("SELECT * FROM users WHERE username=?", (challenge["username"],))
    if not user:
        raise HTTPException(401, "Tài khoản không tồn tại")
    check_not_locked(user)
    secret = security.decrypt(user["totp_secret_enc"]).decode()
    if not security.verify_totp(user["username"], secret, body.code):
        register_failure(user, request, "sai mã TOTP")
        raise HTTPException(401, "Mã TOTP không đúng")
    security.revoke(body.challenge)
    return {"next": "done", **issue_session(user, request, response)}


@app.post("/api/auth/face")
async def face_login(body: FaceIn, request: Request, response: Response):
    t = security.get_token(body.challenge, "totp_ok")
    if not t:
        raise HTTPException(401, "Phiên đăng nhập đã hết hạn, hãy đăng nhập lại")
    user = db.one("SELECT * FROM users WHERE username=?", (t["username"],))
    check_not_locked(user)
    known = json.loads(security.decrypt(user["face_enc"], aad=user["username"].encode()))
    ok = await run_in_threadpool(face.verify, known, decode_image(body.image), config.FACE_TOLERANCE)
    if not ok:
        register_failure(user, request, "khuôn mặt không khớp")
        raise HTTPException(401, "Khuôn mặt không khớp")
    security.revoke(body.challenge)
    return {"next": "done", **issue_session(user, request, response)}


@app.post("/api/auth/logout")
async def logout(request: Request, response: Response):
    token = request.cookies.get("sm_session")
    if token:
        session = security.get_token(token, "session")
        if session:
            security.revoke(token)
            audit(session["username"], "LOGOUT", "", ip_of(request))
    response.delete_cookie(
        key="sm_session",
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )
    return {"ok": True}


@app.get("/api/auth/me")
async def get_current_user(s=Depends(current_session)):
    user = db.one(
        "SELECT username, role, face_enc FROM users WHERE username=?",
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
async def stepup(body: StepupIn, request: Request, s=Depends(require_admin)):
    user = db.one("SELECT * FROM users WHERE username=?", (s["username"],))
    check_not_locked(user)
    if face.AVAILABLE and user["face_enc"]:
        if not body.image:
            raise HTTPException(400, "Cần ảnh khuôn mặt")
        known = json.loads(security.decrypt(user["face_enc"], aad=user["username"].encode()))
        ok = await run_in_threadpool(face.verify, known, decode_image(body.image), config.FACE_TOLERANCE)
    else:
        secret = security.decrypt(user["totp_secret_enc"]).decode()
        ok = security.verify_totp(user["username"], secret, body.code or "")
    if not ok:
        register_failure(user, request, "xác thực lại thất bại")
        raise HTTPException(400, "Xác thực lại không đúng")
    token = security.create_token("stepup", s["username"], s["role"], config.STEPUP_TTL, {"session": s["token"]})
    return {"stepup": token}


@app.post("/api/me/face/enroll")
async def enroll_face(body: EnrollFaceIn, request: Request, s=Depends(current_session)):
    if not face.AVAILABLE:
        raise HTTPException(501, "Server chưa cài thư viện face_recognition")
    enc = await run_in_threadpool(face.encode, decode_image(body.image))
    if enc is None:
        raise HTTPException(400, "Ảnh phải có đúng 1 khuôn mặt, rõ nét")
    blob = security.encrypt(json.dumps(enc).encode(), aad=s["username"].encode())
    db.x("UPDATE users SET face_enc=? WHERE username=?", (blob, s["username"]))
    audit(s["username"], "FACE_ENROLLED", "", ip_of(request))
    return {"ok": True}


# ====================================================================== agent

class RegisterIn(BaseModel):
    agent_id: str
    name: str = Field(min_length=1, max_length=64)
    public_key: str = Field(max_length=100)
    enroll_key: str = Field(max_length=100)
    os: str = Field(default="", max_length=100)


@app.post("/api/agent/register")
async def agent_register(body: RegisterIn, request: Request):
    ip = ip_of(request)
    if not secrets.compare_digest(body.enroll_key, security.enroll_key()):
        audit("agent", "REGISTER_DENIED", f"sai enroll key ({body.agent_id[:36]})", ip)
        raise HTTPException(403, "Enroll key không đúng")
    if not AGENT_ID_RE.match(body.agent_id) or not security.valid_public_key(body.public_key):
        raise HTTPException(400, "agent_id hoặc public_key không hợp lệ")
    existing = db.one("SELECT * FROM agents WHERE agent_id=?", (body.agent_id,))
    if existing:
        if existing["public_key"] != body.public_key:
            audit("agent", "REGISTER_CONFLICT", body.agent_id, ip)
            raise HTTPException(409, "agent_id đã tồn tại với khóa khác")
        return {"status": existing["status"]}
    db.x("INSERT INTO agents(agent_id, name, os, public_key, status, created_at) VALUES (?,?,?,?,?,?)",
         (body.agent_id, body.name, body.os, body.public_key, "pending", time.time()))
    audit("agent", "REGISTER", f"{body.name} ({body.agent_id})", ip)
    await hub.broadcast({"type": "agent_status"})
    return {"status": "pending"}


@app.post("/api/agent/metrics")
async def agent_metrics(request: Request, x_agent_id: str = Header(default=""), x_signature: str = Header(default="")):
    ip = ip_of(request)
    raw = await request.body()
    if len(raw) > config.MAX_BODY_BYTES:
        raise HTTPException(413, "Gói quá lớn")
    agent = db.one("SELECT * FROM agents WHERE agent_id=?", (x_agent_id,)) if AGENT_ID_RE.match(x_agent_id) else None
    if not agent:
        raise HTTPException(401, "Agent không xác định")
    if agent["status"] != "approved":
        raise HTTPException(403, "pending")
    if not security.verify_signature(agent["public_key"], raw, x_signature):
        audit("agent", "BAD_SIGNATURE", agent["agent_id"], ip)
        raise HTTPException(401, "Chữ ký không hợp lệ")
    try:
        data = json.loads(raw)
        ts, seq = float(data["ts"]), int(data["seq"])
        cpu, ram, disk = clamp(data["cpu"]), clamp(data["ram"]), clamp(data["disk"])
        up, down = max(0.0, float(data["net_sent_bps"])), max(0.0, float(data["net_recv_bps"]))
        procs = data.get("processes", [])[:10]
        procs = [{"pid": int(p["pid"]), "name": str(p["name"])[:60],
                  "cpu": round(float(p["cpu"]), 1), "mem": round(float(p["mem"]), 1)} for p in procs]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, "Dữ liệu không hợp lệ")
    now = time.time()
    if abs(now - ts) > config.MAX_CLOCK_SKEW:
        audit("agent", "STALE_TIMESTAMP", agent["agent_id"], ip)
        raise HTTPException(400, "Timestamp lệch quá lớn")
    cur = db.x("UPDATE agents SET last_seq=?, last_seen=? WHERE agent_id=? AND last_seq<?",
               (seq, now, agent["agent_id"], seq))
    if cur.rowcount != 1:
        audit("agent", "REPLAY_DETECTED", f"{agent['agent_id']} seq={seq}", ip)
        raise HTTPException(409, "seq cũ hoặc trùng (replay)")
    details = security.encrypt(json.dumps(procs).encode(), aad=agent["agent_id"].encode())
    db.x("INSERT INTO metrics(agent_id, ts, cpu, ram, disk, net_sent_bps, net_recv_bps, details_enc) "
         "VALUES (?,?,?,?,?,?,?,?)", (agent["agent_id"], now, cpu, ram, disk, up, down, details))
    await hub.broadcast({
        "type": "metrics", "agent_id": agent["agent_id"], "ts": now, "cpu": cpu, "ram": ram,
        "disk": disk, "net_sent_bps": up, "net_recv_bps": down, "processes": procs,
    })
    events = check_thresholds(agent, cpu, ram, disk)
    for ev in events:
        await hub.broadcast(ev)
    return {"ok": True}


# ====================================================================== dashboard API

def latest_metrics(agent_id: str):
    row = db.one("SELECT * FROM metrics WHERE agent_id=? ORDER BY ts DESC LIMIT 1", (agent_id,))
    if not row:
        return None
    try:
        procs = json.loads(security.decrypt(row["details_enc"], aad=agent_id.encode()))
    except Exception:
        procs = []
    return {"ts": row["ts"], "cpu": row["cpu"], "ram": row["ram"], "disk": row["disk"],
            "net_sent_bps": row["net_sent_bps"], "net_recv_bps": row["net_recv_bps"], "processes": procs}


@app.get("/api/agents")
async def list_agents(s=Depends(current_session)):
    now = time.time()
    out = []
    for a in db.q("SELECT agent_id, name, os, status, last_seen, created_at FROM agents ORDER BY name"):
        a["online"] = a["status"] == "approved" and a["last_seen"] > 0 and now - a["last_seen"] <= config.OFFLINE_AFTER
        a["latest"] = latest_metrics(a["agent_id"]) if a["status"] == "approved" else None
        out.append(a)
    return out


@app.get("/api/agents/{agent_id}/metrics")
async def agent_history(agent_id: str, minutes: int = 60, s=Depends(current_session)):
    minutes = max(1, min(minutes, 1440))
    rows = db.q("SELECT ts, cpu, ram, disk, net_sent_bps, net_recv_bps FROM metrics "
                "WHERE agent_id=? AND ts>? ORDER BY ts", (agent_id, time.time() - minutes * 60))
    if len(rows) > 600:
        step = len(rows) // 600 + 1
        rows = rows[::step]
    return rows


@app.post("/api/agents/{agent_id}/approve")
async def approve_agent(agent_id: str, request: Request, s=Depends(require_stepup)):
    cur = db.x("UPDATE agents SET status='approved' WHERE agent_id=? AND status='pending'", (agent_id,))
    if cur.rowcount != 1:
        raise HTTPException(404, "Không có agent đang chờ duyệt")
    audit(s["username"], "AGENT_APPROVED", agent_id, ip_of(request))
    await hub.broadcast({"type": "agent_status"})
    return {"ok": True}


@app.delete("/api/agents/{agent_id}")
async def delete_agent(agent_id: str, request: Request, s=Depends(require_stepup)):
    cur = db.x("DELETE FROM agents WHERE agent_id=?", (agent_id,))
    if cur.rowcount != 1:
        raise HTTPException(404, "Không tìm thấy agent")
    db.x("DELETE FROM metrics WHERE agent_id=?", (agent_id,))
    db.x("DELETE FROM alerts WHERE agent_id=?", (agent_id,))
    audit(s["username"], "AGENT_DELETED", agent_id, ip_of(request))
    await hub.broadcast({"type": "agent_status"})
    return {"ok": True}


@app.get("/api/alerts")
async def list_alerts(s=Depends(current_session)):
    return db.q("SELECT a.id, a.agent_id, a.kind, a.message, a.created_at, a.resolved, a.resolved_at "
                "FROM alerts a ORDER BY a.id DESC LIMIT 100")


@app.get("/api/audit")
async def list_audit(limit: int = 100, s=Depends(require_admin)):
    return db.q("SELECT ts, actor, action, detail, ip FROM audit ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 500)),))


@app.websocket("/ws")
async def ws_dashboard(ws: WebSocket):
    token = ws.cookies.get("sm_session")
    session = security.get_token(token or "", "session")
    if not session:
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


# ====================================================================== giao diện

app.mount("/static", StaticFiles(directory=config.STATIC_DIR), name="static")


@app.get("/")
async def index():
    return FileResponse(config.STATIC_DIR / "index.html")
