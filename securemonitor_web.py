"""Add local setup and supervision routes to the existing SecureMonitor app."""
import _thread
import base64
import http.client
import io
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import closing
from datetime import timezone
from pathlib import Path
from urllib.parse import urlsplit


def watch_parent(on_close):
    def wait():
        sys.stdin.buffer.read()
        on_close()

    threading.Thread(target=wait, daemon=True).start()


def run_agent():
    from agent import agent

    sys.argv.pop(1)
    watch_parent(_thread.interrupt_main)
    try:
        agent.main()
    except KeyboardInterrupt:
        pass


def run_server():
    import qrcode
    import qrcode.image.svg
    import uvicorn
    from cryptography import x509
    from fastapi import Depends, HTTPException, Request
    from fastapi.responses import JSONResponse, Response
    from server import config, db, main, security

    app = main.app
    service_key = os.environ["SM_AIO_SERVICE"]
    setup_key = os.environ["SM_AIO_SETUP"]
    origin = os.environ["SM_AIO_ORIGIN"]
    host = urlsplit(origin).netloc
    supervisor = urlsplit(os.environ["SM_AIO_RPC"])
    pending = None
    cert = config.CERT_DIR / "server.crt"

    def same(candidate, key):
        return secrets.compare_digest(
            (candidate or "").encode("utf-8"), key.encode("utf-8")
        )

    def local(request, post=False):
        if (
            main.ip_of(request) not in ("127.0.0.1", "::1")
            or request.url.scheme != "https"
            or request.headers.get("host") != host
            or (post and request.headers.get("origin") != origin)
        ):
            raise HTTPException(403, "Thao tác này chỉ dùng trên Dashboard HTTPS cục bộ.")

    def empty():
        return db.one("SELECT id FROM users LIMIT 1") is None

    async def body_json(request):
        if request.headers.get("content-type", "").split(";")[0] != "application/json":
            raise HTTPException(415, "Cần application/json.")
        data = bytearray()
        async for part in request.stream():
            if len(data) + len(part) > 8192:
                raise HTTPException(413, "Dữ liệu quá lớn.")
            data.extend(part)
        try:
            body = json.loads(data)
        except (ValueError, UnicodeError):
            raise HTTPException(400, "Dữ liệu không hợp lệ.") from None
        if not isinstance(body, dict):
            raise HTTPException(400, "Dữ liệu không hợp lệ.")
        return body

    def setup_allowed(request):
        local(request, post=True)
        if not same(request.headers.get("x-aio-setup"), setup_key):
            raise HTTPException(403, "Hãy mở Dashboard từ launcher Windows.")
        if not empty():
            raise HTTPException(409, "Thiết lập Admin đã đóng vì SQLite đã có tài khoản.")

    @app.get("/api/aio/health")
    async def health(request: Request):
        local(request)
        if not same(request.headers.get("x-aio-service"), service_key):
            raise HTTPException(404)
        return Response(status_code=204)

    @app.get("/api/aio/setup")
    async def setup_status(request: Request):
        local(request)
        return JSONResponse({"required": empty()}, headers={"Cache-Control": "no-store"})

    @app.post("/api/aio/setup/begin")
    async def setup_begin(request: Request):
        nonlocal pending
        setup_allowed(request)
        data = await body_json(request)
        setup_allowed(request)
        username, password = data.get("username"), data.get("password")
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
            raise HTTPException(
                400, "Tên đăng nhập phải có 3–64 ký tự a–z, 0–9, dấu chấm, gạch dưới hoặc gạch ngang."
            )
        if not isinstance(password, str) or len(password) < 12:
            raise HTTPException(400, "Mật khẩu cần ít nhất 12 ký tự, tối đa 72 byte UTF-8.")
        try:
            password_bytes = password.encode("utf-8")
        except UnicodeError:
            raise HTTPException(400, "Mật khẩu chứa ký tự không hợp lệ.") from None
        if len(password_bytes) > 72:
            raise HTTPException(400, "Mật khẩu tối đa 72 byte UTF-8.")
        secret = security.new_totp_secret()
        uri = security.totp_uri(secret, username)
        output = io.BytesIO()
        qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).save(output)
        password_hash = security.hash_password(password)
        challenge = secrets.token_urlsafe(32)
        pending = {
            "challenge": challenge,
            "username": username,
            "hash": password_hash,
            "secret": secret,
            "expires": time.monotonic() + 300,
            "attempts": 0,
        }
        return JSONResponse(
            {"challenge": challenge, "secret": secret,
             "qr": base64.b64encode(output.getvalue()).decode("ascii")},
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/aio/setup/finish")
    async def setup_finish(request: Request):
        nonlocal pending
        setup_allowed(request)
        data = await body_json(request)
        setup_allowed(request)
        item = pending
        if (
            not item or item["expires"] <= time.monotonic() or item["attempts"] >= 5
            or not isinstance(data.get("challenge"), str)
            or not same(data["challenge"], item["challenge"])
        ):
            raise HTTPException(409, "Phiên thiết lập đã hết hạn. Tạo mã QR mới.")
        code = data.get("code")
        item["attempts"] += 1
        if (
            not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code)
            or not security.verify_totp(item["username"], item["secret"], code)
        ):
            raise HTTPException(400, "Mã TOTP chưa đúng. Kiểm tra giờ trên điện thoại.")
        now = time.time()
        encrypted = security.encrypt(item["secret"].encode("ascii"))
        uri = config.DB_PATH.resolve().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True, timeout=3)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT id FROM users LIMIT 1").fetchone():
                pending = None
                raise HTTPException(409, "Thiết lập Admin đã đóng.")
            conn.execute(
                "INSERT INTO users(username,pw_hash,role,totp_secret_enc,created_at) "
                "VALUES (?,?,'admin',?,?)",
                (item["username"], item["hash"], encrypted, now),
            )
            conn.execute(
                "INSERT INTO audit(ts,actor,action,detail,ip) VALUES (?,?,?,?,?)",
                (now, item["username"], "FIRST_ADMIN_CREATED", "", main.ip_of(request)),
            )
        pending = None
        return {"ok": True}

    def rpc(action, values=None):
        connection = http.client.HTTPConnection(
            supervisor.hostname, supervisor.port, timeout=3
        )
        try:
            connection.request(
                "POST", "/service", json.dumps({"action": action, "values": values}),
                {"Content-Type": "application/json", "X-AIO-Service": service_key},
            )
            response = connection.getresponse()
            result = json.loads(response.read())
            if response.status >= 400:
                raise HTTPException(response.status, result["error"])
            return result
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise HTTPException(503, "Launcher chưa phản hồi.") from exc
        finally:
            connection.close()

    @app.get("/api/aio/status")
    def system_status(request: Request, _session=Depends(main.require_admin)):
        local(request)
        result = rpc("status")
        result["tls_expires"] = ""
        try:
            info = x509.load_pem_x509_certificate(cert.read_bytes())
            expiry = (
                info.not_valid_after_utc if hasattr(info, "not_valid_after_utc")
                else info.not_valid_after.replace(tzinfo=timezone.utc)
            )
            result["tls_expires"] = expiry.isoformat()
        except (ValueError, OSError):
            pass
        result["local_agent"] = None
        try:
            identity = Path(__file__).resolve().parent / "agent" / "agent_data" / "agent.json"
            agent_id = json.loads(identity.read_text("utf-8"))["agent_id"]
            row = db.one("SELECT status,last_seen FROM agents WHERE agent_id=?", (agent_id,))
            if row:
                if row["status"] == "pending":
                    result["local_agent"] = "pending"
                elif time.time() - row["last_seen"] <= config.OFFLINE_AFTER:
                    result["local_agent"] = "online"
                else:
                    result["local_agent"] = "offline"
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.post("/api/aio/action")
    async def system_action(request: Request, session=Depends(main.require_admin)):
        local(request, post=True)
        data = await body_json(request)
        action = data.get("action")
        if action not in (
            "start_agent", "stop_agent", "restart_agent", "stop_server",
            "restart_server", "save", "certificate",
        ):
            raise HTTPException(400, "Thao tác không hợp lệ.")
        main.require_stepup(request.headers.get("x-stepup", ""), session)
        result = await main.run_in_threadpool(rpc, action, data.get("values"))
        main.audit(session["username"], "SYSTEM_ACTION_QUEUED", action, main.ip_of(request))
        return JSONResponse(result, status_code=202, headers={"Cache-Control": "no-store"})

    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=config.PORT,
        ssl_certfile=str(cert), ssl_keyfile=str(config.CERT_DIR / "server.key"),
        access_log=False, proxy_headers=False, timeout_graceful_shutdown=8,
    ))
    watch_parent(lambda: setattr(server, "should_exit", True))
    server.run()


if __name__ == "__main__":
    if sys.argv[1:] == ["server"]:
        run_server()
    elif sys.argv[1:2] == ["agent"]:
        run_agent()
    else:
        raise SystemExit("Use securemonitor_control.py to start SecureMonitor.")