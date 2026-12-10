"""Windows launcher and local recovery service for SecureMonitor."""
import hashlib
import http.client
import json
import logging
import os
import queue
import re
import secrets
import ssl
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path

from server import config

ROOT = Path(__file__).resolve().parent
DATA = config.DATA_DIR.resolve()
CERTS = config.CERT_DIR.resolve()
CERT = CERTS / "server.crt"
IDENTITY = ROOT / "agent" / "agent_data"
SETTINGS = DATA / "all_in_one.json"
CONTROL = "127.0.0.1:8765"
RECOVERY = "http://" + CONTROL
DASHBOARD = f"https://localhost:{config.PORT}"
VENV = ROOT / ".venv"
PYTHON = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
BROWSER_KEY, SERVICE_KEY, SETUP_KEY = (
    secrets.token_urlsafe(32) for _ in range(3)
)
RECOVERY_LINK = RECOVERY + "/#key=" + BROWSER_KEY
DEFAULTS = {
    "auto_agent": True,
    "auto_recover": True,
    "interval": 5,
    "cpu": config.CPU_THRESHOLD,
    "ram": config.RAM_THRESHOLD,
    "disk": config.DISK_THRESHOLD,
}
IMPORTS = "fastapi, uvicorn, websockets, cryptography, bcrypt, pyotp, psutil, requests, qrcode"
LOGS = deque(maxlen=160)
LOCK = threading.RLock()
TASKS = queue.Queue()
PROCESSES = {"server": None, "agent": None}
WANTED = {"server": False, "agent": False}
RETRIES = {"server": 0, "agent": 0}
busy, ready, dependency, ending = "", False, "checking", False
logger = logging.getLogger("securemonitor.control")
logger.setLevel(logging.INFO)


def record(source, message):
    line = f"{time.strftime('%H:%M:%S')} [{source}] {message}"
    with LOCK:
        LOGS.append(line)
        logger.info(line)


def validate(settings):
    if not isinstance(settings, dict) or set(settings) != set(DEFAULTS):
        raise ValueError("Cấu hình thiếu trường hoặc có trường lạ.")
    for key in ("auto_agent", "auto_recover"):
        if type(settings[key]) is not bool:
            raise ValueError("Tùy chọn tự động phải là giá trị bật hoặc tắt.")
    for key in ("cpu", "ram", "disk"):
        value = settings[key]
        if type(value) not in (int, float) or not 1 <= value <= 100:
            raise ValueError("Ngưỡng cảnh báo phải từ 1 đến 100.")
    if type(settings["interval"]) is not int or not 2 <= settings["interval"] <= 15:
        raise ValueError("Chu kỳ Agent phải từ 2 đến 15 giây.")
    return settings


def settings():
    if not SETTINGS.exists():
        return DEFAULTS.copy()
    return validate(json.loads(SETTINGS.read_text("utf-8")))


def save_settings(values):
    values = validate(values)
    with LOCK:
        temp = SETTINGS.with_suffix(".tmp")
        temp.write_text(json.dumps(values, indent=2), encoding="utf-8")
        temp.replace(SETTINGS)


def child_env(values=None):
    env = os.environ.copy()
    for key in (
        "SM_ENROLL_KEY", "SM_AIO_SERVICE", "SM_AIO_SETUP", "SM_AIO_ORIGIN",
        "SM_AIO_RPC",
    ):
        env.pop(key, None)
    env.update(
        PYTHONIOENCODING="utf-8",
        PYTHONUTF8="1",
        PYTHONUNBUFFERED="1",
        SM_DATA_DIR=str(DATA),
        SM_CERT_DIR=str(CERTS),
    )
    if values:
        for key in ("cpu", "ram", "disk"):
            env[f"SM_{key.upper()}_THRESHOLD"] = str(values[key])
    return env


def run_tool(args, timeout):
    return subprocess.run(
        args, cwd=ROOT, env=child_env(), capture_output=True, text=True,
        encoding="utf-8", errors="replace", creationflags=FLAGS,
        stdin=subprocess.DEVNULL, timeout=timeout,
    )


def check_dependencies():
    global dependency
    if PYTHON.is_file():
        result = run_tool([str(PYTHON), "-c", "import " + IMPORTS], 30)
        if result.returncode == 0:
            dependency = "ok"
            return True
        missing = re.search(r"No module named '([a-zA-Z0-9_.]+)'", result.stderr)
        if missing:
            record("DEPENDENCIES", "Thiếu module " + missing[1])
    dependency = "missing"
    record("DEPENDENCIES", "Môi trường .venv chưa sẵn sàng. Dùng nút Cài phụ thuộc.")
    return False


def install():
    if not PYTHON.is_file():
        bootstrap = Path(sys.executable)
        if bootstrap.name.lower() == "pythonw.exe":
            bootstrap = bootstrap.with_name("python.exe")
        if run_tool([str(bootstrap), "-m", "venv", str(VENV)], 120).returncode:
            raise RuntimeError("Tạo .venv thất bại. Kiểm tra Python và quyền ghi thư mục.")
    record("DEPENDENCIES", "Đang cài requirements.txt vào .venv.")
    result = run_tool(
        [str(PYTHON), "-m", "pip", "install", "--disable-pip-version-check",
         "--no-input", "-r", str(ROOT / "requirements.txt")],
        420,
    )
    if result.returncode:
        raise RuntimeError("pip thất bại. Kiểm tra Internet, phiên bản Python và requirements.txt.")
    boot()


def read_output(name, process):
    last = ""
    with process.stdout:
        for line in process.stdout:
            line = line.strip()
            message = ""
            if "Application startup complete" in line:
                message = "Ứng dụng FastAPI đã khởi tạo."
            elif "Errno 10048" in line or "address already in use" in line.lower():
                message = "Cổng HTTPS đang được một tiến trình khác sử dụng."
            elif "Trạng thái: pending" in line or "chờ admin duyệt" in line:
                message = "Agent đang chờ Admin duyệt."
            elif "Trạng thái: approved" in line:
                message = "Agent đã đăng ký và được duyệt."
            elif "gửi OK" in line:
                message = "Server đã nhận số liệu từ Agent."
            elif "CERTIFICATE_VERIFY_FAILED" in line:
                message = "Agent không xác minh được chứng chỉ TLS."
            elif "Không kết nối được server" in line or "Lỗi mạng" in line:
                message = "Agent mất kết nối và đang thử lại."
            elif "Đăng ký thất bại" in line:
                message = "Server từ chối đăng ký Agent. Xem mục Nhật ký (audit)."
            elif "Server trả lỗi 401" in line:
                message = "Server chưa nhận diện Agent. Thử khởi động lại Agent để đăng ký lại."
            elif "Server báo replay" in line:
                message = "Agent đang đồng bộ lại số thứ tự gói tin."
            elif (error := re.match(r"^([a-zA-Z_][a-zA-Z0-9_]*(?:Error|Exception)):", line)):
                message = "Tiến trình gặp lỗi " + error[1] + "."
            if message and message != last:
                record(name.upper(), message)
                last = message
    code = process.wait()
    record(name.upper(), f"Tiến trình đã thoát (mã {code}).")


def running(name):
    process = PROCESSES[name]
    return process is not None and process.poll() is None


def launch(name, args, env):
    if running(name):
        return
    process = subprocess.Popen(
        [str(PYTHON), "-u", *args], cwd=ROOT, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", creationflags=FLAGS,
    )
    PROCESSES[name] = process
    threading.Thread(target=read_output, args=(name, process), daemon=True).start()
    record(name.upper(), f"Đã mở tiến trình PID {process.pid}.")


def stop(name):
    global ready
    if name == "server":
        ready = False
    process = PROCESSES[name]
    if running(name):
        try:
            process.stdin.close()
        except OSError:
            pass
        try:
            process.wait(timeout=14)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=6)
            record(name.upper(), "Đã buộc dừng sau khi hết thời gian chờ.")
    PROCESSES[name] = None


def tls_health():
    if not (running("server") and CERT.is_file()):
        return False
    conn = None
    try:
        context = ssl.create_default_context(cafile=str(CERT))
        conn = http.client.HTTPSConnection("localhost", config.PORT, context=context, timeout=1)
        conn.request("GET", "/api/aio/health", headers={"X-AIO-Service": SERVICE_KEY})
        return conn.getresponse().status == 204
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        if conn:
            conn.close()


def start_agent():
    if running("agent"):
        return
    if not tls_health():
        raise RuntimeError("Agent cần Server HTTPS đã sẵn sàng.")
    if (IDENTITY / "private.pem").exists() != (IDENTITY / "agent.json").exists():
        raise RuntimeError("Định danh Agent thiếu một file. Cần khôi phục bản sao trước khi chạy.")
    env = child_env()
    enroll = (DATA / "enroll.key").read_text("utf-8").strip()
    if not enroll:
        raise RuntimeError("File enroll.key trống.")
    env["SM_ENROLL_KEY"] = enroll
    launch(
        "agent",
        ["securemonitor_web.py", "agent", "--server", DASHBOARD, "--cert",
         str(CERT), "--interval", str(settings()["interval"])],
        env,
    )


def boot():
    global ready
    if not check_dependencies():
        return
    values = settings()
    if not running("server"):
        if CERT.exists() != (CERTS / "server.key").exists():
            raise RuntimeError("Thiếu một file TLS. Khôi phục cặp server.crt và server.key.")
        master = DATA / "master.key"
        if master.exists() and master.stat().st_size != 32:
            raise RuntimeError("master.key sai kích thước. Cần khôi phục khóa gốc.")
        if (DATA / "securemonitor.db").exists() and not master.exists():
            raise RuntimeError("SQLite đã tồn tại nhưng thiếu master.key. Cần khôi phục khóa gốc.")
        if not CERT.exists():
            result = run_tool([str(PYTHON), "scripts/gen_cert.py", "--out", str(CERTS)], 30)
            if result.returncode:
                raise RuntimeError("Không thể tạo cặp TLS lần đầu.")
        env = child_env(values)
        env.update(
            SM_AIO_SERVICE=SERVICE_KEY, SM_AIO_SETUP=SETUP_KEY,
            SM_AIO_ORIGIN=DASHBOARD, SM_AIO_RPC=RECOVERY,
        )
        launch("server", ["securemonitor_web.py", "server"], env)
    for _ in range(30):
        ready = tls_health()
        if ready or not running("server"):
            break
        time.sleep(0.5)
    if not ready:
        stop("server")
        raise RuntimeError("HTTPS chưa sẵn sàng. Kiểm tra cổng, cặp TLS và log Server.")
    record("SERVER", "HTTPS đã sẵn sàng và chứng chỉ cục bộ hợp lệ.")
    if WANTED["agent"]:
        start_agent()


def submit(action, values=None):
    global busy
    with LOCK:
        if busy:
            raise ValueError("Đang thực hiện " + busy + ".")
        busy = action
        TASKS.put((action, values))


def worker():
    global busy, ending
    while not ending:
        try:
            action, values = TASKS.get(timeout=2)
        except queue.Empty:
            with LOCK:
                if busy:
                    continue
                try:
                    recover = settings()["auto_recover"]
                except (OSError, ValueError):
                    continue
                for name in ("server", "agent"):
                    if (
                        recover and WANTED[name] and PROCESSES[name] is not None
                        and not running(name) and RETRIES[name] < 2
                        and (name == "server" or running("server"))
                    ):
                        RETRIES[name] += 1
                        submit("recover_" + name)
                        break
            continue
        try:
            if action in ("start", "restart_server", "install"):
                WANTED.update(server=True, agent=settings()["auto_agent"])
                RETRIES.update(server=0, agent=0)
                if action == "restart_server":
                    stop("agent")
                    stop("server")
                if action == "install":
                    if running("server"):
                        raise RuntimeError("Cần dừng Server trước khi cài phụ thuộc.")
                    install()
                else:
                    boot()
            elif action in ("start_agent", "restart_agent"):
                WANTED["agent"], RETRIES["agent"] = True, 0
                if action == "restart_agent":
                    stop("agent")
                start_agent()
            elif action == "stop_agent":
                WANTED["agent"] = False
                stop("agent")
            elif action in ("stop_server", "exit"):
                WANTED.update(server=False, agent=False)
                stop("agent")
                stop("server")
                ending = action == "exit"
            elif action == "recover_server":
                stop("agent")
                boot()
            elif action == "recover_agent":
                start_agent()
            elif action == "save":
                save_settings(values)
            elif action == "certificate":
                if os.name != "nt" or not CERT.is_file():
                    raise RuntimeError("Chứng chỉ Windows chưa có.")
                os.startfile(str(CERT))
        except (RuntimeError, ValueError, TypeError) as error:
            message = str(error) if type(error) is RuntimeError else "Cấu hình All-in-One không hợp lệ."
            record("CONTROL", message)
        except subprocess.TimeoutExpired:
            record("CONTROL", "Thao tác vượt thời gian chờ.")
        except OSError as error:
            record("CONTROL", f"Lỗi hệ điều hành ({error.errno}). Kiểm tra quyền ghi và đường dẫn.")
        finally:
            with LOCK:
                busy = ""


def status():
    fingerprint = ""
    try:
        der = ssl.PEM_cert_to_DER_cert(CERT.read_text("ascii"))
        fingerprint = hashlib.sha256(der).hexdigest()
    except (OSError, ValueError):
        pass
    try:
        values = settings()
    except (OSError, ValueError):
        values = None
    with LOCK:
        return {
            "busy": busy,
            "ready": ready and running("server"),
            "dependency": dependency,
            "agent_running": running("agent"),
            "server_running": running("server"),
            "settings": values,
            "logs": list(LOGS),
            "fingerprint": fingerprint,
            "dashboard": DASHBOARD + "/#setup=" + SETUP_KEY,
        }


PAGE = """<!doctype html><html lang="vi"><meta charset="utf-8">
<title>Khởi động SecureMonitor</title>
<style>
body{font:16px system-ui;max-width:820px;margin:3rem auto;padding:0 1rem}
button,a{margin:0 .5rem .6rem 0}
pre{white-space:pre-wrap;background:#eee;padding:1rem;max-height:18rem;overflow:auto}
</style>
<h1>Khởi động SecureMonitor</h1>
<p id="status" role="status"></p>
<a id="dashboard" hidden>Mở Dashboard HTTPS</a>
<button data-action="start">Khởi động Server</button>
<button data-action="install">Cài phụ thuộc</button>
<button data-action="certificate">Mở chứng chỉ trong Windows</button>
<button data-action="exit">Thoát launcher</button>
<p id="finger"></p><pre id="logs"></pre>
<script nonce="__NONCE__">
const key = new URLSearchParams(location.hash.slice(1)).get("key")
  || sessionStorage.getItem("smLaunch");
history.replaceState(null, "", "/");
if (key) sessionStorage.setItem("smLaunch", key);
const show = (id, text) => document.getElementById(id).textContent = text;
const buttons = [...document.querySelectorAll("button")];
const dashboard = document.getElementById("dashboard");
let posting = false;
async function call(action) {
  const r = await fetch("/local", {
    method: "POST",
    headers: {"X-AIO-Launch": key, "Content-Type": "application/json"},
    body: JSON.stringify({action})
  });
  const data = await r.json();
  if (!r.ok) throw Error(data.error);
  return data;
}
async function update() {
  try {
    const s = await call("status");
    show("status", s.busy ? "Đang thực hiện: " + s.busy : s.ready ? "HTTPS sẵn sàng."
      : s.dependency === "missing" ? "Cần cài phụ thuộc." : "Server đang dừng hoặc khởi động.");
    dashboard.href = s.dashboard;
    dashboard.hidden = !s.ready;
    show("finger", s.fingerprint ? "SHA-256: " + s.fingerprint : "");
    show("logs", s.logs.join("\\n"));
    for (const b of buttons) b.disabled = posting || Boolean(s.busy)
      || (b.dataset.action === "start" && s.ready)
      || (b.dataset.action === "install" && s.dependency !== "missing");
  } catch (e) {
    show("status", e.message);
  }
}
for (const b of buttons) b.onclick = async () => {
  if (posting) return;
  if (b.dataset.action === "exit" && !confirm("Dừng Server, Agent và launcher?")) return;
  posting = true;
  try { await call(b.dataset.action); }
  catch (e) { alert(e.message); }
  finally { posting = false; }
};
if (key) {
  async function poll() {
    await update();
    setTimeout(poll, 1500);
  }
  poll();
} else {
  show("status", "Hãy mở lại trang từ Start_SecureMonitor.vbs.");
  for (const b of buttons) b.disabled = true;
}
</script></html>"""


def matches(candidate, expected):
    return secrets.compare_digest(
        (candidate or "").encode("utf-8"), expected.encode("utf-8")
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, data, nonce=""):
        if isinstance(data, str):
            kind, payload = "text/html", data.encode("utf-8")
        else:
            kind = "application/json"
            payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; "
            f"script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'",
        )
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.headers.get("Host") != CONTROL or self.path != "/":
            self.reply(404, {"error": "Không tìm thấy."})
            return
        nonce = secrets.token_urlsafe(18)
        self.reply(200, PAGE.replace("__NONCE__", nonce), nonce)

    def do_POST(self):
        if self.headers.get("Host") != CONTROL:
            self.reply(403, {"error": "Host không hợp lệ."})
            return
        if self.path == "/local":
            allowed = self.headers.get("Origin") == RECOVERY and matches(
                self.headers.get("X-AIO-Launch"), BROWSER_KEY
            )
            actions = ("start", "install", "certificate", "exit")
        elif self.path == "/service":
            allowed = matches(self.headers.get("X-AIO-Service"), SERVICE_KEY)
            actions = (
                "start_agent", "stop_agent", "restart_agent", "stop_server",
                "restart_server", "save", "certificate",
            )
        else:
            self.reply(404, {"error": "Không tìm thấy."})
            return
        if not allowed:
            self.reply(403, {"error": "Hãy mở launcher từ Windows hoặc đăng nhập Admin."})
            return
        try:
            self.connection.settimeout(4)
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= 8192:
                raise ValueError("Kích thước yêu cầu không hợp lệ.")
            payload = json.loads(self.rfile.read(length))
            action = payload.get("action") if isinstance(payload, dict) else None
            if action == "status":
                result = status()
                if self.path == "/service":
                    result.pop("dashboard")
                self.reply(200, result)
                return
            if action not in actions:
                raise ValueError("Thao tác không hợp lệ.")
            values = validate(payload["values"]) if action == "save" else None
            submit(action, values)
            result = {"ok": True}
            if action in ("restart_server", "stop_server"):
                result["recovery"] = RECOVERY_LINK
            self.reply(202, result)
        except (ValueError, KeyError, TypeError, TimeoutError):
            self.reply(409, {"error": "Yêu cầu không hợp lệ hoặc hệ thống đang bận."})


def main():
    DATA.mkdir(parents=True, exist_ok=True)
    if not 1 <= config.PORT <= 65535 or config.PORT == 8765:
        raise RuntimeError("SM_PORT không hợp lệ hoặc trùng cổng launcher 8765.")
    with ThreadingHTTPServer(("127.0.0.1", 8765), Handler) as httpd:
        logger.addHandler(RotatingFileHandler(
            DATA / "all_in_one.log", maxBytes=256_000, backupCount=2, encoding="utf-8"
        ))
        httpd.timeout = 0.5
        submit("start")
        threading.Thread(target=worker, daemon=True).start()
        threading.Thread(target=webbrowser.open, args=(RECOVERY_LINK,), daemon=True).start()
        try:
            while not ending:
                httpd.handle_request()
        finally:
            stop("agent")
            stop("server")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        if os.name != "nt":
            raise
        import ctypes

        ctypes.windll.user32.MessageBoxW(
            None,
            f"Không mở được SecureMonitor. Kiểm tra cổng 8765, Python và quyền ghi.\n{type(exc).__name__}",
            "SecureMonitor",
            0x10,
        )