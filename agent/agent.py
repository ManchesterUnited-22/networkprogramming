#!/usr/bin/env python3
"""SecureMonitor agent: thu thập số liệu máy, KÝ SỐ (Ed25519) rồi gửi về server qua TLS.

Chạy lần đầu: agent tự sinh cặp khóa, đăng ký với server và chờ admin duyệt.
Ví dụ:
  python agent/agent.py --server https://localhost:8443 --cert certs/server.crt \
      --enroll-key <KEY_IN_RA_KHI_CHAY_SERVER> --name "May-Lap"
"""
import argparse
import base64
import json
import os
import platform
import sys
import time
import uuid
from pathlib import Path

import psutil
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEFAULT_DIR = Path(__file__).resolve().parent / "agent_data"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def load_identity(data_dir: Path, name: str):
    """Đọc hoặc tạo mới (agent_id, private key). Private key lưu quyền 600."""
    data_dir.mkdir(parents=True, exist_ok=True)
    key_path, meta_path = data_dir / "private.pem", data_dir / "agent.json"
    if key_path.exists() and meta_path.exists():
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        meta = json.loads(meta_path.read_text())
        return meta["agent_id"], key
    key = Ed25519PrivateKey.generate()
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    agent_id = str(uuid.uuid4())
    meta_path.write_text(json.dumps({"agent_id": agent_id, "name": name}))
    return agent_id, key


def public_key_b64(key: Ed25519PrivateKey) -> str:
    return b64(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))



class Collector:
    def __init__(self):
        self.last_net = psutil.net_io_counters()
        self.last_t = time.time()

        # Khởi tạo bộ đo CPU tổng thể
        psutil.cpu_percent(interval=None)

        # Số lõi CPU logic dùng để chuẩn hóa CPU tiến trình
        self.cpu_count = psutil.cpu_count(logical=True) or 1

        # Khởi tạo bộ đo CPU cho từng tiến trình
        for p in psutil.process_iter():
            try:
                p.cpu_percent(None)
            except (psutil.Error, OSError):
                pass

        self.root = Path.home().anchor or "/"

    def collect(self) -> dict:
        now = time.time()

        # Thu thập lưu lượng mạng
        net = psutil.net_io_counters()
        dt = max(now - self.last_t, 0.001)

        up = (net.bytes_sent - self.last_net.bytes_sent) / dt
        down = (net.bytes_recv - self.last_net.bytes_recv) / dt

        self.last_net = net
        self.last_t = now

        # Thu thập thông tin tiến trình
        procs = []

        for p in psutil.process_iter(
            ["pid", "name", "memory_percent"]
        ):
            try:
                name = p.info["name"] or "?"

                # Không đưa System Idle Process vào Top tiến trình
                if name.lower() == "system idle process":
                    continue

                # CPU tiến trình
                raw_cpu = p.cpu_percent(interval=None) or 0.0

                # Chuẩn hóa theo số lõi CPU logic
                cpu = raw_cpu / self.cpu_count

                # Giới hạn giá trị hiển thị
                cpu = max(0.0, min(cpu, 100.0))

                # RAM tiến trình
                mem = p.info["memory_percent"] or 0.0

                procs.append({
                    "pid": p.info["pid"],
                    "name": name,
                    "cpu": round(cpu, 1),
                    "mem": round(mem, 1)
                })

            except (psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                    OSError):
                continue

        # Sắp xếp theo CPU giảm dần, sau đó RAM
        procs.sort(
            key=lambda p: (p["cpu"], p["mem"]),
            reverse=True
        )

        return {
            "cpu": psutil.cpu_percent(interval=None),
            "ram": psutil.virtual_memory().percent,
            "disk": psutil.disk_usage(self.root).percent,
            "net_sent_bps": max(up, 0.0),
            "net_recv_bps": max(down, 0.0),
            "processes": procs[:5],
        }

    def __init__(self):
        self.last_net = psutil.net_io_counters()
        self.last_t = time.time()
        psutil.cpu_percent(interval=None)
        for p in psutil.process_iter():
            try:
                p.cpu_percent(None)
            except psutil.Error:
                pass
        self.root = Path.home().anchor or "/"

    def collect(self) -> dict:
        now = time.time()
        net = psutil.net_io_counters()
        dt = max(now - self.last_t, 0.001)
        up = (net.bytes_sent - self.last_net.bytes_sent) / dt
        down = (net.bytes_recv - self.last_net.bytes_recv) / dt
        self.last_net, self.last_t = net, now

        procs = []
        for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
            i = p.info
            procs.append({"pid": i["pid"], "name": i["name"] or "?",
                          "cpu": i["cpu_percent"] or 0.0, "mem": i["memory_percent"] or 0.0})
        procs.sort(key=lambda p: (p["cpu"], p["mem"]), reverse=True)
        return {
            "cpu": psutil.cpu_percent(interval=None),
            "ram": psutil.virtual_memory().percent,
            "disk": psutil.disk_usage(self.root).percent,
            "net_sent_bps": max(up, 0.0), "net_recv_bps": max(down, 0.0),
            "processes": procs[:5],
        }


def register(session, base, agent_id, key, name, enroll_key) -> str:
    r = session.post(f"{base}/api/agent/register", json={
        "agent_id": agent_id, "name": name, "public_key": public_key_b64(key),
        "enroll_key": enroll_key, "os": f"{platform.system()} {platform.release()}",
    }, timeout=10, verify=session.verify)
    if r.status_code != 200:
        raise RuntimeError(f"Đăng ký thất bại ({r.status_code}): {r.text}")
    return r.json()["status"]


def main():
    ap = argparse.ArgumentParser(description="SecureMonitor agent")
    ap.add_argument("--server", default="https://localhost:8443")
    ap.add_argument("--cert", default=str(Path(__file__).resolve().parent.parent / "certs" / "server.crt"),
                    help="chứng chỉ server để xác minh (certificate pinning)")
    ap.add_argument("--enroll-key", default=os.getenv("SM_ENROLL_KEY", ""))
    ap.add_argument("--name", default=platform.node() or "agent")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--data-dir", default=str(DEFAULT_DIR))
    args = ap.parse_args()

    base = args.server.rstrip("/")
    session = requests.Session()
    session.verify = args.cert
    agent_id, key = load_identity(Path(args.data_dir), args.name)
    print(f"Agent {agent_id} ({args.name})")

    # Đăng ký (lặp lại an toàn: server trả trạng thái hiện tại nếu khóa khớp)
    while True:
        try:
            status = register(session, base, agent_id, key, args.name, args.enroll_key)
            break
        except requests.RequestException as exc:
            print("Không kết nối được server:", exc)
            time.sleep(5)
        except RuntimeError as exc:
            sys.exit(str(exc))
    print("Trạng thái:", status)

    collector = Collector()
    seq = int(time.time() * 1000)   # khởi động lại luôn lớn hơn lần trước => không bị coi là replay
    time.sleep(1)

    while True:
        started = time.time()
        seq += 1
        payload = dict(collector.collect(), ts=time.time(), seq=seq)
        body = json.dumps(payload, separators=(",", ":")).encode()
        headers = {"X-Agent-Id": agent_id, "X-Signature": b64(key.sign(body)),
                   "Content-Type": "application/json"}
        try:
            # verify truyền tường minh: tránh bị biến môi trường REQUESTS_CA_BUNDLE ghi đè việc ghim chứng chỉ
            r = session.post(f"{base}/api/agent/metrics", data=body, headers=headers,
                             timeout=10, verify=session.verify)
            if r.status_code == 200:
                print(f"[{time.strftime('%H:%M:%S')}] gửi OK  cpu={payload['cpu']:.0f}% ram={payload['ram']:.0f}%")
            elif r.status_code == 403:
                print("Đang chờ admin duyệt trên dashboard...")
            elif r.status_code == 409:
                seq = int(time.time() * 1000)
                print("Server báo replay, đồng bộ lại seq")
            else:
                print(f"Server trả lỗi {r.status_code}: {r.text}")
        except requests.RequestException as exc:
            print("Lỗi mạng, sẽ thử lại:", exc)
        time.sleep(max(0.0, args.interval - (time.time() - started)))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nĐã dừng agent.")
