
"""Lớp truy cập SQLite đơn giản (một kết nối, khóa luồng).
Hỗ trợ schema SecureMonitor cũ và chuyển đổi dữ liệu Chat sang schema mới.
"""

import sqlite3
import threading

from . import config

_lock = threading.RLock()
_conn = None


# ============================================================
# SCHEMA CHÍNH - SECUREMONITOR
# Không khai báo chat_messages ở đây vì cần migration riêng.
# ============================================================

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
    totp_secret_enc BLOB NOT NULL,
    face_enc BLOB,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    os TEXT NOT NULL DEFAULT '',
    public_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','approved')),
    last_seq INTEGER NOT NULL DEFAULT 0,
    last_seen REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    ts REAL NOT NULL,
    cpu REAL,
    ram REAL,
    disk REAL,
    net_sent_bps REAL,
    net_recv_bps REAL,
    details_enc BLOB
);

CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts
ON metrics(agent_id, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at REAL NOT NULL,
    resolved INTEGER NOT NULL DEFAULT 0,
    resolved_at REAL
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT ''
);

-- Giữ lại bảng cũ nếu database từng sử dụng.
CREATE TABLE IF NOT EXISTS chat_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
"""


# ============================================================
# HÀM HỖ TRỢ MIGRATION
# ============================================================

def _table_exists(conn, table_name):
    row = conn.execute(
        """
        SELECT name FROM sqlite_master
        WHERE type='table' AND name=?
        """,
        (table_name,),
    ).fetchone()

    return row is not None


def _columns(conn, table_name):
    if not _table_exists(conn, table_name):
        return set()

    rows = conn.execute(
        f"PRAGMA table_info({table_name})"
    ).fetchall()

    return {row["name"] for row in rows}


def _create_chat_users(conn):
    conn.execute(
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


def _migrate_chat_users(conn):
    """Đưa chat_users về cấu trúc mà main.py sử dụng."""

    if not _table_exists(conn, "chat_users"):
        _create_chat_users(conn)
        return

    cols = _columns(conn, "chat_users")

    # Database đã có pw_hash: bổ sung các cột còn thiếu.
    if "pw_hash" in cols:
        if "last_seen" not in cols:
            conn.execute(
                """
                ALTER TABLE chat_users
                ADD COLUMN last_seen REAL NOT NULL DEFAULT 0
                """
            )

        if "failed_count" not in cols:
            conn.execute(
                """
                ALTER TABLE chat_users
                ADD COLUMN failed_count INTEGER NOT NULL DEFAULT 0
                """
            )

        if "locked_until" not in cols:
            conn.execute(
                """
                ALTER TABLE chat_users
                ADD COLUMN locked_until REAL NOT NULL DEFAULT 0
                """
            )

        if "created_at" not in cols:
            conn.execute(
                """
                ALTER TABLE chat_users
                ADD COLUMN created_at REAL NOT NULL DEFAULT 0
                """
            )

        return

    # Schema cũ dùng password_hash thay vì pw_hash.
    password_col = (
        "password_hash" if "password_hash" in cols else None
    )

    if not password_col:
        raise RuntimeError(
            "Không thể chuyển đổi chat_users: "
            "không tìm thấy cột pw_hash hoặc password_hash."
        )

    conn.execute("DROP TABLE IF EXISTS chat_users_new")

    conn.execute(
        """
        CREATE TABLE chat_users_new (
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

    created_expr = (
        "created_at" if "created_at" in cols else "0"
    )
    last_seen_expr = (
        "last_seen" if "last_seen" in cols else "0"
    )
    failed_expr = (
        "failed_count" if "failed_count" in cols else "0"
    )
    locked_expr = (
        "locked_until" if "locked_until" in cols else "0"
    )

    conn.execute(
        f"""
        INSERT INTO chat_users_new (
            id, username, pw_hash, created_at,
            last_seen, failed_count, locked_until
        )
        SELECT
            id, username, {password_col}, {created_expr},
            {last_seen_expr}, {failed_expr}, {locked_expr}
        FROM chat_users
        """
    )

    conn.execute("DROP TABLE chat_users")
    conn.execute(
        "ALTER TABLE chat_users_new RENAME TO chat_users"
    )


def _migrate_chat_messages(conn):
    """Chuẩn hóa chat_messages thành sender/recipient dạng username."""

    if not _table_exists(conn, "chat_messages"):
        conn.execute(
            """
            CREATE TABLE chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                body_enc BLOB NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        return

    cols = _columns(conn, "chat_messages")

    # Đã đúng schema mà main.py đang sử dụng.
    if {
        "id",
        "sender",
        "recipient",
        "body_enc",
        "created_at",
    }.issubset(cols):
        return

    # Bảng cũ có cấu trúc sender_id / recipient_id.
    has_sender_id = "sender_id" in cols
    has_recipient_id = "recipient_id" in cols

    if not (
        has_sender_id
        and has_recipient_id
        and "body_enc" in cols
        and "id" in cols
    ):
        raise RuntimeError(
            "Không thể chuyển đổi chat_messages: "
            "cấu trúc bảng không được hỗ trợ."
        )

    conn.execute("DROP TABLE IF EXISTS chat_messages_new")

    conn.execute(
        """
        CREATE TABLE chat_messages_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            body_enc BLOB NOT NULL,
            created_at REAL NOT NULL
        )
        """
    )

    created_expr = (
        "m.created_at" if "created_at" in cols else "0"
    )

    # Đổi sender_id / recipient_id thành username.
    # Giữ nguyên ID và ciphertext của tin nhắn.
    conn.execute(
        f"""
        INSERT INTO chat_messages_new (
            id, sender, recipient, body_enc, created_at
        )
        SELECT
            m.id,
            sender_user.username,
            recipient_user.username,
            m.body_enc,
            {created_expr}
        FROM chat_messages AS m
        LEFT JOIN chat_users AS sender_user
            ON sender_user.id = m.sender_id
        LEFT JOIN chat_users AS recipient_user
            ON recipient_user.id = m.recipient_id
        WHERE
            sender_user.username IS NOT NULL
            AND recipient_user.username IS NOT NULL
        """
    )

    conn.execute("DROP TABLE chat_messages")
    conn.execute(
        "ALTER TABLE chat_messages_new RENAME TO chat_messages"
    )


def _create_chat_indexes(conn):
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_chat_messages_pair
        ON chat_messages(sender, recipient, id)
        """
    )

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_chat_messages_recipient
        ON chat_messages(recipient, id)
        """
    )


# ============================================================
# KHỞI TẠO DATABASE
# ============================================================

def init():
    global _conn

    config.DATA_DIR.mkdir(parents=True, exist_ok=True)

    with _lock:
        if _conn is not None:
            _conn.close()
            _conn = None

        conn = sqlite3.connect(
            config.DB_PATH,
            check_same_thread=False,
        )

        conn.row_factory = sqlite3.Row

        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=OFF")

        try:
            # Tạo các bảng SecureMonitor trước.
            conn.executescript(SCHEMA)

            # Migration Chat được thực hiện trong transaction.
            conn.execute("BEGIN")

            _migrate_chat_users(conn)
            _migrate_chat_messages(conn)
            _create_chat_indexes(conn)

            conn.commit()

        except Exception:
            conn.rollback()
            conn.close()
            raise

        conn.execute("PRAGMA foreign_keys=ON")

        _conn = conn

    print("[DB] SQLite initialized successfully.")


# ============================================================
# TRUY VẤN DATABASE
# ============================================================

def q(sql, params=()):
    """SELECT nhiều dòng -> list[dict]."""

    with _lock:
        if _conn is None:
            raise RuntimeError("Database chưa được khởi tạo")

        return [
            dict(row)
            for row in _conn.execute(sql, params).fetchall()
        ]


def one(sql, params=()):
    """SELECT một dòng -> dict hoặc None."""

    rows = q(sql, params)

    return rows[0] if rows else None


def x(sql, params=()):
    """INSERT / UPDATE / DELETE -> cursor."""

    with _lock:
        if _conn is None:
            raise RuntimeError("Database chưa được khởi tạo")

        cur = _conn.execute(sql, params)
        _conn.commit()

        return cur
