"""Engine kiem duyet tin nhan: tu cam, spam, link doc hai.

Thuan logic, khong phu thuoc DB/FastAPI -> de test va de demo.
Dung:  verdict = moderator.check("lap", "noi dung tin nhan")
       verdict.action in ("allow", "warn", "block")
"""
import re
import time
import unicodedata
from collections import defaultdict, deque
from dataclasses import dataclass, field
from urllib.parse import urlparse

# ----------------------------------------------------------------- cau hinh
RATE_LIMIT = (5, 10)        # toi da 5 tin / 10 giay
DUPLICATE_WINDOW = 30       # giay
STRIKE_LIMIT = 3            # 3 lan bi chan -> mute
MUTE_SECONDS = 300
LINK_WARN_SCORE = 30
LINK_BLOCK_SCORE = 60
EXE_SCORE = 60              # file thuc thi (.exe, .apk...) -> chan luon
MAX_LINKS = 3

# Tu dang KHONG dau -> so khop tren van ban da bo dau (bat duoc "dit me", "đ.ị.t"...).
# Tu CO dau (de tranh nham: "lớn" != "lồn", "các" != "cặc", "ngủ" != "ngu")
# -> so khop tren van ban giu dau. Engine tu phan loai theo tung tu.
DEFAULT_WORDS = {
    "high": [
        # tieng Viet
        "địt", "đụ", "đéo", "lồn", "cặc", "buồi", "cứt", "đĩ", "chó chết",
        "đm", "đmm", "đcm", "vcl", "vkl", "dmm", "dcm", "dit me", "du ma",
        "dit con me", "giet may", "chet di",
        # tieng Anh
        "fuck", "fucking", "fucker", "motherfucker", "shit", "bullshit",
        "bitch", "asshole", "bastard", "cunt", "dickhead",
        "kill yourself", "kys",
    ],
    "medium": [
        "ngu", "khùng", "điên", "dở hơi", "mất dạy", "vô học", "óc chó",
        "oc cho", "mat day", "vo hoc",
        "stupid", "idiot", "moron", "dumb", "loser", "crap", "damn", "jerk",
    ],
}

# Tu khong dau nhung de nham khi bo dau ("ngu" vs "ngủ", "đồ ngủ") -> ep so khop co dau
ACCENT_STRICT = {"ngu"}

# Domain mau de demo (khong phai domain that)
DEFAULT_BLOCKED_DOMAINS = [
    "malware.test", "phishing-demo.com", "free-gift.xyz", "evil.example",
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "bom.so",
}
SUSPICIOUS_TLDS = {"xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "zip", "work", "loan"}
DANGEROUS_EXT = {"exe", "apk", "scr", "bat", "cmd", "msi", "jar", "vbs", "ps1", "hta", "lnk"}
ARCHIVE_EXT = {"zip", "rar", "7z", "iso"}
PHISH_WORDS = {
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "password", "wallet", "gift", "free", "claim", "otp", "confirm", "prize",
    "nhan-qua", "trung-thuong", "khuyen-mai",
}
# thuong hieu -> domain chinh thuc (domain khac chua ten thuong hieu = gia mao)
BRANDS = {
    "paypal": {"paypal.com"},
    "facebook": {"facebook.com", "fb.com"},
    "google": {"google.com", "google.com.vn"},
    "vietcombank": {"vietcombank.com.vn"},
    "momo": {"momo.vn"},
    "zalo": {"zalo.me", "zalo.vn"},
    "shopee": {"shopee.vn", "shopee.com"},
}

_TLDS = (r"com|net|org|vn|io|co|xyz|top|click|tk|ml|ga|cf|gq|ru|cn|info|biz|"
         r"link|live|me|ly|gl|cc|app|zip|work|loan|ai|dev")
_URL_RE = re.compile(
    r"(?i)(?<![\w@.])(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+|"
    r"(?:[a-z0-9\-]+\.)+(?:" + _TLDS + r")(?::\d+)?(?:/[^\s<>\"']*)?(?![\w\-]))"
)
_FILE_RE = re.compile(r"(?i)(?<![\w\-])[\w\-]+\.([a-z0-9]{2,4})(?![\w\-.])")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
                       "@": "a", "$": "s"})
_SPACED = re.compile(r"(?<!\w)(?:\w[\s.\-_*]+){2,}\w(?!\w)")


# ----------------------------------------------------------------- chuan hoa
def fold(text: str) -> str:
    """Bo dau + leet-speak, GIU NGUYEN do dai (1 ky tu -> 1 ky tu) de che dung vi tri."""
    out = []
    for ch in unicodedata.normalize("NFC", text.lower()):
        if ch == "đ":
            out.append("d")
        else:
            out.append(unicodedata.normalize("NFD", ch)[0])
    return "".join(out).translate(_LEET)


def squash(plain: str) -> str:
    """Chong ne tranh: 'f.u.c.k' -> 'fuck', 'fuuuuck' -> 'fuck'. Chi dung de phat hien."""
    s = _SPACED.sub(lambda m: re.sub(r"[\s.\-_*]", "", m.group()), plain)
    return re.sub(r"(.)\1{2,}", r"\1", s)


def reg_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "co", "net", "org", "gov", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _compile(words):
    if not words:
        return None
    ws = sorted(set(words), key=len, reverse=True)
    alt = "|".join(r"\s+".join(re.escape(p) for p in w.split()) for w in ws)
    return re.compile(r"(?<!\w)(?:" + alt + r")(?!\w)")


# ----------------------------------------------------------------- ket qua
@dataclass
class Finding:
    category: str          # "word" | "spam" | "link" | "mute"
    severity: str          # "medium" (canh bao) | "high" (chan)
    rule: str
    detail: str = ""
    score: int = 0         # chi dung cho link (0-100)


@dataclass
class Verdict:
    action: str = "allow"                       # allow | warn | block
    findings: list = field(default_factory=list)
    clean_text: str = ""
    risk: int = 0                               # diem rui ro link cao nhat
    strikes: int = 0
    muted_until: float = 0.0

    @property
    def categories(self):
        return sorted({f.category for f in self.findings})

    def to_dict(self):
        return {
            "action": self.action, "clean_text": self.clean_text, "risk": self.risk,
            "strikes": self.strikes, "muted_until": self.muted_until,
            "findings": [vars(f) for f in self.findings],
        }


# ----------------------------------------------------------------- engine
class Moderator:
    def __init__(self, words=None, domains=None, rate_limit=RATE_LIMIT,
                 strike_limit=STRIKE_LIMIT, mute_seconds=MUTE_SECONDS):
        src = words or DEFAULT_WORDS
        self.words = {"high": set(src.get("high", [])), "medium": set(src.get("medium", []))}
        self.domains = set(DEFAULT_BLOCKED_DOMAINS if domains is None else domains)
        self.rate_limit = rate_limit
        self.strike_limit = strike_limit
        self.mute_seconds = mute_seconds
        self._times = defaultdict(deque)        # user -> timestamps
        self._recent = defaultdict(deque)       # user -> (time, noi dung chuan hoa)
        self._strikes = defaultdict(int)
        self._muted = {}                        # user -> thoi diem het mute
        self._compile_words()

    # ---- quan ly danh sach (admin them/xoa) ----
    def _compile_words(self):
        self._pat = {}
        for sev, ws in self.words.items():
            lw = [w.lower() for w in ws]
            plain = [w for w in lw if w == fold(w) and w not in ACCENT_STRICT]
            accent = [w for w in lw if w != fold(w) or w in ACCENT_STRICT]
            self._pat[sev] = (_compile(plain), _compile(accent))

    def add_word(self, word, severity="medium"):
        word = word.strip().lower()
        if word:
            self.words[severity].add(word)
            self._compile_words()

    def remove_word(self, word):
        for ws in self.words.values():
            ws.discard(word.strip().lower())
        self._compile_words()

    def add_domain(self, domain):
        self.domains.add(domain.strip().lower())

    def remove_domain(self, domain):
        self.domains.discard(domain.strip().lower())

    # ---- mute ----
    def muted_until(self, user, now=None):
        now = time.time() if now is None else now
        until = self._muted.get(user, 0)
        if until and until <= now:
            self._muted.pop(user, None)
            self._strikes[user] = 0
            return 0.0
        return until

    def mute(self, user, seconds=None, now=None):
        now = time.time() if now is None else now
        self._muted[user] = now + (seconds or self.mute_seconds)

    def unmute(self, user):
        self._muted.pop(user, None)
        self._strikes[user] = 0

    def strikes(self, user):
        return self._strikes[user]

    # ---- kiem tra chinh ----
    def check(self, user, text, now=None) -> Verdict:
        now = time.time() if now is None else now
        text = unicodedata.normalize("NFC", text)
        v = Verdict(clean_text=text)

        until = self.muted_until(user, now)
        if until:
            v.findings.append(Finding("mute", "high", "muted",
                                      f"Dang bi mute con {int(until - now)}s"))
            v.action, v.muted_until, v.strikes = "block", until, self._strikes[user]
            return v

        self._check_spam(user, text, now, v)
        self._check_words(text, v)
        self._check_links(text, v)

        if any(f.severity == "high" for f in v.findings):
            v.action = "block"
            self._strikes[user] += 1
            if self._strikes[user] >= self.strike_limit:
                self.mute(user, now=now)
                v.muted_until = self._muted[user]
                v.findings.append(Finding(
                    "mute", "high", "strike_limit",
                    f"Vi pham {self.strike_limit} lan -> mute {self.mute_seconds}s"))
        elif v.findings:
            v.action = "warn"
        v.strikes = self._strikes[user]
        return v

    # ---- 1. spam ----
    def _check_spam(self, user, text, now, v):
        n, window = self.rate_limit
        q = self._times[user]
        while q and now - q[0] > window:
            q.popleft()
        q.append(now)
        if len(q) > n:
            v.findings.append(Finding("spam", "high", "flood",
                                      f"{len(q)} tin trong {window}s (toi da {n})"))

        norm = " ".join(fold(text).split())
        r = self._recent[user]
        while r and now - r[0][0] > DUPLICATE_WINDOW:
            r.popleft()
        if len(norm) >= 4 and sum(1 for _, m in r if m == norm) >= 2:
            v.findings.append(Finding("spam", "high", "duplicate",
                                      "Gui lap lai cung noi dung nhieu lan"))
        r.append((now, norm))

        letters = [c for c in text if c.isalpha()]
        if len(letters) >= 12 and sum(c.isupper() for c in letters) / len(letters) > 0.7:
            v.findings.append(Finding("spam", "medium", "caps", "VIET HOA qua nhieu"))
        if re.search(r"(.)\1{9,}", text):
            v.findings.append(Finding("spam", "medium", "char_flood", "Lap ky tu qua nhieu"))

    # ---- 2. tu cam ----
    def _check_words(self, text, v):
        lowered = text.lower()
        plain = fold(text)
        spans, hit = [], {}
        for sev in ("high", "medium"):
            pat_plain, pat_acc = self._pat[sev]
            for pat, s in ((pat_plain, plain), (pat_acc, lowered)):
                if pat:
                    for m in pat.finditer(s):
                        spans.append((m.start(), m.end()))
                        hit.setdefault(sev, []).append(m.group())
        for sev, label in (("high", "Tu ngu nang"), ("medium", "Tu ngu tho tuc")):
            if sev in hit:
                v.findings.append(Finding("word", sev, "banned_word",
                                          f"{label}: {', '.join(sorted(set(hit[sev])))}"))
        # che bang * tren van ban goc
        chars = list(text)
        for a, b in spans:
            for i in range(a, min(b, len(chars))):
                chars[i] = "*"
        v.clean_text = "".join(chars)
        # tranh ne: f.u.c.k / fuuuck (chi phat hien, khong che duoc vi tri)
        if not spans:
            sq = squash(plain)
            for sev in ("high", "medium"):
                pat_plain, _ = self._pat[sev]
                if pat_plain and pat_plain.search(sq):
                    v.findings.append(Finding("word", sev, "evasion",
                                              "Co gang ne bo loc (chen ky tu / keo dai chu)"))
                    break

    # ---- 3. link doc hai ----
    def analyze_url(self, raw):
        url = raw.rstrip(".,;:!?)")
        explicit_http = url.lower().startswith("http://")
        parsed = urlparse(url if "://" in url else "//" + url)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "") + (parsed.query or "")
        score, reasons = 0, []

        def add(points, why):
            nonlocal score
            score += points
            reasons.append(why)

        if any(host == d or host.endswith("." + d) for d in self.domains):
            add(100, "Domain nam trong blacklist")
        if host in SHORTENERS:
            add(35, "Link rut gon (an dich den that)")
        if _IP_RE.match(host):
            add(40, "Dung dia chi IP thay cho ten mien")
        if "xn--" in host:
            add(40, "Domain punycode (de gia mao ky tu)")
        if "@" in (parsed.netloc or ""):
            add(40, "Chua '@' trong dia chi (danh lua)")
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            add(25, "Duoi ten mien dang ngo")
        if explicit_http:
            add(15, "Khong ma hoa (http)")
        if host.count(".") >= 4:
            add(15, "Qua nhieu subdomain")
        for brand, officials in BRANDS.items():
            if brand in host and reg_domain(host) not in officials:
                add(40, f"Gia mao thuong hieu '{brand}'")
                break
        kws = sorted(k for k in PHISH_WORDS if k in (host + path).lower())
        if kws:
            add(min(30, 10 * len(kws)), "Tu khoa lua dao: " + ", ".join(kws[:3]))
        ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
        if ext in DANGEROUS_EXT:
            add(EXE_SCORE, f"Tai file thuc thi (.{ext})")
        elif ext in ARCHIVE_EXT:
            add(20, f"Tai file nen (.{ext})")
        return {"url": url, "host": host, "score": min(score, 100), "reasons": reasons}

    def _check_links(self, text, v):
        urls = [m.group() for m in _URL_RE.finditer(text)]
        results = [self.analyze_url(u) for u in urls]

        # file nguy hiem gui kem khong co link ("free-gift.exe")
        for m in _FILE_RE.finditer(text):
            ext = m.group(1).lower()
            if ext in DANGEROUS_EXT and not any(m.group() in u for u in urls):
                results.append({"url": m.group(), "host": "", "score": EXE_SCORE,
                                "reasons": [f"Ten file thuc thi (.{ext})"]})

        if len(urls) > MAX_LINKS:
            v.findings.append(Finding("spam", "high", "too_many_links",
                                      f"{len(urls)} link trong 1 tin (toi da {MAX_LINKS})"))
        for r in results:
            v.risk = max(v.risk, r["score"])
            if r["score"] >= LINK_BLOCK_SCORE:
                sev = "high"
            elif r["score"] >= LINK_WARN_SCORE:
                sev = "medium"
            else:
                continue
            v.findings.append(Finding("link", sev, "malicious_link",
                                      f"{r['url']} | " + "; ".join(r["reasons"]), r["score"]))


# ================================================================
# TICH HOP VOI main.py  (phan them vao CUOI file moderation.py)
# main.py goi: moderation.setup(app, require_admin, audit)
#              moderation.check(sender, recipient, message)
# ================================================================
import json

from fastapi import Depends, HTTPException, Request

from . import db, security

moderator = Moderator()
_audit = None

_RULE_TEXT = {
    "flood": "Gửi tin quá nhanh (spam)",
    "duplicate": "Gửi lặp lại cùng một nội dung (spam)",
    "too_many_links": "Quá nhiều link trong một tin",
    "banned_word": "Chứa từ ngữ tục tĩu / xúc phạm",
    "evasion": "Cố tình né bộ lọc từ cấm",
    "malicious_link": "Chứa link hoặc file nguy hiểm",
    "muted": "Tài khoản đang bị cấm gửi tin",
    "strike_limit": "Vi phạm nhiều lần, bị cấm gửi tạm thời",
}


def reason_of(v: Verdict) -> str:
    """Ly do bang tieng Viet co dau, de hien cho nguoi dung va admin."""
    fs = [f for f in v.findings if f.severity == "high"] or v.findings
    out = []
    for f in fs:
        text = _RULE_TEXT.get(f.rule, f.rule)
        if text not in out:
            out.append(text)
    return "; ".join(out)


def _ensure_table():
    db.x(
        """
        CREATE TABLE IF NOT EXISTS chat_violations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at REAL NOT NULL,
            username TEXT NOT NULL,
            recipient TEXT NOT NULL,
            body_enc BLOB NOT NULL,
            action TEXT NOT NULL,
            risk INTEGER NOT NULL DEFAULT 0,
            reason TEXT NOT NULL,
            findings TEXT NOT NULL DEFAULT '[]'
        )
        """
    )


def _record(sender, recipient, message, v: Verdict):
    """Luu tin vi pham (ma hoa AES-GCM nhu tin thuong) de admin xem lai."""
    _ensure_table()
    blob = security.encrypt(message.encode(), aad=f"violation:{sender}:{recipient}".encode())
    db.x(
        "INSERT INTO chat_violations(created_at, username, recipient, body_enc, action, "
        "risk, reason, findings) VALUES (?,?,?,?,?,?,?,?)",
        (time.time(), sender, recipient, blob, v.action, v.risk, reason_of(v),
         json.dumps([vars(f) for f in v.findings], ensure_ascii=False)),
    )


def check(sender: str, recipient: str, message: str) -> dict:
    """Goi truoc khi luu tin. Chan -> raise HTTPException; warn/allow -> tra ve verdict."""
    v = moderator.check(sender, message)
    if v.action == "allow":
        return v.to_dict()

    muted = any(f.rule == "muted" for f in v.findings)
    if not muted:                       # dang bi mute thi khong ghi them cho do roi
        _record(sender, recipient, message, v)

    if v.action == "block":
        reason = reason_of(v)
        if _audit:
            _audit(sender, "MESSAGE_BLOCKED", f"-> {recipient}: {reason}")
        text = "Tin nhắn bị chặn: " + reason
        if v.muted_until:
            text += f". Bạn bị cấm gửi tin thêm {max(1, int(v.muted_until - time.time()))} giây"
        raise HTTPException(429 if muted else 400, text)
    return v.to_dict()


def setup(app, require_admin, audit):
    """Gan audit va dang ky API cho tab 'Vi pham' cua admin."""
    global _audit
    _audit = audit

    @app.get("/api/admin/violations")
    async def violations(s=Depends(require_admin)):
        _ensure_table()
        items, warned = [], []
        for r in db.q("SELECT * FROM chat_violations ORDER BY id DESC LIMIT 100"):
            try:
                msg = security.decrypt(
                    bytes(r["body_enc"]),
                    aad=f"violation:{r['username']}:{r['recipient']}".encode(),
                ).decode()
            except Exception:
                msg = "[Không giải mã được]"
            row = {"id": r["id"], "created_at": r["created_at"], "username": r["username"],
                   "recipient": r["recipient"], "message": msg, "reason": r["reason"],
                   "risk": r["risk"], "action": r["action"]}
            (items if r["action"] == "block" else warned).append(row)
        now = time.time()
        muted = sorted(u for u in list(moderator._muted) if moderator.muted_until(u, now))
        return {"ai": False, "muted": muted, "items": items, "warned": warned}

    @app.post("/api/admin/violations/{username}/pardon")
    async def pardon(username: str, request: Request, s=Depends(require_admin)):
        moderator.unmute(username)
        audit(s["username"], "MUTE_REMOVED", username,
              request.client.host if request.client else "")
        return {"ok": True}