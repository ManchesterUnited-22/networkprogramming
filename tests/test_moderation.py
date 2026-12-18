import pytest
from server.moderation import Moderator


@pytest.fixture
def mod():
    return Moderator()


def check(mod, text, user="u", t=0.0):
    return mod.check(user, text, now=t)


# ---------- binh thuong / khong bao dong nham ----------
@pytest.mark.parametrize("text", [
    "Xin chào, hôm nay học bài gì?",
    "Nhà này rộng lớn quá",            # 'lớn' khong phai 'lồn'
    "Chào các bạn nhé",                # 'các' khong phai 'cặc'
    "Tôi đi ngủ đây",                  # 'ngủ' khong phai 'ngu'
    "I love my class assignment",
    "Xem tại https://www.google.com/search?q=python",
    "Repo: https://github.com/abc/def",
])
def test_clean_messages_allowed(mod, text):
    v = check(mod, text)
    assert v.action == "allow", v.findings


# ---------- tu cam ----------
def test_heavy_word_blocked(mod):
    v = check(mod, "you are a fucking bastard")
    assert v.action == "block" and "word" in v.categories

def test_vietnamese_accented_word_blocked(mod):
    assert check(mod, "đồ cứt").action == "block"

def test_vietnamese_unaccented_slang_blocked(mod):
    assert check(mod, "dit me may").action == "block"

def test_light_word_warn_and_masked(mod):
    v = check(mod, "Bạn thật ngu")
    assert v.action == "warn"
    assert "ngu" not in v.clean_text and "***" in v.clean_text

def test_evasion_detected(mod):
    assert check(mod, "f.u.c.k you").action == "block"
    assert check(mod, "fuuuuck", user="b").action == "block"
    assert check(mod, "sh1t", user="c").action == "block"


# ---------- spam ----------
def test_flood_blocked(mod):
    actions = [check(mod, f"tin so {i}", t=i * 0.1).action for i in range(8)]
    assert actions[:5] == ["allow"] * 5
    assert actions[5] == "block"

def test_rate_resets_after_window(mod):
    for i in range(5):
        check(mod, f"tin {i}", t=i)
    assert check(mod, "tin moi", t=30).action == "allow"

def test_duplicate_blocked(mod):
    assert check(mod, "mua hang giam gia", t=0).action == "allow"
    assert check(mod, "mua hang giam gia", t=5).action == "allow"
    assert check(mod, "mua hang giam gia", t=10).action == "block"

def test_caps_warn(mod):
    assert check(mod, "MUA NGAY KẺO HẾT HÀNG NHÉ").action == "warn"

def test_too_many_links_blocked(mod):
    v = check(mod, "https://a.com https://b.com https://c.com https://d.com")
    assert v.action == "block"


# ---------- link doc hai ----------
@pytest.mark.parametrize("text", [
    "http://malware.test/download",             # blacklist
    "http://192.168.1.5/login",                 # IP + http + login
    "https://paypal-secure-login.xyz/verify",   # gia mao + TLD + tu khoa
    "http://free-money.top/claim.exe",          # file exe + TLD + http
])
def test_bad_links_blocked(mod, text):
    v = check(mod, text)
    assert v.action == "block" and v.risk >= 60 and "link" in v.categories

def test_shortener_warn(mod):
    v = check(mod, "xem nè bit.ly/abc123")
    assert v.action == "warn" and 30 <= v.risk < 60

def test_bare_exe_file_blocked(mod):
    assert check(mod, "tải free-gift.exe về nhé").action == "block"

def test_official_brand_domain_ok(mod):
    assert check(mod, "https://accounts.google.com/signin").risk < 60

def test_trailing_punctuation_not_part_of_url(mod):
    v = check(mod, "vào https://github.com/abc.")
    assert v.action == "allow"


# ---------- strike + mute ----------
def test_three_strikes_mute_then_unmute(mod):
    for i in range(3):
        v = check(mod, "fuck", t=i * 20)
    assert v.muted_until > 0 and v.strikes == 3
    blocked = check(mod, "xin chào", t=70)
    assert blocked.action == "block" and blocked.findings[0].rule == "muted"
    mod.unmute("u")
    assert check(mod, "xin chào", t=71).action == "allow"

def test_mute_expires(mod):
    for i in range(3):
        check(mod, "fuck", t=i * 20)
    assert check(mod, "xin chào", t=40 + 301).action == "allow"

def test_users_are_independent(mod):
    for i in range(3):
        check(mod, "fuck", user="a", t=i * 20)
    assert check(mod, "xin chào", user="b", t=50).action == "allow"


# ---------- admin quan ly danh sach ----------
def test_admin_add_remove_word_and_domain(mod):
    assert check(mod, "bạn là đồ lừa đảo").action == "allow"
    mod.add_word("lừa đảo", "high")
    assert check(mod, "bạn là đồ lừa đảo", user="x").action == "block"
    mod.remove_word("lừa đảo")
    assert check(mod, "bạn là đồ lừa đảo", user="y").action == "allow"

    mod.add_domain("badsite.vn")
    assert check(mod, "https://sub.badsite.vn/a", user="z").action == "block"