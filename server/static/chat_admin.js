"use strict";
/* Giao diện Admin: 4 tab (Tin nhắn, Vi phạm, Tài khoản, Nhật ký). Phải tải SAU app.js và all_in_one.js. */

const baseRenderLogin = renderLogin;
const baseRenderMain = renderMain;
const baseRenderBody = renderBody;
const baseConnectWS = connectWS;

const TABS = [["chat", "Tin nhắn"], ["violations", "Vi phạm"], ["accounts", "Tài khoản"], ["log", "Nhật ký"]];
const ACTIONS = {
  CLIENT_REGISTER: "Tạo tài khoản", CLIENT_LOGIN_OK: "Client đăng nhập",
  CLIENT_LOGIN_FAIL: "Client nhập sai mật khẩu", CLIENT_LOGOUT: "Client đăng xuất",
  CLIENT_LOCKED: "Admin khóa tài khoản", CLIENT_UNLOCKED: "Admin duyệt / mở khóa",
  CLIENT_LOGIN_BLOCKED: "Bị chặn do thử quá nhiều",
  MESSAGE_BLOCKED: "Tin bị chặn", MUTE_REMOVED: "Admin gỡ cấm gửi", AI_ERROR: "Lỗi gọi AI",
};
let chatOpened = false;
let chatPicked = null;
let chatTimer = null;

renderLogin = function () { chatOpened = false; baseRenderLogin(); };

function chatShow(view) { state.view = view; renderMain(); }

renderMain = function () {
  if (state.role !== "admin") return baseRenderMain();
  if (!chatOpened) { chatOpened = true; state.view = "chat"; }
  const header = el("header", {},
    el("h3", { style: "margin:0 12px 0 0" }, "SecureMonitor"),
    TABS.map(([view, label]) => el("button", {
      class: state.view === view ? "" : "ghost", onclick: () => chatShow(view),
    }, label)),
    el("span", { class: "grow" }),
    el("span", { class: "badge" }, state.user),
    state.faceAvailable && !state.faceEnrolled &&
      el("button", { class: "ghost", onclick: enrollFace }, "Đăng ký khuôn mặt"),
    el("button", { class: "ghost", onclick: () => logout() }, "Đăng xuất"));
  root.replaceChildren(header, el("div", { id: "body" }));
  renderBody();
};

renderBody = function () {
  if (state.role !== "admin") return baseRenderBody();
  const body = document.getElementById("body");
  if (!body) return;
  const box = el("div", { class: "chatmon" });
  body.replaceChildren(box);
  if (state.view === "violations") { box.id = "vioBox"; chatViolations(); }
  else if (state.view === "accounts") chatAccountsPage(box);
  else if (state.view === "log") chatLogPage(box);
  else { box.id = "chatMon"; chatRefresh(); }
};

connectWS = function () {
  baseConnectWS();
  state.ws.addEventListener("message", (ev) => {
    if (JSON.parse(ev.data).type !== "chat_activity") return;
    clearTimeout(chatTimer);
    chatTimer = setTimeout(() => {
      if (state.view === "chat") chatRefresh();
      else if (state.view === "accounts") chatAccountRows();
      else if (state.view === "violations") chatViolations();
    }, 300);
  });
};

function chatTable(heads, rows) {
  return el("div", { class: "scroll" }, el("table", {},
    el("tr", {}, heads.map((h) => el("th", {}, h))), rows));
}

function chatCard(title, note, ...content) {
  return el("div", { class: "card" }, el("h3", {}, title), el("p", { class: "muted" }, note), ...content);
}

// ------------------------------------------------------------ tab Tin nhắn
function chatExplain(m) {
  const short = (hex) => (hex.length > 40 ? hex.slice(0, 40) + "…" : hex);
  const part = (label, value, note) => el("div", { class: "part" },
    el("b", {}, label), value ? el("code", {}, value) : "", el("small", {}, note));
  const step = (title, ...content) => el("div", { class: "step" }, el("h4", {}, title), ...content);
  const result = el("div", { class: "verdict " + (m.ok ? "good" : "bad") },
    m.ok ? "✔ Tem khớp: tin còn nguyên vẹn" : "✖ Tem không khớp: tin đã bị sửa");

  const tryTamper = async (mode, what) => {
    try {
      const r = await api(`/api/admin/chat-monitor/${m.id}/tamper?mode=${mode}`);
      result.className = "verdict " + (r.ok ? "good" : "bad");
      result.textContent = r.ok ? "✔ Tin gốc: tem khớp, giải mã được"
        : `✖ Đã thử ${what}: tem không khớp, server từ chối giải mã`;
    } catch (ex) { alert(ex.message); }
  };

  return el("div", { class: "card" },
    el("h3", {}, `Tin #${m.id}: ${m.sender} gửi cho ${m.recipient}`),
    el("div", { class: "steps3" },
      step("① Đầu vào",
        part("Nội dung", "•••••• (" + (m.size - 28) + " byte)", "Admin không được xem"),
        part("Khóa bí mật", "•••••• (256 bit)", "Chỉ server giữ"),
        part("Số ngẫu nhiên (nonce)", short(m.nonce), "Mỗi tin một số mới"),
        part("Thông tin gắn kèm", m.aad, "Mã tin : người gửi : người nhận")),
      step("② Mã hóa AES-256-GCM",
        part("Bản mã", short(m.cipher), "Đây là thứ được lưu trong database"),
        part("Tem niêm phong (auth tag)", short(m.tag), "Tính từ khóa, bản mã và thông tin gắn kèm")),
      step("③ Kiểm tra khi đọc", result,
        el("p", { class: "muted" }, "Bấm để thử giả mạo (database không bị sửa):"),
        el("button", { class: "danger", onclick: () => tryTamper("cipher", "sửa 1 bit bản mã") }, "Sửa bản mã"),
        el("button", { class: "danger", onclick: () => tryTamper("recipient", "đổi người nhận") }, "Đổi người nhận"),
        el("button", { class: "ghost", onclick: () => tryTamper("none", "") }, "Tin gốc"))));
}

async function chatRefresh() {
  let d;
  try { d = await api("/api/admin/chat-monitor"); }
  catch (ex) { const b = document.getElementById("chatMon"); if (b) b.textContent = ex.message; return; }
  const box = document.getElementById("chatMon");
  if (!box || state.view !== "chat") return;

  // Mặc định giải thích tin mới nhất.
  const picked = d.messages.find((m) => m.id === chatPicked) || d.messages[0];

  box.replaceChildren(
    el("div", { class: "stats" },
      stat("Client đang online", d.clients.filter((c) => c.online).length + "/" + d.clients.length),
      stat("Tổng tin nhắn", d.total),
      stat("Tin bị sửa / lỗi", d.messages.filter((m) => !m.ok).length)),

    picked ? chatExplain(picked) : "",

    chatCard("Danh sách tin nhắn", "Bấm một dòng để xem tin đó được mã hóa thế nào.",
      d.messages.length ? chatTable(["Thời gian", "Từ → đến", "Bản mã", "Trạng thái"],
        d.messages.map((m) => el("tr", {
          class: "pick" + (picked && m.id === picked.id ? " sel" : ""),
          onclick: () => { chatPicked = m.id; chatRefresh(); },
        },
          el("td", {}, fmtDateTime(m.created_at)),
          el("td", {}, m.sender + " → " + m.recipient),
          el("td", {}, el("code", {}, m.cipher.slice(0, 32) + "…")),
          el("td", {}, el("span", { class: "tag " + (m.ok ? "done" : "open") }, m.ok ? "Toàn vẹn" : "Bị sửa / lỗi")))))
        : el("p", {}, "Chưa có tin nhắn.")));
}

// ------------------------------------------------------------ tab Vi phạm
async function chatViolations() {
  let d;
  try { d = await api("/api/admin/violations"); }
  catch (ex) { const b = document.getElementById("vioBox"); if (b) b.textContent = ex.message; return; }
  const box = document.getElementById("vioBox");
  if (!box) return;

  const pardon = async (name) => {
    try {
      await api("/api/admin/violations/" + encodeURIComponent(name) + "/pardon", { method: "POST" });
      chatViolations();
    } catch (ex) { alert(ex.message); }
  };

  box.replaceChildren(
    chatCard("Đang bị cấm gửi",
      "Vi phạm 3 lần trong 10 phút sẽ bị cấm gửi. AI: " + (d.ai ? "đang bật" : "chưa có khóa, chỉ dùng luật"),
      d.muted.length ? chatTable(["Tài khoản", ""], d.muted.map((name) => el("tr", {},
        el("td", {}, name), el("td", {}, el("button", { class: "ghost", onclick: () => pardon(name) }, "Gỡ cấm")))))
        : el("p", {}, "Không có ai.")),
    chatCard("Tin bị chặn", "Những tin này không đến tay người nhận.",
      d.items.length ? chatTable(["Thời gian", "Từ → đến", "Nội dung", "Lý do"], d.items.map((v) => el("tr", {},
        el("td", {}, fmtDateTime(v.created_at)), el("td", {}, v.username + " → " + v.recipient),
        el("td", {}, v.message), el("td", {}, el("span", { class: "tag open" }, v.reason)))))
        : el("p", {}, "Chưa có tin nào bị chặn.")));
}

// ------------------------------------------------------------ tab Tài khoản
function chatAccountsPage(box) {
  const username = el("input", { placeholder: "Tên đăng nhập", required: true });
  const password = el("input", { type: "password", required: true, autocomplete: "new-password",
    placeholder: "Mật khẩu (ít nhất 10 ký tự)" });
  const error = el("div", { class: "error" });
  const form = el("form", { onsubmit: async (e) => {
    e.preventDefault(); error.textContent = "";
    try {
      await api("/api/admin/chat-accounts", { method: "POST",
        body: { username: username.value.trim(), password: password.value } });
      username.value = password.value = "";
      chatAccountRows();
    } catch (ex) { error.textContent = ex.message; }
  } }, username, password, error, el("button", {}, "Tạo tài khoản"));

  box.append(
    chatCard("Tài khoản Client", "Khóa tài khoản sẽ ngắt kết nối và chặn đăng nhập.", el("div", { id: "chatRows" })),
    chatCard("Thêm tài khoản", "", form));
  chatAccountRows();
}

async function chatAccountRows() {
  let d;
  try { d = await api("/api/admin/chat-monitor"); }
  catch (ex) { const r = document.getElementById("chatRows"); if (r) r.textContent = ex.message; return; }
  const rows = document.getElementById("chatRows");
  if (!rows) return;
  rows.replaceChildren(chatTable(["Tài khoản", "Trạng thái", "Số tin đã gửi", ""], d.clients.map((c) => el("tr", {},
    el("td", {}, c.username),
    el("td", {}, c.pending ? "Chờ duyệt" : c.locked ? "Đã khóa" : c.online ? "Online" : "Offline"),
    el("td", {}, c.sent),
    el("td", {}, el("button", { class: c.locked ? "ghost" : "danger", onclick: () => chatLock(c) },
      c.pending ? "Duyệt" : c.locked ? "Mở khóa" : "Khóa"))))));
}

async function chatLock(c) {
  if (!confirm((c.pending ? "Duyệt " : c.locked ? "Mở khóa " : "Khóa ") + c.username + "?")) return;
  try {
    const path = "/api/admin/chat-accounts/" + encodeURIComponent(c.username);
    await api(c.locked ? path + "/unlock" : path, { method: c.locked ? "POST" : "DELETE" });
    chatAccountRows();
  } catch (ex) { alert(ex.message); }
}

// ------------------------------------------------------------ tab Nhật ký
async function chatLogPage(box) {
  const content = el("div", {}, "Đang tải...");
  box.append(chatCard("Nhật ký", "200 sự kiện gần nhất: đăng nhập, khóa tài khoản...", content));
  try {
    const rows = await api("/api/audit?limit=200");
    content.replaceChildren(chatTable(["Thời gian", "Ai", "Việc gì", "Chi tiết", "IP"], rows.map((r) => el("tr", {},
      el("td", {}, fmtDateTime(r.ts)), el("td", {}, r.actor), el("td", {}, ACTIONS[r.action] || r.action),
      el("td", {}, r.detail), el("td", {}, r.ip)))));
  } catch (ex) { content.textContent = ex.message; }
}

// Phòng khi phiên được khôi phục trước khi file này tải xong.
if (state.user) renderMain();