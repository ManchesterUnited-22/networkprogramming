"use strict";
/* SecureMonitor dashboard. Toàn bộ nội dung động dựng bằng textContent (chống XSS). */

const root = document.getElementById("app");
const state = {
  token: null, user: null, role: null, faceAvailable: false, faceEnrolled: false,
  agents: [], alerts: [], selected: null, chart: null, ws: null, view: "dash",
};

// ------------------------------------------------------------------ tiện ích
function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return e;
}

async function api(path, { method = "GET", body, stepup } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (stepup) headers["X-Stepup"] = stepup;
  const r = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await r.json(); } catch (_) { /* không phải JSON */ }
  if (!r.ok) {
    if (r.status === 401 && state.token && !path.startsWith("/api/auth/")) logout(true);
    let msg = data && data.detail;
    if (Array.isArray(msg)) msg = "Dữ liệu không hợp lệ";
    throw new Error(msg || "Lỗi " + r.status);
  }
  return data;
}

const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString("vi-VN");
const fmtDateTime = (ts) => new Date(ts * 1000).toLocaleString("vi-VN");
function fmtRate(bps) {
  if (bps >= 1048576) return (bps / 1048576).toFixed(1) + " MB/s";
  if (bps >= 1024) return (bps / 1024).toFixed(1) + " KB/s";
  return bps.toFixed(0) + " B/s";
}
const level = (v) => (v >= 90 ? "bad" : v >= 70 ? "warn" : "");

// ------------------------------------------------------------------ modal + camera
function openModal(title, ...content) {
  const bg = el("div", { class: "modal-bg" }, el("div", { class: "card modal" }, el("h3", {}, title), ...content));
  document.body.append(bg);
  return () => bg.remove();
}

function captureFace(title) {
  return new Promise((resolve) => {
    const video = el("video", { autoplay: true, playsinline: true, muted: true });
    const err = el("div", { class: "error" });
    let stream = null;
    const done = (value) => {
      if (stream) stream.getTracks().forEach((t) => t.stop());
      close();
      resolve(value);
    };
    const snap = el("button", { onclick: () => {
      if (!video.videoWidth) return;
      const c = document.createElement("canvas");
      c.width = 480; c.height = Math.round(480 * video.videoHeight / video.videoWidth);
      c.getContext("2d").drawImage(video, 0, 0, c.width, c.height);
      done(c.toDataURL("image/jpeg", 0.85));
    } }, "Chụp");
    const close = openModal(title, video, err,
      el("div", { class: "actions" }, el("button", { class: "ghost", onclick: () => done(null) }, "Hủy"), snap));
    navigator.mediaDevices.getUserMedia({ video: { facingMode: "user" } })
      .then((s) => { stream = s; video.srcObject = s; })
      .catch(() => { err.textContent = "Không mở được camera (cần HTTPS và quyền camera)."; snap.disabled = true; });
  });
}

function askCode(title) {
  return new Promise((resolve) => {
    const input = el("input", { inputmode: "numeric", maxlength: "6", placeholder: "Mã 6 số", autocomplete: "one-time-code" });
    const done = (v) => { close(); resolve(v); };
    const close = openModal(title, input, el("div", { class: "actions" },
      el("button", { class: "ghost", onclick: () => done(null) }, "Hủy"),
      el("button", { onclick: () => done(input.value.trim()) }, "Xác nhận")));
    input.focus();
  });
}

/** Xác thực lại cho thao tác nhạy cảm: khuôn mặt nếu đã đăng ký, ngược lại TOTP. */
async function getStepup() {
  const body = {};
  if (state.faceAvailable && state.faceEnrolled) {
    const img = await captureFace("Xác thực khuôn mặt để tiếp tục");
    if (!img) return null;
    body.image = img;
  } else {
    const code = await askCode("Nhập mã TOTP để tiếp tục");
    if (!code) return null;
    body.code = code;
  }
  const res = await api("/api/auth/stepup", { method: "POST", body });
  return res.stepup;
}

// ------------------------------------------------------------------ đăng nhập
function stepBar(n) {
  return el("div", { class: "steps" }, [1, 2].map((i) => el("span", { class: i <= n ? "on" : "" })));
}

function renderLogin() {
  const err = el("div", { class: "error" });
  const user = el("input", { autocomplete: "username" });
  const pass = el("input", { type: "password", autocomplete: "current-password" });
  const form = el("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      const r = await api("/api/auth/login", { method: "POST", body: { username: user.value, password: pass.value } });
      renderTotp(r.challenge);
    } catch (ex) { err.textContent = ex.message; }
  } },
    el("label", {}, "Tên đăng nhập"), user, el("label", {}, "Mật khẩu"), pass, err,
    el("button", { style: "width:100%" }, "Tiếp tục"));
  root.replaceChildren(el("div", { class: "center" }, el("div", { class: "card login" },
    el("h2", {}, "SecureMonitor"), el("p", { class: "muted" }, "Bước 1/2: thông tin tài khoản"), stepBar(1), form)));
  user.focus();
}

function renderTotp(challenge) {
  const err = el("div", { class: "error" });
  const code = el("input", { inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code" });
  const form = el("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      const r = await api("/api/auth/totp", { method: "POST", body: { challenge, code: code.value } });
      startSession(r);
    } catch (ex) { err.textContent = ex.message; }
  } }, el("label", {}, "Mã xác thực 6 số"), code, err, el("button", { style: "width:100%" }, "Xác nhận"));
  root.replaceChildren(el("div", { class: "center" }, el("div", { class: "card login" },
    el("h2", {}, "SecureMonitor"), el("p", { class: "muted" }, "Bước 2/2: xác thực bảo mật (TOTP)"), stepBar(2), form)));
  code.focus();
}

function startSession(res) {
  Object.assign(state, {
    token: true,
    user: res.username,
    role: res.role,
    faceAvailable: res.face_available,
    faceEnrolled: res.face_enrolled,
    selected: null,
    view: "dash",
  });
  renderMain();
  connectWS();
  refreshAll();
}

async function logout(silent = false) {
  try {
    await fetch("/api/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch (_) { /* bỏ qua */ }
  if (state.ws) { state.ws.close(); state.ws = null; }
  if (state.chart) { state.chart.destroy(); state.chart = null; }
  Object.assign(state, {
    token: null,
    user: null,
    role: null,
    faceAvailable: false,
    faceEnrolled: false,
    agents: [],
    alerts: [],
    selected: null,
    view: "dash",
  });
  renderLogin();
}

async function restoreSession() {
  try {
    startSession(await api("/api/auth/me"));
  } catch (_) {
    try {
      await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
      });
    } catch (_) { /* bỏ qua */ }
    state.token = null;
    state.user = null;
    state.role = null;
    renderLogin();
  }
}

// ------------------------------------------------------------------ giao diện chính
function renderMain() {
  const header = el("header", {},
    el("h3", { style: "margin:0" }, "SecureMonitor"), el("span", { class: "grow" }),
    el("span", { class: "badge" }, state.user + " · " + state.role),
    state.role === "admin" && el("button", { class: "ghost", onclick: () => { state.view = state.view === "audit" ? "dash" : "audit"; renderBody(); } }, "Nhật ký"),
    state.role === "admin" && el("button", { class: "ghost", onclick: () => { state.view = state.view === "chat-users" ? "dash" : "chat-users"; renderBody(); } }, "Tài khoản Client"),
    state.faceAvailable && !state.faceEnrolled && el("button", { class: "ghost", onclick: enrollFace }, "Đăng ký khuôn mặt"),
    el("button", { class: "ghost", onclick: logout }, "Đăng xuất"));
  root.replaceChildren(header, el("div", { id: "body" }));
  renderBody();
}

function renderBody() {
  if (state.chart) { state.chart.destroy(); state.chart = null; }
  const body = document.getElementById("body");
  if (!body) return;
  if (state.view === "audit") { renderAudit(body); return; }
  if (state.view === "chat-users") { renderChatUsers(body); return; }
  body.replaceChildren(el("div", { class: "layout" },
    el("div", { class: "side" }, el("div", { class: "card", id: "pendingBox" }), el("div", { class: "card", id: "agentBox" })),
    el("div", { class: "main" }, el("div", { class: "card", id: "detailBox" }), el("div", { class: "card", id: "alertBox" }))));
  renderAgents(); renderDetail(); renderAlerts();
}

async function enrollFace() {
  const img = await captureFace("Đăng ký khuôn mặt (chỉ 1 người trong khung hình)");
  if (!img) return;
  try {
    await api("/api/me/face/enroll", { method: "POST", body: { image: img } });
    state.faceEnrolled = true;
    renderMain();
    refreshAll();
    alert("Đã đăng ký khuôn mặt. Lần đăng nhập sau sẽ có bước sinh trắc học.");
  } catch (ex) { alert(ex.message); }
}

// ------------------------------------------------------------------ danh sách agent
function bar(label, value) {
  return [el("span", {}, label), el("div", { class: "bar" }, el("i", { class: level(value), style: `width:${value}%` })),
    el("span", {}, value.toFixed(0) + "%")];
}

function renderAgents() {
  const pendingBox = document.getElementById("pendingBox");
  const agentBox = document.getElementById("agentBox");
  if (!agentBox) return;

  const pending = state.agents.filter((a) => a.status === "pending");
  const approved = state.agents.filter((a) => a.status === "approved");

  // Danh sách máy đang chờ duyệt
  pendingBox.style.display = pending.length ? "" : "none";

  if (pendingBox) {
    const pendingItems = pending.map((a) =>
      el(
        "div",
        { class: "pending" },
        el(
          "div",
          { class: "grow" },
          el("b", {}, a.name),
          el("div", { class: "muted" }, a.os || a.agent_id.slice(0, 8))
        ),
        state.role === "admin" &&
          el("button", { onclick: () => approve(a) }, "Duyệt"),
        state.role === "admin" &&
          el("button", { class: "danger", onclick: () => remove(a) }, "Từ chối")
      )
    );

    pendingBox.replaceChildren(
      el("h3", {}, "Chờ duyệt (" + pending.length + ")"),
      ...pendingItems
    );
  }

  // Danh sách máy đã được duyệt
  const approvedItems = approved.map((a) => {
    const m = a.latest;

    return el(
      "button",
      {
        class: "agent" + (state.selected === a.agent_id ? " sel" : ""),
        onclick: () => select(a.agent_id)
      },
      el(
        "div",
        { class: "row" },
        el("span", { class: "dot" + (a.online ? " on" : "") }),
        el("b", {}, a.name),
        el(
          "span",
          { class: "muted", style: "margin-left:auto" },
          a.online ? "online" : "offline"
        )
      ),
      m &&
        el(
          "div",
          { class: "bars" },
          bar("CPU", m.cpu),
          bar("RAM", m.ram),
          bar("Đĩa", m.disk)
        )
    );
  });

  agentBox.replaceChildren(
    el("h3", {}, "Máy được giám sát (" + approved.length + ")"),
    ...(approved.length === 0
      ? [el("p", { class: "muted" }, "Chưa có máy nào. Chạy agent và duyệt ở trên.")]
      : approvedItems)
  );
}

async function approve(a) {
  try {
    const s = await getStepup(); if (!s) return;
    await api(`/api/agents/${a.agent_id}/approve`, { method: "POST", stepup: s });
    refreshAgents();
  } catch (ex) { alert(ex.message); }
}

async function remove(a) {
  if (!confirm(`Xóa máy "${a.name}" và toàn bộ dữ liệu của nó?`)) return;
  try {
    const s = await getStepup(); if (!s) return;
    await api(`/api/agents/${a.agent_id}`, { method: "DELETE", stepup: s });
    if (state.selected === a.agent_id) state.selected = null;
    refreshAgents();
  } catch (ex) { alert(ex.message); }
}

// ------------------------------------------------------------------ chi tiết + biểu đồ
async function select(id) {
  state.selected = id;
  renderAgents();
  await renderDetail();
}

function stat(label, value) { return el("div", { class: "stat" }, el("span", { class: "muted" }, label), el("b", {}, value)); }

async function renderDetail() {
  const box = document.getElementById("detailBox");
  if (!box) return;
  if (state.chart) { state.chart.destroy(); state.chart = null; }
  const a = state.agents.find((x) => x.agent_id === state.selected && x.status === "approved");
  if (!a) { box.replaceChildren(el("p", { class: "muted" }, "Chọn một máy ở bên trái để xem chi tiết.")); return; }

  const canvas = el("canvas");
  box.replaceChildren(el("h3", {}, a.name), el("p", { class: "muted", id: "detailMeta" }, a.os),
    el("div", { class: "stats", id: "detailStats" }), el("div", { class: "chartbox" }, canvas),
    el("h3", { style: "margin-top:14px" }, "Top tiến trình"), el("div", { id: "procBox" }));
  updateStats(a);

  let rows = [];
  try { rows = await api(`/api/agents/${a.agent_id}/metrics?minutes=60`); } catch (_) { /* bỏ qua */ }
  if (state.selected !== a.agent_id) return;
  const ds = (label, key, color) => ({ label, data: rows.map((r) => r[key]), borderColor: color,
    backgroundColor: color, pointRadius: 0, borderWidth: 2, tension: .25 });
  state.chart = new Chart(canvas, {
    type: "line",
    data: { labels: rows.map((r) => fmtTime(r.ts)),
      datasets: [ds("CPU %", "cpu", "#4cc2ff"), ds("RAM %", "ram", "#ffb020"), ds("Đĩa %", "disk", "#a78bfa")] },
    options: { animation: false, responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
      scales: { y: { min: 0, max: 100, grid: { color: "#2b3a48" }, ticks: { color: "#8b9bab" } },
        x: { grid: { display: false }, ticks: { color: "#8b9bab", maxTicksLimit: 8 } } },
      plugins: { legend: { labels: { color: "#e6edf3" } } } },
  });
}

function updateStats(a) {
  const stats = document.getElementById("detailStats");
  const proc = document.getElementById("procBox");
  if (!stats) return;
  const m = a.latest;
  stats.replaceChildren(stat("Trạng thái", a.online ? "Online" : "Offline"),
    stat("CPU", m ? m.cpu.toFixed(0) + "%" : "-"), stat("RAM", m ? m.ram.toFixed(0) + "%" : "-"),
    stat("Đĩa", m ? m.disk.toFixed(0) + "%" : "-"),
    stat("Upload", m ? fmtRate(m.net_sent_bps) : "-"), stat("Download", m ? fmtRate(m.net_recv_bps) : "-"));
  const procs = (m && m.processes) || [];
  proc.replaceChildren(el("table", {}, el("tr", {}, ["PID", "Tên", "CPU %", "RAM %"].map((h) => el("th", {}, h))),
    procs.map((p) => el("tr", {}, el("td", {}, p.pid), el("td", {}, p.name), el("td", {}, p.cpu), el("td", {}, p.mem)))));
}

function pushPoint(m) {
  if (!state.chart) return;
  const c = state.chart;
  c.data.labels.push(fmtTime(m.ts));
  [m.cpu, m.ram, m.disk].forEach((v, i) => c.data.datasets[i].data.push(v));
  if (c.data.labels.length > 720) { c.data.labels.shift(); c.data.datasets.forEach((d) => d.data.shift()); }
  c.update("none");
}

// ------------------------------------------------------------------ cảnh báo + nhật ký
function renderAlerts() {
  const box = document.getElementById("alertBox");
  if (!box) return;

  const nameOf = (id) => (state.agents.find((a) => a.agent_id === id) || {}).name || id.slice(0, 8);

  const children = [
    el("h3", {}, "Cảnh báo")
  ];

  if (state.alerts.length === 0) {
    children.push(
      el("p", { class: "muted" }, "Không có cảnh báo.")
    );
  } else {
    children.push(
      el(
        "table",
        {},
        el(
          "tr",
          {},
          ["Thời gian", "Máy", "Nội dung", "Trạng thái"].map(
            (h) => el("th", {}, h)
          )
        ),
        state.alerts.slice(0, 30).map((a) =>
          el(
            "tr",
            {},
            el("td", {}, fmtDateTime(a.created_at)),
            el("td", {}, nameOf(a.agent_id)),
            el("td", {}, a.message),
            el(
              "td",
              {},
              el(
                "span",
                {
                  class: "tag " + (a.resolved ? "done" : "open")
                },
                a.resolved ? "Đã hết" : "Đang xảy ra"
              )
            )
          )
        )
      )
    );
  }

  box.replaceChildren(...children);
}

async function renderAudit(body) {
  body.replaceChildren(el("div", { class: "layout", style: "grid-template-columns:1fr" }, el("div", { class: "card" },
    el("h3", {}, "Nhật ký hệ thống (audit log)"), el("div", { id: "auditBox" }, "Đang tải..."))));
  try {
    const rows = await api("/api/audit?limit=200");
    document.getElementById("auditBox").replaceChildren(el("table", {},
      el("tr", {}, ["Thời gian", "Người/đối tượng", "Hành động", "Chi tiết", "IP"].map((h) => el("th", {}, h))),
      rows.map((r) => el("tr", {}, el("td", {}, fmtDateTime(r.ts)), el("td", {}, r.actor), el("td", {}, r.action), el("td", {}, r.detail), el("td", {}, r.ip)))));
  } catch (ex) { document.getElementById("auditBox").textContent = ex.message; }
}

async function renderChatUsers(body) {
  body.replaceChildren(
    el("div", { class: "layout", style: "grid-template-columns:1fr" },
      el("div", { class: "card", id: "chatUsersBox" }))
  );

  const box = document.getElementById("chatUsersBox");
  const username = el("input", { placeholder: "Tên tài khoản Client" });
  const password = el("input", {
    type: "password",
    placeholder: "Mật khẩu (ít nhất 10 ký tự)",
    autocomplete: "new-password",
  });
  const error = el("div", { class: "error" });

  const form = el("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      error.textContent = "";
      try {
        await api("/api/admin/chat-accounts", {
          method: "POST",
          body: { username: username.value.trim(), password: password.value },
        });
        username.value = "";
        password.value = "";
        await loadAccounts();
        alert("Đã tạo tài khoản Client.");
      } catch (ex) {
        error.textContent = ex.message;
      }
    },
  },
  el("label", {}, "Tên đăng nhập"), username,
  el("label", {}, "Mật khẩu"), password,
  error, el("button", {}, "Tạo tài khoản"));

  const accountList = el("div", { id: "accountList" });
  box.append(
    el("h3", {}, "Quản lý tài khoản Client"),
    el("p", { class: "muted" }, "Admin tạo và khóa tài khoản đăng nhập Client tại đây."),
    form, el("hr"), accountList
  );

  async function loadAccounts() {
    const accounts = await api("/api/admin/chat-accounts");
    accountList.replaceChildren(
      el("h3", {}, "Danh sách tài khoản (" + accounts.length + ")"),
      ...accounts.map((account) =>
        el("div", { class: "pending" },
          el("div", { class: "grow" },
            el("b", {}, account.username),
            el("div", { class: "muted" }, account.active ? "Đang hoạt động" : "Đã khóa")
          ),
          account.active && el("button", {
            class: "danger",
            onclick: async () => {
              if (!confirm("Khóa tài khoản " + account.username + "?")) return;
              try {
                await api("/api/admin/chat-accounts/" + encodeURIComponent(account.username), {
                  method: "DELETE",
                });
                await loadAccounts();
              } catch (ex) {
                alert(ex.message);
              }
            },
          }, "Khóa")
        )
      )
    );
  }

  try {
    await loadAccounts();
  } catch (ex) {
    accountList.textContent = ex.message;
  }
}

// ------------------------------------------------------------------ dữ liệu + WebSocket
async function refreshAgents() {
  try { state.agents = await api("/api/agents"); } catch (_) { return; }
  renderAgents();
  const a = state.agents.find((x) => x.agent_id === state.selected);
  if (a) updateStats(a);
  renderAlerts();
}
async function refreshAlerts() {
  try { state.alerts = await api("/api/alerts"); } catch (_) { return; }
  renderAlerts();
}
async function refreshAll() { await refreshAgents(); await refreshAlerts(); }

function connectWS() {
  const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  state.ws = ws;
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "metrics") {
      const a = state.agents.find((x) => x.agent_id === msg.agent_id);
      if (!a) { refreshAgents(); return; }
      a.online = true;
      a.latest = { ts: msg.ts, cpu: msg.cpu, ram: msg.ram, disk: msg.disk,
        net_sent_bps: msg.net_sent_bps, net_recv_bps: msg.net_recv_bps, processes: msg.processes };
      renderAgents();
      if (state.selected === a.agent_id) { updateStats(a); pushPoint(msg); }
    } else if (msg.type === "alert" || msg.type === "alert_resolved") {
      refreshAlerts(); refreshAgents();
    } else if (msg.type === "agent_status") {
      refreshAgents();
    }
  };
  ws.onclose = () => {
    if (state.ws === ws && state.token) setTimeout(() => { if (state.token) connectWS(); }, 3000);
  };
}

// Đánh dấu offline phía giao diện nếu quá lâu không có dữ liệu mới
setInterval(() => {
  if (!state.token) return;
  let changed = false;
  for (const a of state.agents) {
    if (a.online && a.latest && Date.now() / 1000 - a.latest.ts > 20) { a.online = false; changed = true; }
  }
  if (changed) renderAgents();
}, 5000);

restoreSession();
