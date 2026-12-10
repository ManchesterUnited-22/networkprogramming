"use strict";

const aioSetupKey = new URLSearchParams(location.hash.slice(1)).get("setup");
if (aioSetupKey) history.replaceState(null, "", location.pathname + location.search);

async function aioSetupRequest(path, body) {
  const response = await fetch("/api/aio/setup" + path, {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-AIO-Setup": aioSetupKey},
    body: JSON.stringify(body),
    cache: "no-store",
  });
  const result = await response.json();
  if (!response.ok) throw Error(result.detail || "Thiết lập thất bại.");
  return result;
}

function aioSetupCard(...children) {
  root.replaceChildren(el("div", {class: "center"}, el("div", {class: "card login"},
    el("h2", {}, "Thiết lập SecureMonitor"), ...children)));
}

function aioCredentials() {
  const name = el("input", {id: "aio-name", required: true, autocomplete: "username",
    minlength: 3, maxlength: 64, pattern: "[A-Za-z0-9_.\\-]{3,64}"});
  const password = el("input", {id: "aio-password", type: "password", required: true,
    minlength: 12, autocomplete: "new-password"});
  const repeat = el("input", {id: "aio-repeat", type: "password", required: true,
    autocomplete: "new-password"});
  const message = el("p", {class: "error", role: "alert"});
  const next = el("button", {}, "Thiết lập TOTP");
  const form = el("form", {onsubmit: async (event) => {
    event.preventDefault();
    message.textContent = "";
    if (password.value !== repeat.value) {
      message.textContent = "Hai mật khẩu khác nhau.";
      return;
    }
    next.disabled = true;
    try {
      aioTotpSetup(await aioSetupRequest("/begin", {username: name.value, password: password.value}));
      form.reset();
    } catch (error) {
      message.textContent = error.message;
    } finally {
      next.disabled = false;
    }
  }}, el("label", {for: name.id}, "Tên Admin"), name,
  el("label", {for: password.id}, "Mật khẩu (tối thiểu 12 ký tự)"), password,
  el("label", {for: repeat.id}, "Nhập lại mật khẩu"), repeat, message, next);
  aioSetupCard(form);
  name.focus();
}

function aioTotpSetup(result) {
  const otp = el("input", {id: "aio-otp", inputmode: "numeric", pattern: "[0-9]{6}",
    maxlength: 6, required: true, autocomplete: "one-time-code"});
  const message = el("p", {class: "error", role: "alert"});
  const done = el("button", {}, "Tạo Admin");
  const back = el("button", {type: "button", class: "ghost", onclick: aioCredentials}, "Quay lại");
  const form = el("form", {onsubmit: async (event) => {
    event.preventDefault();
    done.disabled = back.disabled = true;
    try {
      await aioSetupRequest("/finish", {challenge: result.challenge, code: otp.value});
      renderLogin();
      root.querySelector(".login").prepend(el("p", {role: "status"},
        "Đã tạo Admin. Chờ mã TOTP mới rồi đăng nhập."));
    } catch (error) {
      message.textContent = error.message;
    } finally {
      done.disabled = back.disabled = false;
    }
  }}, el("label", {for: otp.id}, "Mã TOTP 6 số"), otp, message,
  el("div", {class: "actions"}, back, done));
  aioSetupCard(
    el("p", {}, "Quét QR bằng ứng dụng xác thực hoặc nhập khóa theo chế độ dựa trên thời gian."),
    el("img", {
      src: "data:image/svg+xml;base64," + result.qr,
      alt: "QR thiết lập TOTP", width: 190, height: 190,
      style: "display:block;background:white",
    }),
    el("p", {style: "overflow-wrap:anywhere"}, el("code", {}, result.secret)),
    form,
  );
  otp.focus();
}

const aioOriginalRenderMain = renderMain;
const aioOriginalRenderBody = renderBody;

renderMain = function () {
  aioOriginalRenderMain();
  if (state.role !== "admin") return;
  root.querySelector("header").append(el("button", {class: "ghost", onclick: () => {
    state.view = state.view === "system" ? "dash" : "system";
    renderBody();
  }}, "Hệ thống / Live Logs"));
};

renderBody = function () {
  if (state.view === "system") {
    if (state.chart) {
      state.chart.destroy();
      state.chart = null;
    }
    aioSystem(document.getElementById("body"));
  } else {
    aioOriginalRenderBody();
  }
};

function aioSystem(host) {
  const status = el("p", {role: "status"});
  const tls = el("p", {style: "overflow-wrap:anywhere"});
  const message = el("p", {role: "status"});
  const log = el("pre", {style: "white-space:pre-wrap;overflow:auto;height:18rem"});
  const query = el("input", {placeholder: "Tìm trong log", "aria-label": "Tìm trong log"});
  const source = el("select", {"aria-label": "Nguồn log"},
    ["Tất cả", "SERVER", "AGENT", "CONTROL", "DEPENDENCIES"].map(
      (name) => el("option", {value: name}, name)
    ));
  let entries = [];
  let initialized = false;
  let pending = false;

  function drawLogs() {
    const needle = query.value.toLocaleLowerCase();
    log.textContent = entries.filter(line =>
      (source.selectedIndex === 0 || line.includes("[" + source.value + "]")) &&
      line.toLocaleLowerCase().includes(needle)).join("\n");
  }

  query.addEventListener("input", drawLogs);
  source.addEventListener("change", drawLogs);
  const buttons = [];

  function button(label, action, warning = "") {
    const control = el("button", {type: "button", class: "ghost", onclick: () => {
      if (!warning || confirm(warning)) runAction(action);
    }}, label);
    buttons.push(control);
    return control;
  }

  const inputs = {};
  function field(key, label, min, max) {
    const input = el("input", min === undefined
      ? {type: "checkbox", style: "width:auto;margin:0"}
      : {type: "number", required: true, min, max, step: key === "interval" ? "1" : "any"});
    inputs[key] = input;
    return el("label", {}, el("span", {}, label + " "), input);
  }

  const save = el("button", {}, "Lưu cấu hình");
  buttons.push(save);
  const form = el("form", {onsubmit: (event) => {
    event.preventDefault();
    const values = {};
    for (const [key, input] of Object.entries(inputs)) {
      values[key] = input.type === "checkbox" ? input.checked : input.valueAsNumber;
    }
    runAction("save", values);
  }}, el("h3", {}, "Cài đặt"),
  el("div", {class: "stats"},
    field("auto_agent", "Tự chạy Agent"),
    field("auto_recover", "Tự khôi phục tiến trình (tối đa 2 lần)"),
    field("interval", "Chu kỳ Agent (giây)", 2, 15),
    field("cpu", "Ngưỡng CPU (%)", 1, 100),
    field("ram", "Ngưỡng RAM (%)", 1, 100),
    field("disk", "Ngưỡng ổ đĩa (%)", 1, 100)),
  save, el("p", {class: "muted"},
    "Khởi động lại Server để áp dụng ngưỡng mới và chạy lại Agent theo cấu hình."));

  const wrapper = el("div", {class: "card", style: "margin:14px"},
    el("h2", {}, "Hệ thống"), status, message,
    el("div", {class: "stats"},
      button("Chạy Agent", "start_agent"),
      button("Dừng Agent", "stop_agent"),
      button("Restart Agent", "restart_agent"),
      button("Restart Server", "restart_server",
        "Khởi động lại Server sẽ kết thúc phiên đăng nhập. Tiếp tục?"),
      button("Dừng Server", "stop_server",
        "Dừng Server và Agent cục bộ rồi mở trang khởi động?")),
    el("h3", {}, "TLS"), tls, button("Mở chứng chỉ Windows", "certificate"),
    el("hr"), form, el("hr"), el("h3", {}, "Live Logs"), source, query, log,
    el("button", {type: "button", class: "ghost", onclick: () => {
      const url = URL.createObjectURL(new Blob([log.textContent],
        {type: "text/plain;charset=utf-8"}));
      el("a", {href: url, download: "securemonitor-logs.txt"}).click();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    }}, "Tải log đang hiển thị"));
  host.replaceChildren(wrapper);

  async function runAction(action, values) {
    if (pending) return;
    pending = true;
    try {
      const stepup = await getStepup();
      if (!stepup) return;
      const result = await api("/api/aio/action", {
        method: "POST", stepup, body: {action, values},
      });
      if (result.recovery) {
        location.assign(result.recovery);
        return;
      }
      message.textContent = "Đã gửi yêu cầu. Xem trạng thái và log bên dưới.";
    } catch (error) {
      message.textContent = error.message;
    } finally {
      pending = false;
    }
  }

  async function refresh() {
    if (!wrapper.isConnected || !state.token) return;
    try {
      const s = await api("/api/aio/status");
      const labels = {pending: "chờ duyệt", online: "có số liệu gần đây", offline: "offline"};
      status.textContent = [
        "Server: " + (s.ready ? "HTTPS sẵn sàng" : "đang khởi động"),
        "Agent: " + (s.agent_running ? "tiến trình đang chạy" : "đã dừng"),
        "Dữ liệu: " + (labels[s.local_agent] || "chưa đăng ký"),
        s.busy ? "Đang thực hiện: " + s.busy : "",
      ].filter(Boolean).join(" · ");
      tls.textContent = s.fingerprint ? "SHA-256: " + s.fingerprint +
        (s.tls_expires ? " · Hết hạn: " + new Date(s.tls_expires).toLocaleString("vi-VN") : "") :
        "Chưa đọc được chứng chỉ.";
      const old = log.scrollTop;
      const atEnd = log.scrollHeight - old - log.clientHeight < 12;
      entries = s.logs;
      drawLogs();
      log.scrollTop = atEnd ? log.scrollHeight : old;
      if (!initialized && s.settings) {
        for (const [key, input] of Object.entries(inputs)) {
          if (input.type === "checkbox") input.checked = s.settings[key];
          else input.value = s.settings[key];
        }
        initialized = true;
      }
      for (const control of buttons) control.disabled = pending || Boolean(s.busy);
    } catch (error) {
      status.textContent = error.message;
      for (const control of buttons) control.disabled = true;
    }
    if (wrapper.isConnected) setTimeout(refresh, 1500);
  }

  refresh();
}

(async function () {
  const login = root.firstElementChild;
  try {
    const response = await fetch("/api/aio/setup", {cache: "no-store"});
    if (!response.ok || root.firstElementChild !== login || state.token) return;
    if ((await response.json()).required) {
      if (aioSetupKey) {
        aioCredentials();
      } else {
        aioSetupCard(el("p", {},
          "Mở Start_SecureMonitor.vbs rồi chọn Mở Dashboard HTTPS để tạo Admin đầu tiên."));
      }
    }
  } catch (_) {
    // The original login remains usable when running run_server.py directly.
  }
}());