
"use strict";

const root = document.getElementById("clientApp");

const state = {
    username: null,
    peer: null,
    contacts: [],
    ws: null,
    reconnectTimer: null,
    loadingMessages: false
};

// ============================================================
// API
// ============================================================

async function api(path, method = "GET", body = undefined) {
    const headers = {};

    if (body !== undefined) {
        headers["Content-Type"] = "application/json";
    }

    const response = await fetch(path, {
        method,
        headers,
        credentials: "same-origin",
        cache: "no-store",
        body: body === undefined ? undefined : JSON.stringify(body)
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        throw new Error(data.detail || "Có lỗi xảy ra");
    }

    return data;
}

function node(tag, className, text) {
    const element = document.createElement(tag);

    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;

    return element;
}

// ============================================================
// AUTHENTICATION
// ============================================================

function renderAuth(mode = "login") {
    const card = node("div", "auth-card");
    const page = node("div", "auth");

    const title = node("h2", "", "SecureMonitor");
    const subtitle = node("p", "", "");

    const username = node("input");
    username.placeholder = "Tên đăng nhập";
    username.autocomplete = "username";

    const password = node("input");
    password.type = "password";
    password.placeholder = "Mật khẩu";
    password.autocomplete = "current-password";

    const confirm = node("input");
    confirm.type = "password";
    confirm.placeholder = "Nhập lại mật khẩu";
    confirm.autocomplete = "new-password";

    const error = node("div", "error");
    const submit = node("button", "primary");
    const switcher = node("button", "link-btn");

    function update() {
        const registering = mode === "register";

        subtitle.textContent = registering
            ? "Tạo tài khoản mới"
            : "Đăng nhập để bắt đầu trò chuyện";

        submit.textContent = registering
            ? "Đăng ký"
            : "Đăng nhập";

        switcher.textContent = registering
            ? "Đã có tài khoản? Đăng nhập"
            : "Chưa có tài khoản? Đăng ký";

        confirm.hidden = !registering;
        error.textContent = "";
        error.style.color = "#ff7777";
    }

    switcher.onclick = () => {
        mode = mode === "login" ? "register" : "login";
        password.value = "";
        confirm.value = "";
        update();
    };

    submit.onclick = async () => {
        error.textContent = "";
        submit.disabled = true;

        try {
            const name = username.value.trim();

            if (!name || !password.value) {
                throw new Error("Vui lòng nhập đầy đủ thông tin");
            }

            if (mode === "register") {
                if (password.value.length < 10) {
                    throw new Error("Mật khẩu phải có ít nhất 10 ký tự");
                }

                if (password.value !== confirm.value) {
                    throw new Error("Mật khẩu xác nhận không khớp");
                }

                await api("/api/client/register", "POST", {
                    username: name,
                    password: password.value
                });

                mode = "login";
                password.value = "";
                confirm.value = "";

                update();

                error.style.color = "#3ddc84";
                error.textContent = "Đăng ký thành công. Hãy đăng nhập.";

                return;
            }

            const result = await api("/api/client/login", "POST", {
                username: name,
                password: password.value
            });

            state.username = result.username;
            state.peer = null;

            await renderChat();

        } catch (e) {
            error.style.color = "#ff7777";
            error.textContent = e.message;
        } finally {
            submit.disabled = false;
        }
    };

    password.onkeydown = event => {
        if (event.key === "Enter") submit.click();
    };

    confirm.onkeydown = event => {
        if (event.key === "Enter") submit.click();
    };

    card.append(
        title,
        subtitle,
        node("label", "", "Tên đăng nhập"),
        username,
        node("label", "", "Mật khẩu"),
        password,
        confirm,
        error,
        submit,
        switcher
    );

    page.append(card);
    root.replaceChildren(page);

    update();
}

// ============================================================
// CHAT LAYOUT
// ============================================================

async function renderChat() {
    const me = await api("/api/client/me");

    state.username = me.username;

    const layout = node("div", "chat");

    // SIDEBAR
    const sidebar = node("aside", "sidebar");
    const sideHead = node("div", "side-head");
    const contacts = node("div", "contacts");
    const logout = node("button", "logout", "Đăng xuất");

    sideHead.append(
    node("h2", "", "SecureMonitor")
);

    sidebar.append(sideHead, contacts, logout);

    // MAIN CHAT
    const main = node("main", "chat-main");
    const header = node("div", "chat-head");
    const messages = node("div", "messages");
    const composer = node("form", "composer");

    header.append(
        node("h3", "", "Chọn người để trò chuyện")
    );

    messages.append(
        node("div", "empty", "Chọn một người trong danh sách.")
    );

    const input = node("input");
    input.placeholder = "Nhập tin nhắn...";
    input.autocomplete = "off";

    const send = node("button", "primary", "Gửi");
    send.type = "submit";

    composer.append(input, send);

    // Gửi tin nhắn
    composer.onsubmit = async event => {
        event.preventDefault();

        const content = input.value.trim();

        if (!content || !state.peer) return;

        send.disabled = true;

        try {
            // Backend main.py nhận trường message, không phải content.
            await api("/api/client/send", "POST", {
                recipient: state.peer,
                message: content
            });

            input.value = "";

            await loadMessages(state.peer);

        } catch (e) {
            alert(e.message);
        } finally {
            send.disabled = false;
            input.focus();
        }
    };

    logout.onclick = logoutClient;

    main.append(header, messages, composer);
    layout.append(sidebar, main);

    root.replaceChildren(layout);

    await loadContacts();
    connectSocket();
}

// ============================================================
// CONTACTS
// ============================================================

async function loadContacts() {
    const result = await api("/api/client/contacts");

    // Lọc chính tài khoản đang đăng nhập ở frontend.
    state.contacts = result.filter(
        contact => contact.username !== state.username
    );

    const list = document.querySelector(".contacts");

    if (!list) return;

    list.replaceChildren();

    for (const contact of state.contacts) {
        const active = state.peer === contact.username;

        const button = node(
            "button",
            "contact" + (active ? " active" : "")
        );

        const avatar = node(
            "span",
            "avatar",
            contact.username.charAt(0).toUpperCase()
        );

        const details = node("span", "details");

        const name = node("b", "", contact.username);

        const status = node(
            "div",
            "status" + (contact.online ? " online" : ""),
            contact.online ? "Online" : "Offline"
        );

        details.append(name, status);
        button.append(avatar, details);

        button.onclick = async () => {
            state.peer = contact.username;

            await loadContacts();
            await openConversation(contact.username);
        };

        list.append(button);
    }

    if (!state.contacts.length) {
        list.append(
            node(
                "p",
                "empty",
                "Chưa có người dùng khác. Hãy đăng ký tài khoản Client thứ hai."
            )
        );
    }
}

// ============================================================
// OPEN CONVERSATION
// ============================================================

async function openConversation(peer) {
    const header = document.querySelector(".chat-head");
    const composer = document.querySelector(".composer");
    const input = composer?.querySelector("input");

    if (!header) return;

    header.replaceChildren();

    const contact = state.contacts.find(
        item => item.username === peer
    );

    const title = node("h3", "", peer);

    const status = node(
        "div",
        "status" + (contact?.online ? " online" : ""),
        contact?.online ? "Online" : "Offline"
    );

    header.append(title, status);

    if (input) {
        input.disabled = false;
        input.focus();
    }

    await loadMessages(peer);
}

// ============================================================
// MESSAGE HISTORY
// ============================================================

async function loadMessages(peer) {
    if (!peer || state.loadingMessages) return;

    state.loadingMessages = true;

    try {
        const rows = await api(
            "/api/client/messages/" + encodeURIComponent(peer)
        );

        // Không ghi đè hội thoại nếu người dùng đã chuyển sang người khác.
        if (state.peer !== peer) return;

        const box = document.querySelector(".messages");

        if (!box) return;

        box.replaceChildren();

        if (!rows.length) {
            box.append(
                node("div", "empty", "Chưa có tin nhắn. Hãy bắt đầu trò chuyện!")
            );
            return;
        }

        for (const message of rows) {
            const mine = message.sender === state.username;

            const bubble = node(
                "div",
                "bubble" + (mine ? " mine" : "")
            );

            // Backend trả trường message, không phải content.
            bubble.append(
                node("div", "", message.message),
                node(
                    "small",
                    "",
                    new Date(
                        message.created_at * 1000
                    ).toLocaleString("vi-VN")
                )
            );

            box.append(bubble);
        }

        box.scrollTop = box.scrollHeight;

    } catch (e) {
        console.error("Không tải được tin nhắn:", e);
    } finally {
        state.loadingMessages = false;
    }
}

// ============================================================
// WEBSOCKET
// ============================================================

function connectSocket() {
    if (!state.username) return;

    if (state.reconnectTimer) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = null;
    }

    if (state.ws) {
        state.ws.onclose = null;
        state.ws.close();
        state.ws = null;
    }

    const protocol = location.protocol === "https:"
        ? "wss:"
        : "ws:";

    const ws = new WebSocket(
        protocol + "//" + location.host + "/ws/client"
    );

    state.ws = ws;

    ws.onopen = () => {
        console.log("Client WebSocket connected:", state.username);
    };

    ws.onmessage = async event => {
        try {
            const data = JSON.parse(event.data);

            if (data.type === "presence") {
                await loadContacts();

                if (state.peer === data.username) {
                    await openConversation(state.peer);
                }
            }

            if (data.type === "message") {
                const peer = data.sender === state.username
                    ? data.recipient
                    : data.sender;

                // Cập nhật danh sách liên hệ.
                await loadContacts();

                // Chỉ tải lại hội thoại đang mở.
                if (peer === state.peer) {
                    await loadMessages(peer);
                }
            }

        } catch (e) {
            console.error("WebSocket message error:", e);
        }
    };

    ws.onerror = error => {
        console.error("Client WebSocket error:", error);
    };

    ws.onclose = () => {
        if (state.ws !== ws) return;

        state.ws = null;

        if (state.username) {
            state.reconnectTimer = setTimeout(() => {
                if (state.username) {
                    connectSocket();
                }
            }, 3000);
        }
    };
}

// ============================================================
// LOGOUT
// ============================================================

async function logoutClient() {
    if (state.reconnectTimer) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = null;
    }

    if (state.ws) {
        state.ws.onclose = null;
        state.ws.close();
        state.ws = null;
    }

    try {
        await api("/api/client/logout", "POST");
    } catch (e) {
        console.error("Logout error:", e);
    }

    state.username = null;
    state.peer = null;
    state.contacts = [];

    renderAuth();
}

// ============================================================
// START
// ============================================================

async function start() {
    try {
        const me = await api("/api/client/me");

        state.username = me.username;

        await renderChat();

    } catch (_) {
        state.username = null;
        renderAuth();
    }
}

start();
