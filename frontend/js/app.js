/* ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   SMART UMS — Shared JavaScript Utilities
   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ */

const API_BASE = "http://localhost:3000";

// ─── Token Helpers ────────────────────────────────────────────
const Auth = {
  getToken: () => localStorage.getItem("ums_token"),
  getUser: () => JSON.parse(localStorage.getItem("ums_user") || "null"),
  setSession: (token, user) => {
    localStorage.setItem("ums_token", token);
    localStorage.setItem("ums_user", JSON.stringify(user));
  },
  clear: () => {
    localStorage.removeItem("ums_token");
    localStorage.removeItem("ums_user");
  },
  isLoggedIn: () => !!localStorage.getItem("ums_token"),
  isAdmin: () => {
    const user = Auth.getUser();
    return user && user.role === "admin";
  },
  requireAuth: () => {
    if (!Auth.isLoggedIn()) {
      window.location.href = "/pages/login.html";
      return false;
    }
    return true;
  },
  requireGuest: () => {
    if (Auth.isLoggedIn()) {
      window.location.href = "/pages/dashboard.html";
    }
  },
  requireAdmin: () => {
    if (!Auth.isAdmin()) {
      window.location.href = "/pages/dashboard.html";
      return false;
    }
    return true;
  },
};

// ─── API Fetch Helper ─────────────────────────────────────────
async function apiFetch(endpoint, options = {}) {
  const token = Auth.getToken();
  const config = {
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    ...options,
  };

  if (config.body && typeof config.body === "object") {
    config.body = JSON.stringify(config.body);
  }

  try {
    const res = await fetch(`${API_BASE}${endpoint}`, config);
    const data = await res.json();
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: { error: "Network error — is the server running?" },
    };
  }
}

// ─── UI Helpers ───────────────────────────────────────────────
function showAlert(el, message, type = "error") {
  if (!el) return;
  el.className = `alert alert-${type} show`;
  el.innerHTML = `<span>${type === "error" ? "⚠" : type === "success" ? "✓" : "ℹ"}</span> ${message}`;
  // Auto-hide success alerts after 4 seconds
  if (type === "success") {
    setTimeout(() => hideAlert(el), 4000);
  }
}

function hideAlert(el) {
  if (!el) return;
  el.className = "alert";
}

function showPopup(title, message, type = "info") {
  const popup = document.createElement("div");
  popup.className = `popup popup-${type}`;
  popup.innerHTML = `
    <div class="popup-content">
      <span class="popup-icon">${type === "error" ? "❌" : type === "success" ? "✅" : type === "warning" ? "⚠️" : "ℹ️"}</span>
      <h3>${title}</h3>
      <p>${message}</p>
      <button onclick="this.closest('.popup').remove()">Close</button>
    </div>
  `;
  document.body.appendChild(popup);
  setTimeout(() => popup.classList.add("show"), 10);
  setTimeout(() => popup.remove(), 4000);
}

function setLoading(btn, loading) {
  if (!btn) return;
  if (loading) {
    btn.dataset.originalText = btn.innerHTML;
    btn.innerHTML = `<span class="spinner"></span> Processing...`;
    btn.disabled = true;
  } else {
    btn.innerHTML = btn.dataset.originalText || "Submit";
    btn.disabled = false;
  }
}

function formatDate(dateStr) {
  const d = new Date(dateStr);
  return d.toLocaleDateString("en-IN", {
    day: "2-digit",
    month: "short",
    year: "numeric",
  });
}

function formatDateTime(dateStr) {
  const d = new Date(dateStr);
  return d.toLocaleString("en-IN", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: true,
  });
}

function getInitials(name = "") {
  return (
    name
      .split(" ")
      .map((w) => w[0])
      .join("")
      .toUpperCase()
      .slice(0, 2) || "??"
  );
}

function timeAgo(dateStr) {
  const now = new Date();
  const then = new Date(dateStr);
  const diff = Math.floor((now - then) / 1000);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

// ─── Populate Topbar User ─────────────────────────────────────
function initTopbar() {
  const user = Auth.getUser();
  if (!user) return;

  const avatarEl = document.querySelector(".user-avatar");
  const usernameEl = document.querySelector(".topbar-username");
  if (avatarEl) avatarEl.textContent = getInitials(user.username);
  if (usernameEl) usernameEl.textContent = user.username;

  // Highlight active nav link
  const path = window.location.pathname;
  document.querySelectorAll(".nav-link").forEach((link) => {
    if (path.includes(link.getAttribute("href"))) link.classList.add("active");
  });

  // Logout button
  const logoutBtn = document.getElementById("logoutBtn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", () => {
      Auth.clear();
      window.location.href = "/pages/login.html";
    });
  }
}
