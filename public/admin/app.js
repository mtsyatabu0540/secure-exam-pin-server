(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"];
  const MASK = "••••••";
  const PIN_VISIBLE_MS = 30000;
  const REFRESH_MS = 60000;

  const state = {
    csrf: null,
    pinVisible: false,
    pinTimer: null,
    serverEpoch: 0, // epoch server saat status diambil
    perfAt: 0, // performance.now() saat status diambil (menghindari jam perangkat)
    nextEpoch: 0,
    refetchTimer: null,
    loading: false,
    rotating: false, // pergantian darurat sedang dikirim
  };

  // ---------- util ----------
  function fmtWib(iso) {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})/.exec(iso || "");
    return m ? `${m[3]} ${MONTHS[Number(m[2]) - 1]} ${m[1]}, ${m[4]}.${m[5]}.${m[6]} WIB` : "—";
  }
  function fmtDuration(totalSec) {
    const s = Math.max(0, Math.floor(totalSec));
    const h = String(Math.floor(s / 3600)).padStart(2, "0");
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
    const x = String(s % 60).padStart(2, "0");
    return `${h}:${m}:${x}`;
  }
  const typeLabel = (t) => (t === "emergency" ? "Darurat" : t === "auto" ? "Otomatis" : "—");
  const statusLabel = (s) => (s === "success" ? "Berhasil" : s === "failed" ? "Gagal" : s === "skipped" ? "Dilewati" : s || "—");
  const errorMessage = (r) => (r && r.data && r.data.error && r.data.error.message) || "";
  const errorCode = (r) => (r && r.data && r.data.error && r.data.error.code) || "";

  function toast(message, kind) {
    const el = document.createElement("div");
    el.className = "toast" + (kind ? " " + kind : "");
    el.textContent = message;
    $("toasts").appendChild(el);
    setTimeout(() => el.remove(), 5000);
  }

  async function api(path, opts) {
    const options = opts || {};
    const method = options.method || "GET";
    const headers = { Accept: "application/json" };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && state.csrf) headers["X-CSRF-Token"] = state.csrf;
    let res;
    try {
      res = await fetch(path, {
        method,
        headers,
        credentials: "same-origin",
        cache: "no-store",
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });
    } catch (e) {
      return { network: true, res: null, data: null };
    }
    let data = null;
    try { data = await res.json(); } catch (e) { /* bukan JSON */ }
    return { network: false, res, data };
  }

  // ---------- tampilan ----------
  function showLogin(message) {
    hidePin();
    closeEmergency();
    clearTimeout(state.refetchTimer);
    state.csrf = null;
    $("dash-view").hidden = true;
    $("login-view").hidden = false;
    const box = $("login-message");
    box.hidden = !message;
    box.textContent = message || "";
    $("token").value = "";
    $("token").focus();
  }

  function showDash() {
    $("login-view").hidden = true;
    $("dash-view").hidden = false;
  }

  // ---------- PIN ----------
  function hidePin() {
    clearTimeout(state.pinTimer);
    state.pinVisible = false;
    $("pin-value").textContent = MASK;
    $("pin-toggle").textContent = "Tampilkan";
  }

  async function togglePin() {
    if (state.pinVisible) return hidePin();
    const button = $("pin-toggle");
    button.disabled = true;
    const r = await api("/api/v1/admin/pin");
    button.disabled = false;
    if (r.network) return toast("Tidak dapat terhubung ke server.", "error");
    if (r.res.status === 401) return showLogin("Sesi berakhir. Silakan masuk lagi.");
    if (r.res.ok && r.data && r.data.pin) {
      $("pin-value").textContent = r.data.pin;
      state.pinVisible = true;
      button.textContent = "Sembunyikan";
      state.pinTimer = setTimeout(hidePin, PIN_VISIBLE_MS);
    } else {
      toast((r.data && r.data.error && r.data.error.message) || "Gagal mengambil PIN.", "error");
    }
  }

  // ---------- pergantian darurat ----------
  function setEmergencyError(message) {
    const box = $("emergency-error");
    box.hidden = !message;
    box.textContent = message || "";
  }

  function openEmergency() {
    const dialog = $("emergency-dialog");
    if (dialog.open) return;
    $("emergency-form").reset();
    setEmergencyError("");
    dialog.showModal();
    $("emergency-token").focus();
  }

  function closeEmergency() {
    const dialog = $("emergency-dialog");
    if (dialog.open) dialog.close();
  }

  async function onEmergencySubmit(event) {
    event.preventDefault();
    if (state.rotating) return;
    const token = $("emergency-token").value;
    const reason = $("emergency-reason").value.trim();
    if (!token || !$("emergency-confirm").checked) return;

    state.rotating = true;
    $("emergency-submit").disabled = true;
    $("emergency-cancel").disabled = true;
    setEmergencyError("");
    try {
      // 1) nonce sekali pakai (berlaku 60 detik)
      const n = await api("/api/v1/admin/nonce", { method: "POST" });
      if (n.network) return setEmergencyError("Tidak dapat terhubung ke server.");
      if (n.res.status === 401) { closeEmergency(); return showLogin("Sesi berakhir. Silakan masuk lagi."); }
      if (!n.res.ok || !n.data || !n.data.nonce) {
        return setEmergencyError(errorMessage(n) || "Gagal menyiapkan konfirmasi. Coba lagi.");
      }

      // 2) pergantian
      const body = { token, nonce: n.data.nonce };
      if (reason) body.reason = reason;
      const r = await api("/api/v1/admin/emergency-rotate", { method: "POST", body });
      $("emergency-token").value = ""; // token tidak dibiarkan di formulir

      if (r.network) {
        return setEmergencyError("Koneksi terputus. Periksa Segarkan dan riwayat dulu sebelum mengulang; pergantian mungkin sudah berhasil.");
      }
      if (r.res.ok && r.data && r.data.success) {
        closeEmergency();
        hidePin();
        toast("PIN darurat dibuat. Tekan Tampilkan untuk melihat PIN baru.", "ok");
        return loadAll(true);
      }
      if (r.res.status === 401) { closeEmergency(); return showLogin("Sesi berakhir. Silakan masuk lagi."); }
      if (r.res.status === 429) {
        const minutes = Math.max(1, Math.ceil((Number(r.res.headers.get("Retry-After")) || 0) / 60));
        return setEmergencyError(`Terlalu banyak percobaan. Coba lagi sekitar ${minutes} menit lagi.`);
      }
      const code = errorCode(r);
      if (code === "TOKEN_INVALID") return setEmergencyError("Token administrator salah.");
      if (code === "CSRF_INVALID") return setEmergencyError("Sesi tidak valid. Muat ulang halaman lalu masuk lagi.");
      if (code === "ROTATION_CONFLICT") loadAll(true);
      return setEmergencyError(errorMessage(r) || "Pergantian gagal. Coba lagi.");
    } finally {
      state.rotating = false;
      $("emergency-submit").disabled = false;
      $("emergency-cancel").disabled = false;
    }
  }

  // ---------- render ----------
  function renderStatus(d) {
    const pin = d.pin || {};
    const badge = $("pin-badge");
    badge.className = "badge";
    if (pin.state === "active") { badge.textContent = "Aktif"; badge.classList.add("ok"); }
    else if (pin.state === "expired") { badge.textContent = "Kedaluwarsa"; badge.classList.add("bad"); }
    else { badge.textContent = "Tidak tersedia"; badge.classList.add("bad"); }

    $("pin-version").textContent = pin.pin_version != null ? String(pin.pin_version) : "—";
    $("pin-type").textContent = typeLabel(pin.rotation_type);
    $("issued-at").textContent = fmtWib(pin.issued_at);
    $("expires-at").textContent = fmtWib(pin.expires_at);

    state.serverEpoch = d.server_time_epoch;
    state.perfAt = performance.now();
    state.nextEpoch = d.next_rotation ? d.next_rotation.at_epoch : 0;
    $("next-at").textContent = d.next_rotation ? fmtWib(d.next_rotation.at) : "—";

    const last = d.last_rotation;
    $("last-type").textContent = last ? typeLabel(last.type) : "—";
    $("last-at").textContent = last ? fmtWib(last.at) : "—";
    $("last-by").textContent = last && last.admin_identifier ? last.admin_identifier : last ? "Sistem" : "—";

    const srv = d.server || {};
    $("srv-status").textContent = srv.status === "ok" ? "Online" : "—";
    $("srv-db").textContent = srv.database === "ok" ? "Normal" : "Gangguan";
    $("srv-fail").textContent = String(d.recent_failures_24h ?? 0);
    $("srv-time").textContent = fmtWib(d.server_time);

    const alert = $("alert-box");
    const msgs = [];
    if (srv.database !== "ok") msgs.push("Database tidak dapat dijangkau.");
    if (pin.state === "unavailable") msgs.push("Belum ada PIN aktif. Cron cadangan akan membuatnya, atau gunakan Ganti PIN Darurat.");
    if (pin.state === "expired") msgs.push("PIN aktif sudah lewat masa berlakunya dan tidak disajikan ke aplikasi.");
    if ((d.recent_failures_24h || 0) > 0) msgs.push(`Ada ${d.recent_failures_24h} kegagalan pergantian dalam 24 jam terakhir.`);
    alert.hidden = msgs.length === 0;
    alert.textContent = msgs.join(" ");

    tick();
  }

  function renderHistory(items) {
    const body = $("history-body");
    body.textContent = "";
    if (!items.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6; td.className = "muted"; td.textContent = "Belum ada riwayat.";
      tr.appendChild(td); body.appendChild(tr);
      return;
    }
    for (const it of items) {
      const tr = document.createElement("tr");
      const cells = [
        fmtWib(it.at),
        typeLabel(it.type),
        statusLabel(it.status),
        it.pin_version != null ? String(it.pin_version) : "—",
        it.admin_identifier || (it.type === "auto" ? "Sistem" : "—"),
        it.description || "—",
      ];
      for (const text of cells) {
        const td = document.createElement("td");
        td.textContent = text;
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }
  }

  // hitung mundur memakai waktu server + waktu berjalan sejak pengambilan (bukan jam perangkat)
  function tick() {
    if (!state.nextEpoch) { $("countdown").textContent = "—"; return; }
    const nowServer = state.serverEpoch + (performance.now() - state.perfAt) / 1000;
    const remaining = state.nextEpoch - nowServer;
    $("countdown").textContent = fmtDuration(remaining);
    if (remaining <= 0 && !state.refetchTimer) {
      state.refetchTimer = setTimeout(() => { state.refetchTimer = null; loadAll(true); }, 4000);
    }
  }

  // ---------- muat data ----------
  async function loadAll(quiet) {
    if (state.loading) return;
    state.loading = true;
    const button = $("refresh-button");
    button.disabled = true;
    try {
      const [s, h] = await Promise.all([api("/api/v1/admin/status"), api("/api/v1/admin/history?limit=20")]);
      if (s.network || h.network) { if (!quiet) toast("Tidak dapat terhubung ke server.", "error"); return; }
      if (s.res.status === 401 || h.res.status === 401) return showLogin("Sesi berakhir. Silakan masuk lagi.");
      if (s.res.ok && s.data) renderStatus(s.data);
      else if (!quiet) toast("Gagal memuat status.", "error");
      if (h.res.ok && h.data) renderHistory(h.data.items || []);
      if (!quiet && s.res.ok) toast("Status diperbarui.", "ok");
    } finally {
      state.loading = false;
      button.disabled = false;
    }
  }

  // ---------- login / logout ----------
  async function onLogin(event) {
    event.preventDefault();
    const button = $("login-button");
    const token = $("token").value;
    const identifier = $("identifier").value.trim();
    if (!token) return;
    button.disabled = true;
    const body = { token };
    if (identifier) body.identifier = identifier;
    const r = await api("/api/v1/admin/login", { method: "POST", body });
    $("token").value = ""; // token tidak dibiarkan di formulir
    button.disabled = false;

    if (r.network) return showLogin("Tidak dapat terhubung ke server.");
    if (r.res.ok && r.data && r.data.csrf_token) {
      state.csrf = r.data.csrf_token;
      $("who").textContent = r.data.identifier || "admin";
      showDash();
      toast("Berhasil masuk.", "ok");
      return loadAll(true);
    }
    const code = r.data && r.data.error && r.data.error.code;
    if (r.res.status === 429) {
      const wait = Number(r.res.headers.get("Retry-After")) || 0;
      const minutes = Math.max(1, Math.ceil(wait / 60));
      return showLogin(`Terlalu banyak percobaan. Coba lagi sekitar ${minutes} menit lagi.`);
    }
    if (code === "UNAUTHORIZED") return showLogin("Token salah.");
    if (r.res.status >= 500) return showLogin("Layanan sementara tidak tersedia. Coba lagi nanti.");
    return showLogin("Permintaan ditolak.");
  }

  async function onLogout() {
    await api("/api/v1/admin/logout", { method: "POST" });
    showLogin("Anda telah keluar.");
  }

  // ---------- mulai ----------
  async function init() {
    $("login-form").addEventListener("submit", onLogin);
    $("logout-button").addEventListener("click", onLogout);
    $("refresh-button").addEventListener("click", () => loadAll(false));
    $("pin-toggle").addEventListener("click", togglePin);
    $("emergency-button").addEventListener("click", openEmergency);
    $("emergency-form").addEventListener("submit", onEmergencySubmit);
    $("emergency-cancel").addEventListener("click", closeEmergency);
    $("emergency-dialog").addEventListener("close", () => { $("emergency-token").value = ""; });
    document.addEventListener("visibilitychange", () => { if (document.hidden) hidePin(); });
    setInterval(tick, 1000);
    setInterval(() => { if (!$("dash-view").hidden) loadAll(true); }, REFRESH_MS);

    const r = await api("/api/v1/admin/session");
    if (r.res && r.res.ok && r.data && r.data.authenticated) {
      state.csrf = r.data.csrf_token;
      $("who").textContent = r.data.identifier || "admin";
      showDash();
      loadAll(true);
    } else {
      showLogin("");
    }
  }

  init();
})();
