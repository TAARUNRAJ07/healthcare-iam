// =============================================================================
// audit.js — Audit Intelligence Center Controller
// =============================================================================

const API = "http://localhost:5000";

let currentFilters = {};
let currentPage = 1;
let totalEvents = 0;
const PAGE_SIZE = 50;
let refreshInterval = null;
let refreshCountdown = 30;
let pendingReviewId = null;
let pendingReviewStatus = null;

// ─── AUTH & TRANSPORT ─────────────────────────────────────────────────────────
function getToken() { return localStorage.getItem("iam_token"); }

function authHeaders() {
    return { "Content-Type": "application/json", "Authorization": "Bearer " + getToken() };
}

async function apiFetch(url, opts = {}) {
    const res = await fetch(API + url, { headers: authHeaders(), ...opts });
    if (res.status === 401) {
        localStorage.clear();
        window.location.href = "index.html";
        throw new Error("Session expired");
    }
    return res.json();
}

function logout() {
    localStorage.removeItem("iam_token");
    localStorage.removeItem("iam_user");
    window.location.href = "index.html";
}

// ─── BOOT ─────────────────────────────────────────────────────────────────────
window.onload = initAuditDashboard;

function initAuditDashboard() {
    // Access control — admin_staff only
    const raw = localStorage.getItem("iam_user");
    if (!raw) { window.location.href = "index.html"; return; }
    try {
        const user = JSON.parse(raw);
        if (user.role !== "admin_staff") {
            alert("Access denied. Audit Intelligence Center is restricted to admin staff.");
            window.location.href = "dashboard.html";
            return;
        }

        // Setup top bar user info
        document.getElementById("user-name").textContent = user.name;
        const initials = user.name.split(' ').map(n => n[0]).join('').substring(0, 2).toUpperCase();
        document.getElementById("user-avatar").textContent = initials;

    } catch {
        window.location.href = "index.html";
        return;
    }

    loadSummaryCards();
    loadEvents({});
    loadBreakGlassQueue();
    startAutoRefresh();
}

// ─── SUMMARY CARDS ────────────────────────────────────────────────────────────
async function loadSummaryCards() {
    try {
        const data = await apiFetch("/api/audit/summary");
        if (!data.success) return;

        const stats = data.stats || {};
        const anom = data.anomalies || {};

        // Total events today
        const today = new Date().toISOString().slice(0, 10);
        const todayCounts = stats.events_by_day || {};
        const todayTotal = todayCounts[today] || 0;

        // Format large numbers with commas
        const formatNum = (num) => new Intl.NumberFormat().format(num);

        document.getElementById("card-total").textContent = formatNum(todayTotal);
        document.getElementById("card-total-sub").textContent = `${formatNum(stats.total_events || 0)} total in log`;

        const deniedToday = stats.denials_today || 0;
        document.getElementById("card-denied").textContent = formatNum(deniedToday);

        const anomTotal = anom.total_anomalies || 0;
        document.getElementById("card-anomaly").textContent = formatNum(anomTotal);
        document.getElementById("card-anomaly-sub").textContent = `${formatNum(anom.critical_count || 0)} HIGH/CRITICAL`;

        if (anomTotal > 0) {
            document.getElementById("card-anomaly-box").style.boxShadow = "0 0 15px rgba(245, 158, 11, 0.4)";
            document.getElementById("card-anomaly-box").classList.add("pulse-bg"); // Defined in dashboard-shell.css
        } else {
            document.getElementById("card-anomaly-box").style.boxShadow = "";
            document.getElementById("card-anomaly-box").classList.remove("pulse-bg");
        }

        const bgData = await apiFetch("/api/audit/breakglass-queue");
        document.getElementById("card-bg").textContent = formatNum(bgData.pending_count || 0);

    } catch (e) { console.error("loadSummaryCards:", e); }
}

// ─── AUDIT EVENTS TABLE ───────────────────────────────────────────────────────
async function loadEvents(filters = {}) {
    currentFilters = filters;
    const offset = (currentPage - 1) * PAGE_SIZE;
    const params = new URLSearchParams({ limit: PAGE_SIZE, offset, ...filters });

    // strip empty values
    for (const [k, v] of [...params.entries()]) {
        if (!v || v === "false") params.delete(k);
    }

    const tbody = document.getElementById("event-tbody");
    tbody.innerHTML = `<tr><td colspan="8"><div class="loading-state h-32 flex-col justify-center"><div class="spinner"></div><span class="text-muted mt-2">Fetching logs...</span></div></td></tr>`;
    document.getElementById("loading-bar").style.display = "block";

    try {
        const data = await apiFetch("/api/audit/events?" + params.toString());
        document.getElementById("loading-bar").style.display = "none";

        if (!data.success) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-center p-8 text-danger bg-danger-light">Error loading events.</td></tr>';
            return;
        }

        totalEvents = data.total || 0;
        const events = data.events || [];

        if (events.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-center p-8 text-muted">No events match your current filters.</td></tr>';
        } else {
            tbody.innerHTML = events.map(buildEventRow).join("");
        }

        // Pagination info
        const start = offset + 1;
        const end = Math.min(offset + events.length, totalEvents);

        document.getElementById("page-info").textContent = `Showing ${start}–${end} of ${totalEvents}`;
        document.getElementById("table-info").textContent = `${totalEvents} events`;

        document.getElementById("btn-prev").disabled = currentPage <= 1;
        document.getElementById("btn-next").disabled = end >= totalEvents;
        document.getElementById("page-input").value = currentPage;

    } catch (e) {
        document.getElementById("loading-bar").style.display = "none";
        console.error("loadEvents:", e);
    }
}

function buildEventRow(e) {
    const ts = formatTimestamp(e.timestamp);
    const typeBadge = eventTypeBadge(e.event_type);

    let outcome = `<span class="text-muted">${escHtml(e.outcome || "—")}</span>`;
    if (e.outcome === "GRANTED") outcome = `<span class="text-success font-600">&#10003; GRANTED</span>`;
    if (e.outcome === "DENIED") outcome = `<span class="text-danger font-600">&#10007; DENIED</span>`;

    const flags = (e.anomaly_flags || []);
    const anomCell = flags.length
        ? flags.map(f => `<span class="text-warning text-xs font-600" title="${escHtml(f)}">&#9888;&#65039; ${escHtml(f)}</span>`).join(" ")
        : "—";

    let borderClass = "";
    if (flags.length) borderClass = "border-l-4 border-[var(--warning)]";
    else if (e.is_breakglass) borderClass = "border-l-4 border-[var(--breakglass)]";

    const user = escHtml(e.username || "—");
    const userCell = e.username
        ? `<button class="btn btn-ghost btn-xs text-primary underline" onclick="event.stopPropagation(); showUserActivity('${escHtml(e.username)}')">${user}</button>`
        : "—";

    const safeData = escHtml(JSON.stringify(e));

    return `<tr class="cursor-pointer hover:bg-[rgba(255,255,255,0.02)] transition-colors ${borderClass}" onclick="showEventDetail(${safeData})">
        <td class="font-mono text-xs text-muted whitespace-nowrap">${ts}</td>
        <td>${typeBadge}</td>
        <td>${userCell}</td>
        <td><span class="badge badge-muted">${escHtml(e.role || "—")}</span></td>
        <td class="truncate max-w-[150px]" title="${escHtml(e.action || "")}">${escHtml(e.action || "—")}</td>
        <td class="truncate max-w-[180px] font-mono text-xs text-secondary" title="${escHtml(e.resource || "")}">${escHtml(e.resource || "—")}</td>
        <td>${outcome}</td>
        <td>${anomCell}</td>
    </tr>`;
}

function eventTypeBadge(type) {
    if (!type) return `<span class="badge badge-muted">—</span>`;

    // Abstract the event types to our 4 core UI colors
    const colors = {
        "LOGIN_SUCCESS": "success", "MFA_SUCCESS": "success", "ACCESS_GRANTED": "blue",
        "LOGIN_FAILED": "danger", "MFA_FAILED": "danger", "ACCESS_DENIED": "danger", "PERMISSION_DENIED": "danger", "SESSION_EXPIRED": "danger",
        "BREAKGLASS_ACTIVATED": "breakglass", "ANOMALY_FLAGGED": "warning",
        "LOGOUT": "muted", "RECORD_MODIFIED": "purple"
    };

    const color = colors[type] || "muted";
    // Check if it's the exact breakglass color so we don't accidentally use bg-breakglass-light which doesn't exist
    if (color === "breakglass") {
        return `<span class="badge font-mono text-[10px]" style="background:rgba(255,107,53,0.15); color:var(--breakglass); border:1px solid rgba(255,107,53,0.3);">${escHtml(type)}</span>`;
    }

    return `<span class="badge badge-${color} font-mono text-[10px] bg-${color}-light border border-[var(--${color})] border-opacity-30">${escHtml(type)}</span>`;
}

// ─── EVENT DETAILS PANEL ──────────────────────────────────────────────────────
function showEventDetail(eventData) {
    let e = typeof eventData === "string" ? JSON.parse(eventData) : eventData;

    const grid = document.getElementById("detail-grid");
    const panel = document.getElementById("detail-panel");

    const ordered = [
        "event_id", "timestamp", "event_type", "user_id", "username", "role", "department",
        "action", "resource", "resource_type", "outcome", "http_method", "http_status",
        "ip_address", "user_agent", "patient_id", "is_breakglass", "breakglass_justification",
        "session_token_type", "anomaly_flags", "duration_ms"
    ];

    const rows = ordered.map(k => {
        if (!(k in e)) return "";
        const val = e[k];

        let disp = escHtml(String(val));
        if (val === null) disp = '<span class="text-muted italic">null</span>';
        else if (Array.isArray(val)) disp = escHtml(JSON.stringify(val));

        // Emphasize the key value
        if (k === "outcome" && val === "DENIED") disp = `<span class="text-danger font-600">${disp}</span>`;
        if (k === "outcome" && val === "GRANTED") disp = `<span class="text-success font-600">${disp}</span>`;
        if (k === "anomaly_flags" && Array.isArray(val) && val.length > 0) disp = `<span class="text-warning font-600">${disp}</span>`;
        if (k === "is_breakglass" && val === true) disp = `<span class="text-breakglass font-600">TRUE</span>`;

        return `<div class="p-2 rounded bg-[rgba(255,255,255,0.02)] flex gap-2 overflow-hidden items-center border border-[var(--border-subtle)]">
            <div class="text-[10px] uppercase text-muted font-600 min-w-[120px] shrink-0">${escHtml(k)}</div>
            <div class="text-xs font-mono text-primary truncate" title="${escHtml(String(val))}">${disp}</div>
        </div>`;
    }).join("");

    grid.innerHTML = rows;
    panel.classList.remove("hidden");
    panel.scrollIntoView({ behavior: "smooth", block: "center" });
}

function closeDetail() {
    document.getElementById("detail-panel").classList.add("hidden");
}

// ─── FILTERS & PAGINATION ─────────────────────────────────────────────────────
function applyFilters() {
    currentPage = 1;
    const filters = {
        role: document.getElementById("f-role").value,
        outcome: document.getElementById("f-outcome").value,
        event_type: document.getElementById("f-type").value,
        date_from: document.getElementById("f-from").value,
        date_to: document.getElementById("f-to").value
    };

    if (document.getElementById("f-anomaly").checked) filters.anomaly_only = "true";
    if (document.getElementById("f-bg").checked) filters.breakglass_only = "true";

    loadEvents(filters);
    closeDetail();
}

function clearFilters() {
    document.getElementById("f-role").value = "";
    document.getElementById("f-outcome").value = "";
    document.getElementById("f-type").value = "";
    document.getElementById("f-from").value = "";
    document.getElementById("f-to").value = "";
    document.getElementById("f-anomaly").checked = false;
    document.getElementById("f-bg").checked = false;

    currentPage = 1;
    currentFilters = {};
    loadEvents({});
    closeDetail();
}

function changePage(delta) {
    const maxPage = Math.ceil(totalEvents / PAGE_SIZE);
    currentPage = Math.max(1, Math.min(currentPage + delta, maxPage));
    loadEvents(currentFilters);
    closeDetail();
}

function jumpToPage() {
    const val = parseInt(document.getElementById("page-input").value, 10);
    if (!isNaN(val) && val >= 1) {
        currentPage = val;
        loadEvents(currentFilters);
        closeDetail();
    }
}

// ─── BREAK-GLASS QUEUE ────────────────────────────────────────────────────────
async function loadBreakGlassQueue() {
    try {
        const data = await apiFetch("/api/breakglass/review-queue");
        const reviews = data.reviews || [];
        const count = data.pending_count || 0;

        document.getElementById("bg-title").textContent = `🚨 Compliance Review Queue (${count})`;

        const tbody = document.getElementById("bg-tbody");
        if (reviews.length === 0) {
            tbody.innerHTML = '<tr><td colspan="3" class="text-center p-8 text-muted border-t border-[var(--border-subtle)]">All caught up! No pending reviews.</td></tr>';
            return;
        }

        tbody.innerHTML = reviews.map(r => {
            const activated = formatTimestamp(r.activated_at);
            const just = escHtml((r.justification || "").substring(0, 50)) +
                (r.justification && r.justification.length > 50 ? "…" : "");

            return `<tr class="border-t border-[var(--border-subtle)] bg-[rgba(255,107,53,0.02)]">
                <td class="align-top py-3 pl-4">
                    <div class="font-600 text-primary mb-1">${escHtml(r.username || r.user_id)}</div>
                    <div class="text-[10px] uppercase font-mono text-muted">${escHtml(r.role || "—")} &middot; <span class="tracking-tighter">${escHtml(r.ip_address || "—")}</span></div>
                </td>
                <td class="align-top py-3 text-secondary text-sm" title="${escHtml(r.justification || "")}">
                    <div class="font-mono text-[10px] text-muted mb-1">${activated}</div>
                    ${just}
                </td>
                <td class="align-top py-3 pr-4 text-right whitespace-nowrap">
                    <button class="btn btn-ghost btn-sm text-success border border-[var(--success)] mr-1" onclick="reviewBreakGlass('${escHtml(r.review_id)}','APPROVED')">&#10003;</button>
                    <button class="btn btn-ghost btn-sm text-danger border border-[var(--danger)]" onclick="reviewBreakGlass('${escHtml(r.review_id)}','ESCALATED')">&#9888;&#65039;</button>
                </td>
            </tr>`;
        }).join("");
    } catch (e) {
        console.error("loadBreakGlassQueue:", e);
    }
}

function reviewBreakGlass(reviewId, status) {
    pendingReviewId = reviewId;
    pendingReviewStatus = status;

    const title = document.getElementById("modal-title");
    const confirm = document.getElementById("modal-confirm");

    if (status === "APPROVED") {
        title.innerHTML = "<span class='text-success'>&#10003; Approve Emergency Access</span>";
        confirm.className = "btn w-full text-white bg-[var(--success)] hover:bg-[var(--success)] hover:opacity-80";
        confirm.textContent = "Confirm Approval";
    } else {
        title.innerHTML = "<span class='text-danger'>&#9888;&#65039; Escalate to Compliance Officer</span>";
        confirm.className = "btn w-full btn-danger";
        confirm.textContent = "Confirm Escalation";
    }

    document.getElementById("modal-notes").value = "";
    document.getElementById("review-modal").style.display = "flex";
}

async function confirmReview() {
    const notes = document.getElementById("modal-notes").value.trim();
    if (!notes) { showToast("Please enter review notes.", "error"); return; }

    document.getElementById("modal-confirm").disabled = true;
    document.getElementById("modal-confirm").innerHTML = '<span class="spinner"></span> Processing...';

    try {
        const data = await apiFetch(`/api/breakglass/review/${pendingReviewId}`, {
            method: "POST",
            body: JSON.stringify({ status: pendingReviewStatus, notes })
        });

        closeModal();
        if (data.success) {
            showToast("Review submitted successfully.", "success");
            loadBreakGlassQueue();
            loadSummaryCards();
        } else {
            showToast("Review failed: " + (data.error || "Unknown error"), "error");
        }
    } catch (e) {
        closeModal();
        showToast("Network error executing review.", "error");
    }
}

function closeModal() {
    document.getElementById("review-modal").style.display = "none";
    document.getElementById("modal-confirm").disabled = false;
    pendingReviewId = pendingReviewStatus = null;
}

// ─── USER ACTIVITY PANEL (OFF-CANVAS) ─────────────────────────────────────────
async function showUserActivity(userId) {
    document.getElementById("panel-title").textContent = `Activity: ${userId}`;
    document.getElementById("panel-body").innerHTML = '<div class="loading-state"><div class="spinner"></div><span class="text-muted mt-4">Generating context report...</span></div>';

    document.getElementById("user-overlay").style.display = "block";

    // Tiny delay to ensure display block has rendered before sliding in
    setTimeout(() => {
        document.getElementById("user-panel").style.right = "0";
    }, 10);

    try {
        const data = await apiFetch(`/api/audit/user/${encodeURIComponent(userId)}`);
        const r = data.report || {};
        const stats = r.summary || {};

        const statHtml = (v, l, c) => `
            <div class="card p-3 text-center border-${c}">
                <div class="font-display font-700 text-${c} text-2xl mb-1">${v || 0}</div>
                <div class="text-[10px] uppercase font-600 text-muted tracking-wide">${l}</div>
            </div>`;

        document.getElementById("panel-body").innerHTML = `
            <div class="grid grid-cols-2 gap-3 mb-6">
                ${statHtml(stats.total_events, 'Total Events', 'primary')}
                ${statHtml(stats.denied_count, 'Blocks', 'danger')}
                ${statHtml(stats.breakglass_count, 'Break-Glass', 'breakglass')}
                ${statHtml(stats.anomaly_count, 'Anomalies', 'warning')}
            </div>
            
            <h3 class="text-xs uppercase font-600 tracking-wide text-secondary mb-3 mt-8 border-b border-[var(--border-subtle)] pb-2">Recent Timeline (Last 10)</h3>
            
            <div class="flex-col gap-2">
                ${(r.recent_events || []).slice(0, 10).map(ev => `
                    <div class="p-2 border border-[var(--border-subtle)] rounded bg-[rgba(255,255,255,0.01)] flex items-center justify-between">
                        <div>
                            <div class="mb-1">${eventTypeBadge(ev.event_type)}</div>
                            <div class="font-mono text-[10px] text-muted">${formatTimestamp(ev.timestamp)}</div>
                        </div>
                        <div class="text-right">
                            <div class="text-xs text-primary max-w-[150px] truncate" title="${escHtml(ev.action)}">${escHtml(ev.action)}</div>
                            <div class="text-[10px] font-600 mt-1 ${ev.outcome === 'GRANTED' ? 'text-success' : 'text-danger'}">${ev.outcome}</div>
                        </div>
                    </div>
                `).join("")}
            </div>
        `;
    } catch (e) {
        document.getElementById("panel-body").innerHTML = `<div class="p-6 text-center text-danger border border-danger bg-danger-light rounded mt-4">Error loading actor report.</div>`;
    }
}

function closeUserPanel() {
    document.getElementById("user-panel").style.right = "-500px";
    setTimeout(() => {
        document.getElementById("user-overlay").style.display = "none";
        document.getElementById("panel-body").innerHTML = ""; // clean up
    }, 300);
}

// ─── TICKER & AUTO-REFRESH ────────────────────────────────────────────────────
function startAutoRefresh() {
    refreshCountdown = 30;
    updateRefreshCounter();
    updateLiveAnomalyFeed();

    refreshInterval = setInterval(() => {
        refreshCountdown--;
        updateRefreshCounter();

        if (refreshCountdown <= 0) {
            refreshCountdown = 30;
            if (document.visibilityState === "visible") {
                loadSummaryCards();
                loadEvents(currentFilters);
                loadBreakGlassQueue();
                updateLiveAnomalyFeed();
            }
        }
    }, 1000);
}

function updateRefreshCounter() {
    const el = document.getElementById("refresh-counter");
    if (el) el.textContent = `Auto-refresh in ${refreshCountdown}s`;
}

async function updateLiveAnomalyFeed() {
    try {
        const data = await apiFetch("/api/audit/live-anomalies");
        if (!data.success) return;

        const anomalies = data.anomalies || [];
        const ticker = document.getElementById("live-anomaly-ticker");
        if (!ticker) return;

        if (anomalies.length === 0) {
            ticker.innerHTML = '<span class="text-xs text-muted font-600 uppercase tracking-widest">&#11044; System Optimal. No live anomalies.</span>';
            return;
        }

        ticker.innerHTML = anomalies.slice(0, 5).map(a =>
            `<span class="badge border border-[var(--warning)] bg-[rgba(245,158,11,0.15)] text-[var(--warning)] font-mono text-[10px] shrink-0 mr-2 flex items-center gap-1">
                &#9888;&#65039; ${escHtml((a.anomaly_flags || [])[0] || "CRITICAL")} 
                <span class="text-white opacity-50">&middot;</span> 
                ${escHtml(a.username || "UNKNOWN")} 
                <span class="text-white opacity-50">&middot;</span> 
                ${new Date(a.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
            </span>`
        ).join("");
    } catch (e) { }
}

// ─── UTILITIES & EXPORT ───────────────────────────────────────────────────────
function formatTimestamp(ts) {
    if (!ts) return "—";
    try {
        const d = new Date(ts);
        const y = d.getFullYear();
        const m = String(d.getMonth() + 1).padStart(2, '0');
        const dt = String(d.getDate()).padStart(2, '0');
        const time = d.toTimeString().split(' ')[0]; // HH:MM:SS
        return `${y}-${m}-${dt} ${time}`;
    } catch { return ts; }
}

function escHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function showToast(message, type = "info") {
    var container = document.getElementById("toast-container");
    if (!container) return; // Fallback missing in SOC

    var toast = document.createElement("div");

    let cssType = "info";
    let icon = "💬";
    if (type === "error" || type === "danger") { cssType = "danger"; icon = "❌"; }
    else if (type === "success") { cssType = "success"; icon = "✅"; }
    else if (type === "warning") { cssType = "warning"; icon = "⚠️"; }

    toast.className = `toast toast-${cssType} flex items-center gap-2`;
    toast.innerHTML = `<span>${icon}</span> <span>${message}</span>`;

    container.appendChild(toast);

    setTimeout(() => toast.classList.add('removing'), 4000);
    setTimeout(() => toast.remove(), 4300);
}

async function exportEvents() {
    try {
        const params = new URLSearchParams({ ...currentFilters, limit: 1000, offset: 0 }); // Fetch up to 1000 for export
        for (const [k, v] of [...params.entries()]) {
            if (!v || v === "false") params.delete(k);
        }

        showToast("Generating JSON export...", "info");
        const data = await apiFetch("/api/audit/events?" + params.toString());
        const events = data.events || [];

        const blob = new Blob([JSON.stringify(events, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const ts = new Date().toISOString().replace(/[:.]/g, "-");

        const a = document.createElement("a");
        a.href = url;
        a.download = `SecureHealth_Audit_Export_${ts}.json`;
        a.click();
        URL.revokeObjectURL(url);

        showToast("Export complete.", "success");
    } catch (e) {
        showToast("Export failed: " + e.message, "error");
    }
}
