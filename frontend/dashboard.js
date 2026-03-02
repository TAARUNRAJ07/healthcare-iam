// =============================================================================
// dashboard.js — SecureHealth IAM Dashboard Controller
// =============================================================================

const API = "http://localhost:5000";

// Role → sections mapping
const SECTION_CONFIG = {
    doctor: [
        { id: "patients", label: "Patients", icon: "👥", endpoint: "/api/patients", permission: "view_patient_records" },
        { id: "records", label: "Clinical Records", icon: "📋", endpoint: "/api/records", permission: "view_patient_records" },
        { id: "prescriptions", label: "Prescriptions", icon: "💊", endpoint: "/api/prescriptions", permission: "view_patient_records" },
        { id: "lab-reports", label: "Lab Reports", icon: "🔬", endpoint: "/api/lab-reports", permission: "view_lab_reports" }
    ],
    nurse: [
        { id: "patients", label: "My Patients", icon: "👥", endpoint: "/api/patients", permission: "view_patient_records" },
        { id: "lab-reports", label: "Lab Reports", icon: "🔬", endpoint: "/api/lab-reports", permission: "view_lab_reports" },
        { id: "prescriptions", label: "Medications", icon: "💊", endpoint: "/api/prescriptions", permission: "view_patient_records" }
    ],
    lab_tech: [
        { id: "lab-requests", label: "Lab Requests", icon: "📥", endpoint: "/api/lab-requests", permission: "view_lab_requests" },
        { id: "lab-reports", label: "Completed Reports", icon: "📄", endpoint: "/api/lab-reports", permission: "view_lab_reports" }
    ],
    admin_staff: [
        { id: "billing", label: "Billing", icon: "💰", endpoint: "/api/billing", permission: "view_billing" },
        { id: "appointments", label: "Appointments", icon: "📅", endpoint: "/api/appointments", permission: "manage_appointments" },
        { id: "demographics", label: "Demographics", icon: "👤", endpoint: "/api/demographics", permission: "view_patient_demographics" }
    ],
    patient: [
        { id: "my-records", label: "My Records", icon: "📋", endpoint: "/api/my-records", permission: "view_own_records" }
    ]
};

const SUMMARY_ICONS = {
    patients_assigned: "👥", active_prescriptions: "💊", pending_lab_requests: "🔬",
    upcoming_appointments: "📅", active_medications: "💊", pending_vitals_count: "📊",
    pending_requests: "📥", in_progress_requests: "⚙️", stat_requests: "🚨",
    completed_reports: "✅", total_scheduled_appointments: "📅", overdue_billing_count: "⚠️",
    pending_insurance_claims: "📋", total_patients: "👥", next_appointment: "📅",
    pending_lab_results: "🔬"
};

const ROLE_COLORS = {
    "doctor": "var(--role-doctor)",
    "nurse": "var(--role-nurse)",
    "lab_tech": "var(--role-lab)",
    "admin_staff": "var(--role-admin)",
    "patient": "var(--role-patient)"
};

let currentUser = null;
let currentToken = null;
let timerInterval = null;
let bgCountdownInterval = null;
let pendingRiskyAction = null;

// ─── INIT ─────────────────────────────────────────────────────────────────

window.onload = initDashboard;

async function initDashboard() {
    currentToken = localStorage.getItem("iam_token");
    if (!currentToken) { redirectToLogin(); return; }

    try {
        currentUser = JSON.parse(localStorage.getItem("iam_user"));
    } catch (e) { redirectToLogin(); return; }
    if (!currentUser) { redirectToLogin(); return; }

    const check = await apiFetch("/auth/me");
    if (!check.ok) { redirectToLogin(); return; }

    // Init visual theme based on role
    document.documentElement.style.setProperty('--role-active', ROLE_COLORS[currentUser.role] || "var(--accent-primary)");

    // Populate user pill
    document.getElementById("user-name").textContent = currentUser.name;
    const badge = document.getElementById("role-badge");
    badge.textContent = currentUser.role_label;

    // Set custom avatar initials
    const initials = currentUser.name.split(' ').map(n => n[0]).join('').substring(0, 2).toUpperCase();
    document.getElementById("user-avatar").textContent = initials;
    document.getElementById("user-avatar").style.background = `rgba(255,255,255,0.08)`;
    document.getElementById("user-avatar").style.color = `var(--role-active)`;
    document.getElementById("user-avatar").style.border = `1px solid var(--role-active)`;

    // Sidebar
    const sections = SECTION_CONFIG[currentUser.role] || [];
    buildSidebar(sections, currentUser.role);

    startTokenTimer();
    fetchSummary();

    if (sections.length > 0) loadSection(sections[0]);

    loadShiftStatus();
    setInterval(loadShiftStatus, 5 * 60 * 1000);
}

// ─── SHIFT & SIDEBAR ──────────────────────────────────────────────────────

async function loadShiftStatus() {
    try {
        var res = await apiFetch("/api/abac/shift-status");
        if (res.ok && res.data) {
            var badge = document.getElementById("shift-badge");

            if (res.data.on_shift) {
                badge.innerHTML = `<span class="status-dot online"></span> ${res.data.shift_label || 'On-Shift'} (<span class="font-mono">${res.data.hour_utc}:00 UTC</span>)`;
                badge.className = "badge badge-success";
            } else {
                badge.innerHTML = `<span class="status-dot offline"></span> Off-Shift (<span class="font-mono">${res.data.hour_utc}:00 UTC</span>)`;
                badge.className = "badge badge-danger";
            }
        }
    } catch (e) { }
}

function buildSidebar(sections, role) {
    const sidebar = document.getElementById("sidebar");
    sidebar.innerHTML = '<div class="sidebar-label text-xs uppercase text-muted font-600 px-4 mb-2 tracking-wide">Navigation</div>';

    sections.forEach(function (sec) {
        const btn = document.createElement("button");
        btn.className = "sidebar-nav-btn";
        btn.id = "nav-" + sec.id;
        btn.innerHTML = `<span class="opacity-70">${sec.icon}</span> <span class="font-600">${sec.label}</span>`;
        btn.onclick = function () { loadSection(sec); };
        sidebar.appendChild(btn);
    });

    // Break-glass footer
    const divider = document.createElement("div");
    divider.className = "divider my-4 mx-4";
    sidebar.appendChild(divider);

    const bgBtn = document.createElement("button");
    bgBtn.className = "sidebar-nav-btn text-danger bg-hidden";
    bgBtn.id = "breakglass-link";
    bgBtn.style.color = "var(--danger)";
    bgBtn.innerHTML = `<span>🔓</span> <span class="font-600">Break Glass...</span>`;
    bgBtn.onclick = openBreakGlassModal;
    sidebar.appendChild(bgBtn);
}

// ─── LOAD SECTION ─────────────────────────────────────────────────────────

async function loadSection(sectionConfig) {
    // Nav highlight
    document.querySelectorAll(".sidebar-nav-btn").forEach(function (el) { el.classList.remove("active"); });
    var navEl = document.getElementById("nav-" + sectionConfig.id);
    if (navEl) navEl.classList.add("active");

    // Header updates
    document.getElementById("page-title").textContent = sectionConfig.label;
    document.getElementById("page-subtitle").textContent = "Loading...";

    const area = document.getElementById("data-section-area");
    area.innerHTML = `
        <div class="card p-6 flex-col items-center justify-center min-h-[300px]">
            <span class="spinner"></span>
            <span class="text-muted mt-4 font-600 uppercase text-xs tracking-wide">Fetching secure data...</span>
        </div>`;

    document.getElementById("loading-bar").style.display = "block";

    const result = await apiFetch(sectionConfig.endpoint);

    document.getElementById("loading-bar").style.display = "none";

    if (!result.ok) {
        if (result.status === 403) {
            handleAccessDenied(result.data, area);
        } else {
            area.innerHTML = `<div class="card bg-danger-light p-6">
                <h3 class="text-danger m-0 mb-2">⚠️ Error</h3><p class="text-muted text-sm m-0">Failed to load data. Please try again.</p>
            </div>`;
        }
        return;
    }

    renderSection(sectionConfig.id, result.data);
}

function handleAccessDenied(denial, area) {
    var code = denial.code || "PERMISSION_DENIED";
    var suggestion = denial.suggestion || "";
    var abacCtx = denial.abac_context || null;

    var ctxHtml = "";
    if (abacCtx) {
        ctxHtml = `
            <div class="mt-4 p-4 card bg-elevated text-left">
                <div class="text-xs uppercase text-muted font-600 tracking-wide mb-2">ABAC Evaluation Context</div>
                <div class="grid grid-cols-2 gap-2 text-sm text-secondary font-mono">
                    <div>> HOUR_UTC: <span class="text-primary">${abacCtx.hour_utc}:00</span></div>
                    <div>> SHIFT: <span class="text-primary">${abacCtx.shift_status || 'OFF'}</span></div>
                    <div>> ROLE: <span class="text-primary">${abacCtx.role}</span></div>
                    <div>> AUTH_LEVEL: <span class="text-primary">${abacCtx.is_breakglass ? 'EMERGENCY' : 'STANDARD'}</span></div>
                </div>
            </div>`;
    }

    var bgHtml = (code === "OUT_OF_SHIFT" && suggestion)
        ? `<div class="mt-4 p-4 border border-[var(--border-subtle)] bg-[rgba(255,107,53,0.05)] rounded-md text-left">
             <div class="text-xs uppercase font-600 mb-1" style="color:var(--breakglass);">Remediation Possible</div>
             <p class="text-secondary text-sm m-0 mb-3">${suggestion}</p>
             <button onclick="openBreakGlassModal()" class="btn btn-breakglass btn-sm w-fit">Activate Break-Glass &rarr;</button>
           </div>`
        : "";

    area.innerHTML = `
        <div class="card p-8 text-center max-w-[600px] mx-auto mt-8 border-danger">
            <div class="mb-4"><svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--danger)" stroke-width="1.5"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg></div>
            <h2 class="font-display font-700 text-danger m-0 mb-2" style="font-size:1.5rem;">Access Denied</h2>
            <p class="text-primary text-sm m-0 mb-4">${denial.error || 'You do not have permission for this resource.'}</p>
            <div class="badge badge-muted mb-2 font-mono">${code}</div>
            ${ctxHtml}
            ${bgHtml}
        </div>`;
    document.getElementById("page-subtitle").textContent = "Access Check Failed";
}

// ─── API FETCH ────────────────────────────────────────────────────────────

async function apiFetch(endpoint, method, body) {
    method = method || "GET";
    var token = localStorage.getItem("iam_token");
    var opts = {
        method: method,
        headers: { "Authorization": "Bearer " + token, "Content-Type": "application/json" }
    };
    if (body) opts.body = JSON.stringify(body);

    try {
        var resp = await fetch(API + endpoint, opts);
        var data = null;
        try { data = await resp.json(); } catch (e) { }

        if (resp.status === 401) {
            localStorage.removeItem("iam_token");
            localStorage.removeItem("iam_user");
            window.location.href = "auth.html";
            return { ok: false, status: 401, data: data };
        }

        return { ok: resp.ok, status: resp.status, data: data };
    } catch (err) {
        showToast("Cannot connect to remote IAM server.");
        return { ok: false, status: 0, data: null };
    }
}

// ─── RENDER ROUTER ────────────────────────────────────────────────────────

function renderSection(sectionId, data) {
    var map = {
        "patients": function () { renderPatientsTable(data.patients, data.count, data.role_note); },
        "records": function () { renderRecordsTable(data.records, data.count); },
        "prescriptions": function () { renderPrescriptionsTable(data.prescriptions, data.count); },
        "lab-requests": function () { renderLabRequestsTable(data.lab_requests, data.count, data.pending_count, data.stat_count); },
        "lab-reports": function () { renderLabReportsTable(data.lab_reports, data.count); },
        "billing": function () { renderBillingTable(data.billing, data.count, data.total_outstanding); },
        "appointments": function () { renderAppointmentsTable(data.appointments, data.count, data.upcoming_count); },
        "demographics": function () { renderDemographicsTable(data.demographics, data.count); },
        "my-records": function () { renderMyRecords(data); }
    };
    if (map[sectionId]) map[sectionId]();
}

// ─── TABLE BUILDER ────────────────────────────────────────────────────────

function buildTable(columns, rows) {
    var statClasses = {
        "Admitted": "badge-success", "Active": "badge-success", "Paid": "badge-success", "Normal": "badge-success", "Completed": "badge-success",
        "Pending": "badge-warning", "In Progress": "badge-warning", "Urgent": "badge-warning",
        "Overdue": "badge-danger", "Abnormal - review required": "badge-danger", "STAT": "badge-danger",
        "Discharged": "badge-muted", "Routine": "badge-muted", "Scheduled": "badge-blue"
    };

    var html = '<div class="card p-0 overflow-hidden"><table class="data-table"><thead><tr>';
    columns.forEach(function (c) { html += "<th>" + c + "</th>"; });
    html += "</tr></thead><tbody>";

    rows.forEach(function (row) {
        html += "<tr>";
        row.forEach(function (cell) {
            if (cell === null || cell === undefined) cell = "—";
            var cellStr = String(cell);

            // Check if it looks like a button chunk (hacky but works for demo)
            if (cellStr.indexOf("<button") !== -1) {
                html += "<td>" + cellStr + "</td>";
                return;
            }

            var cls = statClasses[cellStr];
            if (cls !== undefined) {
                html += `<td><span class="badge ${cls}"><span class="status-dot"></span>${cellStr}</span></td>`;
            } else {
                html += "<td>" + cellStr + "</td>";
            }
        });
        html += "</tr>";
    });

    html += "</tbody></table></div>";
    return html;
}

function setCount(n) {
    document.getElementById("page-subtitle").textContent = `${n} records found`;
}

// ─── RENDERERS ────────────────────────────────────────────────────────────

function renderPatientsTable(patients, count, roleNote) {
    var area = document.getElementById("data-section-area");
    if (!patients || patients.length === 0) {
        area.innerHTML = '<div class="card p-6 text-center text-muted">No patients found.</div>';
        return;
    }
    setCount(count);
    var hasClinical = patients[0].blood_type !== undefined;
    var columns, rows;
    if (hasClinical) {
        columns = ["ID", "Name", "Department", "Status", "Admission", "Blood Type", "Allergies"];
        rows = patients.map(function (p) {
            return [p.id, p.full_name, p.department, p.status, p.admission_date,
            p.blood_type || "—", (p.allergies && p.allergies.length ? p.allergies.join(", ") : "None")];
        });
    } else {
        columns = ["ID", "Name", "Department", "Status", "Admission"];
        rows = patients.map(function (p) {
            return [p.id, p.full_name, p.department, p.status, p.admission_date];
        });
    }
    area.innerHTML = (roleNote ? `<div class="badge badge-muted mb-4 font-mono">${roleNote}</div>` : '') + buildTable(columns, rows);
}

function renderRecordsTable(records, count) {
    var area = document.getElementById("data-section-area");
    if (!records || records.length === 0) { area.innerHTML = '<div class="card p-6 text-center text-muted">No records found.</div>'; return; }
    setCount(count);
    var columns = ["Record ID", "Patient", "Date", "Diagnosis", "Chief Complaint", "BP", "HR", "Psych"];
    var rows = records.map(function (r) {
        return [r.id, r.patient_id, r.date, r.diagnosis, r.chief_complaint, r.vitals ? r.vitals.blood_pressure : "—", r.vitals ? r.vitals.heart_rate : "—", r.is_psychiatric ? "Yes" : "No"];
    });
    area.innerHTML = buildTable(columns, rows);
}

function renderPrescriptionsTable(prescriptions, count) {
    var area = document.getElementById("data-section-area");
    if (!prescriptions || prescriptions.length === 0) { area.innerHTML = '<div class="card p-6 text-center text-muted">No prescriptions found.</div>'; return; }
    setCount(count);
    var isDoctor = currentUser && currentUser.role === "doctor";
    var columns = ["Rx ID", "Patient", "Medication", "Dosage", "Duration", "Status", "Refills"];
    if (isDoctor) columns.push("Action");
    var rows = prescriptions.map(function (rx) {
        var row = [rx.id, rx.patient_id, rx.medication, rx.dosage, rx.duration, rx.status, rx.refills_remaining];
        if (isDoctor) {
            row.push(`<button onclick="initiateRiskyAction('write_prescription', '${rx.id}')" class="btn btn-ghost btn-xs whitespace-nowrap">
                New Rx ${getRiskBadge('write_prescription')}
            </button>`);
        }
        return row;
    });
    area.innerHTML = buildTable(columns, rows);
}

function renderLabRequestsTable(requests, count, pending, stat) {
    var area = document.getElementById("data-section-area");
    if (!requests || requests.length === 0) { area.innerHTML = '<div class="card p-6 text-center text-muted">No lab requests found.</div>'; return; }
    setCount(count);
    var meta = `<div class="flex gap-4 mb-4">
        <div class="badge badge-warning">Pending: ${pending || 0}</div>
        <div class="badge badge-danger">STAT: ${stat || 0}</div>
    </div>`;
    var columns = ["LR ID", "Patient", "Test", "Urgency", "Requested", "Status", "Notes"];
    var rows = requests.map(function (lr) { return [lr.id, lr.patient_id, lr.test_name, lr.urgency, lr.requested_date, lr.status, lr.notes]; });
    area.innerHTML = meta + buildTable(columns, rows);
}

function renderLabReportsTable(reports, count) {
    var area = document.getElementById("data-section-area");
    if (!reports || reports.length === 0) { area.innerHTML = '<div class="card p-6 text-center text-muted">No lab reports found.</div>'; return; }
    setCount(count);
    var columns = ["Report ID", "Patient", "Test", "Interpretation", "Report Date", "Verified"];
    var rows = reports.map(function (lr) { return [lr.id, lr.patient_id, lr.test_name, lr.interpretation, lr.report_date, lr.verified ? "Yes" : "No"]; });
    area.innerHTML = buildTable(columns, rows);
}

function renderBillingTable(billing, count, outstanding) {
    var area = document.getElementById("data-section-area");
    if (!billing || billing.length === 0) { area.innerHTML = '<div class="card p-6 text-center text-muted">No billing records found.</div>'; return; }
    setCount(count);
    var meta = `<div class="badge badge-danger mb-4 text-sm font-display px-3 py-1">Total Outstanding: $${outstanding.toLocaleString()}</div>`;
    var columns = ["Bill ID", "Patient", "Total", "Insurance", "Coverage %", "Patient Due", "Status", "Date"];
    var rows = billing.map(function (b) { return [b.id, b.patient_id, "$" + b.total_amount.toLocaleString(), b.insurance_provider, b.insurance_coverage_percent + "%", "$" + b.patient_due.toLocaleString(), b.status, b.invoice_date]; });
    area.innerHTML = meta + buildTable(columns, rows);
}

function renderAppointmentsTable(appointments, count, upcoming) {
    var area = document.getElementById("data-section-area");
    if (!appointments || appointments.length === 0) { area.innerHTML = '<div class="card p-6 text-center text-muted">No appointments found.</div>'; return; }
    setCount(count);
    var columns = ["Apt ID", "Patient", "Doctor", "Date", "Time", "Type", "Status", "Notes"];
    var rows = appointments.map(function (a) { return [a.id, a.patient_id, a.doctor_id, a.date, a.time, a.type, a.status, a.notes]; });
    area.innerHTML = buildTable(columns, rows);
}

function renderDemographicsTable(demographics, count) {
    var area = document.getElementById("data-section-area");
    if (!demographics || demographics.length === 0) { area.innerHTML = '<div class="card p-6 text-center text-muted">No demographic records found.</div>'; return; }
    setCount(count);
    var columns = ["Patient ID", "Name", "DOB", "Gender", "Contact", "Insurance", "Insurance ID"];
    var rows = demographics.map(function (d) { return [d.patient_id, d.full_name, d.dob, d.gender, d.contact, d.insurance_provider, d.insurance_id]; });
    area.innerHTML = buildTable(columns, rows);
}

function renderMyRecords(data) {
    var area = document.getElementById("data-section-area");
    var p = data.patient_profile;
    if (!p) { area.innerHTML = '<div class="card p-6 text-center text-muted">No profile found.</div>'; return; }
    document.getElementById("page-subtitle").textContent = "Patient self-service portal";

    // Build grid card instead of basic
    var field = (l, v) => `<div><div class="text-xs uppercase text-muted font-600 mb-1">${l}</div><div class="font-600 text-primary">${v || "&mdash;"}</div></div>`;

    var card = `
        <div class="card mb-6 border-[var(--role-active)]">
            <h3 class="font-display font-700 m-0 mb-4 pb-4 border-b border-[var(--border-subtle)] text-[var(--role-active)]">Primary Demographics Profile</h3>
            <div class="grid grid-cols-2 lg:grid-cols-4 gap-6">
                ${field("Full Name", p.full_name)}
                ${field("DOB", p.dob)}
                ${field("Gender", p.gender)}
                ${field("Blood Type", p.blood_type)}
                ${field("Allergies", (p.allergies && p.allergies.length ? p.allergies.join(", ") : "None"))}
                ${field("Department", p.department)}
                ${field("Status", p.status)}
                ${field("Admitted", p.admission_date)}
            </div>
        </div>`;

    var tabs = `
        <div class="flex gap-2 mb-4 border-b border-[var(--border-subtle)] pb-2 overflow-x-auto">
            <button class="btn btn-ghost btn-sm px-4 whitespace-nowrap" style="color:var(--text-primary); background:var(--bg-elevated);" id="tab-records" onclick="switchMyTab('records')">Clinical Records</button>
            <button class="btn btn-ghost btn-sm px-4 whitespace-nowrap" id="tab-rx" onclick="switchMyTab('rx')">Prescriptions</button>
            <button class="btn btn-ghost btn-sm px-4 whitespace-nowrap" id="tab-labs" onclick="switchMyTab('labs')">Lab Reports</button>
            <button class="btn btn-ghost btn-sm px-4 whitespace-nowrap" id="tab-billing" onclick="switchMyTab('billing')">Billing</button>
        </div>`;

    var rxCols = ["Rx ID", "Medication", "Dosage", "Duration", "Status", "Refills"];
    var rxRows = (data.my_prescriptions || []).map(rx => [rx.id, rx.medication, rx.dosage, rx.duration, rx.status, rx.refills_remaining]);

    var labCols = ["Report ID", "Test", "Interpretation", "Date"];
    var labRows = (data.my_lab_reports || []).map(lr => [lr.id, lr.test_name, lr.interpretation, lr.report_date]);

    var recCols = ["Record ID", "Date", "Diagnosis", "Chief Complaint"];
    var recRows = (data.my_records || []).map(r => [r.id, r.date, r.diagnosis, r.chief_complaint]);

    var bill = data.my_billing;
    var billHtml = bill ?
        `<div class="card grid grid-cols-2 lg:grid-cols-3 gap-6">
            ${field("Total Amount", "$" + bill.total_amount.toLocaleString())}
            ${field("Insurance", bill.insurance_provider)}
            ${field("Coverage", bill.insurance_coverage_percent + "%")}
            ${field("Patient Due", `<span class="text-danger font-display">$${bill.patient_due.toLocaleString()}</span>`)}
            ${field("Status", `<span class="badge ${bill.status === 'Paid' ? 'badge-success' : 'badge-danger'}">${bill.status}</span>`)}
            ${field("Invoice Date", bill.invoice_date)}
        </div>` :
        '<div class="card p-6 text-center text-muted">No billing record found.</div>';

    var panels = `
        <div class="my-tab-panel" id="panel-records" style="display:block;">${recRows.length ? buildTable(recCols, recRows) : '<div class="card p-6 text-center text-muted">No records.</div>'}</div>
        <div class="my-tab-panel" id="panel-rx" style="display:none;">${rxRows.length ? buildTable(rxCols, rxRows) : '<div class="card p-6 text-center text-muted">No prescriptions.</div>'}</div>
        <div class="my-tab-panel" id="panel-labs" style="display:none;">${labRows.length ? buildTable(labCols, labRows) : '<div class="card p-6 text-center text-muted">No lab reports.</div>'}</div>
        <div class="my-tab-panel" id="panel-billing" style="display:none;">${billHtml}</div>`;

    area.innerHTML = card + tabs + panels;
}

window.switchMyTab = function (tabId) {
    const tabs = ["records", "rx", "labs", "billing"];
    tabs.forEach(t => {
        const btn = document.getElementById("tab-" + t);
        const panel = document.getElementById("panel-" + t);
        if (t === tabId) {
            btn.style.color = "var(--text-primary)";
            btn.style.background = "var(--bg-elevated)";
            panel.style.display = "block";
        } else {
            btn.style.color = "var(--text-muted)";
            btn.style.background = "transparent";
            panel.style.display = "none";
        }
    });
}

// ─── SUMMARY CARDS ────────────────────────────────────────────────────────

async function fetchSummary() {
    var result = await apiFetch("/api/dashboard-summary");
    if (!result.ok || !result.data || !result.data.summary) return;
    var summary = result.data.summary;
    var container = document.getElementById("summary-cards");
    var html = "";

    Object.keys(summary).forEach(function (key) {
        var val = summary[key];
        var icon = SUMMARY_ICONS[key] || "📊";
        var label = key.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
        var display = (val !== null && val !== undefined) ? (typeof val === "object" ? val.date || "—" : val) : "—";
        html += `
            <div class="stat-card">
                <div class="flex justify-between items-start mb-2">
                    <span class="text-xs uppercase font-600 text-muted tracking-wide" style="line-height:1.2;">${label}</span>
                    <span style="font-size:1.2rem; opacity:0.8;">${icon}</span>
                </div>
                <div class="font-display font-700 text-primary" style="font-size:1.8rem;">${display}</div>
            </div>`;
    });

    container.innerHTML = html;
}

// ─── TOKEN TIMER & SECURITY ───────────────────────────────────────────────

function decodeJWT(token) {
    try {
        var base64 = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
        var padded = base64 + "===".slice(0, (4 - base64.length % 4) % 4);
        return JSON.parse(atob(padded));
    } catch (e) { return null; }
}

function startTokenTimer() {
    var token = localStorage.getItem("iam_token");
    var payload = decodeJWT(token);
    if (!payload || !payload.exp) return;

    var timerEl = document.getElementById("token-timer");
    if (timerInterval) clearInterval(timerInterval);

    timerInterval = setInterval(function () {
        var now = Math.floor(Date.now() / 1000);
        var remaining = payload.exp - now;

        if (remaining <= 0) {
            clearInterval(timerInterval);
            timerEl.textContent = "Session expired";
            timerEl.style.color = "var(--danger)";
            setTimeout(function () { redirectToLogin(); }, 3000);
            return;
        }

        var mins = Math.floor(remaining / 60);
        var secs = remaining % 60;
        timerEl.textContent = String(mins).padStart(2, "0") + ":" + String(secs).padStart(2, "0") + " remaining";

        if (remaining < 120) {
            timerEl.style.color = "var(--danger)";
        } else {
            timerEl.style.color = "var(--text-muted)";
        }
    }, 1000);
}

// ─── AUTHENTICATION HELPERS ───────────────────────────────────────────────

function logout() {
    if (timerInterval) clearInterval(timerInterval);
    localStorage.removeItem("iam_token");
    localStorage.removeItem("iam_user");
    showToast("Terminating session security context...");
    setTimeout(function () { window.location.href = "auth.html"; }, 800);
}

function redirectToLogin() {
    localStorage.removeItem("iam_token");
    localStorage.removeItem("iam_user");
    window.location.href = "auth.html";
}

// ─── TOAST NOTIFICATIONS ──────────────────────────────────────────────────

function showToast(message, type = "info") {
    var container = document.getElementById("toast-container");
    var toast = document.createElement("div");

    // Map abstract types to unified CSS classes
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

// ─── BREAK-GLASS MODAL & LOGIC ────────────────────────────────────────────

function openBreakGlassModal() {
    const modal = document.getElementById("breakglass-modal");
    modal.style.display = "flex";

    const input = document.getElementById("breakglass-justification");
    const count = document.getElementById("bg-char-count");
    const confirmBtn = document.getElementById("breakglass-confirm-btn");
    const cdEl = document.getElementById("breakglass-countdown");

    input.value = "";
    document.getElementById("breakglass-otp").value = "";
    count.textContent = "0 / 20 minimum";
    count.style.color = "var(--danger)";
    confirmBtn.disabled = true;
    confirmBtn.style.opacity = "0.4";
    confirmBtn.style.cursor = "not-allowed";

    // Track input chars
    input.oninput = function () {
        const len = this.value.length;
        count.textContent = `${len} / 20 minimum`;
        if (len >= 20) {
            count.style.color = "var(--success)";
        } else {
            count.style.color = "var(--danger)";
        }

        // Only enable if chars >= 20 AND countdown is done (handled in interval logic below)
    };

    var secs = 5;
    cdEl.textContent = secs;

    if (bgCountdownInterval) clearInterval(bgCountdownInterval);

    bgCountdownInterval = setInterval(function () {
        secs--;
        if (secs <= 0) {
            clearInterval(bgCountdownInterval);
            document.getElementById("breakglass-countdown-block").style.display = "none";

            // Override oninput logic to enable button immediately if chars present
            input.oninput = function () {
                const len = this.value.length;
                count.textContent = `${len} / 20 minimum`;
                if (len >= 20) {
                    count.style.color = "var(--success)";
                    confirmBtn.disabled = false;
                    confirmBtn.style.opacity = "1";
                    confirmBtn.style.cursor = "pointer";
                } else {
                    count.style.color = "var(--danger)";
                    confirmBtn.disabled = true;
                    confirmBtn.style.opacity = "0.4";
                    confirmBtn.style.cursor = "not-allowed";
                }
            };
            // Fire once immediately
            input.oninput();

        } else {
            cdEl.textContent = secs;
        }
    }, 1000);
}

function closeBreakGlassModal() {
    document.getElementById("breakglass-modal").style.display = "none";
    document.getElementById("breakglass-countdown-block").style.display = "block";
    if (bgCountdownInterval) clearInterval(bgCountdownInterval);
}

async function confirmBreakGlass() {
    var justification = document.getElementById("breakglass-justification").value.trim();
    if (justification.length < 20) {
        showToast("Justification must be at least 20 characters.", "error");
        return;
    }

    // Include the OTP input (even if not strictly validated by backend in existing prototype, we'll send it)
    var otp = document.getElementById("breakglass-otp").value.trim();

    var result = await apiFetch("/auth/breakglass", "POST", { justification: justification, otp: otp });
    if (!result.ok) {
        showToast(result.data ? result.data.error : "Break-glass request failed.", "error");
        return;
    }

    // Store the new emergency token
    localStorage.setItem("iam_token", result.data.token);
    closeBreakGlassModal();

    // Start UI banner countdown
    var banner = document.getElementById("breakglass-banner");
    banner.style.display = "flex";
    document.getElementById("breakglass-banner-context").textContent = justification;

    var bgSecs = 15 * 60;
    function updateBanner() {
        var m = Math.floor(bgSecs / 60), s = bgSecs % 60;
        document.getElementById("breakglass-timer").textContent = String(m).padStart(2, "0") + ":" + String(s).padStart(2, "0");
    }
    updateBanner();

    var bgBannerInterval = setInterval(function () {
        bgSecs--;
        updateBanner();
        if (bgSecs <= 0) {
            clearInterval(bgBannerInterval);
            document.getElementById("breakglass-timer").textContent = "EXPIRED";
            showToast("Break-glass expired. Ending session.", "danger");
            setTimeout(() => logout(), 2000);
        }
    }, 1000);

    // Restart timer with new token limits
    startTokenTimer();
    showToast("Break-glass active. Session is being recorded.", "warning");

    // Auto-reload the current section if it was permission-denied
    const sections = SECTION_CONFIG[currentUser.role] || [];
    if (sections.length > 0) loadSection(sections[0]);
}

// ─── RISK ENGINE & STEP-UP ────────────────────────────────────────────────

function getRiskBadge(action) {
    var riskMap = {
        "view_patient_records": 1, "view_lab_reports": 1,
        "edit_diagnosis": 3, "write_prescription": 3,
        "upload_lab_report": 2, "view_billing": 2, "bulk_export": 4
    };
    var level = riskMap[action] || 1;

    if (level === 1) return `<span class="badge badge-success ml-2 font-mono text-[10px] px-1 py-0 border-0 shrink-0">L1</span>`;
    if (level === 2) return `<span class="badge badge-warning ml-2 font-mono text-[10px] px-1 py-0 border-0 shrink-0">L2</span>`;
    if (level === 3) return `<span class="badge badge-danger ml-2 font-mono text-[10px] px-1 py-0 border-0 shrink-0 text-white">L3</span>`;
    if (level >= 4) return `<span class="badge ml-2 font-mono text-[10px] px-1 py-0 border-0 shrink-0 text-white" style="background:#4c1d95;">L4</span>`;
}

async function initiateRiskyAction(action, resourceId) {
    showToast(`Evaluating IAM risk policy for ${action}...`, "info");
    var res = await apiFetch("/api/risk/check", "POST", { action: action });
    if (!res.ok) { showToast("Risk check failed", "error"); return; }

    if (res.data.step_up_required) {
        var challenge = res.data.challenge;
        pendingRiskyAction = { action: action, resourceId: resourceId, challenge: challenge };

        document.getElementById("stepup-message").textContent = challenge.message;
        document.getElementById("stepup-modal").style.display = "flex";
        document.getElementById("stepup-otp").value = "";
        document.getElementById("stepup-justification").value = "";

        // Require justification logic
        document.getElementById("stepup-justification-group").style.display = challenge.requires_justification ? "block" : "none";

        // Badges mapping based on risk
        var riskColors = { 3: "var(--warning)", 4: "var(--danger)" };
        var activeColor = riskColors[challenge.risk_level] || "var(--warning)";

        document.getElementById("stepup-risk-badge").innerHTML = `
            <div class="inline-flex items-center gap-2 border border-[${activeColor}] rounded-full px-3 py-1" style="background:rgba(255,255,255,0.05); color:${activeColor};">
                <span class="status-dot" style="background:${activeColor}; box-shadow:0 0 8px ${activeColor};"></span>
                <span class="font-600 text-xs tracking-widest uppercase font-mono">RISK LEVEL ${challenge.risk_level}: ${challenge.risk_label}</span>
            </div>`;
    } else {
        executeAction(action, resourceId);
    }
}

async function confirmStepUp() {
    if (!pendingRiskyAction) return;

    const btn = document.getElementById("stepup-confirm-btn");
    btn.innerHTML = `<span class="spinner" style="width:16px; height:16px;"></span> Verifying...`;
    btn.disabled = true;

    var otp = document.getElementById("stepup-otp").value.trim();
    var justification = document.getElementById("stepup-justification").value.trim();

    var res = await apiFetch("/api/risk/step-up", "POST", {
        action: pendingRiskyAction.action, otp: otp, justification: justification
    });

    btn.innerHTML = `Verify & Proceed`;
    btn.disabled = false;

    if (res.ok && res.data && res.data.success) {
        closeStepUpModal();
        showToast("Step-up verified. Identity confirmed.", "success");
        executeAction(pendingRiskyAction.action, pendingRiskyAction.resourceId);
    } else {
        showToast("Verification failed: " + ((res.data && res.data.error) || "Invalid code"), "error");

        const input = document.getElementById("stepup-otp");
        input.value = "";
        input.parentElement.classList.add("shake");
        setTimeout(() => input.parentElement.classList.remove("shake"), 400);
    }
}

function closeStepUpModal() {
    document.getElementById("stepup-modal").style.display = "none";
    pendingRiskyAction = null;
}

function executeAction(action, resourceId) {
    showToast(`Protected action '${action}' successfully executed.`, "success");
    console.log("[ACTION] Executing: " + action + " on resource: " + resourceId);
}
