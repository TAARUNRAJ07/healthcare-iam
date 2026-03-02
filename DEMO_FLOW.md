# 🏥 Healthcare IAM — Live Demo Flow

> **Keep this on a second screen during presentation.**
> Tick each box as you go. Total time: ~2 minutes.

---

## Pre-Demo (30 sec before presenting)

- [ ] `python backend/app.py` — Flask running on port 5000
- [ ] `python backend/demo_check.py` — all checks ✅ green
- [ ] Browser open to `frontend/index.html`
- [ ] 3 tabs ready: **index.html** · **dashboard.html** · **audit.html**
- [ ] Audit page pre-logged in as `admin.kevin`

---

## ACT 1 — Identity (login as doctor) `~20 sec`

- [ ] **[SHOW]** Login page → 2-step form
- [ ] **[TYPE]** `dr.chen` / `Doctor@123` → click **Verify Credentials**
- [ ] **[SHOW]** Step 2 — "Identity verified as Doctor"
- [ ] **[TYPE]** OTP: `000000` → click **Verify & Enter**
- [ ] **[SHOW]** Doctor dashboard — sidebar: Patients, Records, Prescriptions, Lab Reports
- [ ] **[POINT]** *"No Billing tab. No Admin sections. Role-enforced. The API returns 403 — not hidden CSS."*
- [ ] **[SHOW]** Shift status badge top-right — green 🟢 On Shift or pulsing red 🔴 Off Shift

---

## ACT 2 — RBAC Isolation (switch to admin) `~20 sec`

- [ ] **[LOGOUT]** Click Sign Out
- [ ] **[LOGIN]** `admin.kevin` / `Admin@123` / `000000`
- [ ] **[SHOW]** Admin dashboard — Billing, Appointments, Demographics
- [ ] **[POINT]** *"Zero clinical sections. Admin can see money. Not medicine."*
- [ ] **[CLICK]** Billing tab → billing data loads
- [ ] **[POINT]** *"That access was just logged. Every field."*

---

## ACT 3 — ABAC Denial `~15 sec`

- [ ] **[LOGIN]** `dr.chen` / `Doctor@123` / `000000`
- [ ] **[POINT]** *"ABAC adds context. Role alone isn't enough — time matters."*
- [ ] **[SHOW]** If off-hours: Patients tab shows 🚫 Access Denied card
- [ ] **[SHOW]** Denial card: UTC hour, role, denial code `OUT_OF_SHIFT`
- [ ] **[POINT]** *"System tells you WHY and what to do next."*

> ⚡ If on-hours: explain the policy exists, show the code in `abac.py` instead.

---

## ACT 4 — Step-Up Authentication `~20 sec`

- [ ] **[CLICK]** Prescriptions tab → prescription table loads
- [ ] **[SHOW]** "✏️ New Rx" button with red **HIGH** risk badge
- [ ] **[CLICK]** "✏️ New Rx"
- [ ] **[SHOW]** Step-up modal — amber border, `RISK: HIGH`
- [ ] **[POINT]** *"Risk level HIGH. System requires re-authentication before writing."*
- [ ] **[TYPE]** OTP: `000000` → **Verify & Proceed**
- [ ] **[SHOW]** Toast: "✅ Step-up verified. Action authorized."
- [ ] **[POINT]** *"Logged separately from the session. Not the same event."*

---

## ACT 5 — Break-Glass `~25 sec`

- [ ] **[CLICK]** 🔓 Break Glass in sidebar
- [ ] **[SHOW]** Modal with warning + 5-second countdown
- [ ] **[WAIT]** Let countdown run — don't skip
- [ ] **[TYPE]** Justification: `Patient P001 coding emergency — immediate access needed`
- [ ] **[TYPE]** OTP: `000000` → **Activate Emergency Access**
- [ ] **[SHOW]** Red emergency banner: *"⚠️ BREAK-GLASS ACTIVE — 15:00"*
- [ ] **[POINT]** *"A review entry just appeared in the compliance queue. Before this session expires."*

---

## ACT 6 — Audit Intelligence `~20 sec`

- [ ] **[SWITCH TAB]** Open `frontend/audit.html` (pre-logged as admin.kevin)
- [ ] **[SHOW]** Summary cards — events today, denied, anomalies
- [ ] **[SHOW]** Live anomaly ticker at top of event table (if anomalies exist)
- [ ] **[POINT]** *"Every action from Acts 1–5 is in this table."*
- [ ] **[FILTER]** Outcome = DENIED → denied events only
- [ ] **[CLICK]** One row → event detail panel expands
- [ ] **[SHOW]** Break-glass review queue → pending review from Act 5
- [ ] **[CLICK]** Approve → enter notes → Confirm Approval

---

## Closing Line

> *"This is what controlled digital access to patient trust looks like.
> Not just login security — a layered trust architecture where every
> decision is justified, every action is traceable, and emergency
> access exists without becoming a backdoor."*

---

## Quick Credentials

| Role | Username | Password | OTP |
|---|---|---|---|
| Doctor | `dr.chen` | `Doctor@123` | `000000` |
| Admin | `admin.kevin` | `Admin@123` | `000000` |
| Nurse | `nurse.raj` | `Nurse@123` | `000000` |
| Patient | `patient.john` | `Patient@123` | `000000` |
