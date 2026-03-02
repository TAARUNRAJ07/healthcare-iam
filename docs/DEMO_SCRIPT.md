# 2-Minute Demo Script — SecureHealth IAM

> **Format key:** `[SAY]` = exact words to speak · `[CLICK]` = what to click · `[SHOW]` = what judges see

---

## [0:00–0:20] Opening — The Problem

**[SAY]**
"Hospitals are the most attacked industry globally. The reason isn't sophisticated hacking — it's over-permissioned access and zero audit intelligence. We built a system where every access decision is justified, every action is logged, and emergency access is controlled — not a backdoor. Let me show you."

---

## [0:20–0:50] Live Demo Part 1 — Role-Scoped Access

**[CLICK]** Open `index.html` → login as `dr.chen` / `Doctor@123` → enter OTP `000000`

**[SHOW]** Dashboard loads with a role badge ("Doctor"), a green or red shift status badge in the nav bar, and a sidebar showing only Patients, Clinical Records, Prescriptions, Lab Reports.

**[SAY]**
"Notice the role badge — Doctor. The sidebar only shows the sections this role has clearance for. There is no Billing tab. That's not hidden — the API itself returns 403 to any request for billing data from this token."

**[CLICK]** Prescriptions tab

**[SHOW]** Prescription table loads. Each row has an "✏️ New Rx" button with a red `HIGH` risk badge.

**[SAY]**
"Writing a prescription is classified as HIGH risk in our action classifier. Click that button and the system intercepts it before any action occurs."

**[CLICK]** Click "✏️ New Rx" on any row

**[SHOW]** Step-up modal appears with amber border, `RISK: HIGH` badge, OTP input field.

**[SAY]**
"Step-up authentication triggers automatically. The doctor proves identity again with a TOTP code before the prescription writes."

**[CLICK]** Enter `000000` → Verify & Proceed

**[SHOW]** Toast: "✅ Step-up verified. Action authorized."

---

## [0:50–1:20] Live Demo Part 2 — ABAC Denial

**[CLICK]** Logout → Login as `nurse.sarah` / `Nurse@123` → OTP `000000`

**[SHOW]** Dashboard loads. **If outside nurse shift hours (06:00–18:00 UTC):** access is denied immediately on any data section. **If inside shift hours:** access is granted normally.

> **Demo tip:** To guarantee an ABAC denial, open the URL `http://localhost:5000/api/patients` directly in the browser while outside shift hours, or trigger via the audit page.

**[CLICK]** Patients tab

**[SHOW]** If shift is active: patient table with nurse's patients only (department-scoped). If shift denial: rich access-denied screen with 🚫 icon.

**[SAY]**
"Notice the access denied screen tells us exactly why: the UTC hour is outside the nurse's shift window. It shows the role, the token type, and the specific denial code — `OUT_OF_SHIFT`. And there's a direct link to activate break-glass if this is a genuine emergency."

---

## [1:20–1:45] Live Demo Part 3 — Break-Glass with Justification

**[CLICK]** Click "Activate Break-Glass →" in the denial screen (or sidebar "Break Glass" link)

**[SHOW]** Break-glass modal opens with warning text. Confirm button is greyed out. 5-second countdown begins.

**[SAY]**
"This isn't a backdoor. This is a controlled exception pathway. We require a written justification — minimum 20 characters — then step-up OTP re-authentication. The session expires in exactly 15 minutes."

**[CLICK]** Type justification: "Patient in ICU emergency — nurse called in" → Wait for button to enable → Confirm

**[SHOW]** Emergency banner appears at top: "⚠️ BREAK-GLASS ACTIVE — All actions logged — Expires 14:59". Patient table now loads (ABAC bypassed).

**[SAY]**
"A mandatory review entry is created the moment that token is issued. The compliance officer sees this in the review queue — before the session expires. You cannot use break-glass without leaving a traceable record."

---

## [1:45–2:00] Closing — The Audit Log

**[CLICK]** Open `audit.html` → Login required as `admin.kevin`

**[SHOW]** Audit Intelligence Center. Summary cards show event counts. Live anomaly ticker at top shows recent anomaly flags. Event table shows all recent events with color-coded outcomes.

**[SAY]**
"Every event you just watched is in this log. Role, user, timestamp, IP, outcome, anomaly flags — all of it. The system just flagged a rapid access pattern from the break-glass session automatically."

**[CLICK]** Filter by `BREAKGLASS_ACTIVATED` event type

**[SHOW]** Break-glass activation event highlighted with orange left border. Click to expand: shows username, justification text, IP, timestamp.

**[SAY]**
"This is what HIPAA-level auditability actually looks like. Not a server log. An intelligence layer that knows the difference between a doctor on shift and an intruder using stolen credentials at 3 AM."

---

## Quick Reference — Demo Credentials

| Role | Username | Password | OTP |
|---|---|---|---|
| Doctor | `dr.chen` | `Doctor@123` | `000000` |
| Nurse | `nurse.sarah` | `Nurse@123` | `000000` |
| Lab Tech | `lab.tech1` | `LabTech@123` | `000000` |
| Admin Staff | `admin.kevin` | `Admin@123` | `000000` |
| Patient | `patient.john` | `Patient@123` | `000000` |

---

## Key Demo Moments (Judges Remember)

1. **Shift badge** — visible in nav bar, green/red, auto-refreshing
2. **Risk badge on Rx button** — red `HIGH` label, judges see this before clicking
3. **Step-up modal** — TOTP intercept before action
4. **ABAC denial screen** — rich context: UTC hour, role, denial code
5. **Break-glass countdown** — 5-second forced read delay
6. **Emergency banner** — 15:00 countdown, real-time
7. **Audit log** — break-glass event with justification text
