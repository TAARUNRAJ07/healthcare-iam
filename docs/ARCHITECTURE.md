# Healthcare IAM — Architecture Documentation

## System Overview

SecureHealth IAM is a prototype Identity and Access Management system built for healthcare environments where regulatory compliance, audit intelligence, and emergency access control must coexist. The system implements a layered trust architecture that evaluates every request across four sequential gates: identity, authorization, context, and risk. No single gate is sufficient on its own — an authenticated user with the correct role can still be denied if they are outside their shift window. A user inside their shift can still trigger step-up authentication if an action is classified as HIGH or CRITICAL risk.

The architecture is intentionally fail-open at the context layer. Healthcare systems must never deny care due to software bugs. The ABAC engine returns trust on error rather than blocking access — but every decision, including error-fallbacks, is written immutably to the audit log. The break-glass pathway provides a structured exception mechanism that preserves this principle while maintaining full accountability.

The backend is a Python Flask REST API. The frontend is vanilla HTML/CSS/JavaScript. There are no databases — patient data uses static JSON files, and the audit log is an append-only JSONL file. This intentional simplicity makes every architectural decision visible during a live demo without requiring infrastructure setup.

---

## Architecture Layers

### Layer 1: Identity Layer

Every request begins with identity verification via a multi-factor authentication flow:

1. `POST /auth/login` — Username + password. Credentials are validated against `users.json` using `bcrypt`.
2. `POST /auth/verify-mfa` — TOTP code validated using `pyotp`. In demo mode, `000000` is accepted for all users.
3. JWT issued with 15-minute TTL (`exp` claim) using `HS256` signing.

**Token payload:**
```json
{
  "user_id": "uid_001",
  "username": "dr.chen",
  "role": "doctor",
  "department": "Cardiology",
  "is_breakglass": false,
  "exp": 1740000000
}
```

Session validation occurs on every request via `decode_token()`. Expired tokens return 401 immediately. The short 15-minute TTL is intentional — it forces re-authentication, limiting lateral movement from credential theft.

**Key files:** `auth.py`, `app.py` (`/auth/*` routes)

---

### Layer 2: Authorization Layer (RBAC)

Five roles with distinct permission sets:

| Role | Key Permissions |
|---|---|
| `doctor` | view_patient_records, view_lab_reports, view_patient_demographics |
| `nurse` | view_patient_records, view_lab_reports |
| `lab_tech` | view_lab_requests, view_lab_reports, upload_lab_report |
| `admin_staff` | view_billing, manage_appointments, view_patient_demographics |
| `patient` | view_own_records |

`has_permission(role, permission)` is called from `roles.py`. The `@require_auth(permission)` decorator in `middleware.py` chains: decode JWT → extract role → call `has_permission()` → 403 if denied.

**Two-gate data scoping:** Permission check happens first in the middleware. A second scoping filter is applied inside each resource handler. A doctor who passes the permission check only receives patients assigned to their department — the route queries `resources.py` which applies second-level scoping.

**Key files:** `roles.py`, `middleware.py`, `resources.py`

---

### Layer 3: Context Layer (ABAC)

Four ABAC policies evaluated after RBAC:

| Policy | Description |
|---|---|
| `ABAC_001` Shift Enforcement | Doctors and nurses can only access records during their mapped shift hours (UTC). Admin staff: 00–16. Doctor: 08–20. Nurse: 06–18. Lab Tech: 06–18. |
| `ABAC_002` Patient Relationship | Doctors can only access records for patients in their assigned department. |
| `ABAC_003` Weekend Lock | Lab tech upload access is blocked on weekends. |
| `ABAC_004` Department Isolation | Psychiatric records are only accessible to the psychiatry department or break-glass tokens. |

Context attributes evaluated per request: UTC hour, role, department, day of week, `is_breakglass` token flag.

**Fail-open design:** If `abac.py` raises an exception, the exception is caught and access is granted. Healthcare must never deny care due to a software bug. The decision is still logged.

**Break-glass as ABAC exception:** A token issued via the break-glass pathway sets `is_breakglass: true`. ABAC policies check this flag and skip shift/department restrictions, allowing emergency access across all records.

**Key files:** `abac.py`

---

### Layer 4: Risk Gateway

Actions are classified by risk level before execution:

| Action | Risk Level | Step-Up Required |
|---|---|---|
| view_patient_records, view_lab_reports | 1 (LOW) | No |
| upload_lab_report, view_billing | 2 (MEDIUM) | No |
| edit_diagnosis, write_prescription | 3 (HIGH) | Yes — OTP required |
| bulk_export | 4 (CRITICAL) | Yes — OTP + written justification |

**Step-up flow:**
1. Frontend calls `POST /api/risk/check` with `{action}`.
2. If `step_up_required: true`, frontend shows the step-up modal with challenge details.
3. User enters 6-digit OTP (and justification if CRITICAL). Frontend calls `POST /api/risk/step-up`.
4. OTP validated, session granted for the specific action.

Break-glass tokens bypass step-up — they represent an already elevated authentication state.

**Key files:** `risk.py`

---

### Layer 5: Break-Glass

Break-glass provides a controlled emergency access pathway when normal authorization rules would or do deny access. It is not a backdoor — it is a structured override with full accountability.

**Flow:**
1. User clicks "Break Glass" in the dashboard sidebar.
2. Justification entered (minimum 20 characters). 5-second mandatory delay before activation.
3. `POST /auth/breakglass` → writes review entry → issues new JWT with `is_breakglass: true`.
4. Token expires in **15 minutes** (hard-coded, non-extendable).
5. Review entry with justification, timestamp, and IP is written to `review_queue.json`.
6. Compliance officer sees the pending review in the audit dashboard before the session expires.

**Rate limit:** 3 activations per 24 hours per user. Prevents systematic abuse while allowing genuine emergencies.

**Key files:** `breakglass.py`

---

### Layer 6: Audit & Intelligence

**Audit log:** Append-only JSONL file (`audit_log.jsonl`). Every request — login, access, denial, break-glass, anomaly flag — is written as a JSON object on a single line. There is no delete operation. The log is a compliance artifact.

**Event schema (key fields):**
```json
{
  "event_id": "uuid",
  "timestamp": "ISO8601 UTC",
  "event_type": "ACCESS_GRANTED | ACCESS_DENIED | ANOMALY_FLAGGED | ...",
  "user_id": "uid_001",
  "username": "dr.chen",
  "role": "doctor",
  "action": "view_patient_records",
  "resource": "/api/patients",
  "outcome": "GRANTED | DENIED | INFO",
  "anomaly_flags": [],
  "is_breakglass": false
}
```

**6 anomaly detection rules:**

| Rule | Type | Threshold |
|---|---|---|
| RULE_001 | RAPID_ACCESS_SPIKE | >10 records in 5 minutes |
| RULE_002 | AFTER_HOURS_ACCESS | Access outside shift hours |
| RULE_003 | REPEATED_ACCESS_DENIAL | ≥3 denials in 10 minutes |
| RULE_004 | VIP_PATIENT_BROWSING | Access to VIP-flagged patient records |
| RULE_005 | BULK_EXPORT_ATTEMPT | Action classified as bulk_export |
| RULE_006 | FAST_ACCESS_2MIN | >5 records in 2 minutes |

The anomaly simulation endpoint (`POST /api/simulate/anomaly`) lets presenters trigger specific scenarios on demand without requiring manual API calls. The live-anomalies feed (`GET /api/audit/live-anomalies`) provides the 20 most recent anomaly events to the audit dashboard.

**Key files:** `audit.py`, `anomaly.py`

---

## Data Flow Diagram (ASCII)

```
USER LOGIN REQUEST
     │
     ▼
┌─────────────────────────────────────────────┐
│              IDENTITY LAYER                  │
│  Username+Password → MFA/TOTP → JWT Issued  │
└──────────────────────┬──────────────────────┘
                       │ JWT in Authorization header
                       ▼
┌─────────────────────────────────────────────┐
│          RBAC MIDDLEWARE DECORATOR           │
│  Decode JWT → Extract Role → Check Permission│
│         DENIED → 403 + Audit Log            │
└──────────────────────┬──────────────────────┘
                       │ Permission GRANTED
                       ▼
┌─────────────────────────────────────────────┐
│              ABAC ENGINE                    │
│  Evaluate: Shift Hours | Patient Relation   │
│  Weekend Lock | Department Isolation        │
│     DENIED → 403 + Audit + Suggestion      │
└──────────────────────┬──────────────────────┘
                       │ Context VALID
                       ▼
┌─────────────────────────────────────────────┐
│            RISK GATEWAY                     │
│  Risk Level 1-2 → Proceed                  │
│  Risk Level 3+  → Step-Up Auth Required    │
└──────────────────────┬──────────────────────┘
                       │ Risk Cleared
                       ▼
┌─────────────────────────────────────────────┐
│           RESOURCE LAYER (EHR)              │
│  Data Scoping by Role + Patient Assignment  │
│  Returns only authorized data subset       │
└──────────────────────┬──────────────────────┘
                       │
        ┌──────────────┘
        ▼
┌───────────────────────────────────────────────┐
│              AUDIT ENGINE                     │
│  Write event → Check anomalies → Flag if hit  │
│  Anomaly types: RAPID_ACCESS | AFTER_HOURS    │
│  REPEATED_DENIAL | VIP_BROWSING | BULK_EXPORT │
│  FAST_ACCESS_2MIN                             │
└───────────────────────────────────────────────┘
```

---

## Technology Decisions

| Decision | Choice | Reason |
|---|---|---|
| Auth token format | JWT (HS256) | Stateless, role-embedded, short TTL |
| MFA type | TOTP (pyotp) | Standard, phishing-resistant, works offline |
| Audit storage | Append-only JSONL | Simple, tamper-evident, no DB dependency |
| ABAC failure mode | Fail open | Healthcare must never deny care due to software bugs |
| Break-glass rate limit | 3 per 24 hours | Prevents abuse while allowing genuine emergencies |

---

## Security Threat Model

| Threat | Mitigation |
|---|---|
| Credential theft | MFA + short-lived JWT (15 min TTL) |
| Privilege escalation | RBAC + ABAC dual check |
| Insider curiosity browsing | Anomaly detection (VIP browsing rule, rapid access) |
| After-hours intrusion | Shift enforcement via ABAC_001 |
| Break-glass abuse | Rate limit (3/24h) + justification + review queue |
| Audit tampering | Append-only JSONL + immutable write function |

---

## File Reference

| File | Role |
|---|---|
| `app.py` | Flask application entry point, route registration, blueprint wiring |
| `auth.py` | Login, MFA verification, JWT issue/decode, user loading |
| `roles.py` | Role definitions, permission sets, `has_permission()` |
| `middleware.py` | `@require_auth()` decorator, token decode-to-request context |
| `resources.py` | EHR data access with role-based scoping per resource type |
| `abac.py` | ABAC policy engine — shift, patient relation, weekend, department checks |
| `risk.py` | Action risk classification, step-up challenge issuance and OTP validation |
| `breakglass.py` | Emergency access token issuance, review queue, rate limiting |
| `audit.py` | `write_event()`, `log_access()`, `log_anomaly()`, `read_events()` |
| `anomaly.py` | 6 anomaly rules, `check_anomalies()`, simulation, `get_anomaly_summary()` |
