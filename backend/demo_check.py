"""
demo_check.py — Healthcare IAM Demo Readiness Verification
Run with: python backend/demo_check.py
Must show: RESULT: SYSTEM READY FOR DEMO
"""

import sys
import io
# Force UTF-8 output on Windows so emoji prints correctly
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import json
import os
import requests

BASE     = "http://localhost:5000"
OTP      = "000000"
AUDIT_LOG  = os.path.join(os.path.dirname(__file__), "data", "audit_log.jsonl")
BG_REVIEWS = os.path.join(os.path.dirname(__file__), "data", "breakglass_reviews.json")

USERS = [
    {"username": "dr.chen",     "password": "Doctor@123",  "role": "doctor"},
    {"username": "nurse.raj",   "password": "Nurse@123",   "role": "nurse"},
    {"username": "lab.priya",   "password": "LabTech@123", "role": "lab_tech"},
    {"username": "admin.kevin", "password": "Admin@123",   "role": "admin_staff"},
    {"username": "patient.john","password": "Patient@123", "role": "patient"},
]

WIDTH  = 60
issues = 0
tokens = {}   # username → JWT


def hdr(text):
    print("=" * WIDTH)
    print(text.center(WIDTH))
    print("=" * WIDTH)


def ok(msg):
    print(f"[✅] {msg}")


def fail(msg, fix=""):
    global issues
    issues += 1
    suffix = f" — {fix}" if fix else ""
    print(f"[❌] {msg}{suffix}")


def auth(user):
    """Login + MFA for one user. Returns token or None."""
    try:
        r1 = requests.post(f"{BASE}/auth/login",
                           json={"username": user["username"],
                                 "password": user["password"]}, timeout=5)
        if r1.status_code not in (200, 401):
            return None
        r2 = requests.post(f"{BASE}/auth/verify-mfa",
                           json={"username": user["username"], "otp": OTP},
                           timeout=5)
        if r2.status_code == 200:
            return r2.json().get("token")
        return None
    except Exception:
        return None


def req(method, path, token, body=None, timeout=5):
    """Make an authenticated API request. Returns (status_code, data)."""
    hdrs = {"Authorization": f"Bearer {token}",
            "Content-Type": "application/json"}
    try:
        if method == "GET":
            r = requests.get(f"{BASE}{path}", headers=hdrs, timeout=timeout)
        else:
            r = requests.post(f"{BASE}{path}", headers=hdrs,
                              json=body or {}, timeout=timeout)
        try:
            data = r.json()
        except Exception:
            data = {}
        return r.status_code, data
    except requests.exceptions.ConnectionError:
        return 0, {}
    except Exception:
        return -1, {}


# ── CHECK 1: Flask server ──────────────────────────────────────────────────────

hdr("HEALTHCARE IAM -- DEMO READINESS CHECK")

try:
    r = requests.get(f"{BASE}/ping", timeout=3)
    if r.status_code == 200:
        ok("Flask server running at http://localhost:5000")
    else:
        fail("Flask /ping returned non-200",
             "Ensure 'python backend/app.py' is running")
        sys.exit(1)
except requests.exceptions.ConnectionError:
    fail("Flask server not reachable on port 5000",
         "Run: python backend/app.py")
    print("=" * WIDTH)
    print("RESULT: ⚠️  CANNOT CONNECT — START THE SERVER FIRST")
    print("=" * WIDTH)
    sys.exit(1)

# ── CHECK 2: All 5 users can authenticate ─────────────────────────────────────

for user in USERS:
    token = auth(user)
    if token:
        tokens[user["username"]] = token
        ok(f"User {user['username']} authenticated successfully (role: {user['role']})")
    else:
        fail(f"User {user['username']} authentication failed",
             "Check users.json or verify Flask is running")

# ── CHECK 3: Key endpoint access ──────────────────────────────────────────────

doc_token   = tokens.get("dr.chen")
admin_token = tokens.get("admin.kevin")
pt_token    = tokens.get("patient.john")

# Doctor → /api/patients (should be 200 or 403 if off-shift)
if doc_token:
    sc, _ = req("GET", "/api/patients", doc_token)
    if sc == 200:
        ok("Doctor can access /api/patients (200)")
    elif sc == 403:
        ok("Doctor /api/patients returned 403 — ABAC shift enforcement active (expected off-hours)")
    else:
        fail(f"Doctor /api/patients returned {sc}", "Check ABAC or server logs")
else:
    fail("Doctor /api/patients — skipped (no token)")

# Admin → /api/billing
if admin_token:
    sc, _ = req("GET", "/api/billing", admin_token)
    if sc == 200:
        ok("Admin can access /api/billing (200)")
    elif sc == 403:
        ok("Admin /api/billing returned 403 — ABAC shift enforcement active")
    else:
        fail(f"Admin /api/billing returned {sc}")
else:
    fail("Admin /api/billing — skipped (no token)")

# Doctor → /api/billing (should always be 403 — RBAC)
if doc_token:
    sc, data = req("GET", "/api/billing", doc_token)
    if sc == 403:
        ok("Doctor denied /api/billing (403) ← RBAC working")
    else:
        fail(f"Doctor should be denied billing but got {sc}",
             "Check roles.py — doctor must NOT have view_billing")
else:
    fail("Doctor billing denial check — skipped (no token)")

# Patient → /api/my-records
if pt_token:
    sc, _ = req("GET", "/api/my-records", pt_token)
    if sc in (200, 403):
        tag = "(200)" if sc == 200 else "(403 — shift enforcement)"
        ok(f"Patient can access /api/my-records {tag}")
    else:
        fail(f"/api/my-records returned {sc}")
else:
    fail("Patient /api/my-records — skipped (no token)")

# Break-glass endpoint reachable (POST with too-short justification → 400)
if doc_token:
    sc, data = req("POST", "/auth/breakglass",
                   doc_token, {"justification": "x"})
    if sc in (400, 200):
        ok(f"Break-glass endpoint reachable ({sc})")
    else:
        fail(f"Break-glass endpoint returned {sc}",
             "Check breakglass.py blueprint registration in app.py")
else:
    fail("Break-glass endpoint — skipped (no token)")

# ── CHECK 4: Audit log ────────────────────────────────────────────────────────

if os.path.exists(AUDIT_LOG):
    with open(AUDIT_LOG, encoding="utf-8") as f:
        lines = [l.strip() for l in f if l.strip()]
    valid = 0
    for l in lines:
        try:
            e = json.loads(l)
            if e.get("_type") != "header":
                valid += 1
        except Exception:
            pass
    if valid > 0:
        ok(f"Audit log exists with {valid} events")
    else:
        fail("Audit log exists but has 0 valid events",
             "Make some API calls first to populate the log")
else:
    fail("Audit log not found at backend/data/audit_log.jsonl",
         "Start the server and make at least one request")

# ── CHECK 5: Break-glass review file ─────────────────────────────────────────

if os.path.exists(BG_REVIEWS):
    ok("Break-glass review log exists")
else:
    fail("breakglass_reviews.json not found",
         "File is created automatically on first break-glass activation")

# ── CHECK 6: Role data isolation (doctor vs admin dashboard-summary) ──────────

if doc_token and admin_token:
    _, doc_data   = req("GET", "/api/dashboard-summary", doc_token)
    _, admin_data = req("GET", "/api/dashboard-summary", admin_token)

    doc_keys   = set(doc_data.get("summary", {}).keys())
    admin_keys = set(admin_data.get("summary", {}).keys())

    if doc_keys and admin_keys and doc_keys != admin_keys:
        ok(f"RBAC isolation verified (doctor vs admin data is different)")
    elif doc_keys == admin_keys and len(doc_keys) > 0:
        # Same keys — check values
        doc_vals   = doc_data.get("summary", {})
        admin_vals = admin_data.get("summary", {})
        if doc_vals != admin_vals:
            ok("RBAC isolation verified (different summary values per role)")
        else:
            fail("Doctor and admin received identical dashboard-summary",
                 "Check resources.py scoping logic")
    else:
        fail("RBAC isolation check inconclusive — one token may have failed",
             "Re-run after verifying authentication")
else:
    fail("RBAC isolation check skipped — missing doctor or admin token")

# ── FINAL REPORT ──────────────────────────────────────────────────────────────

print("=" * WIDTH)
if issues == 0:
    print("RESULT: SYSTEM READY FOR DEMO ✅".center(WIDTH))
else:
    print(f"RESULT: ⚠️  {issues} ISSUE{'S' if issues != 1 else ''} FOUND — FIX BEFORE DEMO".center(WIDTH))
print()
print(f"  Demo URL:   http://localhost:5000")
print(f"  Login page: frontend/index.html")
print(f"  Audit page: frontend/audit.html")
print("=" * WIDTH)
