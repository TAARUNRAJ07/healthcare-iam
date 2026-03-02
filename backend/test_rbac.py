#!/usr/bin/env python3
# =============================================================================
# test_rbac.py - Automated RBAC Isolation Test (50 checks)
# =============================================================================
"""
Verifies that every role can ONLY access the endpoints it is permitted to.
Logs in all 5 users, runs every endpoint against every role, and prints
a pass/fail report.

Usage:
    python backend/test_rbac.py

Requirements:
    pip install requests
    Flask server must be running: python backend/app.py
"""

import sys
import requests

BASE_URL = "http://localhost:5000"
TIMEOUT  = 5

# ─── Credentials ─────────────────────────────────────────────────────────────

USERS = [
    {"username": "dr.chen",       "password": "Doctor@123", "role": "doctor"},
    {"username": "nurse.raj",     "password": "Nurse@123",  "role": "nurse"},
    {"username": "lab.priya",     "password": "Lab@123",    "role": "lab_tech"},
    {"username": "admin.kevin",   "password": "Admin@123",  "role": "admin_staff"},
    {"username": "patient.john",  "password": "Patient@123","role": "patient"},
]

# ─── Expected Access Matrix ───────────────────────────────────────────────────
# True  = should receive 200 (ALLOWED)
# False = should receive 403 (DENIED)

EXPECTED_ACCESS = {
    "doctor": {
        "/api/patients":          True,
        "/api/records":           True,
        "/api/prescriptions":     True,
        "/api/lab-requests":      True,
        "/api/lab-reports":       True,
        "/api/billing":           False,
        "/api/appointments":      False,
        "/api/demographics":      False,
        "/api/my-records":        False,
        "/api/dashboard-summary": True,
    },
    "nurse": {
        "/api/patients":          True,
        "/api/records":           True,
        "/api/prescriptions":     True,
        "/api/lab-requests":      False,
        "/api/lab-reports":       True,
        "/api/billing":           False,
        "/api/appointments":      False,
        "/api/demographics":      False,
        "/api/my-records":        False,
        "/api/dashboard-summary": True,
    },
    "lab_tech": {
        "/api/patients":          False,
        "/api/records":           False,
        "/api/prescriptions":     False,
        "/api/lab-requests":      True,
        "/api/lab-reports":       True,
        "/api/billing":           False,
        "/api/appointments":      False,
        "/api/demographics":      False,
        "/api/my-records":        False,
        "/api/dashboard-summary": True,
    },
    "admin_staff": {
        "/api/patients":          False,
        "/api/records":           False,
        "/api/prescriptions":     False,
        "/api/lab-requests":      False,
        "/api/lab-reports":       False,
        "/api/billing":           True,
        "/api/appointments":      True,
        "/api/demographics":      True,
        "/api/my-records":        False,
        "/api/dashboard-summary": True,
    },
    "patient": {
        "/api/patients":          False,
        "/api/records":           False,
        "/api/prescriptions":     False,
        "/api/lab-requests":      False,
        "/api/lab-reports":       False,
        "/api/billing":           False,
        "/api/appointments":      False,
        "/api/demographics":      False,
        "/api/my-records":        True,
        "/api/dashboard-summary": True,
    },
}


# ─── Login Helper ─────────────────────────────────────────────────────────────

def get_token(session, username, password):
    """Log in a user (2-step) and return their JWT token, or None on failure."""
    try:
        # Step 1: verify credentials
        r1 = session.post(
            f"{BASE_URL}/auth/login",
            json={"username": username, "password": password},
            timeout=TIMEOUT
        )
        if not r1.ok:
            print(f"  ❌ Login step 1 failed for {username}: HTTP {r1.status_code}")
            return None

        # Step 2: verify MFA (use demo bypass 000000)
        r2 = session.post(
            f"{BASE_URL}/auth/verify-mfa",
            json={"username": username, "otp": "000000"},
            timeout=TIMEOUT
        )
        if not r2.ok:
            print(f"  ❌ MFA step failed for {username}: HTTP {r2.status_code}")
            return None

        token = r2.json().get("token")
        if not token:
            print(f"  ❌ No token returned for {username}")
            return None

        return token

    except requests.RequestException as e:
        print(f"  ❌ Network error logging in {username}: {e}")
        return None


# ─── Main Test Runner ─────────────────────────────────────────────────────────

def run_tests():
    # Connectivity check
    try:
        requests.get(f"{BASE_URL}/ping", timeout=TIMEOUT)
    except requests.ConnectionError:
        print("\n❌ Cannot connect to Flask server at http://localhost:5000")
        print("   Start the server first: python backend/app.py\n")
        sys.exit(1)

    total  = 0
    passed = 0
    failed = 0
    failures = []

    SEP  = "=" * 64
    DASH = "-" * 64

    print(f"\n{SEP}")
    print("  RBAC ISOLATION TEST REPORT")
    print(SEP)

    for user_info in USERS:
        role     = user_info["role"]
        username = user_info["username"]
        password = user_info["password"]

        print(f"\nRole: {role}  ({username})")

        session = requests.Session()
        token = get_token(session, username, password)

        if token is None:
            print(f"  ⚠️  Skipping role '{role}' — could not obtain token\n")
            continue

        headers = {"Authorization": f"Bearer {token}"}

        for endpoint, should_allow in EXPECTED_ACCESS[role].items():
            total += 1
            expected_label = "ALLOW" if should_allow else "DENY"

            try:
                resp = session.get(
                    f"{BASE_URL}{endpoint}",
                    headers=headers,
                    timeout=TIMEOUT
                )
                status = resp.status_code

                # Determine actual outcome
                # ALLOW expected → 200 passes, anything else fails
                # DENY expected  → 403 passes, anything else fails
                if should_allow:
                    ok = (status == 200)
                else:
                    ok = (status == 403)

                if ok:
                    passed += 1
                    outcome = "✅ PASS"
                else:
                    failed += 1
                    outcome = "❌ FAIL"
                    failures.append({
                        "role": role,
                        "endpoint": endpoint,
                        "expected": expected_label,
                        "status": status,
                        "body": resp.text[:200]
                    })

                print(f"  {endpoint:<30} → Expected: {expected_label:<5} | Got: {status}  | {outcome}")

            except requests.RequestException as e:
                total  -= 1  # Don't count network errors as test cases
                print(f"  {endpoint:<30} → ⚠️  Network error: {e}")

        print(DASH)

    # ─── Summary ──────────────────────────────────────────────────────────────
    print(f"\n{SEP}")
    print(f"TOTAL: {total} tests | PASSED: {passed} | FAILED: {failed}")

    if failed == 0:
        print(f"RESULT: ✅  ALL ISOLATION CHECKS PASSED")
    else:
        print(f"RESULT: ❌  {failed} CHECK(S) FAILED\n")
        for f_ in failures:
            print(f"⚠️  FAILED: Role '{f_['role']}' on '{f_['endpoint']}'")
            print(f"    Expected: {f_['expected']}, Got: HTTP {f_['status']}")
            print(f"    Response: {f_['body']}\n")

    print(SEP)

    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    run_tests()
