# =============================================================================
# abac.py - Attribute-Based Access Control (ABAC) Engine
# =============================================================================
"""
Context-aware access control that runs AFTER RBAC permission checks.

RBAC asks: does this ROLE have permission?
ABAC asks: does this PERSON, in this CONTEXT, RIGHT NOW have permission?

Context includes: time of day, shift window, department,
patient relationship, token type (access vs. break-glass).

Key rules:
  - abac_check() ALWAYS defaults to ALLOW on engine error (fail open).
    Healthcare systems must never block care due to a software bug.
  - ABAC runs AFTER the RBAC @require_auth() decorator — two gates,
    both must pass for access to be granted.
  - Break-glass token bypasses most (but not all) policies.
"""

import datetime
import os
import json
from audit import log_anomaly, write_event


# =============================================================================
# SHIFT WINDOWS — UTC hours per role
# =============================================================================

SHIFT_WINDOWS = {
    "doctor":      {"start": 6,  "end": 22, "days": [0, 1, 2, 3, 4, 5, 6]},
    "nurse":       {"start": 6,  "end": 22, "days": [0, 1, 2, 3, 4, 5, 6]},
    "lab_tech":    {"start": 7,  "end": 19, "days": [0, 1, 2, 3, 4]},
    "admin_staff": {"start": 8,  "end": 18, "days": [0, 1, 2, 3, 4]},
    "patient":     {"start": 0,  "end": 24, "days": [0, 1, 2, 3, 4, 5, 6]},
}
# Note: patients have 24/7 access to their own data (self-service).
# Note: start/end are UTC hours. end=24 means no restriction.


# =============================================================================
# ABAC POLICIES — evaluated in order; first failure wins
# =============================================================================

ABAC_POLICIES = [
    {
        "id":          "ABAC_001",
        "name":        "Shift Hour Enforcement",
        "description": "Staff cannot access clinical data outside their shift window",
        "enabled":     True,
        "applies_to_roles": ["doctor", "nurse", "lab_tech", "admin_staff"],
        "blocked_actions": [
            "view_patient_records", "edit_diagnosis", "write_prescription",
            "view_lab_reports", "view_lab_requests", "upload_lab_report"
        ],
        # Exception: break-glass token bypasses this policy
    },
    {
        "id":          "ABAC_002",
        "name":        "Weekend Administrative Lockout",
        "description": "Admin staff cannot access billing or insurance data on weekends",
        "enabled":     True,
        "applies_to_roles": ["admin_staff"],
        "blocked_actions": ["view_billing", "view_insurance", "bulk_export"],
        # Exception: NONE — even break-glass cannot override this for admin_staff
    },
    {
        "id":          "ABAC_003",
        "name":        "Patient Relationship Check",
        "description": "Doctors can only access records of their assigned patients",
        "enabled":     True,
        "applies_to_roles": ["doctor", "nurse"],
        "blocked_actions": [
            "view_patient_records", "edit_diagnosis", "write_prescription"
        ],
        # Exception: break-glass bypasses but logs UNUSUAL_PATIENT_BROWSING
    },
    {
        "id":          "ABAC_004",
        "name":        "Cross-Department Access Control",
        "description": "Lab technicians can only process requests from their department",
        "enabled":     True,
        "applies_to_roles": ["lab_tech"],
        "blocked_actions": ["upload_lab_report"],
        # Exception: break-glass bypasses
    },
]


# =============================================================================
# FUNCTION 1: build_context
# =============================================================================

def build_context(user_payload: dict, patient_id=None, request_department=None) -> dict:
    """
    Build the full ABAC context dict from JWT payload and optional request params.

    Args:
        user_payload (dict):        Decoded JWT payload from g.user.
        patient_id (str|None):      Specific patient being accessed, if any.
        request_department (str|None): Department context for the request.

    Returns:
        dict: Full context snapshot used for policy evaluation.
    """
    now = datetime.datetime.utcnow()
    return {
        "user_id":           user_payload.get("user_id"),
        "username":          user_payload.get("username"),
        "role":              user_payload.get("role"),
        "department":        user_payload.get("department"),
        "token_type":        user_payload.get("token_type", "access"),
        "assigned_patients": user_payload.get("assigned_patients", []),
        "own_patient_id":    user_payload.get("own_patient_id"),
        "current_hour_utc":  now.hour,
        "day_of_week":       now.weekday(),
        "patient_id":        patient_id,
        "request_department": request_department,
        "is_breakglass":     user_payload.get("token_type") == "breakglass",
    }


# =============================================================================
# FUNCTION 2: evaluate_policy
# =============================================================================

def evaluate_policy(policy: dict, context: dict, action: str) -> dict:
    """
    Evaluate a single ABAC policy against the current context.

    Args:
        policy (dict):  One entry from ABAC_POLICIES.
        context (dict): Built by build_context().
        action (str):   The permission string being attempted.

    Returns:
        dict: {policy_id, passed, reason, code}
              passed=True means the policy allows the request (or doesn't apply).
    """
    policy_id = policy["id"]

    # ── POLICY_001: Shift Hour Enforcement ────────────────────────────────────
    if policy_id == "ABAC_001":
        if context["role"] not in policy["applies_to_roles"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        if action not in policy["blocked_actions"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        # Break-glass bypasses this policy
        if context["is_breakglass"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}

        shift = SHIFT_WINDOWS.get(context["role"])
        if shift is None:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}

        hour = context["current_hour_utc"]
        day  = context["day_of_week"]
        in_shift_hours = shift["start"] <= hour < shift["end"]
        in_shift_days  = day in shift["days"]

        if in_shift_hours and in_shift_days:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}

        return {
            "policy_id": policy_id,
            "passed":    False,
            "reason":    (
                f"Access outside shift hours ({hour:02d}:00 UTC). "
                f"Your shift: {shift['start']:02d}:00\u2013{shift['end']:02d}:00 UTC."
            ),
            "code": "OUT_OF_SHIFT",
        }

    # ── POLICY_002: Weekend Administrative Lockout ─────────────────────────────
    if policy_id == "ABAC_002":
        if context["role"] not in ["admin_staff"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        if action not in policy["blocked_actions"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        # Saturday=5, Sunday=6  (NO break-glass exception for this policy)
        if context["day_of_week"] in [5, 6]:
            return {
                "policy_id": policy_id,
                "passed":    False,
                "reason":    "Administrative data access is restricted on weekends.",
                "code":      "WEEKEND_LOCKOUT",
            }
        return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}

    # ── POLICY_003: Patient Relationship Check ────────────────────────────────
    if policy_id == "ABAC_003":
        if context["role"] not in ["doctor", "nurse"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        if action not in policy["blocked_actions"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        # List views (no specific patient) — policy not applicable
        if context["patient_id"] is None:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        # Break-glass bypasses but logs an anomaly
        if context["is_breakglass"]:
            # Build a minimal user_payload-like dict for log_anomaly
            user_stub = {
                "user_id":    context.get("user_id", "unknown"),
                "username":   context.get("username", "unknown"),
                "role":       context.get("role", "unknown"),
                "department": context.get("department"),
                "token_type": "breakglass",
            }
            log_anomaly(
                user_payload=user_stub,
                anomaly_type="UNUSUAL_PATIENT_BROWSING",
                description="Break-glass used to access unassigned patient",
            )
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        # Assigned patient check
        if context["patient_id"] in context["assigned_patients"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        return {
            "policy_id": policy_id,
            "passed":    False,
            "reason":    f"Patient {context['patient_id']} is not assigned to you.",
            "code":      "PATIENT_NOT_ASSIGNED",
        }

    # ── POLICY_004: Department Isolation ─────────────────────────────────────
    if policy_id == "ABAC_004":
        if context["role"] != "lab_tech":
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        if action not in policy["blocked_actions"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        # No department context provided — policy not applicable
        if context["request_department"] is None:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        # Break-glass bypasses
        if context["is_breakglass"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        if context["department"] == context["request_department"]:
            return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}
        return {
            "policy_id": policy_id,
            "passed":    False,
            "reason":    f"Cross-department access denied. Your dept: {context['department']}",
            "code":      "DEPARTMENT_MISMATCH",
        }

    # Unknown policy — default to pass (non-blocking)
    return {"policy_id": policy_id, "passed": True, "reason": None, "code": None}


# =============================================================================
# FUNCTION 3: evaluate_abac
# =============================================================================

def evaluate_abac(user_payload: dict, action: str,
                  patient_id=None, request_department=None) -> dict:
    """
    Run ALL enabled policies against the current context and return a final decision.

    Args:
        user_payload (dict):         Decoded JWT payload from g.user.
        action (str):                Permission string being attempted.
        patient_id (str|None):       Specific patient, if any.
        request_department (str|None): Department context, if any.

    Returns:
        dict: {allowed, reason, code, policy_id|policies_evaluated, context_snapshot}
    """
    context = build_context(user_payload, patient_id, request_department)

    results = []
    for policy in ABAC_POLICIES:
        if policy.get("enabled"):
            result = evaluate_policy(policy, context, action)
            results.append(result)

    failed = [r for r in results if not r["passed"]]

    context_snapshot = {
        "role":         context["role"],
        "hour_utc":     context["current_hour_utc"],
        "day":          context["day_of_week"],
        "is_breakglass": context["is_breakglass"],
    }

    if failed:
        first_failure = failed[0]
        # Write an audit denial event
        write_event({
            "event_type":    "ACCESS_DENIED",
            "user_id":       context.get("user_id", "anonymous"),
            "username":      context.get("username", "anonymous"),
            "role":          context.get("role", "unknown"),
            "action":        action,
            "outcome":       "DENIED",
            "is_breakglass": context["is_breakglass"],
            "session_token_type": context.get("token_type", "access"),
            "department":    context.get("department"),
            "patient_id":    patient_id,
            "anomaly_flags": ["ABAC_VIOLATION"],
        })
        return {
            "allowed":          False,
            "reason":           first_failure["reason"],
            "code":             first_failure["code"],
            "policy_id":        first_failure.get("policy_id"),
            "context_snapshot": context_snapshot,
        }

    return {
        "allowed":             True,
        "reason":              None,
        "code":                None,
        "policies_evaluated":  len(results),
        "context_snapshot":    context_snapshot,
    }


# =============================================================================
# FUNCTION 4: abac_check
# =============================================================================

def abac_check(user_payload: dict, action: str,
               patient_id=None, request_department=None) -> tuple:
    """
    Safe Flask-route wrapper for ABAC evaluation.

    CRITICAL: On any engine error, defaults to ALLOW (fail open).
    Healthcare systems must never deny care due to a software bug.

    Args:
        user_payload (dict):         Decoded JWT payload from g.user.
        action (str):                Permission string being attempted.
        patient_id (str|None):       Specific patient, if any.
        request_department (str|None): Department context, if any.

    Returns:
        (True, None)             — access allowed
        (False, denial_dict)     — access denied; denial_dict is JSON-serialisable
    """
    try:
        result = evaluate_abac(user_payload, action, patient_id, request_department)
        if result["allowed"]:
            return (True, None)

        denial = {
            "success":      False,
            "error":        result["reason"],
            "code":         result["code"],
            "abac_context": result["context_snapshot"],
            "suggestion":   (
                "If this is an emergency, activate Break-Glass access."
                if result["code"] == "OUT_OF_SHIFT"
                else None
            ),
        }
        return (False, denial)

    except Exception as e:
        print(f"[ABAC ERROR] Evaluation failed: {e} — defaulting to ALLOW")
        return (True, None)   # Fail open — never block care due to ABAC engine error


# =============================================================================
# FUNCTION 5: get_shift_status
# =============================================================================

def get_shift_status(role: str) -> dict:
    """
    Return current shift status for the dashboard header badge.

    Used by the frontend to display "On Shift" or "Off Shift" badge.

    Args:
        role (str): The user's role string.

    Returns:
        dict: {role, on_shift, current_hour_utc, shift_start, shift_end,
               shift_label, message}
    """
    now   = datetime.datetime.utcnow()
    shift = SHIFT_WINDOWS.get(role, {"start": 0, "end": 24, "days": list(range(7))})

    in_hours = shift["start"] <= now.hour < shift["end"]
    in_days  = now.weekday() in shift["days"]
    on_shift = in_hours and in_days

    return {
        "role":            role,
        "on_shift":        on_shift,
        "current_hour_utc": now.hour,
        "shift_start":     shift["start"],
        "shift_end":       shift["end"],
        "shift_label":     f"{shift['start']:02d}:00\u2013{shift['end']:02d}:00 UTC",
        "message":         (
            "On Shift"
            if on_shift
            else "Off Shift \u2014 Break-Glass required for clinical access"
        ),
    }
