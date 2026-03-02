# =============================================================================
# anomaly.py - Anomaly Detection Engine
# =============================================================================
"""
Active defense layer for the Healthcare IAM system.

Applies 6 rules against recent audit events to detect suspicious patterns.
Anomalies are FLAGGED and LOGGED — they never block access.
All rule checks fail silently so a bug here never crashes a user request.

Rules:
  RULE_001: Rapid Record Access         — >10 patient records in 5 min
  RULE_002: After-Hours Access          — staff access outside 06:00-22:00 UTC
  RULE_003: VIP Record Browsing         — >5 distinct patient IDs in 30 min
  RULE_004: Repeated Denied Access      — >=3 DENIED outcomes in 10 min
  RULE_005: Bulk Export Attempt         — action=bulk_export OR >20 resources in 10 min
  RULE_006: Fast Record Access          — >5 records in 2 min (demo-visible trigger)
"""

import json
import datetime
import os
from audit import read_events, log_anomaly, write_event


# ─── Rule Definitions ─────────────────────────────────────────────────────────

ANOMALY_RULES = [
    {
        "rule_id":     "RULE_001",
        "name":        "Rapid Record Access",
        "description": "User accessed more than 10 records in 5 minutes",
        "severity":    "HIGH",
        "enabled":     True
    },
    {
        "rule_id":     "RULE_002",
        "name":        "After-Hours Access",
        "description": "Staff user accessed system outside 06:00–22:00 UTC",
        "severity":    "MEDIUM",
        "enabled":     True
    },
    {
        "rule_id":     "RULE_003",
        "name":        "VIP Record Browsing",
        "description": "User accessed more than 5 different patient IDs in 30 minutes",
        "severity":    "HIGH",
        "enabled":     True
    },
    {
        "rule_id":     "RULE_004",
        "name":        "Repeated Denied Access",
        "description": "User received 3 or more DENIED outcomes in a 10-minute window",
        "severity":    "CRITICAL",
        "enabled":     True
    },
    {
        "rule_id":     "RULE_005",
        "name":        "Bulk Export Attempt",
        "description": "Bulk export action detected, or >20 distinct resources in 10 minutes",
        "severity":    "CRITICAL",
        "enabled":     True
    },
    {
        "rule_id":     "RULE_006",
        "name":        "Fast Record Access",
        "description": "User accessed more than 5 records in 2 minutes",
        "severity":    "HIGH",
        "enabled":     True
    },
]

# Severity lookup used by get_anomaly_summary()
SEVERITY_MAP = {
    "RAPID_ACCESS_SPIKE":       "HIGH",
    "AFTER_HOURS_ACCESS":       "MEDIUM",
    "UNUSUAL_PATIENT_BROWSING": "HIGH",
    "REPEATED_ACCESS_DENIAL":   "CRITICAL",
    "BULK_EXPORT_ATTEMPT":      "CRITICAL",
    "FAST_ACCESS_2MIN":         "HIGH",
}


# ─── Internal time-window helper ──────────────────────────────────────────────

def _since(minutes: int) -> str:
    """Return ISO string for UTC time N minutes ago (for string comparison)."""
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(minutes=minutes)
    return cutoff.isoformat()


def _events_in_window(events: list, minutes: int) -> list:
    """Filter a list of events to those whose timestamp falls within the last N minutes."""
    cutoff = _since(minutes)
    return [e for e in events if (e.get("timestamp") or "") >= cutoff]


# ─── Function 1: check_anomalies ──────────────────────────────────────────────

def check_anomalies(user_payload: dict, current_action: str,
                    current_resource: str) -> list:
    """
    Run all enabled anomaly rules against the current user and action.

    Reads the last 100 events for this user from the audit log, then applies
    each rule's time-window filter independently. Each triggered rule calls
    log_anomaly() to write a ANOMALY_FLAGGED event to the immutable audit log.

    Args:
        user_payload (dict):    Decoded JWT payload (from g.user).
        current_action (str):   The permission / action string being attempted.
        current_resource (str): The URL path being accessed.

    Returns:
        list: Anomaly type strings that were triggered (empty if none).
    """
    triggered = []
    user_id  = user_payload.get("user_id")
    username = user_payload.get("username", user_id)
    role     = user_payload.get("role")

    # Load recent events for this user (last 100, filter by username)
    result      = read_events(user_filter=username, limit=100)
    user_events = result.get("events", [])

    # ── RULE_001: Rapid Record Access (5-minute window) ───────────────────
    try:
        recent_5m = _events_in_window(user_events, 5)
        record_accesses = [
            e for e in recent_5m
            if e.get("resource_type") in ("patient_record", "patient_list")
        ]
        if len(record_accesses) > 10:
            triggered.append("RAPID_ACCESS_SPIKE")
    except Exception as e:
        print(f"[ANOMALY RULE_001 ERROR] {e}")

    # ── RULE_006: Fast Record Access (2-minute window) ────────────────────
    try:
        recent_2m = _events_in_window(user_events, 2)
        fast_accesses = [
            e for e in recent_2m
            if e.get("resource_type") in ("patient_record", "patient_list", "lab_report")
        ]
        count = len(fast_accesses)
        if count > 5:
            triggered.append("FAST_ACCESS_2MIN")
            print(f"[⚡ FAST ACCESS] User {user_id} accessed {count} records in 2 minutes")
    except Exception as e:
        print(f"[ANOMALY RULE_006 ERROR] {e}")

    # ── RULE_002: After-Hours Access ──────────────────────────────────────
    try:
        current_hour = datetime.datetime.utcnow().hour
        if role != "patient" and (current_hour < 6 or current_hour >= 22):
            triggered.append("AFTER_HOURS_ACCESS")
    except Exception as e:
        print(f"[ANOMALY RULE_002 ERROR] {e}")

    # ── RULE_003: VIP Record Browsing (30-minute window) ──────────────────
    try:
        recent_30m = _events_in_window(user_events, 30)
        unique_patient_ids = {
            e["patient_id"] for e in recent_30m
            if e.get("patient_id") is not None
        }
        if len(unique_patient_ids) >= 5:
            triggered.append("UNUSUAL_PATIENT_BROWSING")
    except Exception as e:
        print(f"[ANOMALY RULE_003 ERROR] {e}")

    # ── RULE_004: Repeated Denied Access (10-minute window) ───────────────
    try:
        recent_10m  = _events_in_window(user_events, 10)
        denied_count = sum(1 for e in recent_10m if e.get("outcome") == "DENIED")
        if denied_count >= 3:
            triggered.append("REPEATED_ACCESS_DENIAL")
    except Exception as e:
        print(f"[ANOMALY RULE_004 ERROR] {e}")

    # ── RULE_005: Bulk Export Attempt (10-minute window) ──────────────────
    try:
        if current_action == "bulk_export":
            triggered.append("BULK_EXPORT_ATTEMPT")
        else:
            recent_10m        = _events_in_window(user_events, 10)
            unique_resources  = {e.get("resource") for e in recent_10m if e.get("resource")}
            if len(unique_resources) >= 20:
                triggered.append("BULK_EXPORT_ATTEMPT")
    except Exception as e:
        print(f"[ANOMALY RULE_005 ERROR] {e}")

    # ── Log every triggered anomaly ───────────────────────────────────────
    # Map anomaly type strings to their rule definitions for clean lookup
    ANOMALY_TYPE_TO_RULE_ID = {
        "RAPID_ACCESS_SPIKE":       "RULE_001",
        "FAST_ACCESS_2MIN":         "RULE_006",
        "AFTER_HOURS_ACCESS":       "RULE_002",
        "UNUSUAL_PATIENT_BROWSING": "RULE_003",
        "REPEATED_ACCESS_DENIAL":   "RULE_004",
        "BULK_EXPORT_ATTEMPT":      "RULE_005",
    }
    rule_by_id = {r["rule_id"]: r for r in ANOMALY_RULES}

    for anomaly_type in triggered:
        try:
            rule_id = ANOMALY_TYPE_TO_RULE_ID.get(anomaly_type, "")
            rule    = rule_by_id.get(rule_id, {})
            severity = SEVERITY_MAP.get(anomaly_type, "MEDIUM")
            description = (
                f"[{severity}] "
                f"{rule.get('description', anomaly_type)} "
                f"— user={user_id} role={role} resource={current_resource}"
            )
            log_anomaly(
                user_payload=user_payload,
                anomaly_type=anomaly_type,
                description=description,
                resource=current_resource
            )
        except Exception as e:
            print(f"[ANOMALY LOG ERROR] Could not log {anomaly_type}: {e}")

    return triggered


# ─── Function 2: get_anomaly_summary ──────────────────────────────────────────

def get_anomaly_summary() -> dict:
    """
    Compute a summary of all flagged anomalies for the audit viewer dashboard.

    Reads the last 500 anomaly events and groups them by type, counts
    critical/high severity ones, and returns the 10 most recent.

    Returns:
        dict: {total_anomalies, by_type, recent_anomalies, critical_count}
    """
    result = read_events(anomaly_only=True, limit=500)
    all_anomalies = result.get("events", [])

    # Group by primary anomaly type (first element of anomaly_flags)
    by_type = {}
    critical_count = 0

    for event in all_anomalies:
        flags = event.get("anomaly_flags") or []
        if not flags:
            continue
        atype = flags[0]
        by_type[atype] = by_type.get(atype, 0) + 1
        severity = SEVERITY_MAP.get(atype, "MEDIUM")
        if severity in ("HIGH", "CRITICAL"):
            critical_count += 1

    # Most recent 10 anomaly events (already sorted newest-first by read_events)
    recent_10 = all_anomalies[:10]

    return {
        "total_anomalies":  len(all_anomalies),
        "by_type":          by_type,
        "recent_anomalies": recent_10,
        "critical_count":   critical_count,
    }


# ─── Function 3: run_anomaly_check_on_request ─────────────────────────────────

def run_anomaly_check_on_request(user_payload: dict,
                                  action: str,
                                  resource: str) -> list:
    """
    Safe wrapper around check_anomalies() for use in the request lifecycle.

    Guarantees that ANY exception inside anomaly detection is caught and
    printed to stderr, then returns [] so the HTTP request continues normally.
    Anomaly detection must NEVER crash a user-facing request.

    Args:
        user_payload (dict): Decoded JWT payload (from g.user).
        action (str):        Permission string being attempted.
        resource (str):      URL path being accessed.

    Returns:
        list: Triggered anomaly type strings, or [] on any error.
    """
    try:
        return check_anomalies(user_payload, action, resource)
    except Exception as e:
        print(f"[ANOMALY ENGINE ERROR] {e}")
        return []
