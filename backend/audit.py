# =============================================================================
# audit.py - Append-Only Audit Engine
# =============================================================================
"""
Immutable audit trail for the Healthcare IAM system.

Every access attempt — granted or denied — is recorded as a single-line
JSON object (JSONL format) in audit_log.jsonl. The file is append-only;
events are never modified or deleted after writing.

Provides:
  - Thread-safe event writer (WRITE_LOCK)
  - Convenience loggers for access, auth, and anomaly events
  - Query engine for the audit viewer (filters, pagination, stats)
"""

import json
import os
import datetime
import threading
import uuid

# ─── Constants ────────────────────────────────────────────────────────────────

AUDIT_LOG_PATH = os.path.join(os.path.dirname(__file__), "data", "audit_log.jsonl")
WRITE_LOCK = threading.Lock()   # Ensures thread-safe appends


# ─── Valid Event Types ─────────────────────────────────────────────────────────

VALID_EVENT_TYPES = {
    "ACCESS_GRANTED", "ACCESS_DENIED", "BREAKGLASS_ACTIVATED",
    "BREAKGLASS_EXPIRED", "LOGIN_SUCCESS", "LOGIN_FAILED",
    "MFA_SUCCESS", "MFA_FAILED", "LOGOUT", "ANOMALY_FLAGGED",
    "PERMISSION_DENIED", "DATA_EXPORT", "RECORD_MODIFIED", "SESSION_EXPIRED"
}


# ─── Safe request context helper ──────────────────────────────────────────────

def _safe_request_attr(attr, default="unknown"):
    """Read a Flask request attribute safely outside/inside request context."""
    try:
        from flask import request
        return getattr(request, attr, default) or default
    except RuntimeError:
        return default


def _safe_ip():
    """Get the client IP from the request, or '0.0.0.0' if unavailable."""
    try:
        from flask import request
        return (request.headers.get("X-Forwarded-For") or
                request.remote_addr or "0.0.0.0")
    except RuntimeError:
        return "0.0.0.0"


def _safe_path():
    """Get the request path, or 'unknown' if outside request context."""
    try:
        from flask import request
        return request.path
    except RuntimeError:
        return "unknown"


# ─── Function 1: ensure_log_file_exists ───────────────────────────────────────

def ensure_log_file_exists():
    """
    Create the audit log file and its parent directory if they don't exist.

    Writes a single JSON header line as the very first entry so the file
    is never completely empty and consumers can identify its format.
    Called automatically at module import time.
    """
    data_dir = os.path.dirname(AUDIT_LOG_PATH)
    os.makedirs(data_dir, exist_ok=True)

    if not os.path.exists(AUDIT_LOG_PATH) or os.path.getsize(AUDIT_LOG_PATH) == 0:
        header = {
            "_type": "header",
            "created": datetime.datetime.utcnow().isoformat() + "Z",
            "system": "Healthcare IAM Audit Log",
            "version": "1.0"
        }
        with open(AUDIT_LOG_PATH, "w", encoding="utf-8") as f:
            f.write(json.dumps(header) + "\n")


# ─── Function 2: write_event ──────────────────────────────────────────────────

def write_event(event_dict: dict) -> bool:
    """
    Append a single audit event to the log file in a thread-safe manner.

    Fills in any missing required fields with safe defaults so the caller
    only needs to provide the fields that are known. Never raises exceptions —
    logging failures must not crash the application.

    Args:
        event_dict (dict): Partial or complete audit event dictionary.

    Returns:
        bool: True on successful write, False if any error occurred.
    """
    try:
        # ── Fill required fields with safe defaults ──────────────────
        event = {
            "event_id":                str(uuid.uuid4()),
            "timestamp":               datetime.datetime.utcnow().isoformat() + "Z",
            "event_type":              "ACCESS_GRANTED",
            "user_id":                 "anonymous",
            "username":                "anonymous",
            "role":                    "unknown",
            "action":                  "unknown",
            "resource":                _safe_path(),
            "resource_type":           None,
            "outcome":                 "INFO",
            "http_method":             _safe_request_attr("method"),
            "http_status":             None,
            "ip_address":              _safe_ip(),
            "user_agent":              (_safe_request_attr("user_agent", "") or "")[:100],
            "department":              None,
            "patient_id":              None,
            "session_token_type":      "unknown",
            "is_breakglass":           False,
            "breakglass_justification": None,
            "anomaly_flags":           [],
            "duration_ms":             None,
        }

        # Merge caller-provided fields (caller takes precedence)
        event.update(event_dict)

        # Guarantee non-null list for anomaly_flags
        if not isinstance(event.get("anomaly_flags"), list):
            event["anomaly_flags"] = []

        # Truncate user_agent to 100 chars after merge
        if event.get("user_agent"):
            event["user_agent"] = str(event["user_agent"])[:100]

        # Serialize to a compact single-line JSON string
        json_str = json.dumps(event, ensure_ascii=False, separators=(",", ":"))

        # ── Thread-safe append ────────────────────────────────────────
        with WRITE_LOCK:
            with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json_str + "\n")

        return True

    except Exception as e:
        import sys
        print(f"[AUDIT ERROR] Failed to write event: {e}", file=sys.stderr)
        return False


# ─── Function 3: log_access ───────────────────────────────────────────────────

def log_access(user_payload, action, resource, outcome, http_status,
               resource_type=None, patient_id=None, duration_ms=None):
    """
    Convenience logger for protected route access events.

    Called from route handlers after permission and data-scope checks are
    resolved. Derives is_breakglass and session_token_type from the JWT
    payload automatically.

    Args:
        user_payload (dict): Decoded JWT payload from g.user.
        action (str):        Permission string attempted (e.g. "view_patient_records").
        resource (str):      Resource path or identifier (e.g. "/api/patients").
        outcome (str):       "GRANTED" or "DENIED".
        http_status (int):   HTTP status code of the response.
        resource_type (str): Category label (e.g. "patient_record").
        patient_id (str):    Specific patient involved, if any.
        duration_ms (int):   Request duration in milliseconds.
    """
    token_type = user_payload.get("token_type", "access")
    is_bg = (token_type == "breakglass")
    event_type = "ACCESS_GRANTED" if outcome == "GRANTED" else "ACCESS_DENIED"

    write_event({
        "event_type":                event_type,
        "user_id":                   user_payload.get("user_id", "anonymous"),
        "username":                  user_payload.get("username", "anonymous"),
        "role":                      user_payload.get("role", "unknown"),
        "action":                    action,
        "resource":                  resource,
        "resource_type":             resource_type,
        "outcome":                   outcome,
        "http_status":               http_status,
        "department":                user_payload.get("department"),
        "patient_id":                patient_id,
        "session_token_type":        token_type,
        "is_breakglass":             is_bg,
        "breakglass_justification":  user_payload.get("justification"),
        "duration_ms":               duration_ms,
    })


# ─── Function 4: log_auth_event ───────────────────────────────────────────────

def log_auth_event(event_type, username, outcome, role=None, ip=None, details=None):
    """
    Convenience logger for authentication events (pre-login, MFA, logout).

    Does not require a JWT payload — designed for use before authentication
    is complete (e.g., failed login attempts).

    Args:
        event_type (str): One of LOGIN_SUCCESS, LOGIN_FAILED, MFA_SUCCESS,
                          MFA_FAILED, LOGOUT, SESSION_EXPIRED.
        username (str):   The username that was used.
        outcome (str):    "GRANTED", "DENIED", or "INFO".
        role (str):       Role if known (post-login), else None.
        ip (str):         Client IP if known (overrides auto-detect).
        details (str):    Optional extra context stored in action field.
    """
    write_event({
        "event_type":       event_type,
        "user_id":          "anonymous",    # not yet authenticated
        "username":         username,
        "role":             role or "unknown",
        "action":           details or event_type.lower(),
        "resource":         "/auth",
        "resource_type":    "auth",
        "outcome":          outcome,
        "http_status":      200 if outcome == "GRANTED" else 401,
        "ip_address":       ip or _safe_ip(),
        "is_breakglass":    False,
        "session_token_type": "unknown",
    })


# ─── Function 5: log_anomaly ──────────────────────────────────────────────────

def log_anomaly(user_payload, anomaly_type, description, resource=None):
    """
    Log a security anomaly detection event.

    Writes an ANOMALY_FLAGGED event and prints a console warning so the
    anomaly is visible in the server logs immediately.

    Args:
        user_payload (dict): Decoded JWT payload.
        anomaly_type (str):  Short code for the anomaly (e.g. "OFF_HOURS_ACCESS").
        description (str):   Human-readable explanation.
        resource (str):      Resource involved, if known.
    """
    print(f"[⚠️ ANOMALY] {anomaly_type}: {description}")

    # ── Severity escalation: critical anomaly types get a loud console banner ──
    if anomaly_type in ("REPEATED_ACCESS_DENIAL", "BULK_EXPORT_ATTEMPT"):
        print(f"\n{'!' * 50}")
        print(f"CRITICAL ANOMALY: {anomaly_type}")
        print(f"   User: {user_payload.get('user_id')}")
        print(f"   Role: {user_payload.get('role')}")
        print(f"{'!' * 50}\n")

    write_event({
        "event_type":       "ANOMALY_FLAGGED",
        "user_id":          user_payload.get("user_id", "anonymous"),
        "username":         user_payload.get("username", "anonymous"),
        "role":             user_payload.get("role", "unknown"),
        "action":           anomaly_type,
        "resource":         resource or _safe_path(),
        "resource_type":    "security",
        "outcome":          "INFO",
        "department":       user_payload.get("department"),
        "session_token_type": user_payload.get("token_type", "access"),
        "is_breakglass":    user_payload.get("token_type") == "breakglass",
        "anomaly_flags":    [anomaly_type],
    })


# ─── Function 6: read_events ──────────────────────────────────────────────────

def read_events(
    limit=200,
    offset=0,
    role_filter=None,
    user_filter=None,
    event_type_filter=None,
    outcome_filter=None,
    date_from=None,
    date_to=None,
    anomaly_only=False,
    breakglass_only=False
) -> dict:
    """
    Read, filter, and paginate audit events for the audit viewer.

    Reads the entire log file, skips the header and malformed lines,
    applies any requested filters, sorts newest-first, and returns a
    paginated slice with metadata.

    Args:
        limit (int):             Max events per page (default 200).
        offset (int):            Skip N events for pagination.
        role_filter (str):       Exact role match.
        user_filter (str):       Case-insensitive substring on username.
        event_type_filter (str): Exact event_type match.
        outcome_filter (str):    Exact outcome match (GRANTED/DENIED/INFO/ERROR).
        date_from (str):         ISO date string lower bound (inclusive).
        date_to (str):           ISO date string upper bound (inclusive).
        anomaly_only (bool):     Only events with non-empty anomaly_flags.
        breakglass_only (bool):  Only break-glass events.

    Returns:
        dict: {total, limit, offset, events, filters_applied}
    """
    events = []

    if not os.path.exists(AUDIT_LOG_PATH):
        return {"total": 0, "limit": limit, "offset": offset,
                "events": [], "filters_applied": {}}

    with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue

            # Skip the header entry
            if ev.get("_type") == "header":
                continue

            # ── Filters ───────────────────────────────────────────────
            if role_filter and ev.get("role") != role_filter:
                continue
            if user_filter and user_filter.lower() not in (ev.get("username") or "").lower():
                continue
            if event_type_filter and ev.get("event_type") != event_type_filter:
                continue
            if outcome_filter and ev.get("outcome") != outcome_filter:
                continue
            if date_from and (ev.get("timestamp") or "") < date_from:
                continue
            if date_to and (ev.get("timestamp") or "") > date_to:
                continue
            if anomaly_only and not ev.get("anomaly_flags"):
                continue
            if breakglass_only and not ev.get("is_breakglass"):
                continue

            events.append(ev)

    # Sort newest-first
    events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)

    total = len(events)

    # Build filters_applied dict (only non-None/non-False filters)
    filters_applied = {}
    if role_filter:       filters_applied["role"] = role_filter
    if user_filter:       filters_applied["user"] = user_filter
    if event_type_filter: filters_applied["event_type"] = event_type_filter
    if outcome_filter:    filters_applied["outcome"] = outcome_filter
    if date_from:         filters_applied["date_from"] = date_from
    if date_to:           filters_applied["date_to"] = date_to
    if anomaly_only:      filters_applied["anomaly_only"] = True
    if breakglass_only:   filters_applied["breakglass_only"] = True

    return {
        "total":            total,
        "limit":            limit,
        "offset":           offset,
        "events":           events[offset: offset + limit],
        "filters_applied":  filters_applied,
    }


# ─── Function 7: get_summary_stats ────────────────────────────────────────────

def get_summary_stats() -> dict:
    """
    Compute summary statistics for the audit dashboard header cards.

    Reads all events once and computes counts, breakdowns, and recent
    denial snapshots without modifying the log file.

    Returns:
        dict: {total_events, events_today, denied_today, breakglass_today,
               anomalies_total, events_by_role, events_by_type, recent_denials}
    """
    today = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    all_events = []

    if not os.path.exists(AUDIT_LOG_PATH):
        return _empty_stats()

    with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("_type") == "header":
                continue
            all_events.append(ev)

    events_today     = [e for e in all_events if (e.get("timestamp") or "").startswith(today)]
    denied_today     = [e for e in events_today if e.get("outcome") == "DENIED"]
    breakglass_today = [e for e in events_today if e.get("is_breakglass")]
    anomalies        = [e for e in all_events if e.get("anomaly_flags")]
    denied_all       = [e for e in all_events if e.get("outcome") == "DENIED"]

    # events_by_role
    events_by_role = {}
    for e in all_events:
        r = e.get("role", "unknown")
        events_by_role[r] = events_by_role.get(r, 0) + 1

    # events_by_type (top 5)
    type_counts = {}
    for e in all_events:
        t = e.get("event_type", "unknown")
        type_counts[t] = type_counts.get(t, 0) + 1
    top5_types = dict(sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:5])

    # recent_denials (last 5, newest first)
    denied_sorted = sorted(denied_all, key=lambda e: e.get("timestamp", ""), reverse=True)

    return {
        "total_events":      len(all_events),
        "events_today":      len(events_today),
        "denied_today":      len(denied_today),
        "breakglass_today":  len(breakglass_today),
        "anomalies_total":   len(anomalies),
        "events_by_role":    events_by_role,
        "events_by_type":    top5_types,
        "recent_denials":    denied_sorted[:5],
    }


def _empty_stats() -> dict:
    """Return a zero-value stats dict when the log file doesn't exist."""
    return {
        "total_events": 0, "events_today": 0, "denied_today": 0,
        "breakglass_today": 0, "anomalies_total": 0,
        "events_by_role": {}, "events_by_type": {}, "recent_denials": []
    }


# ─── Function 8: get_user_activity_report ─────────────────────────────────────

def get_user_activity_report(user_id: str) -> dict:
    """
    Return a full activity summary for a specific user.

    Designed for post-break-glass reviews and compliance audits.
    Reads the full log and filters to the given user_id.

    Args:
        user_id (str): The user ID to report on (e.g. "U001").

    Returns:
        dict: {user_id, total_events, breakglass_events, denied_events,
               anomaly_events, last_10_events}
    """
    user_events = []

    if not os.path.exists(AUDIT_LOG_PATH):
        return {"user_id": user_id, "total_events": 0, "breakglass_events": [],
                "denied_events": 0, "anomaly_events": [], "last_10_events": []}

    with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("_type") == "header":
                continue
            if ev.get("user_id") == user_id:
                user_events.append(ev)

    # Sort chronologically for last_10 (oldest → newest)
    user_events_chrono = sorted(user_events, key=lambda e: e.get("timestamp", ""))

    breakglass_events = [e for e in user_events if e.get("is_breakglass")]
    denied_events     = [e for e in user_events if e.get("outcome") == "DENIED"]
    anomaly_events    = [e for e in user_events if e.get("anomaly_flags")]

    return {
        "user_id":          user_id,
        "total_events":     len(user_events),
        "breakglass_events": breakglass_events,
        "denied_events":    len(denied_events),
        "anomaly_events":   anomaly_events,
        "last_10_events":   user_events_chrono[-10:],
    }


# ─── Module-level initialisation ──────────────────────────────────────────────
# Called automatically when audit.py is imported so the log file is always ready.

ensure_log_file_exists()
