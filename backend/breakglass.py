# =============================================================================
# breakglass.py - Emergency Break-Glass Access System (Flask Blueprint)
# =============================================================================
"""
Controlled, traceable, time-limited emergency access pathway.

All break-glass activations:
  - Require a minimum-length written justification
  - Require step-up OTP re-verification
  - Are rate-limited (max 3 per 24 hours per user)
  - Generate a special JWT with token_type = "breakglass"
  - Write an BREAKGLASS_ACTIVATED audit event (immutable)
  - Create a mutable review record (PENDING → APPROVED/ESCALATED)
  - Print a 🚨 console alert for SIEM-style visibility
"""

from flask import Blueprint, request, jsonify, g
from middleware import require_auth
from auth import decode_token, SECRET_KEY, verify_totp, load_users
from audit import log_access, log_anomaly, write_event
import jwt
import datetime
import os
import json
import uuid
import tempfile

# ─── Blueprint Setup ─────────────────────────────────────────────────────────

breakglass_bp = Blueprint("breakglass", __name__)

BREAKGLASS_EXPIRY_MINUTES  = 15
MIN_JUSTIFICATION_LENGTH   = 20
REVIEW_LOG_PATH = os.path.join(os.path.dirname(__file__), "data", "breakglass_reviews.json")
MAX_ACTIVATIONS_PER_24H    = 3


# ─── Helpers ──────────────────────────────────────────────────────────────────

def load_review_log() -> list:
    """
    Load the break-glass review log from disk.

    Returns:
        list: All review records, or [] if the file doesn't exist yet.
    """
    if not os.path.exists(REVIEW_LOG_PATH):
        return []
    try:
        with open(REVIEW_LOG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return []


def save_review_log(reviews: list) -> bool:
    """
    Persist the review log to disk atomically.

    Writes to a temp file first, then renames to avoid corruption if the
    process is interrupted mid-write.

    Args:
        reviews (list): The complete list of review records.

    Returns:
        bool: True on success, False on failure.
    """
    try:
        data_dir = os.path.dirname(REVIEW_LOG_PATH)
        os.makedirs(data_dir, exist_ok=True)

        # Write to temp file in the same directory, then rename atomically
        fd, tmp_path = tempfile.mkstemp(dir=data_dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(reviews, f, indent=2, ensure_ascii=False)
            os.replace(tmp_path, REVIEW_LOG_PATH)
        except Exception:
            os.unlink(tmp_path)
            raise
        return True
    except Exception as e:
        import sys
        print(f"[BREAKGLASS ERROR] Could not save review log: {e}", file=sys.stderr)
        return False


def _now_iso() -> str:
    """Return current UTC time as ISO 8601 string."""
    return datetime.datetime.utcnow().isoformat() + "Z"


def _count_recent_activations(user_id: str, reviews: list) -> int:
    """Count break-glass activations for a user in the last 24 hours."""
    cutoff = (datetime.datetime.utcnow() - datetime.timedelta(hours=24)).isoformat()
    return sum(
        1 for r in reviews
        if r.get("user_id") == user_id
        and r.get("activated_at", "") >= cutoff
    )


def _issue_breakglass_jwt(user_data: dict, justification: str, expires_at: str) -> str:
    """
    Issue a break-glass JWT with extended payload fields.

    Args:
        user_data (dict): Decoded JWT payload from g.user.
        justification (str): The validated emergency justification.
        expires_at (str): ISO expiry string for display purposes.

    Returns:
        str: Signed JWT string.
    """
    now = datetime.datetime.utcnow()
    exp = now + datetime.timedelta(minutes=BREAKGLASS_EXPIRY_MINUTES)
    payload = {
        "user_id":                  user_data["user_id"],
        "username":                 user_data.get("username"),
        "name":                     user_data.get("name"),
        "role":                     user_data["role"],
        "original_role":            user_data["role"],
        "department":               user_data.get("department"),
        "assigned_patients":        user_data.get("assigned_patients", []),
        "own_patient_id":           user_data.get("own_patient_id"),
        "exp":                      exp,
        "iat":                      now,
        "token_type":               "breakglass",
        "breakglass_justification": justification,
        "breakglass_activated_at":  now.isoformat(),
        "breakglass_expires_at":    expires_at,
        "requires_review":          True,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


# ─── Endpoint 1: POST /api/breakglass/activate ────────────────────────────────

@breakglass_bp.route("/api/breakglass/activate", methods=["POST"])
@require_auth()
def breakglass_activate():
    """
    Activate emergency break-glass access for the authenticated user.

    Steps:
      1. Validate justification (presence + minimum length)
      2. Validate step-up OTP re-verification
      3. Rate-limit check (max 3 per 24h)
      4. Issue break-glass JWT
      5. Record in review log
      6. Write immutable audit event
      7. Print console alert
      8. Return token + metadata
    """
    body = request.get_json() or {}

    # ── STEP 1: Validate justification ──────────────────────────────────────
    justification = (body.get("justification") or "").strip()
    if not justification:
        return jsonify({
            "success": False,
            "error": "Justification is required for break-glass access.",
            "code": "MISSING_JUSTIFICATION"
        }), 400

    if len(justification) < MIN_JUSTIFICATION_LENGTH:
        return jsonify({
            "success": False,
            "error": f"Justification must be at least {MIN_JUSTIFICATION_LENGTH} characters. Be specific.",
            "code": "JUSTIFICATION_TOO_SHORT",
            "characters_provided": len(justification),
            "characters_required": MIN_JUSTIFICATION_LENGTH
        }), 400

    # ── STEP 2: Validate step-up OTP ────────────────────────────────────────
    step_up_otp = (body.get("step_up_otp") or "").strip()
    if not step_up_otp:
        return jsonify({
            "success": False,
            "error": "Step-up OTP verification required.",
            "code": "MISSING_STEP_UP_OTP"
        }), 400

    users = load_users()
    current_user = next((u for u in users if u["id"] == g.user_id), None)

    # Always log the step-up attempt (even on failure)
    otp_valid = current_user is not None and verify_totp(current_user, step_up_otp)
    write_event({
        "event_type":    "BREAKGLASS_ACTIVATED" if otp_valid else "ACCESS_DENIED",
        "user_id":       g.user_id,
        "username":      g.user.get("username"),
        "role":          g.role,
        "action":        "breakglass_step_up_otp",
        "resource":      "/api/breakglass/activate",
        "resource_type": "system",
        "outcome":       "GRANTED" if otp_valid else "DENIED",
        "http_method":   "POST",
        "http_status":   200 if otp_valid else 401,
        "ip_address":    request.remote_addr,
        "is_breakglass": False,
        "anomaly_flags": [] if otp_valid else ["FAILED_STEP_UP_OTP"]
    })

    if not otp_valid:
        return jsonify({
            "success": False,
            "error": "Step-up OTP failed. Break-glass access denied.",
            "code": "STEP_UP_FAILED"
        }), 401

    # ── STEP 3: Rate-limit check ─────────────────────────────────────────────
    reviews = load_review_log()
    recent = _count_recent_activations(g.user_id, reviews)
    if recent >= MAX_ACTIVATIONS_PER_24H:
        log_anomaly(
            user_payload=g.user,
            anomaly_type="BREAKGLASS_RATE_LIMIT_EXCEEDED",
            description=f"{g.user_id} attempted >3 break-glass activations in 24h",
            resource="/api/breakglass/activate"
        )
        return jsonify({
            "success": False,
            "error": "Break-glass limit reached. Maximum 3 activations per 24 hours. Contact IT Security.",
            "code": "BREAKGLASS_LIMIT_EXCEEDED"
        }), 429

    # ── STEP 4: Issue break-glass token ──────────────────────────────────────
    now_dt   = datetime.datetime.utcnow()
    exp_dt   = now_dt + datetime.timedelta(minutes=BREAKGLASS_EXPIRY_MINUTES)
    now_str   = now_dt.isoformat() + "Z"
    exp_str   = exp_dt.isoformat() + "Z"
    bg_token  = _issue_breakglass_jwt(g.user, justification, exp_str)

    # ── STEP 5: Record in review log ─────────────────────────────────────────
    review_record = {
        "review_id":     str(uuid.uuid4()),
        "user_id":       g.user_id,
        "username":      g.user.get("username"),
        "role":          g.role,
        "department":    g.user.get("department"),
        "justification": justification,
        "activated_at":  now_str,
        "expires_at":    exp_str,
        "ip_address":    request.remote_addr,
        "review_status": "PENDING",
        "reviewed_by":   None,
        "reviewed_at":   None,
        "review_notes":  None
    }
    reviews.append(review_record)
    save_review_log(reviews)

    # ── STEP 6: Write immutable audit event ───────────────────────────────────
    write_event({
        "event_type":                "BREAKGLASS_ACTIVATED",
        "user_id":                   g.user_id,
        "username":                  g.user.get("username"),
        "role":                      g.role,
        "action":                    "breakglass_activate",
        "resource":                  "/api/breakglass/activate",
        "resource_type":             "system",
        "outcome":                   "GRANTED",
        "http_method":               "POST",
        "http_status":               200,
        "ip_address":                request.remote_addr,
        "user_agent":                request.headers.get("User-Agent", "")[:100],
        "is_breakglass":             True,
        "breakglass_justification":  justification,
        "session_token_type":        "breakglass",
        "anomaly_flags":             []
    })

    # ── STEP 7: Console alert ─────────────────────────────────────────────────
    print(f"\n{'=' * 60}")
    print(f"🚨 BREAK-GLASS ACTIVATED")
    print(f"   User:          {g.user_id} ({g.role})")
    print(f"   Justification: {justification}")
    print(f"   IP:            {request.remote_addr}")
    print(f"   Expires:       {exp_str}")
    print(f"{'=' * 60}\n")

    # ── STEP 8: Respond ───────────────────────────────────────────────────────
    return jsonify({
        "success": True,
        "message": "Break-glass access activated. All actions are monitored and will be reviewed.",
        "token":   bg_token,
        "breakglass_info": {
            "activated_at":        now_str,
            "expires_at":          exp_str,
            "expires_in_minutes":  BREAKGLASS_EXPIRY_MINUTES,
            "justification_logged": True,
            "review_id":           review_record["review_id"],
            "warning":             "This session is flagged for mandatory security review."
        }
    }), 200


# ─── Endpoint 2: GET /api/breakglass/status ───────────────────────────────────

@breakglass_bp.route("/api/breakglass/status", methods=["GET"])
@require_auth()
def breakglass_status():
    """
    Return whether the current token is a break-glass token.

    Used by the frontend to show/hide the emergency banner and display
    the time-remaining countdown on break-glass sessions.
    """
    is_bg = g.user.get("token_type") == "breakglass"

    if is_bg:
        return jsonify({
            "success":       True,
            "is_breakglass": True,
            "activated_at":  g.user.get("breakglass_activated_at"),
            "expires_at":    g.user.get("breakglass_expires_at"),
            "justification": g.user.get("breakglass_justification"),
            "warning":       "All actions in this session are logged for mandatory review."
        }), 200

    return jsonify({
        "success":       True,
        "is_breakglass": False,
        "token_type":    g.user.get("token_type", "access")
    }), 200


# ─── Endpoint 3: GET /api/breakglass/review-queue ─────────────────────────────

@breakglass_bp.route("/api/breakglass/review-queue", methods=["GET"])
@require_auth("view_billing")      # admin_staff only (reuses billing permission)
def breakglass_review_queue():
    """
    Return all break-glass activation events pending security review.

    Accessible to admin_staff only. Used by the compliance officer to
    approve or escalate emergency access events.
    """
    reviews = load_review_log()
    pending = [r for r in reviews if r.get("review_status") == "PENDING"]

    log_access(
        user_payload=g.user,
        action="view_billing",
        resource="/api/breakglass/review-queue",
        outcome="GRANTED",
        http_status=200,
        resource_type="breakglass_review"
    )

    return jsonify({
        "success":       True,
        "pending_count": len(pending),
        "reviews":       pending
    }), 200


# ─── Endpoint 4: POST /api/breakglass/review/<review_id> ─────────────────────

@breakglass_bp.route("/api/breakglass/review/<review_id>", methods=["POST"])
@require_auth("view_billing")      # admin_staff only
def breakglass_submit_review(review_id):
    """
    Mark a break-glass event as reviewed (APPROVED or ESCALATED).

    Updates the mutable review log but does NOT modify the immutable
    audit_log.jsonl. A separate audit event is written for this
    review action.

    Args:
        review_id (str): UUID of the review record to update.
    """
    body = request.get_json() or {}
    status = (body.get("status") or "").upper()
    notes  = (body.get("notes") or "").strip()

    if status not in ("APPROVED", "ESCALATED"):
        return jsonify({
            "success": False,
            "error": "Status must be 'APPROVED' or 'ESCALATED'.",
            "code": "INVALID_STATUS"
        }), 400

    reviews = load_review_log()
    target  = next((r for r in reviews if r.get("review_id") == review_id), None)

    if not target:
        return jsonify({
            "success": False,
            "error": f"Review record '{review_id}' not found.",
            "code": "NOT_FOUND"
        }), 404

    # Update the mutable review record
    target["review_status"] = status
    target["reviewed_by"]   = g.user.get("username", g.user_id)
    target["reviewed_at"]   = _now_iso()
    target["review_notes"]  = notes

    if not save_review_log(reviews):
        return jsonify({
            "success": False,
            "error": "Failed to save review. Please try again.",
            "code": "SAVE_ERROR"
        }), 500

    # Write audit event for this review action (immutable trail)
    write_event({
        "event_type":    "RECORD_MODIFIED",
        "user_id":       g.user_id,
        "username":      g.user.get("username"),
        "role":          g.role,
        "action":        f"breakglass_review_{status.lower()}",
        "resource":      f"/api/breakglass/review/{review_id}",
        "resource_type": "breakglass_review",
        "outcome":       "GRANTED",
        "http_method":   "POST",
        "http_status":   200,
        "ip_address":    request.remote_addr,
        "is_breakglass": False,
        "anomaly_flags": []
    })

    return jsonify({
        "success":   True,
        "message":   "Review recorded.",
        "review_id": review_id,
        "status":    status
    }), 200
