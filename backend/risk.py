# =============================================================================
# risk.py - Risk-Action Classifier and Step-Up Authentication Gateway
# =============================================================================
"""
Assigns a risk level to every action and gates higher-risk actions
behind step-up re-authentication (OTP + optional justification).

Risk levels:
  1 = LOW      — standard session (no step-up)
  2 = MEDIUM   — sensitive, extra logging only
  3 = HIGH     — OTP step-up required
  4 = CRITICAL — OTP step-up + written justification
  5 = EXTREME  — break-glass only

Key design:
  - Break-glass token already represents an elevated authentication event,
    so it bypasses step-up requirements entirely.
  - validate_step_up() uses local imports only to avoid circular imports
    (auth ↔ risk would be circular if imported at module level).
  - Blueprint endpoints are all prefixed /api/risk/.
"""

from flask import Blueprint, request, jsonify, g
from audit import write_event, log_access
import datetime

from middleware import require_auth


# =============================================================================
# RISK LEVEL DEFINITIONS
# =============================================================================

RISK_LEVELS = {
    1: {
        "label":           "LOW",
        "color":           "green",
        "requires_stepup": False,
        "description":     "Standard session",
    },
    2: {
        "label":           "MEDIUM",
        "color":           "yellow",
        "requires_stepup": False,
        "description":     "Sensitive action — logged",
    },
    3: {
        "label":           "HIGH",
        "color":           "orange",
        "requires_stepup": True,
        "description":     "Requires step-up authentication",
    },
    4: {
        "label":           "CRITICAL",
        "color":           "red",
        "requires_stepup": True,
        "description":     "Requires step-up + justification",
    },
    5: {
        "label":           "EXTREME",
        "color":           "purple",
        "requires_stepup": True,
        "description":     "Break-glass only",
    },
}


# =============================================================================
# ACTION RISK MAP
# =============================================================================

ACTION_RISK_MAP = {
    # ── RISK LEVEL 1: Low (standard session) ─────────────────────────────────
    "view_patient_records":       1,
    "view_treatment_plan":        1,
    "view_lab_reports":           1,
    "view_lab_requests":          1,
    "update_vitals":              1,
    "view_medications":           1,
    "view_own_records":           1,
    "view_own_prescriptions":     1,
    "view_own_lab_reports":       1,
    "view_own_billing":           1,
    "view_patient_demographics":  1,
    "manage_appointments":        1,

    # ── RISK LEVEL 2: Medium (sensitive — extra logging only) ─────────────────
    "view_billing":               2,
    "view_insurance":             2,
    "view_psychiatric_notes":     2,
    "upload_lab_report":          2,

    # ── RISK LEVEL 3: High (OTP step-up required) ─────────────────────────────
    "edit_diagnosis":             3,
    "edit_treatment_plan":        3,
    "write_prescription":         3,

    # ── RISK LEVEL 4: Critical (OTP step-up + written justification) ──────────
    "bulk_export":                4,
    "modify_audit_log":           4,

    # ── RISK LEVEL 5: Extreme (break-glass only) ──────────────────────────────
    "override_security":          5,
    "delete_patient_record":      5,
    "admin_user_modify":          5,
}


# =============================================================================
# FUNCTION 1: get_action_risk
# =============================================================================

def get_action_risk(action: str) -> dict:
    """
    Return full risk info for an action.

    Unknown actions default to LOW (level 1) — non-blocking for new features.

    Args:
        action (str): The permission/action string.

    Returns:
        dict: {level, label, color, requires_stepup, description, action}
    """
    level = ACTION_RISK_MAP.get(action, 1)   # Default to LOW if not found
    risk_info = RISK_LEVELS[level].copy()
    risk_info["level"] = level
    risk_info["action"] = action
    return risk_info


# =============================================================================
# FUNCTION 2: requires_step_up
# =============================================================================

def requires_step_up(action: str, token_type: str) -> bool:
    """
    Determine whether step-up authentication is required for this action.

    Break-glass tokens already represent an elevated authentication event,
    so they bypass all step-up requirements.

    Args:
        action (str):     The action being attempted.
        token_type (str): "access" or "breakglass".

    Returns:
        bool: True if step-up is needed, False otherwise.
    """
    if token_type == "breakglass":
        return False   # Break-glass already stepped up
    risk = get_action_risk(action)
    return risk["requires_stepup"]


# =============================================================================
# FUNCTION 3: create_step_up_challenge
# =============================================================================

def create_step_up_challenge(user_payload: dict, action: str) -> dict:
    """
    Build the challenge payload the frontend uses to display the step-up modal.

    Args:
        user_payload (dict): Decoded JWT payload from g.user.
        action (str):        The action that triggered the challenge.

    Returns:
        dict: Challenge descriptor for the frontend modal.
    """
    risk = get_action_risk(action)
    return {
        "challenge_required":     True,
        "action":                 action,
        "risk_level":             risk["level"],
        "risk_label":             risk["label"],
        "risk_description":       risk["description"],
        "challenge_type":         "otp_required" if risk["level"] >= 3 else "confirm_required",
        "requires_justification": risk["level"] >= 4,
        "message": (
            f"This action is classified as {risk['label']} risk. "
            "Please verify your identity to continue."
        ),
        "hint": (
            "Enter your OTP (demo: 000000)"
            if risk["level"] >= 3
            else "Click confirm to proceed."
        ),
    }


# =============================================================================
# FUNCTION 4: validate_step_up
# =============================================================================

def validate_step_up(user_payload: dict, action: str,
                     otp: str, justification: str = None) -> dict:
    """
    Validate a step-up authentication attempt.

    Verifies OTP via TOTP; for CRITICAL (level ≥ 4) also requires a written
    justification of at least 20 characters. Writes audit events on both
    success and failure.

    Args:
        user_payload (dict): Decoded JWT payload from g.user.
        action (str):        The action the user is trying to perform.
        otp (str):           The one-time password entered by the user.
        justification (str): Optional justification text (required at level 4+).

    Returns:
        dict: {valid, action, risk_level, step_up_verified_at}  on success
              {valid, error, code}                               on failure
    """
    # Local import to avoid circular dependency with auth.py
    from auth import load_users, verify_totp

    risk    = get_action_risk(action)
    user_id = user_payload.get("user_id")
    users   = load_users()
    user    = next((u for u in users if u["id"] == user_id), None)

    if not user:
        return {"valid": False, "error": "User not found.", "code": "USER_NOT_FOUND"}

    # ── OTP validation ────────────────────────────────────────────────────────
    if not verify_totp(user, otp):
        write_event({
            "event_type":   "ACCESS_DENIED",
            "user_id":      user_id,
            "username":     user.get("username"),
            "role":         user_payload.get("role"),
            "action":       f"stepup_for_{action}",
            "resource":     action,
            "resource_type": "step_up_gateway",
            "outcome":      "DENIED",
            "http_method":  "POST",
            "http_status":  401,
            "anomaly_flags": ["STEP_UP_FAILED"],
        })
        return {
            "valid":  False,
            "error":  "Invalid OTP for step-up verification.",
            "code":   "STEPUP_OTP_FAILED",
        }

    # ── Justification check (CRITICAL level only) ─────────────────────────────
    if risk["level"] >= 4:
        if not justification or len(justification.strip()) < 20:
            return {
                "valid":  False,
                "error":  "Justification required for critical actions (min 20 characters).",
                "code":   "JUSTIFICATION_REQUIRED",
            }

    # ── Log successful step-up ────────────────────────────────────────────────
    write_event({
        "event_type":    "ACCESS_GRANTED",
        "user_id":       user_id,
        "username":      user.get("username"),
        "role":          user_payload.get("role"),
        "action":        f"stepup_for_{action}",
        "resource":      action,
        "resource_type": "step_up_gateway",
        "outcome":       "GRANTED",
        "http_method":   "POST",
        "http_status":   200,
        "anomaly_flags": [],
    })

    return {
        "valid":                True,
        "action":               action,
        "risk_level":           risk["level"],
        "step_up_verified_at":  datetime.datetime.utcnow().isoformat() + "Z",
    }


# =============================================================================
# BLUEPRINT — /api/risk/*
# =============================================================================

risk_bp = Blueprint("risk", __name__)


# ─── ENDPOINT 1: POST /api/risk/check ────────────────────────────────────────

@risk_bp.route("/api/risk/check", methods=["POST"])
@require_auth()
def risk_check():
    """
    Check whether a given action requires step-up authentication.

    Frontend calls this BEFORE performing a high-risk action.
    Input: { "action": string }
    """
    try:
        body   = request.get_json() or {}
        action = body.get("action", "")

        if not action:
            return jsonify({"success": False, "error": "Missing 'action' field."}), 400

        risk        = get_action_risk(action)
        needs_stepup = requires_step_up(action, g.user.get("token_type", "access"))

        if needs_stepup:
            challenge = create_step_up_challenge(g.user, action)
            return jsonify({
                "success":          True,
                "step_up_required": True,
                "challenge":        challenge,
            }), 200

        return jsonify({
            "success":          True,
            "step_up_required": False,
            "risk_level":       risk["level"],
            "risk_label":       risk["label"],
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# ─── ENDPOINT 2: POST /api/risk/step-up ──────────────────────────────────────

@risk_bp.route("/api/risk/step-up", methods=["POST"])
@require_auth()
def risk_step_up():
    """
    Complete step-up authentication for a high-risk action.

    Frontend submits the OTP (and justification for CRITICAL actions).
    Input: { "action": string, "otp": string, "justification": string (optional) }
    """
    try:
        body          = request.get_json() or {}
        action        = body.get("action", "")
        otp           = body.get("otp", "")
        justification = body.get("justification", "")

        if not action:
            return jsonify({"success": False, "error": "Missing 'action' field."}), 400
        if not otp:
            return jsonify({"success": False, "error": "Missing 'otp' field."}), 400

        result = validate_step_up(g.user, action, otp, justification)

        if result["valid"]:
            return jsonify({
                "success": True,
                "message": "Step-up verified. Action authorized.",
                "result":  result,
            }), 200

        return jsonify({
            "success": False,
            "error":   result["error"],
            "code":    result["code"],
        }), 401

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# ─── ENDPOINT 3: GET /api/risk/action-map ────────────────────────────────────

@risk_bp.route("/api/risk/action-map", methods=["GET"])
@require_auth()
def risk_action_map():
    """
    Return the full action risk map and risk level definitions.

    Used by the frontend to render risk badges next to each action button.
    """
    try:
        return jsonify({
            "success":     True,
            "action_map":  ACTION_RISK_MAP,
            "risk_levels": RISK_LEVELS,
        }), 200
    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# REGISTRATION NOTE
# =============================================================================
# Do NOT call app.register_blueprint() here. Add these two lines to app.py:
#   from risk import risk_bp
#   app.register_blueprint(risk_bp)
