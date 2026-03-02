# =============================================================================
# middleware.py - JWT Authentication & Permission Decorator
# =============================================================================
"""
Reusable authentication and authorization middleware for Flask routes.

Provides the @require_auth() decorator factory that:
  1. Extracts the Bearer token from the Authorization header
  2. Validates and decodes the JWT
  3. Stores the user payload in Flask's g object
  4. Optionally checks if the user's role has a required permission
  5. Logs every access attempt (granted or denied) to console
"""

from flask import request, jsonify, g
from functools import wraps
from auth import decode_token
from roles import has_permission
from audit import log_access, log_auth_event
import datetime


# ─── Function 1: Extract Token ─────────────────────────────────────────────

def get_token_from_request():
    """
    Extract the Bearer token from the Authorization header.

    Returns:
        str: The token string if a valid Bearer token is present.
        None: If the header is missing or malformed.
    """
    auth_header = request.headers.get("Authorization", "")

    # Check for correct "Bearer <token>" format
    if not auth_header.startswith("Bearer "):
        return None

    # Split on space and return the token portion
    return auth_header.split(" ")[1]


# ─── Function 2: require_auth Decorator Factory ───────────────────────────

def require_auth(required_permission=None):
    """
    Decorator factory for protecting Flask routes with JWT auth and RBAC.

    Args:
        required_permission (str, optional): Permission string to check
            against the user's role. If None, only authentication is
            required (no specific permission check).

    Returns:
        function: A decorator that wraps the route function.

    Usage:
        @app.route("/api/patients")
        @require_auth("view_patient_records")
        def get_patients():
            user = g.user  # decoded JWT payload
            ...
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):

            # ── STEP 1: Extract token from request ──────────────────
            token = get_token_from_request()

            if token is None:
                log_auth_event(
                    event_type="ACCESS_DENIED",
                    username="anonymous",
                    outcome="DENIED",
                    ip=request.remote_addr,
                    details="No token provided"
                )
                return jsonify({
                    "success": False,
                    "error": "Authentication required. No token provided.",
                    "code": "NO_TOKEN"
                }), 401

            # ── STEP 2: Decode and validate the token ───────────────
            try:
                payload = decode_token(token)
            except Exception as e:
                error_msg = str(e)

                if "SESSION_EXPIRED" in error_msg:
                    log_auth_event(
                        event_type="SESSION_EXPIRED",
                        username="anonymous",
                        outcome="DENIED",
                        ip=request.remote_addr
                    )
                    return jsonify({
                        "success": False,
                        "error": "Your session has expired. Please log in again.",
                        "code": "SESSION_EXPIRED"
                    }), 401

                # Any other token error (tampered, malformed, etc.)
                return jsonify({
                    "success": False,
                    "error": "Invalid or tampered token. Access denied.",
                    "code": "INVALID_TOKEN"
                }), 401

            # ── STEP 3: Store payload in Flask g object ─────────────
            g.user = payload
            g.user_id = payload["user_id"]
            g.role = payload["role"]
            g.token_type = payload.get("token_type", "access")

            # ── STEP 3.5: Run anomaly detection ─────────────────────
            # Runs BEFORE the permission check so anomalies are flagged
            # even when the request is subsequently denied.
            # run_anomaly_check_on_request() is wrapped in try/except —
            # it can never crash the request.
            from anomaly import run_anomaly_check_on_request
            anomaly_flags = run_anomaly_check_on_request(
                user_payload=payload,
                action=required_permission or "authenticated",
                resource=request.path
            )
            g.anomaly_flags = anomaly_flags
            if anomaly_flags:
                print(f"[WARNING ANOMALY DETECTED] User {payload['user_id']} | Flags: {anomaly_flags}")

            # ── STEP 4: Check permission (if required) ──────────────
            if required_permission is not None:
                if not has_permission(g.role, required_permission):
                    log_access(
                        user_payload=payload,
                        action=required_permission,
                        resource=request.path,
                        outcome="DENIED",
                        http_status=403,
                        resource_type="api"
                    )
                    return jsonify({
                        "success": False,
                        "error": f"Access denied. Your role '{g.role}' does not have '{required_permission}' permission.",
                        "code": "PERMISSION_DENIED",
                        "required_permission": required_permission,
                        "your_role": g.role
                    }), 403

            # ── STEP 5: Log the granted access ──────────────────────
            log_access(
                user_payload=payload,
                action=required_permission or "authenticated",
                resource=request.path,
                outcome="GRANTED",
                http_status=200,
                resource_type="api"
            )

            # ── STEP 6: Call the original route function ────────────
            return f(*args, **kwargs)

        return decorated_function
    return decorator



# ─── Usage Examples ─────────────────────────────────────────────────────────
#
# HOW TO USE THIS MIDDLEWARE:
#
# @app.route("/api/patients", methods=["GET"])
# @require_auth("view_patient_records")
# def get_patients():
#     user = g.user       # Access current user payload
#     role = g.role       # Access current role
#     return jsonify({"data": [...]})
#
# @app.route("/api/me", methods=["GET"])
# @require_auth()         # Auth required but no specific permission
# def get_me():
#     return jsonify({"user": g.user})
