# =============================================================================
# app.py - Main Flask REST API Application
# =============================================================================
"""
Healthcare IAM backend API.

Routes:
  GET  /ping             - Health check (no auth)
  POST /auth/login       - Step 1: Verify credentials (no auth)
  POST /auth/verify-mfa  - Step 2: Verify OTP and issue JWT (no auth)
  GET  /auth/me          - Return current user from token (auth required)
  POST /auth/logout      - Logout placeholder (auth required)
"""

import datetime
from flask import Flask, request, jsonify, g
from flask_cors import CORS
from auth import verify_credentials, verify_totp, issue_token, decode_token, load_users
from roles import get_role_permissions, get_role_label, get_dashboard_sections
from middleware import require_auth
from resources import resources_bp
from breakglass import breakglass_bp
from risk import risk_bp
from audit import (log_auth_event, ensure_log_file_exists, AUDIT_LOG_PATH,
                   read_events, get_summary_stats, get_user_activity_report)
from anomaly import get_anomaly_summary

app = Flask(__name__)
CORS(app)
app.register_blueprint(resources_bp)
app.register_blueprint(breakglass_bp)
app.register_blueprint(risk_bp)

# Initialize audit log file on startup
ensure_log_file_exists()
print("[AUDIT] Audit log initialized:", AUDIT_LOG_PATH)


# ─── Test Route for Middleware Verification ─────────────────────────────────
# This route requires the 'view_patient_records' permission.
# Doctor: GRANTED | Admin: DENIED | No token: 401

@app.route("/test/protected", methods=["GET"])
@require_auth("view_patient_records")
def test_protected():
    return jsonify({"success": True, "your_role": g.role, "user_id": g.user_id}), 200



# ─── Route 1: Health Check ─────────────────────────────────────────────────
# Simple ping endpoint to verify the server is running. No auth required.

@app.route("/ping", methods=["GET"])
def ping():
    return jsonify({
        "status": "ok",
        "service": "Healthcare IAM API",
        "version": "1.0.0"
    }), 200


# ─── Route 2: Login Step 1 — Verify Credentials ───────────────────────────
# Accepts username and password, verifies against users.json.
# Does NOT issue a token yet — MFA verification is required first.

@app.route("/auth/login", methods=["POST"])
def auth_login():
    try:
        # Parse the JSON request body
        body = request.get_json()

        # Validate required fields are present
        if not body or not body.get("username") or not body.get("password"):
            return jsonify({
                "success": False,
                "error": "Username and password are required"
            }), 400

        # Strip whitespace from both values
        username = body["username"].strip()
        password = body["password"].strip()

        # Verify credentials against the user database
        user = verify_credentials(username, password)

        # If invalid, return generic error (don't reveal which field is wrong)
        if user is None:
            log_auth_event(
                event_type="LOGIN_FAILED",
                username=username,
                outcome="DENIED",
                ip=request.remote_addr,
                details="Invalid credentials"
            )
            return jsonify({
                "success": False,
                "error": "Invalid username or password"
            }), 401

        # Credentials valid — tell the client MFA is needed next
        log_auth_event(
            event_type="LOGIN_SUCCESS",
            username=username,
            outcome="GRANTED",
            ip=request.remote_addr,
            details="Credentials verified, MFA required"
        )
        return jsonify({
            "success": True,
            "message": "Credentials verified. MFA required.",
            "requires_mfa": True,
            "username": username,
            "role_label": get_role_label(user["role"])
        }), 200

    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Server error: {str(e)}"
        }), 500


# ─── Route 3: Login Step 2 — Verify MFA and Issue Token ───────────────────
# Accepts username and OTP, verifies the TOTP code, then issues a JWT.
# The JWT becomes the user's identity badge for all future requests.

@app.route("/auth/verify-mfa", methods=["POST"])
def auth_verify_mfa():
    try:
        # Parse the JSON request body
        body = request.get_json()

        # Validate required fields
        if not body or not body.get("username") or not body.get("otp"):
            return jsonify({
                "success": False,
                "error": "Username and OTP are required"
            }), 400

        username = body["username"].strip()
        otp = body["otp"].strip()

        # Load users and find the user by username
        users = load_users()
        user = next((u for u in users if u["username"] == username), None)

        # If user not found, they may have an expired or invalid session
        if user is None:
            return jsonify({
                "success": False,
                "error": "Session error. Please start login again."
            }), 404

        # Verify the TOTP code (accepts "000000" as demo bypass)
        if not verify_totp(user, otp):
            log_auth_event(
                event_type="MFA_FAILED",
                username=username,
                outcome="DENIED",
                ip=request.remote_addr,
                details="Invalid OTP entered"
            )
            return jsonify({
                "success": False,
                "error": "Invalid OTP. Access denied."
            }), 401

        # OTP valid — issue a signed JWT access token
        token = issue_token(user)

        log_auth_event(
            event_type="MFA_SUCCESS",
            username=username,
            outcome="GRANTED",
            role=user["role"],
            ip=request.remote_addr,
            details=f"Full authentication complete. Role: {user['role']}"
        )
        # Return the token and full user profile for the frontend
        return jsonify({
            "success": True,
            "message": "Authentication successful.",
            "token": token,
            "user": {
                "id": user["id"],
                "name": user["full_name"],
                "role": user["role"],
                "role_label": get_role_label(user["role"]),
                "department": user.get("department"),
                "permissions": get_role_permissions(user["role"]),
                "dashboard_sections": get_dashboard_sections(user["role"])
            }
        }), 200

    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Server error: {str(e)}"
        }), 500


# ─── Route 4: Get Current User Info ───────────────────────────────────────
# Returns the authenticated user's profile from their JWT token.
# Uses @require_auth() decorator — auth only, no specific permission.

@app.route("/auth/me", methods=["GET"])
@require_auth()
def auth_me():
    try:
        return jsonify({
            "success": True,
            "user": {
                "id": g.user["user_id"],
                "name": g.user["name"],
                "role": g.role,
                "role_label": get_role_label(g.role),
                "department": g.user.get("department"),
                "permissions": get_role_permissions(g.role),
                "dashboard_sections": get_dashboard_sections(g.role)
            }
        }), 200
    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Server error: {str(e)}"
        }), 500


# ─── Route 5: Logout (Stateless Placeholder) ─────────────────────────────
# JWTs are stateless — no server-side session to destroy.
# Uses @require_auth() to verify the user is authenticated first.

@app.route("/auth/logout", methods=["POST"])
@require_auth()
def auth_logout():
    try:
        log_auth_event(
            event_type="LOGOUT",
            username=g.user.get("username", "unknown"),
            outcome="INFO",
            role=g.role,
            ip=request.remote_addr
        )
        return jsonify({
            "success": True,
            "message": "Logged out. Please discard your token."
        }), 200
    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Server error: {str(e)}"
        }), 500


# ─── Route 6: Break-Glass Emergency Access ────────────────────────────────
# Issues a special emergency JWT with justification for audit trail.
# Requires an existing valid token (authenticated user only).

@app.route("/auth/breakglass", methods=["POST"])
@require_auth()
def auth_breakglass():
    try:
        from auth import issue_breakglass_token, load_users
        body = request.get_json()
        if not body or not body.get("justification"):
            return jsonify({
                "success": False,
                "error": "Justification is required for break-glass access."
            }), 400

        justification = body["justification"].strip()
        if len(justification) < 20:
            return jsonify({
                "success": False,
                "error": "Justification must be at least 20 characters."
            }), 400

        # Find the user from token
        users = load_users()
        user = next((u for u in users if u["id"] == g.user_id), None)
        if not user:
            return jsonify({"success": False, "error": "User not found."}), 404

        token = issue_breakglass_token(user, justification)
        print(f"[BREAKGLASS] {g.user_id} ({g.role}) invoked emergency access: {justification}")

        return jsonify({
            "success": True,
            "message": "Break-glass token issued. This action is logged.",
            "token": token
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500



# ─── Audit Viewer API Endpoints ─────────────────────────────────────────────
# Admin-staff only.  All require the "view_billing" permission (same gate
# used for the review queue — admin_staff hold this permission).

@app.route("/api/audit/events", methods=["GET"])
@require_auth("view_billing")
def audit_events():
    """Return paginated, filtered audit events."""
    try:
        args = request.args
        limit  = min(int(args.get("limit",  50)),  200)
        offset = int(args.get("offset", 0))
        result = read_events(
            role_filter       = args.get("role")        or None,
            user_filter       = args.get("user")        or None,
            event_type_filter = args.get("event_type") or None,
            outcome_filter    = args.get("outcome")    or None,
            date_from         = args.get("date_from")  or None,
            date_to           = args.get("date_to")    or None,
            anomaly_only      = args.get("anomaly_only")    == "true",
            breakglass_only   = args.get("breakglass_only") == "true",
            limit             = limit,
            offset            = offset,
        )
        result["success"] = True
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/audit/summary", methods=["GET"])
@require_auth("view_billing")
def audit_summary():
    """Return combined stats + anomaly summary for the dashboard header."""
    try:
        stats     = get_summary_stats()
        anomalies = get_anomaly_summary()
        return jsonify({"success": True, "stats": stats, "anomalies": anomalies}), 200
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/audit/user/<user_id>", methods=["GET"])
@require_auth("view_billing")
def audit_user_report(user_id):
    """Return full activity report for a specific user."""
    try:
        report = get_user_activity_report(user_id)
        return jsonify({"success": True, "report": report}), 200
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/audit/breakglass-queue", methods=["GET"])
@require_auth("view_billing")
def audit_breakglass_queue():
    """Proxy the break-glass review queue for the audit viewer."""
    try:
        import json, os
        path = os.path.join(os.path.dirname(__file__), "data", "breakglass_reviews.json")
        if not os.path.exists(path):
            return jsonify({"success": True, "pending_count": 0, "reviews": []}), 200
        with open(path) as f:
            reviews = json.load(f)
        pending = [r for r in reviews if r.get("review_status") == "PENDING"]
        return jsonify({"success": True, "pending_count": len(pending), "reviews": pending}), 200
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ─── Anomaly Simulation Endpoint ─────────────────────────────────────────────
# DEMO ONLY — REMOVE IN PRODUCTION
# Lets the presenter trigger specific anomaly scenarios on demand.

@app.route("/api/simulate/anomaly", methods=["POST"])
@require_auth()
def simulate_anomaly():
    """Trigger a named anomaly scenario for live demo purposes."""
    try:
        from audit import write_event
        from anomaly import run_anomaly_check_on_request

        body     = request.get_json() or {}
        scenario = body.get("scenario", "")

        VALID_SCENARIOS = ["rapid_access", "after_hours", "repeated_denial", "bulk_export"]

        if scenario not in VALID_SCENARIOS:
            return jsonify({
                "success": False,
                "error":   f"Unknown scenario '{scenario}'.",
                "valid_scenarios": VALID_SCENARIOS
            }), 400

        now = datetime.datetime.utcnow().isoformat() + "Z"

        # ── rapid_access: 12 fast patient-record events ─────────────────────
        if scenario == "rapid_access":
            for i in range(1, 13):
                write_event({
                    "event_type":    "ACCESS_GRANTED",
                    "user_id":       g.user_id,
                    "username":      g.user.get("username"),
                    "role":          g.role,
                    "action":        "view_patient_records",
                    "resource":      f"/api/patients/P{i:03d}",
                    "resource_type": "patient_record",
                    "outcome":       "GRANTED",
                    "http_status":   200,
                    "patient_id":    f"P{i:03d}",
                    "anomaly_flags": [],
                })
            anomalies = run_anomaly_check_on_request(g.user, "view_patient_records", "/simulate")

        # ── after_hours: one event with an after-hours note ─────────────────
        elif scenario == "after_hours":
            write_event({
                "event_type":    "ACCESS_GRANTED",
                "user_id":       g.user_id,
                "username":      g.user.get("username"),
                "role":          g.role,
                "action":        "view_patient_records",
                "resource":      "/api/patients",
                "resource_type": "patient_record",
                "outcome":       "GRANTED",
                "http_status":   200,
                "anomaly_flags": [],
            })
            anomalies = run_anomaly_check_on_request(g.user, "view_patient_records", "/simulate")

        # ── repeated_denial: 4 denied events ───────────────────────────────
        elif scenario == "repeated_denial":
            for _ in range(4):
                write_event({
                    "event_type":    "ACCESS_DENIED",
                    "user_id":       g.user_id,
                    "username":      g.user.get("username"),
                    "role":          g.role,
                    "action":        "view_patient_records",
                    "resource":      "/api/patients",
                    "resource_type": "patient_record",
                    "outcome":       "DENIED",
                    "http_status":   403,
                    "anomaly_flags": [],
                })
            anomalies = run_anomaly_check_on_request(g.user, "view_patient_records", "/simulate")

        # ── bulk_export: direct bulk_export action trigger ──────────────────
        elif scenario == "bulk_export":
            anomalies = run_anomaly_check_on_request(g.user, "bulk_export", "/simulate")

        return jsonify({
            "success":             True,
            "scenario":            scenario,
            "anomalies_triggered": anomalies,
            "message":             "Anomaly simulation complete. Check audit log and console.",
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# ─── Live Anomaly Feed Endpoint ───────────────────────────────────────────────
# Admin only. Used by audit.html to display a live anomaly feed.

@app.route("/api/audit/live-anomalies", methods=["GET"])
@require_auth("view_billing")
def audit_live_anomalies():
    """Return the 20 most recent anomaly events for the live feed."""
    try:
        result = read_events(anomaly_only=True, limit=20)
        return jsonify({
            "success":      True,
            "count":        result["total"],
            "anomalies":    result["events"],
            "last_checked": datetime.datetime.utcnow().isoformat() + "Z",
        }), 200
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ─── ABAC: Shift Status Endpoint ────────────────────────────────────────────
# Returns the authenticated user's current on/off-shift status.
# Called by the dashboard to render the "On Shift" / "Off Shift" badge.

@app.route("/api/abac/shift-status", methods=["GET"])
@require_auth()
def abac_shift_status():
    """Return the current shift status for the logged-in user's role."""
    try:
        from abac import get_shift_status
        status = get_shift_status(g.role)
        return jsonify({"success": True, **status}), 200
    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# ─── Run Server ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("Healthcare IAM API starting...")
    print("Server: http://localhost:5000")
    print("Health check: http://localhost:5000/ping")
    app.run(debug=True, port=5000)
