# =============================================================================
# resources.py - Protected Data Endpoints (Flask Blueprint)
# =============================================================================
"""
All protected data routes for the Healthcare IAM system.

Each endpoint reads from ehr_data.json and filters data based on the
requesting user's role. Two-layer security:
  1. @require_auth("permission") — enforces RBAC permission via middleware
  2. Data scoping inside each route — enforces row-level access by role

Blueprint prefix: none (routes are /api/*)
"""

from flask import Blueprint, jsonify, g
from middleware import require_auth
from audit import log_access
import json
import os

# ─── Blueprint Setup ────────────────────────────────────────────────────────

resources_bp = Blueprint("resources", __name__)


def load_ehr():
    """Load and return the complete EHR dataset from disk."""
    path = os.path.join(os.path.dirname(__file__), "data", "ehr_data.json")
    with open(path) as f:
        return json.load(f)


# ─── Helper: Get assigned patient IDs for a nurse ───────────────────────────

def _get_nurse_patient_ids(patients, nurse_id):
    """Return list of patient IDs that a nurse is assigned to."""
    return [p["id"] for p in patients if nurse_id in p.get("assigned_nurse_ids", [])]


def _get_doctor_patient_ids(patients, doctor_id):
    """Return list of patient IDs assigned to a doctor."""
    return [p["id"] for p in patients if p.get("assigned_doctor_id") == doctor_id]


# =============================================================================
# ENDPOINT 1: GET /api/patients
# =============================================================================

@resources_bp.route("/api/patients", methods=["GET"])
@require_auth("view_patient_records")
def get_patients():
    """Return patients filtered by the requesting user's role and assignment."""
    try:
        from abac import abac_check
        allowed, denial = abac_check(user_payload=g.user, action="view_patient_records")
        if not allowed:
            return jsonify(denial), 403

        ehr = load_ehr()
        patients = ehr["patients"]
        role = g.role

        if role == "doctor":
            # Only assigned patients; hide Psychiatry unless assigned doctor
            result = [
                p for p in patients
                if p["assigned_doctor_id"] == g.user_id
                and (p["department"] != "Psychiatry" or p["assigned_doctor_id"] == g.user_id)
            ]
            note = f"Showing {len(result)} patients assigned to you"

        elif role == "nurse":
            # Only assigned patients; exclude Psychiatry
            result = [
                p for p in patients
                if g.user_id in p.get("assigned_nurse_ids", [])
                and p["department"] != "Psychiatry"
            ]
            note = f"Showing {len(result)} patients in your care"

        elif role == "admin_staff":
            # All patients but demographics only — strip clinical fields
            result = [
                {
                    "id": p["id"],
                    "full_name": p["full_name"],
                    "department": p["department"],
                    "status": p["status"],
                    "admission_date": p["admission_date"]
                }
                for p in patients
            ]
            note = f"Showing {len(result)} patients (demographics only)"

        else:
            # lab_tech, patient → empty list
            result = []
            note = "No patient records available for your role"

        log_access(
            user_payload=g.user, action="view_patient_records",
            resource="/api/patients", outcome="GRANTED", http_status=200,
            resource_type="patient_list"
        )
        return jsonify({
            "success": True,
            "count": len(result),
            "patients": result,
            "role_note": note
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 2: GET /api/patients/<patient_id>
# =============================================================================

@resources_bp.route("/api/patients/<patient_id>", methods=["GET"])
@require_auth("view_patient_records")
def get_patient_detail(patient_id):
    """Return full record for a single patient with access scoping."""
    try:
        from abac import abac_check
        allowed, denial = abac_check(
            user_payload=g.user,
            action="view_patient_records",
            patient_id=patient_id
        )
        if not allowed:
            return jsonify(denial), 403

        ehr = load_ehr()
        role = g.role

        # lab_tech and admin_staff cannot access individual patient records
        if role in ("lab_tech", "admin_staff", "patient"):
            return jsonify({
                "success": False,
                "error": "Your role does not have access to individual patient records.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        # Find the patient
        patient = next((p for p in ehr["patients"] if p["id"] == patient_id), None)
        if not patient:
            return jsonify({
                "success": False,
                "error": "Resource not found.",
                "code": "NOT_FOUND"
            }), 404

        # Scope check: doctor must be assigned
        if role == "doctor" and patient["assigned_doctor_id"] != g.user_id:
            return jsonify({
                "success": False,
                "error": "You are not assigned to this patient.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        # Scope check: nurse must be assigned
        if role == "nurse" and g.user_id not in patient.get("assigned_nurse_ids", []):
            return jsonify({
                "success": False,
                "error": "You are not assigned to this patient.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        # Get latest record for this patient
        records = [r for r in ehr["records"] if r["patient_id"] == patient_id]
        latest_record = records[-1] if records else None

        # Nurses cannot see psychiatric records
        if latest_record and latest_record.get("is_psychiatric") and role == "nurse":
            latest_record = None

        log_access(
            user_payload=g.user, action="view_patient_records",
            resource=f"/api/patients/{patient_id}", outcome="GRANTED", http_status=200,
            resource_type="patient_record", patient_id=patient_id
        )
        return jsonify({
            "success": True,
            "patient": patient,
            "latest_record": latest_record
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 3: GET /api/records
# =============================================================================

@resources_bp.route("/api/records", methods=["GET"])
@require_auth("view_patient_records")
def get_records():
    """Return clinical records with psychiatric record filtering."""
    try:
        from abac import abac_check
        allowed, denial = abac_check(user_payload=g.user, action="view_patient_records")
        if not allowed:
            return jsonify(denial), 403

        ehr = load_ehr()
        role = g.role

        if role == "doctor":
            all_records = [r for r in ehr["records"] if r["doctor_id"] == g.user_id]
            # Doctor gets psychiatric records only for their own patients
            result = all_records
            psych_hidden = 0

        elif role == "nurse":
            patient_ids = _get_nurse_patient_ids(ehr["patients"], g.user_id)
            all_records = [r for r in ehr["records"] if r["patient_id"] in patient_ids]
            # Never show psychiatric records to nurses
            result = [r for r in all_records if not r.get("is_psychiatric")]
            psych_hidden = len(all_records) - len(result)

        else:
            return jsonify({
                "success": False,
                "error": "Your role does not have access to clinical records.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        log_access(
            user_payload=g.user, action="view_patient_records",
            resource="/api/records", outcome="GRANTED", http_status=200,
            resource_type="clinical_record"
        )
        return jsonify({
            "success": True,
            "count": len(result),
            "records": result,
            "psychiatric_records_hidden": psych_hidden
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 4: GET /api/prescriptions
# =============================================================================

@resources_bp.route("/api/prescriptions", methods=["GET"])
@require_auth("view_patient_records")
def get_prescriptions():
    """Return prescriptions scoped by role."""
    try:
        from abac import abac_check
        allowed, denial = abac_check(user_payload=g.user, action="write_prescription")
        if not allowed:
            return jsonify(denial), 403

        ehr = load_ehr()
        role = g.role

        if role == "doctor":
            result = [rx for rx in ehr["prescriptions"] if rx["doctor_id"] == g.user_id]

        elif role == "nurse":
            patient_ids = _get_nurse_patient_ids(ehr["patients"], g.user_id)
            result = [rx for rx in ehr["prescriptions"] if rx["patient_id"] in patient_ids]

        else:
            return jsonify({
                "success": False,
                "error": "Your role does not have access to prescriptions.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        log_access(
            user_payload=g.user, action="view_patient_records",
            resource="/api/prescriptions", outcome="GRANTED", http_status=200,
            resource_type="prescription"
        )
        return jsonify({
            "success": True,
            "count": len(result),
            "prescriptions": result
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 5: GET /api/lab-requests
# =============================================================================

@resources_bp.route("/api/lab-requests", methods=["GET"])
@require_auth("view_lab_requests")
def get_lab_requests():
    """Return lab requests — lab techs see pending/in-progress, doctors see their own."""
    try:
        from abac import abac_check
        allowed, denial = abac_check(user_payload=g.user, action="view_lab_requests")
        if not allowed:
            return jsonify(denial), 403

        ehr = load_ehr()
        role = g.role

        if role == "lab_tech":
            result = [
                lr for lr in ehr["lab_requests"]
                if lr["status"] in ("Pending", "In Progress")
            ]

        elif role == "doctor":
            patient_ids = _get_doctor_patient_ids(ehr["patients"], g.user_id)
            result = [lr for lr in ehr["lab_requests"] if lr["patient_id"] in patient_ids]

        else:
            return jsonify({
                "success": False,
                "error": "Your role does not have access to lab requests.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        pending = sum(1 for lr in result if lr["status"] == "Pending")
        stat = sum(1 for lr in result if lr.get("urgency") == "STAT")

        log_access(
            user_payload=g.user, action="view_lab_requests",
            resource="/api/lab-requests", outcome="GRANTED", http_status=200,
            resource_type="lab_request"
        )
        return jsonify({
            "success": True,
            "count": len(result),
            "lab_requests": result,
            "pending_count": pending,
            "stat_count": stat
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 6: GET /api/lab-reports
# =============================================================================

@resources_bp.route("/api/lab-reports", methods=["GET"])
@require_auth("view_lab_reports")
def get_lab_reports():
    """Return completed lab reports scoped by role."""
    try:
        ehr = load_ehr()
        role = g.role

        if role == "lab_tech":
            # Lab tech sees all reports (their own work)
            result = ehr["lab_reports"]

        elif role == "doctor":
            patient_ids = _get_doctor_patient_ids(ehr["patients"], g.user_id)
            result = [lr for lr in ehr["lab_reports"] if lr["patient_id"] in patient_ids]

        elif role == "nurse":
            patient_ids = _get_nurse_patient_ids(ehr["patients"], g.user_id)
            result = [lr for lr in ehr["lab_reports"] if lr["patient_id"] in patient_ids]

        else:
            return jsonify({
                "success": False,
                "error": "Your role does not have access to lab reports.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        log_access(
            user_payload=g.user, action="view_lab_reports",
            resource="/api/lab-reports", outcome="GRANTED", http_status=200,
            resource_type="lab_report"
        )
        return jsonify({
            "success": True,
            "count": len(result),
            "lab_reports": result
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 7: GET /api/billing
# =============================================================================

@resources_bp.route("/api/billing", methods=["GET"])
@require_auth("view_billing")
def get_billing():
    """Return billing records — admin staff only."""
    try:
        from abac import abac_check
        allowed, denial = abac_check(user_payload=g.user, action="view_billing")
        if not allowed:
            return jsonify(denial), 403

        ehr = load_ehr()
        role = g.role

        if role != "admin_staff":
            return jsonify({
                "success": False,
                "error": "Billing data is restricted to administrative staff.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        billing = ehr["billing"]
        outstanding = sum(
            b["patient_due"] for b in billing if b["status"] != "Paid"
        )

        log_access(
            user_payload=g.user, action="view_billing",
            resource="/api/billing", outcome="GRANTED", http_status=200,
            resource_type="billing"
        )
        return jsonify({
            "success": True,
            "count": len(billing),
            "billing": billing,
            "total_outstanding": outstanding
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 8: GET /api/appointments
# =============================================================================

@resources_bp.route("/api/appointments", methods=["GET"])
@require_auth("manage_appointments")
def get_appointments():
    """Return appointments — admin sees all, doctor sees their own."""
    try:
        ehr = load_ehr()
        role = g.role

        if role == "admin_staff":
            result = ehr["appointments"]

        elif role == "doctor":
            result = [a for a in ehr["appointments"] if a["doctor_id"] == g.user_id]

        else:
            return jsonify({
                "success": False,
                "error": "Your role does not have access to appointments.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        upcoming = sum(1 for a in result if a["status"] == "Scheduled")

        log_access(
            user_payload=g.user, action="manage_appointments",
            resource="/api/appointments", outcome="GRANTED", http_status=200,
            resource_type="appointment"
        )
        return jsonify({
            "success": True,
            "count": len(result),
            "appointments": result,
            "upcoming_count": upcoming
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 9: GET /api/my-records
# =============================================================================

@resources_bp.route("/api/my-records", methods=["GET"])
@require_auth("view_own_records")
def get_my_records():
    """Patient self-service: return only own data across all sections."""
    try:
        own_patient_id = g.user.get("own_patient_id")

        if not own_patient_id:
            return jsonify({
                "success": False,
                "error": "This endpoint is for patient users only.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        ehr = load_ehr()

        # Get own patient profile
        profile = next(
            (p for p in ehr["patients"] if p["id"] == own_patient_id), None
        )

        # Filter each section to own data only
        my_records = [r for r in ehr["records"] if r["patient_id"] == own_patient_id]
        my_rx = [rx for rx in ehr["prescriptions"] if rx["patient_id"] == own_patient_id]
        my_labs = [lr for lr in ehr["lab_reports"] if lr["patient_id"] == own_patient_id]
        my_billing = next(
            (b for b in ehr["billing"] if b["patient_id"] == own_patient_id), None
        )

        log_access(
            user_payload=g.user, action="view_own_records",
            resource="/api/my-records", outcome="GRANTED", http_status=200,
            resource_type="patient_record",
            patient_id=g.user.get("own_patient_id")
        )
        return jsonify({
            "success": True,
            "patient_profile": profile,
            "my_records": my_records,
            "my_prescriptions": my_rx,
            "my_lab_reports": my_labs,
            "my_billing": my_billing
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 10: GET /api/dashboard-summary
# =============================================================================

@resources_bp.route("/api/dashboard-summary", methods=["GET"])
@require_auth()
def get_dashboard_summary():
    """Return role-specific summary stats for the dashboard home."""
    try:
        ehr = load_ehr()
        role = g.role
        summary = {}

        if role == "doctor":
            patient_ids = _get_doctor_patient_ids(ehr["patients"], g.user_id)
            my_rx = [rx for rx in ehr["prescriptions"]
                     if rx["doctor_id"] == g.user_id and rx["status"] == "Active"]
            my_lab_req = [lr for lr in ehr["lab_requests"]
                         if lr["patient_id"] in patient_ids and lr["status"] == "Pending"]
            my_appts = [a for a in ehr["appointments"]
                        if a["doctor_id"] == g.user_id and a["status"] == "Scheduled"]
            summary = {
                "patients_assigned": len(patient_ids),
                "active_prescriptions": len(my_rx),
                "pending_lab_requests": len(my_lab_req),
                "upcoming_appointments": len(my_appts)
            }

        elif role == "nurse":
            patient_ids = _get_nurse_patient_ids(ehr["patients"], g.user_id)
            active_meds = [rx for rx in ehr["prescriptions"]
                           if rx["patient_id"] in patient_ids and rx["status"] == "Active"]
            summary = {
                "patients_assigned": len(patient_ids),
                "active_medications": len(active_meds),
                "pending_vitals_count": len(patient_ids)  # one pending per patient
            }

        elif role == "lab_tech":
            pending = [lr for lr in ehr["lab_requests"] if lr["status"] == "Pending"]
            in_prog = [lr for lr in ehr["lab_requests"] if lr["status"] == "In Progress"]
            stat = [lr for lr in ehr["lab_requests"] if lr.get("urgency") == "STAT"]
            completed = len(ehr["lab_reports"])
            summary = {
                "pending_requests": len(pending),
                "in_progress_requests": len(in_prog),
                "stat_requests": len(stat),
                "completed_reports": completed
            }

        elif role == "admin_staff":
            scheduled = [a for a in ehr["appointments"] if a["status"] == "Scheduled"]
            overdue = [b for b in ehr["billing"] if b["status"] == "Overdue"]
            pending_ins = [b for b in ehr["billing"]
                          if b["status"] == "Pending" and b["insurance_provider"] != "Self-Pay"]
            summary = {
                "total_scheduled_appointments": len(scheduled),
                "overdue_billing_count": len(overdue),
                "pending_insurance_claims": len(pending_ins),
                "total_patients": len(ehr["patients"])
            }

        elif role == "patient":
            own_id = g.user.get("own_patient_id")
            my_rx = [rx for rx in ehr["prescriptions"]
                     if rx["patient_id"] == own_id and rx["status"] == "Active"]
            pending_labs = [lr for lr in ehr["lab_requests"]
                           if lr["patient_id"] == own_id and lr["status"] != "Completed"]
            next_appt = next(
                (a for a in ehr["appointments"]
                 if a["patient_id"] == own_id and a["status"] == "Scheduled"),
                None
            )
            summary = {
                "active_prescriptions": len(my_rx),
                "pending_lab_results": len(pending_labs),
                "next_appointment": next_appt
            }

        log_access(
            user_payload=g.user, action="view_dashboard_summary",
            resource="/api/dashboard-summary", outcome="GRANTED", http_status=200,
            resource_type="summary"
        )
        return jsonify({
            "success": True,
            "role": role,
            "summary": summary
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500


# =============================================================================
# ENDPOINT 11: GET /api/demographics
# =============================================================================

@resources_bp.route("/api/demographics", methods=["GET"])
@require_auth("view_patient_demographics")
def get_demographics():
    """Return patient demographics — admin staff only."""
    try:
        ehr = load_ehr()
        role = g.role

        if role != "admin_staff":
            return jsonify({
                "success": False,
                "error": "Demographics data is restricted to administrative staff.",
                "code": "DATA_SCOPE_VIOLATION"
            }), 403

        demographics = ehr["demographics"]

        log_access(
            user_payload=g.user, action="view_patient_demographics",
            resource="/api/demographics", outcome="GRANTED", http_status=200,
            resource_type="demographics"
        )
        return jsonify({
            "success": True,
            "count": len(demographics),
            "demographics": demographics
        }), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Server error: {str(e)}"}), 500
