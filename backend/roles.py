# =============================================================================
# roles.py - Role-Based Access Control (RBAC) Engine
# =============================================================================
"""
RBAC engine for the Healthcare IAM system.

Defines the five healthcare roles (doctor, nurse, lab_tech, admin_staff, patient)
and maps each to its allowed permissions, explicitly denied permissions,
risk-rated actions, and visible dashboard sections.

Provides helper functions for permission checking, role lookups, and
risk-level queries used by the middleware and route handlers.
"""

# ─── Role Definitions ───────────────────────────────────────────────────────

ROLES = {
    "doctor": {
        "label": "Doctor",
        "permissions": [
            "view_patient_records",
            "edit_diagnosis",
            "write_prescription",
            "view_treatment_plan",
            "edit_treatment_plan",
            "view_lab_reports",
            "view_lab_requests",
            "view_medications",
            "view_psychiatric_notes",
        ],
        "denied": [
            "view_billing",
            "view_insurance",
            "bulk_export",
        ],
        "risk_actions": {
            "edit_diagnosis": 2,
            "write_prescription": 3,
            "bulk_export": 4,
        },
        "dashboard_sections": [
            "Patient Records",
            "Lab Reports",
            "Prescriptions",
            "Treatment Plans",
        ],
    },

    "nurse": {
        "label": "Nurse",
        "permissions": [
            "view_patient_records",
            "view_treatment_plan",
            "update_vitals",
            "view_lab_reports",
            "view_medications",
            "view_own_records",
        ],
        "denied": [
            "edit_diagnosis",
            "write_prescription",
            "view_billing",
            "bulk_export",
            "view_psychiatric_notes",
        ],
        "risk_actions": {
            "update_vitals": 1,
        },
        "dashboard_sections": [
            "Patient Records",
            "Vitals",
            "Medications",
            "Lab Reports",
        ],
    },

    "lab_tech": {
        "label": "Lab Technician",
        "permissions": [
            "view_lab_requests",
            "upload_lab_report",
            "view_lab_reports",
        ],
        "denied": [
            "view_patient_records",
            "write_prescription",
            "edit_diagnosis",
            "view_billing",
            "view_insurance",
            "view_psychiatric_notes",
        ],
        "risk_actions": {
            "upload_lab_report": 2,
        },
        "dashboard_sections": [
            "Lab Requests",
            "Upload Report",
            "Lab History",
        ],
    },

    "admin_staff": {
        "label": "Administrative Staff",
        "permissions": [
            "view_billing",
            "view_insurance",
            "manage_appointments",
            "view_patient_demographics",
        ],
        "denied": [
            "view_patient_records",
            "edit_diagnosis",
            "write_prescription",
            "view_lab_reports",
            "view_psychiatric_notes",
        ],
        "risk_actions": {
            "bulk_export": 4,
        },
        "dashboard_sections": [
            "Billing",
            "Insurance",
            "Appointments",
            "Demographics",
        ],
    },

    "patient": {
        "label": "Patient",
        "permissions": [
            "view_own_records",
            "view_own_prescriptions",
            "view_own_lab_reports",
            "view_own_billing",
        ],
        "denied": [
            "view_patient_records",
            "edit_diagnosis",
            "write_prescription",
            "view_insurance",
            "bulk_export",
        ],
        "risk_actions": {},
        "dashboard_sections": [
            "My Records",
            "My Prescriptions",
            "My Lab Reports",
            "My Bills",
        ],
    },
}


# ─── Helper Functions ────────────────────────────────────────────────────────

def has_permission(role, permission):
    """
    Check whether a role has a specific permission.

    Args:
        role (str): The role key (e.g. 'doctor', 'nurse').
        permission (str): The permission string to check.

    Returns:
        bool: True if the role exists and the permission is in its
              permissions list. False otherwise.
    """
    if role not in ROLES:
        return False
    return permission in ROLES[role]["permissions"]


def get_role_permissions(role):
    """
    Return the full list of permissions granted to a role.

    Args:
        role (str): The role key.

    Returns:
        list: List of permission strings. Empty list if role not found.
    """
    if role not in ROLES:
        return []
    return ROLES[role]["permissions"]


def get_role_label(role):
    """
    Return the human-readable display label for a role.

    Args:
        role (str): The role key.

    Returns:
        str: The label string (e.g. 'Doctor'). Returns 'Unknown Role'
             if the role key is not found.
    """
    if role not in ROLES:
        return "Unknown Role"
    return ROLES[role]["label"]


def get_dashboard_sections(role):
    """
    Return the list of dashboard section names visible to a role.

    Args:
        role (str): The role key.

    Returns:
        list: List of section name strings. Empty list if role not found.
    """
    if role not in ROLES:
        return []
    return ROLES[role]["dashboard_sections"]


def get_action_risk(role, action):
    """
    Return the risk level integer for a specific action under a role.

    Risk levels:
        1 = low, 2 = medium, 3 = high, 4 = critical, 5 = break_glass_only

    Args:
        role (str): The role key.
        action (str): The action/permission string to look up.

    Returns:
        int: The risk level (1-5). Defaults to 1 if the action is not
             listed in the role's risk_actions dictionary.
    """
    if role not in ROLES:
        return 1
    risk_actions = ROLES[role]["risk_actions"]
    if isinstance(risk_actions, dict):
        return risk_actions.get(action, 1)
    return 1
