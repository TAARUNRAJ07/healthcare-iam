# =============================================================================
# auth.py - Authentication Engine
# =============================================================================
"""
Authentication engine for Healthcare IAM system.

Handles three core security functions:
  Step 1: Credential verification (username + password against users.json)
  Step 2: MFA verification (TOTP one-time password with demo bypass)
  Step 3: JWT token issuance and decoding (signed, expirable identity tokens)

The JWT becomes the user's digital identity badge for every future request.
"""

import jwt
import pyotp
import json
import datetime
import os

# ─── Constants ──────────────────────────────────────────────────────────────

# Secret key used to sign and verify all JWT tokens
SECRET_KEY = "healthcare_iam_demo_secret_2024!"

# Access tokens expire after this many minutes
TOKEN_EXPIRY_MINUTES = 15

# Path to the mock user database (relative to this file's location)
USERS_FILE = os.path.join(os.path.dirname(__file__), "data", "users.json")


# ─── Function 1: Load Users ────────────────────────────────────────────────

def load_users():
    """
    Load and return all users from the JSON data store.

    Constructs the file path relative to this module's location so it
    works regardless of the working directory.

    Returns:
        list: A list of user dictionaries from users.json.

    Raises:
        FileNotFoundError: If users.json does not exist at the expected path.
    """
    # Build absolute path from this file's directory
    if not os.path.exists(USERS_FILE):
        raise FileNotFoundError(
            f"User database not found at: {USERS_FILE}"
        )

    # Read and parse the JSON file
    with open(USERS_FILE, "r") as f:
        return json.load(f)


# ─── Function 2: Verify Credentials ────────────────────────────────────────

def verify_credentials(username, password):
    """
    Verify a username and password against the user database.

    Password check uses the demo convention:
      stored hash = "hashed_" + plaintext password
      e.g., "hashed_Doctor@123" matches password "Doctor@123"

    Args:
        username (str): The username to look up.
        password (str): The plaintext password to verify.

    Returns:
        dict: The full user dictionary if credentials are valid.
        None: If no matching user is found or the password is wrong.
    """
    # Load all users from the database
    users = load_users()

    # Search for the user by username
    user = next((u for u in users if u["username"] == username), None)

    # If no user found, return None (do not raise an exception)
    if user is None:
        return None

    # Build the expected hash and compare against stored hash
    expected_hash = "hashed_" + password
    if user["password_hash"] != expected_hash:
        return None  # Password mismatch — return None, not an error

    # Credentials valid — return the full user dict
    return user


# ─── Function 3: Verify TOTP ───────────────────────────────────────────────

def verify_totp(user, otp_input):
    """
    Verify a 6-digit TOTP code against the user's secret.

    Supports a demo bypass: OTP "000000" always returns True,
    allowing testing without a real authenticator app.

    Args:
        user (dict): The user dictionary (must contain 'totp_secret').
        otp_input (str): The 6-digit OTP string to verify.

    Returns:
        bool: True if the OTP is valid or is the demo bypass code.
              False if the OTP is invalid.
    """
    # Demo bypass — accept "000000" for testing convenience
    if otp_input == "000000":
        return True

    # Create a TOTP verifier using the user's stored secret
    totp = pyotp.TOTP(user["totp_secret"])

    # Verify the OTP (allows a 30-second window by default)
    try:
        return totp.verify(otp_input)
    except Exception:
        # If anything goes wrong with pyotp, treat as invalid
        return False


# ─── Function 4: Issue Access Token ────────────────────────────────────────

def issue_token(user):
    """
    Create and return a signed JWT access token for an authenticated user.

    The token payload contains the user's identity, role, department,
    and patient assignments — everything needed for RBAC decisions
    in downstream middleware.

    Args:
        user (dict): The authenticated user dictionary.

    Returns:
        str: A signed JWT token string.
    """
    # Build the token payload with all identity claims
    payload = {
        "user_id": user["id"],
        "username": user["username"],
        "name": user["full_name"],             # Map full_name → name in token
        "role": user["role"],
        "department": user.get("department"),   # Can be None (e.g., patient)
        "assigned_patients": user.get("assigned_patients", []),
        "own_patient_id": user.get("own_patient_id", None),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=TOKEN_EXPIRY_MINUTES),
        "iat": datetime.datetime.utcnow(),     # Issued-at timestamp
        "token_type": "access",
    }

    # Sign and return the JWT
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


# ─── Function 5: Decode Token ──────────────────────────────────────────────

def decode_token(token):
    """
    Decode and validate a JWT token.

    Checks the signature and expiration. Raises clear error messages
    for expired or tampered tokens so the caller can respond appropriately.

    Args:
        token (str): The JWT token string to decode.

    Returns:
        dict: The decoded payload dictionary if the token is valid.

    Raises:
        Exception: With message "SESSION_EXPIRED: ..." if the token has expired.
        Exception: With message "INVALID_TOKEN: ..." if the token is invalid.
    """
    try:
        # Decode the token using the same secret key and algorithm
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        # Token was valid but has passed its expiration time
        raise Exception(
            "SESSION_EXPIRED: Token has expired. Please log in again."
        )
    except jwt.InvalidTokenError:
        # Token is malformed, has a bad signature, or is otherwise invalid
        raise Exception(
            "INVALID_TOKEN: Token is invalid or tampered."
        )


# ─── Function 6: Issue Break-Glass Token ───────────────────────────────────

def issue_breakglass_token(user, justification):
    """
    Issue a special short-lived token for emergency break-glass access.

    Break-glass tokens grant temporary elevated access in emergencies
    (e.g., a nurse needing to view records outside their assignment).
    They include a mandatory justification string for the audit trail.

    Args:
        user (dict): The authenticated user dictionary.
        justification (str): A required reason for the emergency access.

    Returns:
        str: A signed JWT break-glass token string.
    """
    # Build payload with all standard fields plus break-glass metadata
    payload = {
        "user_id": user["id"],
        "username": user["username"],
        "name": user["full_name"],
        "role": user["role"],
        "department": user.get("department"),
        "assigned_patients": user.get("assigned_patients", []),
        "own_patient_id": user.get("own_patient_id", None),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=TOKEN_EXPIRY_MINUTES),
        "iat": datetime.datetime.utcnow(),
        "token_type": "breakglass",                # Identifies this as emergency access
        "justification": justification,             # Why break-glass was invoked
        "breakglass_expiry_minutes": TOKEN_EXPIRY_MINUTES,  # Recorded for audit
    }

    # Sign and return the break-glass JWT
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")
