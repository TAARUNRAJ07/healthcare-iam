# 🏥 Healthcare IAM - Identity & Access Management

A secure Healthcare Identity and Access Management (IAM) system prototype built for hackathon demonstration. Implements role-based access control (RBAC), multi-factor authentication (MFA), and JWT-based session management.

## Tech Stack

| Layer      | Technology                        |
|------------|-----------------------------------|
| Backend    | Python Flask REST API (port 5000) |
| Frontend   | HTML + CSS + Vanilla JavaScript   |
| Auth       | JWT tokens (PyJWT)                |
| MFA        | TOTP (pyotp)                      |
| Passwords  | bcrypt hashing                    |

## User Roles

The system defines **5 user roles** with distinct permissions:

| #  | Role               | Access Level                                              |
|----|--------------------|------------------------------------------------------------|
| 1  | **Doctor**         | Full access to patient records, prescriptions, referrals   |
| 2  | **Nurse**          | View assigned patients, update vitals, record observations |
| 3  | **Lab Technician** | View lab orders, submit and update test results            |
| 4  | **Admin Staff**    | Manage users, view audit logs, generate reports            |
| 5  | **Patient**        | View own records, appointments, and prescriptions          |

## Project Structure

```
healthcare-iam/
├── backend/
│   ├── app.py                  # Main Flask application - entry point
│   ├── auth.py                 # Login, MFA verification, JWT issue/decode
│   ├── roles.py                # Role definitions and permission maps
│   ├── audit.py                # Audit logger (shell)
│   ├── middleware.py           # JWT auth decorator for protecting routes
│   ├── data/
│   │   ├── users.json          # Mock user store
│   │   └── ehr_data.json       # Mock patient records
│   └── requirements.txt        # Pip dependencies
├── frontend/
│   ├── index.html              # Login page (two-step form)
│   ├── dashboard.html          # Role-specific dashboard
│   └── style.css               # Dark navy theme styles
└── README.md
```

## Website Link 

https://healthcare-iam.vercel.app/

## Quick Start

### 1. Create Virtual Environment
```bash
python -m venv venv
```

### 2. Activate Virtual Environment
```bash
# Mac / Linux
source venv/bin/activate

# Windows (Command Prompt)
venv\Scripts\activate

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1
```

### 3. Install Dependencies
```bash
pip install -r backend/requirements.txt
```

### 4. Run the Server
```bash
python backend/app.py
```

### 5. Test the Health Check
```bash
curl http://localhost:5000/ping
# Expected: {"status": "ok"}
```

## Security Features

- 🔐 **Two-step authentication** - credentials + TOTP MFA
- 🎫 **JWT token-based sessions** - stateless, expirable tokens
- 🛡️ **Role-based access control** - fine-grained permission maps
- 🔒 **bcrypt password hashing** - secure password storage
- 📋 **Audit logging** - track all access events (shell)

## License

Built for hackathon demonstration purposes.
