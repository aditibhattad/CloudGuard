# CloudGuard – Cloud Security Posture Management

CloudGuard is a Terraform security scanning platform that identifies common cloud infrastructure misconfigurations through static analysis. It provides a dashboard to review security findings, severity levels, risk scores, and scan history.

## Features

- Upload and scan Terraform (`.tf`) configuration files.
- Detect common AWS infrastructure security misconfigurations.
- Categorize findings by severity: Critical, High, Medium, and Low.
- Calculate a project-defined risk score.
- View scan history and detailed security findings.
- Explore security analytics through a React dashboard.
- Store scan results locally using SQLite.

## Technology Stack

**Backend**
- Python
- FastAPI
- SQLAlchemy
- SQLite
- python-hcl2

**Frontend**
- React
- Vite
- Axios
- Lucide React

**Testing**
- Pytest

## Security Rules

| Rule ID | Description | Severity |
|---|---|---|
| S3-001 | S3 encryption configuration missing | HIGH |
| S3-002 | S3 public access protection not verified | HIGH |
| S3-003 | S3 bucket versioning not enabled | MEDIUM |
| NET-001 | SSH access open to the internet | CRITICAL |
| NET-002 | Other unrestricted internet ingress | Depends on rule configuration |

## Risk Scoring

CloudGuard uses a project-defined weighted scoring approach:

- Critical: 40 points
- High: 25 points
- Medium: 15 points
- Low: 5 points

The total score is capped at 100.

| Risk Score | Risk Level |
|---|---|
| 0–24 | LOW |
| 25–49 | MEDIUM |
| 50–74 | HIGH |
| 75–100 | CRITICAL |

This is a heuristic used by CloudGuard, not an official AWS security score or compliance rating.

## Project Structure

```text
CloudGuard/
├── app/
│   ├── main.py
│   └── ...
├── frontend/
│   ├── src/
│   ├── package.json
│   └── ...
├── samples/
│   ├── insecure_infrastructure.tf
│   └── secure_infrastructure.tf
├── tests/
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd CloudGuard
```

### 2. Set up the backend

```bash
python -m venv venv
```

Activate the virtual environment.

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the backend:

```bash
uvicorn app.main:app --reload
```

Backend: `http://127.0.0.1:8000`

API documentation: `http://127.0.0.1:8000/docs`

### 3. Set up the frontend

Open another terminal:

```bash
cd frontend
npm install
npm run dev
```

Frontend: `http://localhost:5173`

## Running Tests

From the main project directory:

```bash
python -m pytest -v
```

## Current Testing Results

- Backend test suite: 6 tests passed.
- Secure Terraform sample: 0 findings.
- Insecure Terraform sample: 4 findings.
- Insecure sample risk score: 100/100 (CRITICAL).
- Analytics API successfully returns scan and severity statistics.

## Scope and Limitations

- CloudGuard performs local static analysis of Terraform configuration files.
- It does not connect to live AWS accounts or modify cloud infrastructure.
- Detection is limited to the security rules implemented in the scanner.
- Complex Terraform expressions, dynamic values, and some resource references may not be fully evaluated.
- The risk score is a project-defined heuristic and should not be treated as a formal compliance assessment.

## Future Improvements

- Add more Terraform security rules.
- Improve handling of complex Terraform expressions and resource references.
- Support additional cloud providers.
- Add automated security reports.
- Expand test coverage.

## Author

Developed as a cloud security and infrastructure security project.
