


import json

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.scanner.terraform_parser import parse_terraform
from app.scanner.rules import scan_terraform
from app.scanner.risk_scoring import calculate_risk_score

from app.database.database import engine, SessionLocal, Base
from app.models.scan import Scan


app = FastAPI(
    title="CloudGuard",
    description="Cloud Security Posture Management Platform",
    version="1.0.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


Base.metadata.create_all(bind=engine)


# Safely read findings from the database
def get_findings(findings):
    if isinstance(findings, str):
        try:
            findings = json.loads(findings)
        except (json.JSONDecodeError, TypeError):
            return []

    return findings if isinstance(findings, list) else []


# Count findings by severity
def get_severity_counts(findings):
    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for finding in get_findings(findings):
        if not isinstance(finding, dict):
            continue

        severity = str(finding.get("severity", "")).upper()

        if severity in counts:
            counts[severity] += 1

    return counts


@app.get("/")
def home():
    return {
        "message": "Welcome to CloudGuard",
        "status": "Running",
        "project": "Cloud Security Posture Management"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


# Upload and scan Terraform file
@app.post("/scan")
async def scan_file(file: UploadFile = File(...)):

    if not file.filename or not file.filename.lower().endswith(".tf"):
        raise HTTPException(
            status_code=400,
            detail="Only Terraform (.tf) files are allowed."
        )

    content_bytes = await file.read(1_000_001)

    if len(content_bytes) > 1_000_000:
        raise HTTPException(
            status_code=413,
            detail="File size exceeds 1 MB limit."
        )

    try:
        content = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="File must use UTF-8 encoding."
        )

    try:
        parsed_data = parse_terraform(content)
    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    findings = scan_terraform(parsed_data)
    risk_report = calculate_risk_score(findings)

    db = SessionLocal()

    try:
        new_scan = Scan(
            filename=file.filename,
            status="issues_found" if findings else "no_issues_found",
            total_findings=len(findings),
            risk_score=risk_report["risk_score"],
            risk_level=risk_report["risk_level"],
            findings=findings
        )

        db.add(new_scan)
        db.commit()
        db.refresh(new_scan)

        return {
            "scan_id": new_scan.id,
            "filename": new_scan.filename,
            "status": new_scan.status,
            "total_findings": new_scan.total_findings,
            "risk_score": new_scan.risk_score,
            "risk_level": new_scan.risk_level,
            "findings": get_findings(new_scan.findings),
            "created_at": new_scan.created_at.isoformat()
        }

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to save scan results."
        )

    finally:
        db.close()


# Get all scan history, including severity counts
@app.get("/scans")
def get_scan_history():

    db = SessionLocal()

    try:
        scans = (
            db.query(Scan)
            .order_by(Scan.created_at.desc())
            .all()
        )

        return [
            {
                "scan_id": scan.id,
                "filename": scan.filename,
                "status": scan.status,
                "risk_score": scan.risk_score,
                "risk_level": scan.risk_level,
                "total_findings": scan.total_findings,
                "severity_counts": get_severity_counts(scan.findings),
                "findings": get_findings(scan.findings),
                "created_at": scan.created_at.isoformat()
            }
            for scan in scans
        ]

    finally:
        db.close()


# Get details of one scan
@app.get("/scans/{scan_id}")
def get_scan_details(scan_id: int):

    db = SessionLocal()

    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()

        if scan is None:
            raise HTTPException(
                status_code=404,
                detail="Scan not found."
            )

        return {
            "scan_id": scan.id,
            "filename": scan.filename,
            "status": scan.status,
            "total_findings": scan.total_findings,
            "risk_score": scan.risk_score,
            "risk_level": scan.risk_level,
            "findings": get_findings(scan.findings),
            "severity_counts": get_severity_counts(scan.findings),
            "created_at": scan.created_at.isoformat()
        }

    finally:
        db.close()


# Security analytics
@app.get("/analytics")
def get_analytics():

    db = SessionLocal()

    try:
        scans = db.query(Scan).all()

        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        risk_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        daily_scans = {}
        total_findings = 0

        for scan in scans:

            if scan.risk_level in risk_counts:
                risk_counts[scan.risk_level] += 1

            total_findings += scan.total_findings or 0

            scan_severities = get_severity_counts(scan.findings)

            for severity, count in scan_severities.items():
                severity_counts[severity] += count

            scan_date = scan.created_at.strftime("%Y-%m-%d")
            daily_scans[scan_date] = (
                daily_scans.get(scan_date, 0) + 1
            )

        average_risk = (
            round(sum(scan.risk_score for scan in scans) / len(scans))
            if scans else 0
        )

        return {
            "total_scans": len(scans),
            "total_findings": total_findings,
            "average_risk": average_risk,
            "severity_distribution": severity_counts,
            "risk_distribution": risk_counts,
            "scan_activity": [
                {
                    "date": date,
                    "scans": count
                }
                for date, count in sorted(daily_scans.items())
            ]
        }

    finally:
        db.close()
