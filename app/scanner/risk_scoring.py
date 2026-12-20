
SEVERITY_POINTS = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 15,
    "LOW": 5
}


def calculate_risk_score(findings):

    total_points = 0

    for finding in findings:
        severity = finding.get("severity", "LOW")

        points = SEVERITY_POINTS.get(severity, 0)

        total_points += points

    risk_score = min(total_points, 100)

    if risk_score >= 75:
        risk_level = "CRITICAL"
    elif risk_score >= 50:
        risk_level = "HIGH"
    elif risk_score >= 25:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level
    }
