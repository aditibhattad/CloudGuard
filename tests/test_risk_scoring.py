
from app.scanner.risk_scoring import calculate_risk_score


def test_risk_score():

    findings = [
        {"severity": "CRITICAL"},
        {"severity": "HIGH"}
    ]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == 65
    assert result["risk_level"] == "HIGH"

    print("Risk scoring test passed!")
    print(result)


if __name__ == "__main__":
    test_risk_score()
