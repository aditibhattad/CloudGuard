



from pathlib import Path

from app.scanner.terraform_parser import parse_terraform
from app.scanner.rules import scan_terraform


def run_scan(filename):
    file_path = Path("samples") / filename
    content = file_path.read_text(encoding="utf-8")
    parsed_data = parse_terraform(content)
    return scan_terraform(parsed_data)


def test_insecure_infrastructure():
    findings = run_scan("insecure_infrastructure.tf")

    detected_rules = {
        finding["rule_id"] for finding in findings
    }

    expected_rules = {
        "S3-001",
        "S3-002",
        "S3-003",
        "NET-001"
    }

    print("\nInsecure Infrastructure Results:")

    for finding in findings:
        print(
            finding["rule_id"],
            "-",
            finding["title"],
            "-",
            finding["severity"]
        )

    assert expected_rules.issubset(detected_rules), (
        f"Missing rules: {expected_rules - detected_rules}"
    )


def test_secure_infrastructure():
    findings = run_scan("secure_infrastructure.tf")

    print("\nSecure Infrastructure Results:")
    print("Total findings:", len(findings))

    assert len(findings) == 0, (
        f"Unexpected security findings: {findings}"
    )
