

import pytest

from app.scanner.terraform_parser import parse_terraform


def test_parse_valid_terraform():
    content = """
    resource "aws_s3_bucket" "demo" {
        bucket = "demo-bucket"
    }
    """

    result = parse_terraform(content)

    assert "resource" in result
    assert len(result["resource"]) == 1


def test_parse_invalid_terraform():
    content = """
    resource "aws_s3_bucket" "demo" {
        bucket =
    """

    with pytest.raises(ValueError):
        parse_terraform(content)


def test_parse_empty_terraform():
    content = ""

    result = parse_terraform(content)

    assert result == {}
