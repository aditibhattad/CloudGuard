


def clean_value(value):
    """Clean values returned by the Terraform HCL parser."""
    if isinstance(value, dict):
        return {
            clean_value(key): clean_value(val)
            for key, val in value.items()
        }

    if isinstance(value, list):
        return [clean_value(item) for item in value]

    if isinstance(value, str):
        return value.strip().strip('"')

    return value


def get_resources(parsed_data):
    """Convert Terraform resources into a simple list."""
    resources = []

    for resource_group in parsed_data.get("resource", []):
        for resource_type, instances in resource_group.items():
            for resource_name, config in instances.items():
                resources.append({
                    "type": resource_type,
                    "name": resource_name,
                    "config": config
                })

    return resources


def references_bucket(resource, bucket_name, bucket_value):
    """Check whether another Terraform resource refers to this bucket."""
    config = resource["config"]
    bucket_reference = str(config.get("bucket", ""))

    return (
        f"aws_s3_bucket.{bucket_name}" in bucket_reference
        or (
            bucket_value
            and bucket_reference == str(bucket_value)
        )
    )


def has_inline_encryption(config):
    return bool(config.get("server_side_encryption_configuration"))


def has_separate_encryption(resources, bucket_name, bucket_value):
    for resource in resources:
        if resource["type"] == "aws_s3_bucket_server_side_encryption_configuration":
            if references_bucket(resource, bucket_name, bucket_value):
                return True

    return False


def has_public_access_protection(resources, bucket_name, bucket_value):
    for resource in resources:
        if resource["type"] == "aws_s3_bucket_public_access_block":
            if references_bucket(resource, bucket_name, bucket_value):
                config = resource["config"]

                required_settings = [
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets"
                ]

                if all(config.get(setting) is True for setting in required_settings):
                    return True

    return False


def has_versioning(config, resources, bucket_name, bucket_value):
    # Check inline versioning configuration.
    inline_versioning = config.get("versioning", [])

    if isinstance(inline_versioning, list):
        for version in inline_versioning:
            if isinstance(version, dict) and version.get("enabled") is True:
                return True

    # Check separate aws_s3_bucket_versioning resource.
    for resource in resources:
        if resource["type"] == "aws_s3_bucket_versioning":
            if references_bucket(resource, bucket_name, bucket_value):
                versioning_config = resource["config"].get(
                    "versioning_configuration", []
                )

                if isinstance(versioning_config, list):
                    for item in versioning_config:
                        if (
                            isinstance(item, dict)
                            and item.get("status") == "Enabled"
                        ):
                            return True

    return False


def scan_terraform(parsed_data):
    parsed_data = clean_value(parsed_data)
    resources = get_resources(parsed_data)

    findings = []

    for resource in resources:
        resource_type = resource["type"]
        resource_name = resource["name"]
        config = resource["config"]

        # --------------------------------
        # S3 SECURITY CHECKS
        # --------------------------------
        if resource_type == "aws_s3_bucket":
            bucket_value = config.get("bucket")

            # S3-001: Encryption
            encryption_exists = (
                has_inline_encryption(config)
                or has_separate_encryption(
                    resources, resource_name, bucket_value
                )
            )

            if not encryption_exists:
                findings.append({
                    "rule_id": "S3-001",
                    "title": "S3 encryption configuration missing",
                    "severity": "HIGH",
                    "resource": resource_name,
                    "evidence": "No inline or separately defined encryption configuration was found.",
                    "recommendation": "Configure server-side encryption for the bucket."
                })

            # S3-002: Public access protection
            public_access_exists = has_public_access_protection(
                resources, resource_name, bucket_value
            )

            if not public_access_exists:
                findings.append({
                    "rule_id": "S3-002",
                    "title": "S3 public access protection not verified",
                    "severity": "HIGH",
                    "resource": resource_name,
                    "evidence": "A complete public access block with all four settings enabled was not found.",
                    "recommendation": "Enable all four S3 public access block settings."
                })

            # S3-003: Versioning
            versioning_exists = has_versioning(
                config, resources, resource_name, bucket_value
            )

            if not versioning_exists:
                findings.append({
                    "rule_id": "S3-003",
                    "title": "S3 bucket versioning not enabled",
                    "severity": "MEDIUM",
                    "resource": resource_name,
                    "evidence": "Enabled versioning was not found in the inline or separate configuration.",
                    "recommendation": "Enable S3 bucket versioning to help preserve object versions."
                })

        # --------------------------------
        # NETWORK SECURITY CHECKS
        # --------------------------------
        if resource_type == "aws_security_group":
            ingress_rules = config.get("ingress", [])

            for ingress in ingress_rules:
                from_port = ingress.get("from_port")
                to_port = ingress.get("to_port")
                protocol = ingress.get("protocol")
                cidr_blocks = ingress.get("cidr_blocks", [])

                if not isinstance(cidr_blocks, list):
                    continue

                open_to_internet = "0.0.0.0/0" in cidr_blocks

                if not open_to_internet:
                    continue

                is_ssh_access = (
                    isinstance(from_port, int)
                    and isinstance(to_port, int)
                    and from_port <= 22 <= to_port
                    and protocol in ["tcp", "-1"]
                )

                # NET-001: SSH open to the internet
                if is_ssh_access:
                    findings.append({
                        "rule_id": "NET-001",
                        "title": "SSH access open to the internet",
                        "severity": "CRITICAL",
                        "resource": resource_name,
                        "evidence": "SSH port 22 is allowed from 0.0.0.0/0.",
                        "recommendation": "Restrict SSH access to trusted source IP ranges."
                    })

                # NET-002: Other unrestricted ingress
                else:
                    findings.append({
                        "rule_id": "NET-002",
                        "title": "Unrestricted network ingress",
                        "severity": "HIGH",
                        "resource": resource_name,
                        "evidence": "An ingress rule permits traffic from 0.0.0.0/0.",
                        "recommendation": "Review the required network access and restrict source ranges."
                    })

    return findings
