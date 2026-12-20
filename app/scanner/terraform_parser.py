
import hcl2
from io import StringIO


def parse_terraform(content: str) -> dict:
    """
    Convert Terraform HCL text into Python data.
    """
    try:
        parsed_data = hcl2.load(StringIO(content))
        return parsed_data

    except Exception as error:
        raise ValueError(
            f"Invalid Terraform configuration: {error}"
        )
