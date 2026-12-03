import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "ip_blocking.jsonl"


def recommend_ip_block(ip_address, severity, approved=False):
    """
    Create an IP-blocking recommendation.

    SAFETY:
    This module is simulation-only.
    It never modifies firewall rules or blocks network traffic.
    """

    try:
        address = ipaddress.ip_address(ip_address)
    except ValueError:
        raise ValueError("Invalid IP address")

    if severity not in ["LOW", "MEDIUM", "HIGH"]:
        raise ValueError("Severity must be LOW, MEDIUM, or HIGH")

    if not isinstance(approved, bool):
        raise ValueError("approved must be True or False")

    result = {
        "ip_address": str(address),
        "ip_version": address.version,
        "severity": severity,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": "DRY_RUN",
        "action": "NONE",
        "status": "RECOMMENDATION_ONLY",
        "approval_recorded": False,
        "firewall_modified": False,
        "message": ""
    }

    if severity != "HIGH":
        result["message"] = (
            "IP blocking is not recommended at this severity. "
            "Continue monitoring and investigation."
        )

    elif not approved:
        result["action"] = "REVIEW_IP_BLOCK"
        result["status"] = "AWAITING_APPROVAL"
        result["message"] = (
            "High-severity event. Preserve evidence and request "
            "administrator approval for a possible IP restriction."
        )

    else:
        result["action"] = "IP_BLOCK_APPROVAL_RECORDED"
        result["status"] = "APPROVAL_RECORDED"
        result["approval_recorded"] = True
        result["message"] = (
            "Approval recorded for review. No firewall rules were changed."
        )

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(result) + "\n")

    return result


if __name__ == "__main__":
    sample = recommend_ip_block(
        ip_address="203.0.113.25",
        severity="HIGH",
        approved=False
    )

    print(json.dumps(sample, indent=4))
