import json
import os
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "incidents.jsonl"


def recommend_containment(pid, severity, approved=False):
    """Evaluate and record a safe containment recommendation."""

    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError("Invalid PID")

    if severity not in ["LOW", "MEDIUM", "HIGH"]:
        raise ValueError("Invalid severity")

    result = {
        "pid": pid,
        "severity": severity,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": "DRY_RUN",
        "action": "NONE",
        "status": "RECOMMENDATION_ONLY",
        "message": ""
    }

    # Protect critical processes
    if pid in [1, os.getpid()]:
        result["status"] = "BLOCKED"
        result["message"] = "Protected process. Containment not permitted."

    elif severity != "HIGH":
        result["message"] = (
            "Containment not recommended. Continue monitoring or investigating."
        )

    elif not approved:
        result["action"] = "REVIEW_PROCESS"
        result["message"] = (
            "High severity detected. Preserve evidence and request "
            "administrator approval before containment."
        )

    else:
        result["status"] = "APPROVAL_RECORDED"
        result["message"] = (
            "Approval recorded, but no process termination is performed "
            "by this dry-run module."
        )

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(result) + "\n")

    return result


if __name__ == "__main__":
    sample_result = recommend_containment(
        pid=2450,
        severity="HIGH",
        approved=False
    )

    print(json.dumps(sample_result, indent=4))
