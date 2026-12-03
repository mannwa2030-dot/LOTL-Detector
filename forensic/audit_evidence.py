import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "storage" / "evidence"
AUDIT_LOG = Path("/var/log/audit/audit.log")


def save_hashed_evidence(evidence, evidence_path):
    canonical = json.dumps(
        evidence, sort_keys=True, separators=(",", ":")
    )
    evidence["sha256_hash"] = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()

    with evidence_path.open("x", encoding="utf-8") as file:
        json.dump(evidence, file, indent=4)

    return evidence_path


def collect_audit_evidence(pid, event_id="UNKNOWN"):
    """Collect matching audit records and preserve their integrity hash."""

    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError("PID must be a positive integer")

    evidence = {
        "evidence_id": f"AUDIT-{event_id}",
        "pid": pid,
        "collection_time": datetime.now(timezone.utc).isoformat(),
        "audit_log": str(AUDIT_LOG),
        "raw_records": [],
        "errors": []
    }

    try:
        with AUDIT_LOG.open("r", encoding="utf-8", errors="replace") as file:
            for line in file:
                if f"pid={pid}" in line:
                    evidence["raw_records"].append(line.rstrip())

    except PermissionError:
        evidence["errors"].append("Permission denied reading audit log.")
    except FileNotFoundError:
        evidence["errors"].append("Audit log not found.")
    except OSError as error:
        evidence["errors"].append(str(error))

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    filename = (
        f"audit_{pid}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')}.json"
    )
    evidence_path = EVIDENCE_DIR / filename

    save_hashed_evidence(evidence, evidence_path)

    return evidence_path, evidence


if __name__ == "__main__":
    path, result = collect_audit_evidence(1, "EVT-TEST-001")
    print("Audit evidence collected:", path)
    print("Records found:", len(result["raw_records"]))
    print("Errors:", result["errors"])
    print("SHA-256:", result["sha256_hash"])
