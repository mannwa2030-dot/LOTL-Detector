import json
from pathlib import Path
from datetime import datetime, timezone

from forensic.evidence_index import get_evidence_for_incident

PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_DIR / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)


def generate_report(incident):
    if not isinstance(incident, dict):
        raise TypeError("Incident must be a dictionary")

    incident_id = incident.get("incident_id")
    if not isinstance(incident_id, str) or not incident_id.strip():
        raise ValueError("Incident is missing incident_id")

    # Retrieve all evidence registered for this incident.
    indexed_evidence = get_evidence_for_incident(incident_id)

    # Preserve verification details already supplied by the workflow.
    verification_records = incident.get("evidence_verification", [])
    if not isinstance(verification_records, list):
        verification_records = []

    evidence_records = []

    for item in indexed_evidence:
        evidence_records.append({
            "event_id": item.get("event_id"),
            "evidence_type": item.get("evidence_type"),
            "file_path": item.get("file_path"),
            "sha256": item.get("sha256"),
            "verified": item.get("verified", False),
            "registered_at": item.get("registered_at")
        })

    verified_count = sum(
        1 for item in evidence_records if item["verified"] is True
    )
    unverified_count = len(evidence_records) - verified_count

    report = {
        "report_id": f"RPT-{incident_id}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "incident_id": incident_id,
        "event_id": incident.get("event_id"),
        "timestamp": incident.get("timestamp") or incident.get("created_at"),
        "suspicious_command": (
            incident.get("suspicious_command")
            or incident.get("command")
        ),
        "pid": incident.get("pid"),
        "ppid": incident.get("ppid"),
        "severity": incident.get("severity", "UNKNOWN"),
        "confidence": incident.get("confidence"),
        "risk_score": incident.get("risk_score"),
        "detection_reason": incident.get("detection_reason"),
        "response_level": incident.get("response_level", "NOT_SET"),
        "recommendation": incident.get("recommendation"),
        "action_performed": incident.get(
            "action_performed", "No automatic action"
        ),
        "containment_executed": incident.get(
            "containment_executed", False
        ),
        "evidence_files": incident.get("evidence_files", []),
        "evidence_hash": incident.get("evidence_hash"),
        "evidence_verified": incident.get("evidence_verified", False),
        "evidence_verification": verification_records,
        "evidence_index": evidence_records,
        "evidence_summary": {
            "total_indexed": len(evidence_records),
            "verified": verified_count,
            "not_verified": unverified_count
        },
        "ip_blocking": incident.get("ip_blocking", {
            "status": "NOT_REQUESTED",
            "firewall_modified": False
        }),
        "status": incident.get("status", "OPEN"),
        "timeline": incident.get("timeline", [])
    }

    output_file = REPORT_DIR / f"{incident_id}_report.json"
    temporary_file = output_file.with_suffix(".json.tmp")

    with temporary_file.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    temporary_file.replace(output_file)
    return str(output_file)


if __name__ == "__main__":
    sample = {
        "incident_id": "INC-REPORT-TEST",
        "event_id": "EVT-REPORT-TEST",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "suspicious_command": "TEST_COMMAND",
        "severity": "HIGH",
        "confidence": 0.95,
        "risk_score": 85,
        "status": "OPEN"
    }

    print("Report created:", generate_report(sample))
