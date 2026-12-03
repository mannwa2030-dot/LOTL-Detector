import json
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
INCIDENT_FILE = BASE_DIR / "logs" / "incidents.jsonl"


def create_incident(alert, evidence_files=None, recommendation=None):
    """Create and save a security incident."""

    incident = {
        "incident_id": f"INC-{alert['event_id']}",
        "event_id": alert["event_id"],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "suspicious_command": alert["command"],
        "pid": alert["pid"],
        "ppid": alert["ppid"],
        "severity": alert["severity"],
        "confidence": alert["confidence"],
        "risk_score": alert["risk_score"],
        "detection_reason": alert["detection_reason"],
        "evidence_files": evidence_files or [],
        "recommendation": recommendation or "Manual investigation required",
        "action_performed": "No automatic action",
        "status": "OPEN"
    }

    save_incident(incident)
    return incident


def save_incident(incident):
    """Save incident information as a JSON Lines record."""

    INCIDENT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with INCIDENT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(incident) + "\n")


def update_incident(incident, new_status, action=None):
    """Update incident status and record the change."""

    allowed_statuses = ["OPEN", "INVESTIGATING", "CONTAINED", "CLOSED"]

    if new_status not in allowed_statuses:
        raise ValueError("Invalid incident status")

    incident["status"] = new_status
    incident["updated_at"] = datetime.now(timezone.utc).isoformat()

    if action:
        incident["action_performed"] = action

    save_incident(incident)
    return incident


if __name__ == "__main__":
    sample_alert = {
        "event_id": "EVT-TEST-002",
        "command": "python3 suspicious.py",
        "pid": 2450,
        "ppid": 1200,
        "severity": "HIGH",
        "confidence": 0.95,
        "risk_score": 85,
        "detection_reason": "Unusual process execution"
    }

    incident = create_incident(
        sample_alert,
        evidence_files=["EVD-EVT-TEST-001.json"],
        recommendation="Preserve evidence and review containment"
    )

    print("Incident created:")
    print(json.dumps(incident, indent=4))
