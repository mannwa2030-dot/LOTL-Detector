import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "storage" / "evidence"


def save_evidence(event):
    """Save forensic evidence with a SHA-256 integrity hash."""

    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary.")

    event_id = event.get("event_id")
    if not event_id:
        raise ValueError("Evidence requires an event_id.")

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    evidence_type = event.get("evidence_type", "GENERAL").upper()

    evidence = {
        "evidence_id": f"EVD-{event_id}-{evidence_type}",
        "event_id": event_id,
        "incident_id": event.get("incident_id"),
        "evidence_type": evidence_type,
        "collection_time": datetime.now(timezone.utc).isoformat(),
        "event_data": event
    }

    evidence_json = json.dumps(
        evidence,
        sort_keys=True,
        separators=(",", ":")
    )

    evidence_hash = hashlib.sha256(
        evidence_json.encode("utf-8")
    ).hexdigest()

    evidence["sha256_hash"] = evidence_hash

    evidence_path = EVIDENCE_DIR / f"{evidence['evidence_id']}.json"

    with evidence_path.open("x", encoding="utf-8") as file:
        json.dump(evidence, file, indent=4)

    # Register evidence when it is associated with an incident.
    incident_id = event.get("incident_id")
    if incident_id:
        from forensic.evidence_index import register_evidence

        verified = verify_evidence(evidence_path)

        register_evidence(
            incident_id=incident_id,
            event_id=event_id,
            evidence_type=evidence_type,
            file_path=str(evidence_path),
            sha256=evidence_hash,
            verified=verified
        )

    return evidence_path, evidence_hash


def verify_evidence(evidence_path):
    """Verify that saved evidence has not been modified."""

    evidence_path = Path(evidence_path)

    if not evidence_path.exists():
        return False

    try:
        with evidence_path.open("r", encoding="utf-8") as file:
            evidence = json.load(file)

        original_hash = evidence.get("sha256_hash")
        if not original_hash:
            return False

        evidence.pop("sha256_hash")

        evidence_json = json.dumps(
            evidence,
            sort_keys=True,
            separators=(",", ":")
        )

        calculated_hash = hashlib.sha256(
            evidence_json.encode("utf-8")
        ).hexdigest()

        return calculated_hash == original_hash

    except (OSError, json.JSONDecodeError, TypeError):
        return False
