import json
from pathlib import Path
from datetime import datetime, timezone

PROJECT_DIR = Path(__file__).resolve().parent.parent
INDEX_FILE = PROJECT_DIR / "logs" / "evidence_index.jsonl"


def register_evidence(
    incident_id,
    event_id,
    evidence_type,
    file_path,
    sha256=None,
    verified=False
):
    for name, value in {
        "incident_id": incident_id,
        "event_id": event_id,
        "evidence_type": evidence_type,
        "file_path": file_path
    }.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")

    entry = {
        "incident_id": incident_id,
        "event_id": event_id,
        "evidence_type": evidence_type,
        "file_path": file_path,
        "sha256": sha256,
        "verified": bool(verified),
        "registered_at": datetime.now(timezone.utc).isoformat()
    }

    INDEX_FILE.parent.mkdir(parents=True, exist_ok=True)

    with INDEX_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(entry, ensure_ascii=False) + "\n")

    return entry


def get_evidence_for_incident(incident_id):
    if not INDEX_FILE.exists():
        return []

    results = []

    with INDEX_FILE.open(encoding="utf-8") as file:
        for line in file:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            if entry.get("incident_id") == incident_id:
                results.append(entry)

    return results
