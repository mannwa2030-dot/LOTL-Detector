import json
from pathlib import Path
from datetime import datetime, timezone

PROJECT_DIR = Path(__file__).resolve().parent.parent
HISTORY_FILE = PROJECT_DIR / "logs" / "incident_history.jsonl"


def record_history(incident_id, action, details=None, actor="system"):
    if not isinstance(incident_id, str) or not incident_id.strip():
        raise ValueError("A valid incident ID is required")

    if not isinstance(action, str) or not action.strip():
        raise ValueError("A valid action is required")

    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)

    entry = {
        "incident_id": incident_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "actor": actor,
        "details": details or {}
    }

    with HISTORY_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(entry, ensure_ascii=False) + "\n")

    return entry


def get_incident_history(incident_id):
    if not HISTORY_FILE.exists():
        return []

    history = []

    with HISTORY_FILE.open(encoding="utf-8") as file:
        for line in file:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            if entry.get("incident_id") == incident_id:
                history.append(entry)

    return history
