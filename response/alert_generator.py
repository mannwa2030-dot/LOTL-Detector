import json
from datetime import datetime, timezone
from pathlib import Path

from common.event_validator import validate_event
from response.response_recommender import recommend_response


BASE_DIR = Path(__file__).resolve().parent.parent
ALERT_FILE = BASE_DIR / "logs" / "alerts.jsonl"


def generate_alert(event):
    """Generate and save an alert for a suspicious event."""

    # Validate the incoming event
    is_valid, message = validate_event(event)

    if not is_valid:
        raise ValueError(f"Invalid event: {message}")

    # Create alert
    alert = {
        "alert_id": f"ALT-{event['event_id']}",
        "event_id": event["event_id"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "command": event["command"],
        "pid": event["pid"],
        "ppid": event["ppid"],
        "detection_reason": event["detection_reason"],
        "severity": event["severity"],
        "confidence": event["confidence"],
        "risk_score": event["risk_score"],
        "status": "OPEN"
    }

    # Add a severity-based recommendation to the alert
    recommendation = recommend_response(alert)
    alert["recommended_action"] = recommendation["recommended_action"]
    alert["recommendation_message"] = recommendation["message"]

    # Save alert as JSON Lines
    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with ALERT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(alert) + "\n")

    return alert


if __name__ == "__main__":
    sample_event = {
        "event_id": "EVT-001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "command": "python3 suspicious.py",
        "pid": 2450,
        "ppid": 1200,
        "detection_reason": "Unusual process execution",
        "severity": "HIGH",
        "confidence": 0.95,
        "risk_score": 85
    }

    result = generate_alert(sample_event)
    print(json.dumps(result, indent=4))
