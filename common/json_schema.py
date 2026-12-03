from datetime import datetime, timezone


REQUIRED_FIELDS = [
    "event_id",
    "timestamp",
    "command",
    "pid",
    "ppid",
    "detection_reason",
    "severity",
    "confidence",
    "risk_score"
]


def create_event(
    event_id,
    command,
    pid,
    ppid,
    detection_reason,
    severity,
    confidence,
    risk_score
):
    return {
        "event_id": event_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "command": command,
        "pid": pid,
        "ppid": ppid,
        "detection_reason": detection_reason,
        "severity": severity,
        "confidence": confidence,
        "risk_score": risk_score
    }
