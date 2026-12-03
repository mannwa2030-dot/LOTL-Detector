from common.json_schema import REQUIRED_FIELDS


def validate_event(event):
    """Validate an incoming security event."""

    if not isinstance(event, dict):
        return False, "Event must be a dictionary"

    # Check required fields
    missing_fields = [
        field for field in REQUIRED_FIELDS
        if field not in event
    ]

    if missing_fields:
        return False, f"Missing fields: {missing_fields}"

    # Check data types
    if not isinstance(event["event_id"], str) or not event["event_id"]:
        return False, "Invalid event_id"

    if not isinstance(event["command"], str):
        return False, "Invalid command"

    if not isinstance(event["pid"], int) or event["pid"] <= 0:
        return False, "Invalid PID"

    if not isinstance(event["ppid"], int) or event["ppid"] < 0:
        return False, "Invalid PPID"

    if event["severity"] not in ["LOW", "MEDIUM", "HIGH"]:
        return False, "Invalid severity"

    if not isinstance(event["confidence"], (int, float)):
        return False, "Invalid confidence"

    if not 0 <= event["confidence"] <= 1:
        return False, "Confidence must be between 0 and 1"

    if not isinstance(event["risk_score"], (int, float)):
        return False, "Invalid risk score"

    if not 0 <= event["risk_score"] <= 100:
        return False, "Risk score must be between 0 and 100"

    return True, "Event is valid"
