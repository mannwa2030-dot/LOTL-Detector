from datetime import datetime, timezone


def create_alert(event, rule_id, rule_name, explanation, severity="HIGH"):
    """Create a structured authentication alert."""

    return {
        "alert_id": f"alert_{rule_id}_{event.get('event_id', 'unknown')}",
        "event_id": event.get("event_id"),
        "timestamp": (
            event.get("event_timestamp")
            or event.get("timestamp")
            or datetime.now(timezone.utc).isoformat()
        ),
        "rule_id": rule_id,
        "rule_name": rule_name,
        "explanation": explanation,
        "severity": severity
    }


def get_auth(event):
    """Safely retrieve authentication information."""

    auth = event.get("auth") or {}

    return auth if isinstance(auth, dict) else {}


def detect_failed_login(event):
    """Detect repeated failed login attempts using collector counts."""

    auth = get_auth(event)

    status = str(auth.get("status") or "").lower()
    attempts = auth.get("failed_attempts", 0)

    try:
        attempts = int(attempts)
    except (TypeError, ValueError):
        return None

    if status == "failure" and attempts >= 5:
        return create_alert(
            event,
            "AUTH001",
            "Repeated Failed Login Attempts",
            f"{attempts} failed authentication attempts detected."
        )

    return None


def detect_suspicious_authentication(event):
    """Detect authentication failures involving suspicious accounts."""

    auth = get_auth(event)

    status = str(auth.get("status") or "").lower()
    username = str(auth.get("username") or "").lower()

    if status == "failure" and username in {"root", "admin"}:
        return create_alert(
            event,
            "AUTH002",
            "Suspicious Authentication Activity",
            f"Failed authentication attempt involving account: {username}",
            "MEDIUM"
        )

    return None


def detect_privilege_escalation(event):
    """Detect suspicious privilege escalation activity."""

    auth = get_auth(event)

    method = str(auth.get("method") or "").lower()
    status = str(auth.get("status") or "").lower()
    success = auth.get("success")

    successful = status == "success" or success is True

    if method in {"sudo", "su"} and successful:
        return create_alert(
            event,
            "AUTH003",
            "Privilege Escalation Activity",
            f"Successful privilege escalation through {method}.",
            "MEDIUM"
        )

    return None


def detect_all(event):
    """Run all authentication detection rules."""

    if not isinstance(event, dict):
        return []

    detectors = [
        detect_failed_login,
        detect_suspicious_authentication,
        detect_privilege_escalation
    ]

    alerts = []

    for detector in detectors:
        try:
            alert = detector(event)

            if alert:
                alerts.append(alert)

        except (TypeError, ValueError, AttributeError):
            continue

    return alerts
