from datetime import datetime, timezone


def create_alert(event, rule_id, rule_name, explanation, severity="HIGH"):
    """Create a structured system detection alert."""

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


def get_system(event):
    """Safely retrieve system event information."""

    system = event.get("system") or {}

    return system if isinstance(system, dict) else {}


def detect_cron_persistence(event):
    """Detect modifications to cron persistence locations."""

    system = get_system(event)

    path = str(
        system.get("path")
        or event.get("file_path")
        or ""
    )

    action = str(
        system.get("action")
        or event.get("action")
        or ""
    ).lower()

    cron_paths = (
        "/etc/crontab",
        "/etc/cron.d/",
        "/var/spool/cron/",
    )

    if path.startswith(cron_paths) and action in {
        "create", "modify", "write"
    }:
        return create_alert(
            event,
            "SYS001",
            "Cron Persistence Detected",
            f"Cron configuration was modified: {path}"
        )

    return None


def detect_service_creation(event):
    """Detect creation of systemd service files."""

    system = get_system(event)

    path = str(
        system.get("path")
        or event.get("file_path")
        or ""
    )

    action = str(
        system.get("action")
        or event.get("action")
        or ""
    ).lower()

    service_paths = (
        "/etc/systemd/system/",
        "/usr/lib/systemd/system/",
        "/lib/systemd/system/",
    )

    if path.startswith(service_paths) and path.endswith(".service"):
        if action in {"create", "write", "modify"}:
            return create_alert(
                event,
                "SYS002",
                "Suspicious Service Creation",
                f"Systemd service configuration changed: {path}"
            )

    return None


def detect_system_configuration_change(event):
    """Detect modifications to important system configuration."""

    system = get_system(event)

    path = str(
        system.get("path")
        or event.get("file_path")
        or ""
    )

    action = str(
        system.get("action")
        or event.get("action")
        or ""
    ).lower()

    protected_paths = (
        "/etc/ssh/",
        "/etc/sudoers",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/security/",
    )

    if path.startswith(protected_paths) and action in {
        "modify", "write", "create", "delete"
    }:
        return create_alert(
            event,
            "SYS003",
            "System Configuration Modification",
            f"Important system configuration changed: {path}"
        )

    return None


def detect_all(event):
    """Run all system detection rules."""

    if not isinstance(event, dict):
        return []

    detectors = [
        detect_cron_persistence,
        detect_service_creation,
        detect_system_configuration_change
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
