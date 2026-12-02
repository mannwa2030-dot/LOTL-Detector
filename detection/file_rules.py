from datetime import datetime, timezone


def create_alert(event, rule_id, rule_name, explanation, severity="HIGH"):
    """Create a structured file detection alert."""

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


def get_file(event):
    """Safely retrieve file information."""

    file_info = event.get("file") or {}

    return file_info if isinstance(file_info, dict) else {}


def get_path(event):
    """Extract the affected file path."""

    file_info = get_file(event)

    return str(
        file_info.get("path")
        or event.get("file_path")
        or ""
    )


def detect_log_modification(event):
    """Detect modification or deletion of log files."""

    path = get_path(event).lower()
    action = str(event.get("action") or event.get("operation") or "").lower()

    log_locations = (
        "/var/log/",
        "/var/audit/",
    )

    if path.startswith(log_locations) and action in {
        "modify", "write", "delete", "unlink", "truncate"
    }:
        return create_alert(
            event,
            "FILE001",
            "Log File Modification",
            f"Log file was modified or deleted: {path}"
        )

    return None


def detect_file_deletion(event):
    """Detect suspicious deletion of files."""

    action = str(event.get("action") or event.get("operation") or "").lower()
    path = get_path(event).lower()

    if action not in {"delete", "unlink"}:
        return None

    if path.startswith(("/var/log/", "/etc/", "/usr/")):
        return create_alert(
            event,
            "FILE002",
            "Suspicious File Deletion",
            f"Important system file was deleted: {path}"
        )

    return None


def detect_system_file_modification(event):
    """Detect modifications to important system configuration files."""

    path = get_path(event)
    action = str(event.get("action") or event.get("operation") or "").lower()

    protected_paths = (
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/ssh/",
        "/etc/crontab",
    )

    if (
        path.startswith(protected_paths)
        and action in {"modify", "write", "create", "rename"}
    ):
        return create_alert(
            event,
            "FILE003",
            "Important System File Modification",
            f"Important system configuration was changed: {path}"
        )

    return None


def detect_script_creation(event):
    """Detect creation of executable scripts in unusual locations."""

    path = get_path(event).lower()
    action = str(event.get("action") or event.get("operation") or "").lower()

    script_extensions = (".sh", ".py", ".pl", ".rb")

    suspicious_locations = (
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
    )

    if (
        action in {"create", "write"}
        and path.startswith(suspicious_locations)
        and path.endswith(script_extensions)
    ):
        return create_alert(
            event,
            "FILE004",
            "Suspicious Script Creation",
            f"Script created in an unusual location: {path}",
            "MEDIUM"
        )

    return None


def detect_all(event):
    """Run all file detection rules."""

    if not isinstance(event, dict):
        return []

    detectors = [
        detect_log_modification,
        detect_file_deletion,
        detect_system_file_modification,
        detect_script_creation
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
