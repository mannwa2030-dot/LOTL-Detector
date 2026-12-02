
from datetime import datetime, timezone


def get_process_data(event):
    """Normalize legacy and actual process collector event formats."""

    if not isinstance(event, dict):
        return {}

    legacy = event.get("process")
    legacy = legacy if isinstance(legacy, dict) else {}

    identity = event.get("identity")
    identity = identity if isinstance(identity, dict) else {}

    execution = event.get("execution")
    execution = execution if isinstance(execution, dict) else {}

    relationships = event.get("relationships")
    relationships = relationships if isinstance(relationships, dict) else {}

    parent = relationships.get("parent")
    parent = parent if isinstance(parent, dict) else {}

    parent_identity = parent.get("identity")
    parent_identity = (
        parent_identity if isinstance(parent_identity, dict) else {}
    )

    uids = identity.get("uids")
    uids = uids if isinstance(uids, dict) else {}

    arguments = execution.get("arguments") or []

    if isinstance(arguments, list):
        command = " ".join(str(arg) for arg in arguments)
    elif isinstance(arguments, str):
        command = arguments
    else:
        command = ""

    return {
        "command": (
            legacy.get("command")
            or event.get("command")
            or command
        ),
        "name": (
            legacy.get("name")
            or identity.get("name")
            or ""
        ),
        "parent_name": (
            legacy.get("parent_name")
            or parent_identity.get("name")
            or ""
        ),
        "pid": identity.get("pid"),
        "parent_pid": relationships.get("parent_pid"),
        "uid": (
            legacy.get("uid")
            if legacy.get("uid") is not None
            else uids.get("effective")
        ),
        "executable_path": (
            legacy.get("executable_path")
            or execution.get("executable_path")
            or ""
        ),
        "capabilities": legacy.get("capabilities") or []
    }


def create_alert(event, rule_id, rule_name, explanation, severity="HIGH"):
    """Create a structured process detection alert."""

    context = event.get("event_context")
    context = context if isinstance(context, dict) else {}

    return {
        "alert_id": f"alert_{rule_id}_{context.get('event_id') or event.get('event_id', 'unknown')}",
        "event_id": context.get("event_id") or event.get("event_id"),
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


def detect_reverse_shell(event):
    """Detect common reverse-shell command patterns."""

    process = get_process_data(event)
    command = str(process.get("command") or "").lower()

    patterns = [
        "/dev/tcp/",
        "nc -e",
        "ncat -e",
        "socat exec:",
        "bash -i",
        "sh -i"
    ]

    if any(pattern in command for pattern in patterns):
        return create_alert(
            event,
            "PROC001",
            "Possible Reverse Shell",
            "Process command contains a pattern commonly associated with reverse shells."
        )

    return None


def detect_parent_child(event):
    """Detect suspicious parent-child process combinations."""

    process = get_process_data(event)

    parent = str(process.get("parent_name") or "").lower()
    child = str(process.get("name") or "").lower()

    suspicious_pairs = [
        ("apache2", "bash"),
        ("nginx", "sh"),
        ("sshd", "nc"),
        ("cron", "bash")
    ]

    if (parent, child) in suspicious_pairs:
        return create_alert(
            event,
            "PROC002",
            "Suspicious Parent-Child Process",
            f"Unusual process relationship detected: {parent} spawned {child}."
        )

    return None


def detect_unusual_execution(event):
    """Detect execution from temporary or user-writable directories."""

    process = get_process_data(event)
    path = str(process.get("executable_path") or "").lower()

    suspicious_locations = (
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/"
    )

    if path.startswith(suspicious_locations):
        return create_alert(
            event,
            "PROC003",
            "Unusual Process Execution",
            f"Executable launched from unusual location: {path}",
            "MEDIUM"
        )

    return None


def detect_privileged_execution(event):
    """Detect root execution from temporary directories."""

    process = get_process_data(event)
    uid = process.get("uid")
    executable = str(process.get("executable_path") or "")

    if uid is None:
        return None

    if str(uid) == "0" and executable.startswith(
        ("/tmp/", "/var/tmp/", "/dev/shm/")
    ):
        return create_alert(
            event,
            "PROC004",
            "Suspicious Privileged Execution",
            "A process running as root was launched from a temporary directory."
        )

    return None


def detect_capabilities(event):
    """Detect potentially dangerous Linux process capabilities."""

    process = get_process_data(event)
    capabilities = process.get("capabilities") or []

    if isinstance(capabilities, str):
        capabilities = [capabilities]

    if not isinstance(capabilities, list):
        return None

    dangerous = {
        "cap_sys_admin",
        "cap_sys_ptrace",
        "cap_dac_override",
        "cap_sys_module"
    }

    found = dangerous.intersection(
        str(cap).lower() for cap in capabilities
    )

    if found:
        return create_alert(
            event,
            "PROC005",
            "Suspicious Process Capabilities",
            "Process has potentially dangerous capabilities: "
            + ", ".join(sorted(found))
        )

    return None


def detect_all(event):
    """Run all process detection rules."""

    if not isinstance(event, dict):
        return []

    detectors = [
        detect_reverse_shell,
        detect_parent_child,
        detect_unusual_execution,
        detect_privileged_execution,
        detect_capabilities
    ]

    alerts = []

    for detector in detectors:
        try:
            alert = detector(event)

            if alert:
                alerts.append(alert)

        except (TypeError, ValueError, AttributeError, KeyError):
            continue

    return alerts
