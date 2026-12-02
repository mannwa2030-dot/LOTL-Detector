import re
from datetime import datetime, timezone

def create_alert(event, rule_id, rule_name, explanation, severity="HIGH"):
    """Create a structured detection alert."""

    context = event.get("event_context")
    context = context if isinstance(context, dict) else {}

    event_id = context.get("event_id") or event.get("event_id")

    return {
        "alert_id": f"alert_{rule_id}_{event_id or 'unknown'}",
        "event_id": event_id,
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


def get_command(event):
    """Extract command information from legacy and collector events."""

    if not isinstance(event, dict):
        return ""

    process = event.get("process")
    if not isinstance(process, dict):
        process = {}

    execution = event.get("execution")
    if not isinstance(execution, dict):
        execution = {}

    arguments = execution.get("arguments")

    if isinstance(arguments, list):
        command = " ".join(
            str(argument) for argument in arguments
        )
    elif isinstance(arguments, str):
        command = arguments
    else:
        command = (
            process.get("command")
            or event.get("command")
            or event.get("cmdline")
            or ""
        )

    return str(command).strip()


def detect_download_execute(event):
    """Detect commands that download and execute remote content."""

    command = get_command(event).lower()

    patterns = [
        r"curl\b[^;&|]*\|\s*(?:ba)?sh\b",
        r"wget\b[^;&|]*\|\s*(?:ba)?sh\b",
        r"curl\b[^;&|]*-[^ ]*o\s+\S+.*(?:bash|sh)\b",
        r"wget\b[^;&|]*-o\s+\S+.*(?:bash|sh)\b"
    ]

    for pattern in patterns:
        if re.search(pattern, command):
            return create_alert(
                event,
                "CMD001",
                "Download and Execute",
                "A command downloads remote content and executes it using a shell."
            )

    return None


def detect_base64_execution(event):
    """Detect Base64 decoding followed by command execution."""

    command = get_command(event).lower()

    if (
        re.search(r"\bbase64\b", command)
        and re.search(r"(?:^|\s)(?:-d|--decode)(?=\s|$)", command)
        and re.search(r"\b(bash|sh|python|perl)\b", command)
    ):
        return create_alert(
            event,
            "CMD002",
            "Base64 Command Execution",
            "Base64 encoded content appears to be decoded and executed."
        )

    return None


def detect_suspicious_shell(event):
    """Detect suspicious shell execution patterns."""

    command = get_command(event).lower()

    patterns = [
        r"\bsh\s+-c\b",
        r"\bbash\s+-c\b",
        r"\bbash\s+-i\b",
        r"\bsh\s+-i\b"
    ]

    for pattern in patterns:
        if re.search(pattern, command):
            return create_alert(
                event,
                "CMD003",
                "Suspicious Shell Execution",
                "An interactive or command-string shell execution was detected.",
                "MEDIUM"
            )

    return None


def detect_interpreter_usage(event):
    """Detect potentially dangerous inline interpreter execution."""

    command = get_command(event).lower()

    interpreter_patterns = [
        r"\bpython[0-9.]*\s+-c\b",
        r"\bperl\s+-e\b",
        r"\bruby\s+-e\b",
        r"\bnode\s+-e\b"
    ]

    suspicious_operations = [
        r"\b__import__\b",
        r"\beval\s*\(",
        r"\bexec\s*\(",
        r"\bsystem\s*\(",
        r"\bpopen\s*\(",
        r"\bsubprocess\b",
        r"\bchild_process\b",
        r"\bsocket\b",
        r"\bpty\b",
        r"\bbase64\b"
    ]

    uses_inline_interpreter = any(
        re.search(pattern, command)
        for pattern in interpreter_patterns
    )

    uses_suspicious_operation = any(
        re.search(pattern, command)
        for pattern in suspicious_operations
    )

    if uses_inline_interpreter and uses_suspicious_operation:
        return create_alert(
            event,
            "CMD004",
            "Suspicious Interpreter Usage",
            "Inline interpreter execution contains potentially dangerous operations."
        )

    return None

def detect_all(event):
    """Run all command detection rules against one event."""

    if not isinstance(event, dict):
        return []

    detectors = [
        detect_download_execute,
        detect_base64_execution,
        detect_suspicious_shell,
        detect_interpreter_usage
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
