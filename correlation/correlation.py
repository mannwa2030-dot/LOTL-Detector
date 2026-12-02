from datetime import datetime, timezone


CORRELATION_WINDOW_SECONDS = 120


def get_timestamp(event):
    """Extract and parse an event timestamp."""

    if not isinstance(event, dict):
        return None

    value = event.get("event_timestamp") or event.get("timestamp")

    if not isinstance(value, str):
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed
    except ValueError:
        return None


def get_event_id(event):
    """Support both legacy and nested event IDs."""

    if not isinstance(event, dict):
        return None

    context = event.get("event_context")
    context = context if isinstance(context, dict) else {}

    return context.get("event_id") or event.get("event_id")


def get_process(event):
    """Normalize legacy and nested process information."""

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
        "pid": legacy.get("pid") or identity.get("pid"),
        "parent_pid": (
            legacy.get("parent_pid")
            if legacy.get("parent_pid") is not None
            else relationships.get("parent_pid")
        ),
        "uid": (
            legacy.get("uid")
            if legacy.get("uid") is not None
            else (
                uids.get("effective")
                if uids.get("effective") is not None
                else uids.get("real")
            )
        ),
        "name": legacy.get("name") or identity.get("name") or "",
        "parent_name": (
            legacy.get("parent_name")
            or parent_identity.get("name")
            or ""
        ),
        "executable_path": (
            legacy.get("executable_path")
            or execution.get("executable_path")
            or ""
        ),
        "command": (
            legacy.get("command")
            or event.get("command")
            or command
        )
    }


def get_command(event):
    """Retrieve command information from either event format."""

    return str(get_process(event).get("command") or "").lower()


def get_alert(event):
    """Retrieve detection alerts."""

    alerts = event.get("alerts") or []

    return alerts if isinstance(alerts, list) else []


def is_suspicious(event):
    """Check whether an event has detection alerts."""

    return len(get_alert(event)) > 0


def has_process_metadata(event):
    """Check whether an event contains process identity information."""

    if not isinstance(event, dict):
        return False

    return (
        isinstance(event.get("process"), dict)
        or isinstance(event.get("identity"), dict)
        or isinstance(event.get("execution"), dict)
        or isinstance(event.get("relationships"), dict)
    )


def processes_are_related(download, execution):
    """Check UID and process relationships when available."""

    download_process = get_process(download)
    execution_process = get_process(execution)

    download_uid = download_process.get("uid")
    execution_uid = execution_process.get("uid")

    download_pid = download_process.get("pid")
    execution_pid = execution_process.get("pid")
    execution_parent_pid = execution_process.get("parent_pid")

    # Conflicting known UIDs must never be correlated.
    if (
        download_uid is not None
        and execution_uid is not None
        and str(download_uid) != str(execution_uid)
    ):
        return False

    # Legacy events may contain commands but no identity metadata.
    has_identity_metadata = any(
        value is not None
        for value in (
            download_uid,
            execution_uid,
            download_pid,
            execution_pid,
            execution_parent_pid,
        )
    )

    if not has_identity_metadata:
        return True

    # Matching UIDs establish a user-level relationship.
    if (
        download_uid is not None
        and execution_uid is not None
        and str(download_uid) == str(execution_uid)
    ):
        return True

    # Check same process or direct parent-child relationship.
    return (
        download_pid is not None
        and (
            str(download_pid) == str(execution_pid)
            or str(download_pid) == str(execution_parent_pid)
        )
    )


def correlate_download_execution(events):
    """Correlate downloads with related subsequent interpreter execution."""

    ordered = sorted(
        events,
        key=lambda event: get_timestamp(event) or datetime.min.replace(
            tzinfo=timezone.utc
        )
    )

    for download in ordered:
        command = get_command(download)

        if not any(tool in command for tool in ("curl ", "wget ")):
            continue

        download_time = get_timestamp(download)

        if download_time is None:
            continue

        for execution in ordered:
            execution_command = get_command(execution)
            execution_time = get_timestamp(execution)

            if execution_time is None:
                continue

            elapsed = (execution_time - download_time).total_seconds()

            is_interpreter = any(
                interpreter in execution_command
                for interpreter in ("bash ", "sh ", "python ")
            )

            if (
                0 <= elapsed <= CORRELATION_WINDOW_SECONDS
                and is_interpreter
                and get_event_id(execution) != get_event_id(download)
                and processes_are_related(download, execution)
            ):
                return {
                    "correlation_id": "CORR001",
                    "rule_name": "Download Followed by Execution",
                    "event_ids": [
                        get_event_id(download),
                        get_event_id(execution)
                    ],
                    "timestamp": (
                        execution.get("event_timestamp")
                        or execution.get("timestamp")
                    ),
                    "severity": "HIGH",
                    "explanation": (
                        "A download command was followed by related shell "
                        "or interpreter execution within the correlation window."
                    )
                }

    return None


def correlate_suspicious_events(events):
    """Correlate multiple independently detected suspicious events."""

    suspicious = [
        event for event in events
        if is_suspicious(event)
    ]

    if len(suspicious) < 2:
        return None

    timestamped = [
        (get_timestamp(event), event)
        for event in suspicious
    ]

    if any(timestamp is None for timestamp, _ in timestamped):
        return None

    timestamped.sort(key=lambda item: item[0])

    elapsed = (
        timestamped[-1][0] - timestamped[0][0]
    ).total_seconds()

    if elapsed > CORRELATION_WINDOW_SECONDS:
        return None

    return {
        "correlation_id": "CORR002",
        "rule_name": "Multiple Suspicious Events",
        "event_ids": [
            get_event_id(event)
            for _, event in timestamped
        ],
        "timestamp": (
            timestamped[-1][1].get("event_timestamp")
            or timestamped[-1][1].get("timestamp")
        ),
        "severity": "HIGH",
        "explanation": (
            "Multiple independently detected suspicious events "
            "occurred within the correlation window."
        )
    }


def correlate_events(events):
    """Run all correlation rules."""

    if not isinstance(events, list):
        return []

    valid_events = [
        event for event in events
        if isinstance(event, dict)
    ]

    results = []

    detectors = [
        correlate_download_execution,
        correlate_suspicious_events
    ]

    for detector in detectors:
        try:
            result = detector(valid_events)

            if result:
                results.append(result)

        except (TypeError, ValueError, AttributeError, KeyError):
            continue

    return results
