from forensic.evidence_manager import save_evidence


def collect_command_evidence(event):
    """Preserve command-related forensic evidence."""

    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary.")

    if not event.get("event_id"):
        raise ValueError("Command evidence requires an event_id.")

    evidence_event = {
        **event,
        "evidence_type": "COMMAND"
    }

    return save_evidence(evidence_event)
