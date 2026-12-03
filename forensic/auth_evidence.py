from forensic.evidence_manager import save_evidence


def collect_auth_evidence(event):
    if not isinstance(event, dict) or not event.get("event_id"):
        raise ValueError("Valid event_id is required.")

    return save_evidence({
        **event,
        "evidence_type": "AUTHENTICATION"
    })
