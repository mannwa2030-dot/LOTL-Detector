from datetime import datetime, timezone


# Default risk weights for detection rules
RULE_WEIGHTS = {
    "CMD001": 85,
    "CMD002": 75,
    "CMD003": 40,
    "CMD004": 45,

    "PROC001": 90,
    "PROC002": 65,
    "PROC003": 45,
    "PROC004": 85,
    "PROC005": 75,

    "FILE001": 70,
    "FILE002": 80,
    "FILE003": 85,
    "FILE004": 50,

    "AUTH001": 65,
    "AUTH002": 45,
    "AUTH003": 35,

    "SYS001": 80,
    "SYS002": 75,
    "SYS003": 75,

    "CORR001": 95,
    "CORR002": 85
}


def get_event_id(event):
    """Extract event ID from legacy or nested event format."""

    if not isinstance(event, dict):
        return None

    context = event.get("event_context")
    context = context if isinstance(context, dict) else {}

    return context.get("event_id") or event.get("event_id")


def get_evidence_id(item):
    """Extract a detection or correlation identifier."""

    if not isinstance(item, dict):
        return None

    return item.get("rule_id") or item.get("correlation_id")


def calculate_severity(score):
    """Classify risk score."""

    if score >= 70:
        return "HIGH"

    if score >= 40:
        return "MEDIUM"

    return "LOW"


def calculate_confidence(evidence):
    """Estimate confidence using distinct detection evidence."""

    if not isinstance(evidence, list):
        return "LOW"

    evidence_ids = {
        get_evidence_id(item)
        for item in evidence
        if get_evidence_id(item)
    }

    count = len(evidence_ids)

    if count >= 3:
        return "HIGH"

    if count == 2:
        return "MEDIUM"

    return "LOW"


def get_unique_evidence(alerts, correlations):
    """Remove duplicate rule and correlation evidence."""

    unique = {}

    for alert in alerts:
        evidence_id = alert.get("rule_id")

        if evidence_id:
            key = ("rule", evidence_id)
            unique[key] = RULE_WEIGHTS.get(evidence_id, 20)

    for correlation in correlations:
        evidence_id = correlation.get("correlation_id")

        if evidence_id:
            key = ("correlation", evidence_id)
            unique[key] = RULE_WEIGHTS.get(evidence_id, 30)

    return list(unique.values())


def calculate_risk_score(alerts, correlations=None):
    """
    Calculate combined risk score.

    Uses the highest unique evidence weight plus a limited
    contribution from additional independent evidence.
    """

    if not isinstance(alerts, list):
        alerts = []

    if not isinstance(correlations, list):
        correlations = []

    valid_alerts = [
        item for item in alerts
        if isinstance(item, dict)
    ]

    valid_correlations = [
        item for item in correlations
        if isinstance(item, dict)
    ]

    scores = get_unique_evidence(
        valid_alerts,
        valid_correlations
    )

    if not scores:
        return 0

    scores.sort(reverse=True)

    highest_score = scores[0]

    additional_score = min(
        sum(scores[1:3]) * 0.10,
        15
    )

    return min(
        100,
        int(highest_score + additional_score)
    )


def assess_risk(event, alerts, correlations=None):
    """Generate a complete risk assessment."""

    if not isinstance(event, dict):
        event = {}

    if not isinstance(alerts, list):
        alerts = []

    if not isinstance(correlations, list):
        correlations = []

    valid_alerts = [
        item for item in alerts
        if isinstance(item, dict)
    ]

    valid_correlations = [
        item for item in correlations
        if isinstance(item, dict)
    ]

    score = calculate_risk_score(
        valid_alerts,
        valid_correlations
    )

    evidence = valid_alerts + valid_correlations

    reasons = [
        item.get("explanation")
        for item in evidence
        if item.get("explanation")
    ]

    context = event.get("event_context")
    context = context if isinstance(context, dict) else {}

    return {
        "event_id": get_event_id(event),
        "timestamp": (
            event.get("event_timestamp")
            or event.get("timestamp")
            or datetime.now(timezone.utc).isoformat()
        ),
        "risk_score": score,
        "severity": calculate_severity(score),
        "confidence": calculate_confidence(evidence),
        "reasons": reasons,
        "alert_count": len(valid_alerts),
        "correlation_count": len(valid_correlations)
    }
