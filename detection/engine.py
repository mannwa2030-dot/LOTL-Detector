
from detection.command_rules import detect_all as detect_commands
from detection.process_rules import detect_all as detect_processes
from detection.file_rules import detect_all as detect_files
from detection.auth_rules import detect_all as detect_auth
from detection.system_rules import detect_all as detect_system

from correlation.correlation import correlate_events
from risk_assessment.risk_scoring import assess_risk


def detect_event(event):
    """
    Run all detection modules against one event.

    Returns:
        list: Combined detection alerts.
    """

    if not isinstance(event, dict):
        return []

    detectors = [
        detect_commands,
        detect_processes,
        detect_files,
        detect_auth,
        detect_system,
    ]

    all_alerts = []

    for detector in detectors:
        try:
            alerts = detector(event)

            if isinstance(alerts, list):
                all_alerts.extend(
                    alert for alert in alerts
                    if isinstance(alert, dict)
                )

        except (TypeError, ValueError, KeyError, AttributeError) as error:
            print(
                f"Detection error in "
                f"{detector.__module__}: {error}"
            )

    return all_alerts


def analyze_events(events):
    """
    Run detection, correlation, and risk assessment on a batch.

    Input:
        events: List of event dictionaries.

    Returns:
        {
            "events": [
                {
                    "event": original event copy,
                    "alerts": [...],
                    "risk_assessment": {...}
                }
            ],
            "correlations": [...]
        }

    Original input events are not modified.
    """

    if not isinstance(events, list):
        return {
            "events": [],
            "correlations": []
        }

    valid_events = [
        dict(event)
        for event in events
        if isinstance(event, dict)
    ]

    # Step 1: Run all detection modules.
    analyzed_events = []

    for event in valid_events:
        alerts = detect_event(event)

        enriched_event = dict(event)
        enriched_event["alerts"] = alerts

        analyzed_events.append({
            "event": event,
            "enriched_event": enriched_event,
            "alerts": alerts
        })

    # Step 2: Correlate events using their detection alerts.
    correlation_input = [
        item["enriched_event"]
        for item in analyzed_events
    ]

    correlations = correlate_events(correlation_input)

    if not isinstance(correlations, list):
        correlations = []

    correlations = [
        correlation for correlation in correlations
        if isinstance(correlation, dict)
    ]

    # Step 3: Calculate risk for each event separately.
    results = []

    for item in analyzed_events:
        event = item["event"]
        alerts = item["alerts"]

        context = event.get("event_context")
        context = context if isinstance(context, dict) else {}

        event_id = (
            context.get("event_id")
            or event.get("event_id")
        )

        # Only include correlations involving this event.
        relevant_correlations = []

        if event_id is not None:
            for correlation in correlations:
                event_ids = correlation.get("event_ids", [])

                if (
                    isinstance(event_ids, list)
                    and event_id in event_ids
                ):
                    relevant_correlations.append(correlation)

        # Assess risk using only this event's evidence.
        risk_assessment = assess_risk(
            event,
            alerts,
            relevant_correlations
        )

        results.append({
            "event": event,
            "alerts": alerts,
            "risk_assessment": risk_assessment
        })

    return {
        "events": results,
        "correlations": correlations
    }
