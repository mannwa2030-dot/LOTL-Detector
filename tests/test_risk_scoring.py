from risk_assessment.risk_scoring import (
    calculate_risk_score,
    calculate_severity,
    calculate_confidence,
    assess_risk
)


def test_high_risk():
    alerts = [{"rule_id": "PROC001"}]

    score = calculate_risk_score(alerts)

    assert score >= 70
    assert calculate_severity(score) == "HIGH"


def test_medium_risk():
    alerts = [{"rule_id": "CMD003"}]

    score = calculate_risk_score(alerts)

    assert 40 <= score < 70
    assert calculate_severity(score) == "MEDIUM"


def test_low_risk():
    alerts = []

    score = calculate_risk_score(alerts)

    assert score == 0
    assert calculate_severity(score) == "LOW"


def test_low_confidence():
    alerts = [{"rule_id": "CMD001"}]

    assert calculate_confidence(alerts) == "LOW"


def test_medium_confidence():
    alerts = [
        {"rule_id": "CMD001"},
        {"rule_id": "PROC001"}
    ]

    assert calculate_confidence(alerts) == "MEDIUM"


def test_high_confidence():
    alerts = [
        {"rule_id": "CMD001"},
        {"rule_id": "PROC001"},
        {"rule_id": "FILE003"}
    ]

    assert calculate_confidence(alerts) == "HIGH"


def test_assess_risk():
    event = {
        "event_id": "risk_test_001",
        "event_timestamp": "2026-11-28T00:00:00Z"
    }

    alerts = [
        {
            "rule_id": "PROC001",
            "explanation": "Possible reverse shell detected"
        }
    ]

    result = assess_risk(event, alerts)

    assert result["event_id"] == "risk_test_001"
    assert result["risk_score"] == 90
    assert result["severity"] == "HIGH"
    assert result["confidence"] == "LOW"
    assert result["alert_count"] == 1


def test_invalid_input():
    result = assess_risk(None, None)

    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"


def test_correlation_increases_risk():
    alerts = [{"rule_id": "CMD003"}]

    correlations = [
        {"correlation_id": "CORR001"}
    ]

    score = calculate_risk_score(alerts, correlations)

    assert score > 40
def test_correlation_ids_count_for_confidence():
    evidence = [
        {"rule_id": "CMD001"},
        {"correlation_id": "CORR001"}
    ]

    assert calculate_confidence(evidence) == "MEDIUM"


def test_duplicate_alerts_do_not_inflate_risk():
    single_alert = [
        {"rule_id": "PROC001"}
    ]

    duplicate_alerts = [
        {"rule_id": "PROC001"},
        {"rule_id": "PROC001"},
        {"rule_id": "PROC001"}
    ]

    assert calculate_risk_score(single_alert) == 90
    assert calculate_risk_score(duplicate_alerts) == 90


def test_nested_event_id_in_assessment():
    event = {
        "event_context": {
            "event_id": "audit-risk-123"
        },
        "event_timestamp": "2026-12-02T12:00:00+00:00"
    }

    result = assess_risk(
        event,
        [{"rule_id": "PROC001"}]
    )

    assert result["event_id"] == "audit-risk-123"


def test_duplicate_correlations_do_not_inflate_risk():
    correlations = [
        {"correlation_id": "CORR001"},
        {"correlation_id": "CORR001"}
    ]

    assert calculate_risk_score([], correlations) == 95
