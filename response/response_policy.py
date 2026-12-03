
def evaluate_response(event):
    """
    Decide the appropriate response using confidence and risk score.

    Thresholds are provisional and must be agreed with Person 2.
    This module does not execute containment actions.
    """

    confidence = event.get("confidence")
    risk_score = event.get("risk_score")

    if confidence is None or risk_score is None:
        raise ValueError("Confidence and risk_score are required")

    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        raise ValueError("Confidence must be numeric")

    if not isinstance(risk_score, (int, float)) or isinstance(risk_score, bool):
        raise ValueError("Risk score must be numeric")

    if not 0 <= confidence <= 1:
        raise ValueError("Confidence must be between 0 and 1")

    if not 0 <= risk_score <= 100:
        raise ValueError("Risk score must be between 0 and 100")

    # Critical risk
    if confidence >= 0.95 and risk_score >= 90:
        level = "CRITICAL"
        action = "PRESERVE_AND_CHECK_PREAUTHORIZED_POLICY"

    # High risk
    elif confidence >= 0.80 and risk_score >= 70:
        level = "HIGH"
        action = "PRESERVE_AND_REQUEST_APPROVAL"

    # Medium risk
    elif confidence >= 0.50:
        level = "MEDIUM"
        action = "GENERATE_ALERT"

    # Low risk
    else:
        level = "LOW"
        action = "LOG_EVENT"

    return {
        "event_id": event.get("event_id"),
        "confidence": confidence,
        "risk_score": risk_score,
        "response_level": level,
        "recommended_action": action,
        "containment_executed": False
    }


if __name__ == "__main__":

    sample_event = {
        "event_id": "EVT-POLICY-001",
        "confidence": 0.98,
        "risk_score": 95
    }

    result = evaluate_response(sample_event)

    print("RESPONSE POLICY RESULT")
    for key, value in result.items():
        print(f"{key}: {value}")
