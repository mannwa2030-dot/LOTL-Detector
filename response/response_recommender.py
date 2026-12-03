def recommend_response(alert):
    """Recommend an action based on alert severity."""

    severity = alert.get("severity", "LOW")

    if severity == "LOW":
        recommendation = {
            "action": "LOG",
            "message": "Record the event and continue monitoring."
        }

    elif severity == "MEDIUM":
        recommendation = {
            "action": "INVESTIGATE",
            "message": "Generate an alert and collect forensic evidence."
        }

    elif severity == "HIGH":
        recommendation = {
            "action": "CONTAINMENT_REVIEW",
            "message": (
                "Preserve forensic evidence immediately. "
                "Recommend containment after administrator approval."
            )
        }

    else:
        recommendation = {
            "action": "REVIEW",
            "message": "Unknown severity. Manual investigation required."
        }

    return {
        "event_id": alert.get("event_id"),
        "severity": severity,
        "recommended_action": recommendation["action"],
        "message": recommendation["message"]
    }


if __name__ == "__main__":
    sample_alert = {
        "event_id": "EVT-001",
        "severity": "HIGH"
    }

    result = recommend_response(sample_alert)

    print("Response Recommendation:")
    for key, value in result.items():
        print(f"{key}: {value}")
