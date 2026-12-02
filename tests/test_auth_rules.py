from detection.auth_rules import detect_all


def make_event(auth):
    return {
        "event_id": "auth_test_001",
        "event_timestamp": "2026-11-28T00:00:00Z",
        "event_type": "authentication",
        "auth": auth
    }


def test_repeated_failed_login():
    event = make_event({
        "status": "failure",
        "failed_attempts": 5,
        "username": "kush"
    })

    alerts = detect_all(event)

    assert any(a["rule_id"] == "AUTH001" for a in alerts)


def test_suspicious_root_login():
    event = make_event({
        "status": "failure",
        "username": "root"
    })

    alerts = detect_all(event)

    assert any(a["rule_id"] == "AUTH002" for a in alerts)


def test_privilege_escalation():
    event = make_event({
        "method": "sudo",
        "status": "success"
    })

    alerts = detect_all(event)

    assert any(a["rule_id"] == "AUTH003" for a in alerts)


def test_legitimate_authentication():
    event = make_event({
        "status": "success",
        "username": "kush",
        "method": "ssh"
    })

    alerts = detect_all(event)

    assert alerts == []


def test_missing_auth_information():
    event = {
        "event_id": "auth_test_002",
        "event_type": "authentication"
    }

    alerts = detect_all(event)

    assert alerts == []


def test_invalid_event():
    alerts = detect_all(None)

    assert alerts == []
