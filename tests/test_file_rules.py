from detection.file_rules import detect_all


def make_event(path, action):
    return {
        "event_id": "file_test_001",
        "event_timestamp": "2026-11-28T00:00:00Z",
        "event_type": "file_activity",
        "action": action,
        "file": {
            "path": path
        }
    }


def test_log_modification():
    event = make_event("/var/log/auth.log", "modify")
    alerts = detect_all(event)

    assert any(a["rule_id"] == "FILE001" for a in alerts)


def test_file_deletion():
    event = make_event("/etc/important.conf", "delete")
    alerts = detect_all(event)

    assert any(a["rule_id"] == "FILE002" for a in alerts)


def test_system_file_modification():
    event = make_event("/etc/passwd", "modify")
    alerts = detect_all(event)

    assert any(a["rule_id"] == "FILE003" for a in alerts)


def test_script_creation():
    event = make_event("/tmp/suspicious.sh", "create")
    alerts = detect_all(event)

    assert any(a["rule_id"] == "FILE004" for a in alerts)


def test_legitimate_file_operation():
    event = make_event("/home/user/notes.txt", "modify")
    alerts = detect_all(event)

    assert alerts == []


def test_missing_file_information():
    event = {
        "event_id": "file_test_002",
        "event_type": "file_activity"
    }

    alerts = detect_all(event)

    assert alerts == []


def test_invalid_event():
    alerts = detect_all(None)

    assert alerts == []
