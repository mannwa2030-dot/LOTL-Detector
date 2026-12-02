from detection.system_rules import detect_all


def make_event(path, action):
    return {
        "event_id": "sys_test_001",
        "event_timestamp": "2026-11-28T00:00:00Z",
        "event_type": "system_activity",
        "system": {
            "path": path,
            "action": action
        }
    }


def test_cron_persistence():
    event = make_event("/etc/crontab", "modify")
    alerts = detect_all(event)

    assert any(a["rule_id"] == "SYS001" for a in alerts)


def test_service_creation():
    event = make_event(
        "/etc/systemd/system/suspicious.service", "create"
    )
    alerts = detect_all(event)

    assert any(a["rule_id"] == "SYS002" for a in alerts)


def test_system_configuration_change():
    event = make_event("/etc/ssh/sshd_config", "modify")
    alerts = detect_all(event)

    assert any(a["rule_id"] == "SYS003" for a in alerts)


def test_legitimate_file_operation():
    event = make_event("/home/kush/notes.txt", "modify")
    alerts = detect_all(event)

    assert alerts == []


def test_missing_system_information():
    event = {
        "event_id": "sys_test_002",
        "event_type": "system_activity"
    }

    alerts = detect_all(event)

    assert alerts == []


def test_invalid_event():
    alerts = detect_all(None)

    assert alerts == []
