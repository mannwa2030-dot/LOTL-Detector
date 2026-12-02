from correlation.correlation import correlate_events


def make_event(event_id, timestamp, command, alerts=None):
    return {
        "event_id": event_id,
        "event_timestamp": timestamp,
        "event_type": "process_exec",
        "process": {
            "command": command
        },
        "alerts": alerts or []
    }


def test_download_followed_by_execution():
    events = [
        make_event(
            "evt_001",
            "2026-11-28T10:00:00+00:00",
            "curl https://example.com/script.sh"
        ),
        make_event(
            "evt_002",
            "2026-11-28T10:00:30+00:00",
            "bash script.sh"
        )
    ]

    results = correlate_events(events)

    assert any(r["correlation_id"] == "CORR001" for r in results)


def test_multiple_suspicious_events():
    events = [
        make_event(
            "evt_003",
            "2026-11-28T10:00:00+00:00",
            "unknown",
            [{"rule_id": "CMD001"}]
        ),
        make_event(
            "evt_004",
            "2026-11-28T10:00:30+00:00",
            "unknown",
            [{"rule_id": "PROC001"}]
        )
    ]

    results = correlate_events(events)

    assert any(r["correlation_id"] == "CORR002" for r in results)


def test_events_outside_time_window():
    events = [
        make_event(
            "evt_005",
            "2026-11-28T10:00:00+00:00",
            "unknown",
            [{"rule_id": "CMD001"}]
        ),
        make_event(
            "evt_006",
            "2026-11-28T10:10:00+00:00",
            "unknown",
            [{"rule_id": "PROC001"}]
        )
    ]

    results = correlate_events(events)

    assert not any(r["correlation_id"] == "CORR002" for r in results)


def test_legitimate_commands():
    events = [
        make_event(
            "evt_007",
            "2026-11-28T10:00:00+00:00",
            "ls -la"
        ),
        make_event(
            "evt_008",
            "2026-11-28T10:00:20+00:00",
            "pwd"
        )
    ]

    results = correlate_events(events)

    assert results == []


def test_missing_timestamps():
    events = [
        make_event("evt_009", None, "curl example.com"),
        make_event("evt_010", None, "bash script.sh")
    ]

    results = correlate_events(events)

    assert results == []


def test_invalid_input():
    assert correlate_events(None) == []
def test_nested_collector_event_helpers():
    from correlation.correlation import get_process, get_command

    event = {
        "identity": {
            "pid": 1234,
            "name": "bash",
            "uids": {"real": 1000, "effective": 1000}
        },
        "execution": {
            "executable_path": "/usr/bin/bash",
            "arguments": ["bash", "-i"]
        },
        "relationships": {
            "parent_pid": 1000,
            "parent": {"identity": {"name": "sshd"}}
        }
    }

    process = get_process(event)

    assert process["pid"] == 1234
    assert process["parent_pid"] == 1000
    assert process["uid"] == 1000
    assert "bash" in get_command(event)


def test_nested_collector_event_id():
    from correlation.correlation import get_event_id

    event = {
        "event_context": {
            "event_id": "audit-456"
        }
    }

    assert get_event_id(event) == "audit-456"


def test_conflicting_uids_not_correlated():
    from correlation.correlation import correlate_download_execution

    events = [
        {
            "event_timestamp": "2026-11-28T10:00:00+00:00",
            "event_context": {"event_id": "download-1"},
            "identity": {
                "pid": 2000,
                "uids": {"effective": 1000}
            },
            "execution": {
                "arguments": ["curl", "https://example.com/script.sh"]
            }
        },
        {
            "event_timestamp": "2026-11-28T10:00:30+00:00",
            "event_context": {"event_id": "execute-1"},
            "identity": {
                "pid": 3000,
                "uids": {"effective": 2000}
            },
            "execution": {
                "arguments": ["bash", "script.sh"]
            }
        }
    ]

    assert correlate_download_execution(events) is None


def test_nested_event_timestamp():
    from correlation.correlation import get_timestamp

    event = {
        "event_timestamp": "2026-11-28T10:00:00+00:00"
    }

    assert get_timestamp(event) is not None
