from datetime import datetime, timedelta, timezone

from app.detection.ssh_bruteforce import detect_events


def create_event(index, minutes, event_type="SSH_FAILED"):
    timestamp = datetime(
        2026, 11, 28, 17, 0, tzinfo=timezone.utc
    ) + timedelta(minutes=minutes)

    return {
        "event_id": f"event-{index}",
        "timestamp": timestamp.isoformat(),
        "event_type": event_type,
        "source_ip": "192.168.1.50",
        "username": "admin"
    }


def create_rule():
    return {
        "rule_id": "SSH-001",
        "name": "SSH Brute Force Detection",
        "enabled": True,
        "event_type": "SSH_FAILED",
        "threshold": 5,
        "window_minutes": 5,
        "severity": "HIGH",
        "alert_type": "SSH_BRUTE_FORCE"
    }


def test_detects_brute_force():
    events = [
        create_event(1, 0),
        create_event(2, 1),
        create_event(3, 2),
        create_event(4, 3),
        create_event(5, 4)
    ]

    alerts = detect_events(events, create_rule())

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["event_count"] == 5
    assert alerts[0]["source_ip"] == "192.168.1.50"


def test_does_not_detect_below_threshold():
    events = [
        create_event(1, 0),
        create_event(2, 1),
        create_event(3, 2),
        create_event(4, 3)
    ]

    alerts = detect_events(events, create_rule())

    assert len(alerts) == 0


def test_ignores_events_outside_time_window():
    events = [
        create_event(1, 0),
        create_event(2, 1),
        create_event(3, 2),
        create_event(4, 3),
        create_event(5, 6)
    ]

    alerts = detect_events(events, create_rule())

    assert len(alerts) == 0


def test_ignores_disabled_rule():
    events = [
        create_event(1, 0),
        create_event(2, 1),
        create_event(3, 2),
        create_event(4, 3),
        create_event(5, 4)
    ]

    rule = create_rule()
    rule["enabled"] = False

    alerts = detect_events(events, rule)

    assert len(alerts) == 0


def test_ignores_successful_ssh_events():
    events = [
        create_event(i, i, event_type="SSH_SUCCESS")
        for i in range(1, 6)
    ]

    alerts = detect_events(events, create_rule())

    assert len(alerts) == 0
