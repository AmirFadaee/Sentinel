import argparse
import json
import uuid

from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


def load_rule(rule_path: Path) -> dict:
    """Load and validate a detection rule."""

    with rule_path.open("r", encoding="utf-8") as file:
        rule = json.load(file)

    required_fields = [
        "rule_id",
        "name",
        "enabled",
        "event_type",
        "threshold",
        "window_minutes",
        "severity",
        "alert_type"
    ]

    for field in required_fields:
        if field not in rule:
            raise ValueError(f"Missing rule field: {field}")

    if not isinstance(rule["threshold"], int) or rule["threshold"] < 1:
        raise ValueError("Rule threshold must be a positive integer")

    if (
        not isinstance(rule["window_minutes"], int)
        or rule["window_minutes"] < 1
    ):
        raise ValueError("Rule window_minutes must be a positive integer")

    return rule



def detect_events(events: list[dict], rule: dict) -> list[dict]:
    """Detect brute-force activity using a sliding time window."""

    if not rule["enabled"]:
        return []

    grouped_events = defaultdict(list)
    event_type = rule["event_type"]

    for event in events:
        if event.get("event_type") != event_type:
            continue

        source_ip = event.get("source_ip")
        if not source_ip:
            continue

        try:
            event_time = datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            )
        except (KeyError, ValueError, TypeError):
            continue

        grouped_events[source_ip].append({
            "event": event,
            "time": event_time
        })

    alerts = []

    threshold = rule["threshold"]
    window = timedelta(minutes=rule["window_minutes"])

    for source_ip, attempts in grouped_events.items():
        attempts.sort(key=lambda item: item["time"])

        left = 0
        latest_matching_window = None

        for right in range(len(attempts)):
            while (
                left <= right
                and attempts[right]["time"] - attempts[left]["time"] > window
            ):
                left += 1

            current_window = attempts[left:right + 1]

            if len(current_window) >= threshold:
                latest_matching_window = current_window

        if latest_matching_window is None:
            continue

        matched_events = [
            item["event"] for item in latest_matching_window
        ]

        usernames = sorted({
            event["username"]
            for event in matched_events
            if event.get("username")
        })

        alerts.append({
            "alert_id": str(uuid.uuid4()),
            "rule_id": rule["rule_id"],
            "rule_name": rule["name"],
            "alert_type": rule["alert_type"],
            "severity": rule["severity"],
            "status": "OPEN",
            "source_ip": source_ip,
            "description": (
                f"{rule['name']}: {len(matched_events)} matching "
                f"events from {source_ip} within "
                f"{rule['window_minutes']} minutes."
            ),
            "event_count": len(matched_events),
            "window_minutes": rule["window_minutes"],
            "first_seen": matched_events[0]["timestamp"],
            "last_seen": matched_events[-1]["timestamp"],
            "target_usernames": usernames,
            "event_ids": [
                event["event_id"] for event in matched_events
            ]
        })

    return alerts



def main():
    parser = argparse.ArgumentParser(
        description="Sentinel Configurable Detection Engine"
    )

    parser.add_argument(
        "--input",
        type=Path,
        default=Path("data/processed/events.jsonl")
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/alerts.jsonl")
    )

    parser.add_argument(
        "--rule",
        type=Path,
        default=Path("rules/ssh_bruteforce.json")
    )

    args = parser.parse_args()

    if not args.input.exists():
        raise FileNotFoundError(f"Input file not found: {args.input}")

    if not args.rule.exists():
        raise FileNotFoundError(f"Rule file not found: {args.rule}")

    rule = load_rule(args.rule)

    events = []

    with args.input.open("r", encoding="utf-8") as source:
        for line in source:
            if not line.strip():
                continue

            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    alerts = detect_events(events, rule)

    args.output.parent.mkdir(parents=True, exist_ok=True)

    with args.output.open("w", encoding="utf-8") as destination:
        for alert in alerts:
            destination.write(
                json.dumps(alert, ensure_ascii=False) + "\n"
            )

    print("\n===== Sentinel Rule Engine =====")
    print(f"Rule:             {rule['name']}")
    print(f"Rule enabled:     {rule['enabled']}")
    print(f"Events analyzed:  {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    print(f"Output:           {args.output}")


if __name__ == "__main__":
    main()