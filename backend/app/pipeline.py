
import argparse
import json
import uuid

from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.collectors.linux_auth_collector import (
    collect_events,
    save_state,
    DEFAULT_STATE_PATH
)
from app.core.database import SessionLocal
from app.detection.ssh_bruteforce import load_rule, detect_events
from app.models.alert import Alert
from app.models.security_event import SecurityEvent
from app.repositories.event_repository import save_events
from app.repositories.alert_repository import save_alerts


def write_jsonl(file_path: Path, records: list[dict]):
    """Write records to a JSON Lines file."""

    file_path.parent.mkdir(parents=True, exist_ok=True)

    with file_path.open("w", encoding="utf-8") as destination:
        for record in records:
            destination.write(
                json.dumps(
                    record,
                    ensure_ascii=False,
                    default=str
                ) + "\n"
            )


def generate_stable_alert_id(alert: dict) -> str:
    """Generate a deterministic ID for an alert."""

    identity = (
        f"{alert['rule_id']}:"
        f"{alert['source_ip']}:"
        f"{','.join(sorted(alert['event_ids']))}"
    )

    return str(
        uuid.uuid5(uuid.NAMESPACE_URL, identity)
    )


def get_recent_events(db, rule: dict) -> list[dict]:
    """Load recent matching events from PostgreSQL."""

    cutoff = datetime.now(timezone.utc) - timedelta(
        minutes=rule["window_minutes"]
    )

    statement = (
        select(SecurityEvent)
        .where(
            SecurityEvent.event_type == rule["event_type"],
            SecurityEvent.timestamp >= cutoff
        )
        .order_by(SecurityEvent.timestamp.asc())
    )

    records = db.execute(statement).scalars().all()

    return [
        {
            "event_id": event.event_id,
            "timestamp": event.timestamp.isoformat(),
            "host": event.host,
            "process": event.process,
            "pid": event.pid,
            "event_type": event.event_type,
            "username": event.username,
            "source_ip": event.source_ip,
            "source_port": event.source_port,
            "details": event.details,
            "raw": event.raw
        }
        for event in records
    ]


def parse_alert_datetime(value):
    """Convert ISO timestamps to timezone-aware datetimes."""

    if isinstance(value, datetime):
        result = value
    else:
        result = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result


def upsert_alerts(db, alerts: list[dict]):
    """
    Update an existing OPEN alert for the same rule and source IP.
    Otherwise, insert a new alert.
    """

    new_alerts = []
    updated_alerts = 0

    for alert in alerts:

        existing = db.execute(
            select(Alert).where(
                Alert.rule_id == alert["rule_id"],
                Alert.source_ip == alert["source_ip"],
                Alert.status == "OPEN"
            ).limit(1)
        ).scalar_one_or_none()

        # No existing OPEN alert: create a new one.
        if existing is None:
            alert["alert_id"] = generate_stable_alert_id(alert)
            new_alerts.append(alert)
            continue

        old_event_ids = set(existing.event_ids or [])
        new_event_ids = set(alert["event_ids"])

        # Evidence has not changed.
        if old_event_ids == new_event_ids:
            continue

        # Update existing alert.
        existing.event_count = alert["event_count"]
        existing.window_minutes = alert["window_minutes"]

        existing.first_seen = parse_alert_datetime(
            alert["first_seen"]
        )

        existing.last_seen = parse_alert_datetime(
            alert["last_seen"]
        )

        existing.target_usernames = alert["target_usernames"]
        existing.event_ids = alert["event_ids"]
        existing.description = alert["description"]
        existing.severity = alert["severity"]
        existing.alert_type = alert["alert_type"]

        updated_alerts += 1

    saved_alerts = save_alerts(db, new_alerts)

    if not new_alerts:
        db.commit()

    return len(new_alerts), saved_alerts, updated_alerts


def run_pipeline(
    input_path: Path,
    rule_path: Path,
    events_output: Path,
    alerts_output: Path
):
    print("\n===== Sentinel Pipeline Started =====")

    # 1. Collect new events without advancing the checkpoint.
    new_events, total_lines, pending_state = collect_events(
        input_path
    )

    print(f"New input lines:   {total_lines}")
    print(f"New parsed events: {len(new_events)}")

    # 2. Load detection rule.
    rule = load_rule(rule_path)

    # 3. Process events and alerts in the database.
    with SessionLocal() as db:

        # Save newly collected events.
        saved_events = save_events(
            db,
            new_events
        )

        # Load recent events for cross-run detection.
        recent_events = get_recent_events(
            db,
            rule
        )

        # Merge database events and newly collected events.
        events_by_id = {
            event["event_id"]: event
            for event in recent_events
        }

        for event in new_events:
            events_by_id[event["event_id"]] = event

        analysis_events = list(
            events_by_id.values()
        )

        # Run detection across the recent time window.
        alerts = detect_events(
            analysis_events,
            rule
        )

        # Create new alerts or update existing OPEN alerts.
        created_alerts, saved_alerts, updated_alerts = upsert_alerts(
            db,
            alerts
        )

    # 4. Advance checkpoint only after database operations succeed.
    save_state(
        DEFAULT_STATE_PATH,
        pending_state
    )

    # 5. Write JSONL output snapshots.
    write_jsonl(
        events_output,
        new_events
    )

    write_jsonl(
        alerts_output,
        alerts
    )

    # 6. Display results.
    print("\n===== Sentinel Pipeline Results =====")
    print(f"Rule:                   {rule['name']}")
    print(f"Events analyzed:        {len(analysis_events)}")
    print(f"New events saved:       {saved_events}")
    print(f"New alerts created:     {created_alerts}")
    print(f"New alerts saved:       {saved_alerts}")
    print(f"Existing alerts updated: {updated_alerts}")
    print(f"Events output:          {events_output}")
    print(f"Alerts output:          {alerts_output}")

    print("\nPipeline completed successfully.")


def main():

    parser = argparse.ArgumentParser(
        description="Sentinel Security Monitoring Pipeline"
    )

    parser.add_argument(
        "--input",
        type=Path,
        default=Path("/var/log/auth.log")
    )

    parser.add_argument(
        "--rule",
        type=Path,
        default=Path("rules/ssh_bruteforce.json")
    )

    parser.add_argument(
        "--events-output",
        type=Path,
        default=Path("data/processed/events.jsonl")
    )

    parser.add_argument(
        "--alerts-output",
        type=Path,
        default=Path("data/processed/alerts.jsonl")
    )

    args = parser.parse_args()

    run_pipeline(
        input_path=args.input,
        rule_path=args.rule,
        events_output=args.events_output,
        alerts_output=args.alerts_output
    )


if __name__ == "__main__":
    main()
