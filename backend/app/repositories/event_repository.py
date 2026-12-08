from datetime import datetime

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models.security_event import SecurityEvent


def save_events(db: Session, events: list[dict]) -> int:
    """
    Save normalized security events into PostgreSQL.
    Duplicate event IDs are ignored.
    """

    if not events:
        return 0

    rows = []

    for event in events:
        timestamp = event["timestamp"]

        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp)

        rows.append({
            "event_id": event["event_id"],
            "timestamp": timestamp,
            "host": event["host"],
            "process": event["process"],
            "pid": event.get("pid"),
            "event_type": event["event_type"],
            "username": event.get("username"),
            "source_ip": event.get("source_ip"),
            "source_port": event.get("source_port"),
            "details": event.get("details"),
            "raw": event["raw"],
        })

    statement = (
        insert(SecurityEvent)
        .values(rows)
        .on_conflict_do_nothing(index_elements=["event_id"])
        .returning(SecurityEvent.event_id)
    )

    saved_ids = db.execute(statement).scalars().all()
    db.commit()

    return len(saved_ids)