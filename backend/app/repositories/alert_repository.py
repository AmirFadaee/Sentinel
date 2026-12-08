from datetime import datetime

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models.alert import Alert


def save_alerts(db: Session, alerts: list[dict]) -> int:
    """
    Save detection alerts into PostgreSQL.
    Duplicate alert IDs are ignored.
    """

    if not alerts:
        return 0

    rows = []

    for alert in alerts:
        first_seen = alert["first_seen"]
        last_seen = alert["last_seen"]

        if isinstance(first_seen, str):
            first_seen = datetime.fromisoformat(first_seen)

        if isinstance(last_seen, str):
            last_seen = datetime.fromisoformat(last_seen)

        rows.append({
            "alert_id": alert["alert_id"],
            "rule_id": alert["rule_id"],
            "rule_name": alert["rule_name"],
            "alert_type": alert["alert_type"],
            "severity": alert["severity"],
            "status": alert["status"],
            "source_ip": alert["source_ip"],
            "description": alert["description"],
            "event_count": alert["event_count"],
            "window_minutes": alert["window_minutes"],
            "first_seen": first_seen,
            "last_seen": last_seen,
            "target_usernames": alert["target_usernames"],
            "event_ids": alert["event_ids"],
        })

    statement = (
        insert(Alert)
        .values(rows)
        .on_conflict_do_nothing(index_elements=["alert_id"])
        .returning(Alert.alert_id)
    )

    saved_ids = db.execute(statement).scalars().all()
    db.commit()

    return len(saved_ids)