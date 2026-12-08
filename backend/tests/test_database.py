from pathlib import Path
import json

from app.core.database import SessionLocal
from app.repositories.event_repository import save_events
from app.repositories.alert_repository import save_alerts


def load_jsonl(file_path: str) -> list[dict]:
    path = Path(file_path)

    if not path.exists():
        return []

    with path.open("r", encoding="utf-8") as file:
        return [
            json.loads(line)
            for line in file
            if line.strip()
        ]


def main():
    events = load_jsonl("data/processed/bruteforce_events.jsonl")
    alerts = load_jsonl("data/processed/alerts.jsonl")

    db = SessionLocal()

    try:
        saved_events = save_events(db, events)
        saved_alerts = save_alerts(db, alerts)

        print("===== Sentinel Database Test =====")
        print(f"Events loaded: {len(events)}")
        print(f"New events saved: {saved_events}")
        print(f"Alerts loaded: {len(alerts)}")
        print(f"New alerts saved: {saved_alerts}")

    finally:
        db.close()


if __name__ == "__main__":
    main()