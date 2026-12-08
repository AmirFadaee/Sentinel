
import argparse
import json
import uuid
from pathlib import Path

from app.parsers.linux_auth_parser import parse_auth_line


DEFAULT_STATE_PATH = Path("data/state/auth_collector_state.json")


def save_state(state_path: Path, state: dict) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = state_path.with_suffix(".tmp")

    with temporary_path.open("w", encoding="utf-8") as file:
        json.dump(state, file, indent=2)

    temporary_path.replace(state_path)


def collect_events(
    input_path: Path,
    state_path: Path = DEFAULT_STATE_PATH
) -> tuple[list[dict], int, dict]:
    """Read new complete lines without committing the checkpoint."""

    if not input_path.exists():
        raise FileNotFoundError(f"Log file not found: {input_path}")

    stat = input_path.stat()
    file_identity = str(input_path.resolve())

    state = {}
    if state_path.exists():
        with state_path.open("r", encoding="utf-8") as file:
            state = json.load(file)

    same_file = (
        state.get("path") == file_identity
        and state.get("device") == stat.st_dev
        and state.get("inode") == stat.st_ino
    )

    offset = (
        state.get("offset", 0)
        if same_file
        else (stat.st_size if not state_path.exists() else 0)
    )

    # Handle truncation.
    if offset > stat.st_size:
        offset = 0

    events = []
    total_lines = 0

    with input_path.open("rb") as source:
        source.seek(offset)

        while True:
            line_start = source.tell()
            raw_line = source.readline()

            if not raw_line:
                break

            if not raw_line.endswith(b"\n"):
                break

            total_lines += 1
            line = raw_line.decode("utf-8", errors="replace").strip()

            if not line:
                continue

            event = parse_auth_line(line)

            if event is None:
                continue

            identity = (
                f"{file_identity}:{stat.st_dev}:"
                f"{stat.st_ino}:{line_start}:{line}"
            )

            event["event_id"] = str(
                uuid.uuid5(uuid.NAMESPACE_URL, identity)
            )

            events.append(event)

        new_offset = source.tell()

    pending_state = {
        "path": file_identity,
        "device": stat.st_dev,
        "inode": stat.st_ino,
        "offset": new_offset
    }

    return events, total_lines, pending_state


def collect_logs(input_path: Path, output_path: Path):
    events, total_lines, pending_state = collect_events(input_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("a", encoding="utf-8") as destination:
        for event in events:
            destination.write(
                json.dumps(event, ensure_ascii=False) + "\n"
            )

    save_state(DEFAULT_STATE_PATH, pending_state)

    print("\n===== Sentinel Linux Collector =====")
    print(f"New input lines: {total_lines}")
    print(f"Parsed events:   {len(events)}")
    print(f"Ignored lines:   {total_lines - len(events)}")
    print(f"Output:          {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Sentinel Linux Authentication Log Collector"
    )

    parser.add_argument("--input", type=Path, default=Path("/var/log/auth.log"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/events.jsonl"))

    args = parser.parse_args()
    collect_logs(args.input, args.output)


if __name__ == "__main__":
    main()
