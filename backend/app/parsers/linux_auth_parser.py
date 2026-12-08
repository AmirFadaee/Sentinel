import re
import uuid
from datetime import datetime


FAILED_SSH = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from "
    r"(\d{1,3}(?:\.\d{1,3}){3}) port (\d+)"
)

SUCCESS_SSH = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from "
    r"(\d{1,3}(?:\.\d{1,3}){3}) port (\d+)"
)

SUDO_COMMAND = re.compile(
    r"(\S+)\s+:\s+.*?USER=(\S+)\s*;\s*COMMAND=(.*)"
)

SYSLOG_HEADER = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"(\S+) ([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
)


def parse_auth_line(raw_line: str) -> dict | None:
    """Parse one Linux authentication log line."""

    line = raw_line.strip()

    if not line:
        return None

    header = SYSLOG_HEADER.match(line)

    if not header:
        return None

    log_time, hostname, process, pid, message = header.groups()

    current_year = datetime.now().year

    try:
        timestamp = datetime.strptime(
            f"{current_year} {log_time}",
            "%Y %b %d %H:%M:%S"
        ).astimezone().isoformat()
    except ValueError:
        return None

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": timestamp,
        "host": hostname,
        "process": process.strip(),
        "pid": int(pid) if pid else None,
        "event_type": None,
        "username": None,
        "source_ip": None,
        "source_port": None,
        "details": None,
        "raw": line
    }

    failed = FAILED_SSH.search(message)

    if failed:
        username, source_ip, source_port = failed.groups()

        event.update({
            "event_type": "SSH_FAILED",
            "username": username,
            "source_ip": source_ip,
            "source_port": int(source_port),
            "details": "SSH authentication failed"
        })

        return event

    success = SUCCESS_SSH.search(message)

    if success:
        username, source_ip, source_port = success.groups()

        event.update({
            "event_type": "SSH_SUCCESS",
            "username": username,
            "source_ip": source_ip,
            "source_port": int(source_port),
            "details": "SSH authentication successful"
        })

        return event

    sudo = SUDO_COMMAND.search(message)

    if sudo:
        username, target_user, command = sudo.groups()

        event.update({
            "event_type": "SUDO_COMMAND",
            "username": username,
            "details": {
                "target_user": target_user,
                "command": command
            }
        })

        return event

    return None
