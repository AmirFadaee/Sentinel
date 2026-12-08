from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class SecurityEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    timestamp: datetime
    host: str
    process: str
    pid: int | None
    event_type: str
    username: str | None
    source_ip: str | None
    source_port: int | None
    details: Any
    raw: str
    created_at: datetime


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    rule_id: str
    rule_name: str
    alert_type: str
    severity: str
    status: str
    source_ip: str
    description: str
    event_count: int
    window_minutes: int
    first_seen: datetime
    last_seen: datetime
    target_usernames: list[str]
    event_ids: list[str]
    created_at: datetime