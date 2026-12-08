from datetime import datetime

from sqlalchemy import (
    String,
    Integer,
    Text,
    DateTime,
    JSON,
    func,
)

from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class Alert(Base):

    __tablename__ = "alerts"

    alert_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True
    )

    rule_id: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True
    )

    rule_name: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    alert_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True
    )

    severity: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        index=True
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        index=True
    )

    source_ip: Mapped[str] = mapped_column(
        String(45),
        nullable=False,
        index=True
    )

    description: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )

    event_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False
    )

    window_minutes: Mapped[int] = mapped_column(
        Integer,
        nullable=False
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False
    )

    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False
    )

    target_usernames: Mapped[list] = mapped_column(
        JSON,
        nullable=False
    )

    event_ids: Mapped[list] = mapped_column(
        JSON,
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )