from datetime import datetime

from sqlalchemy import (
    String,
    Integer,
    DateTime,
    Text,
    JSON,
    func,
)

from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class SecurityEvent(Base):

    __tablename__ = "security_events"

    event_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True
    )

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True
    )

    host: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    process: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )

    pid: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True
    )

    event_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True
    )

    username: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True
    )

    source_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True,
        index=True
    )

    source_port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True
    )

    details: Mapped[dict | str | None] = mapped_column(
        JSON,
        nullable=True
    )

    raw: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )