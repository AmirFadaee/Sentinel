
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func, or_
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.security_event import SecurityEvent
from app.models.alert import Alert
from app.api.schemas import SecurityEventResponse, AlertResponse


router = APIRouter()


# ==========================================
# HEALTH CHECK
# ==========================================

@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    """Check API and database availability."""

    db.execute(select(1))

    return {
        "status": "healthy",
        "database": "connected",
        "service": "Sentinel"
    }


# ==========================================
# SECURITY EVENTS
# ==========================================

@router.get(
    "/events",
    response_model=list[SecurityEventResponse]
)
def get_events(
    event_type: str | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    search: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db)
):
    """
    Retrieve security events with advanced search,
    filtering and pagination.
    """

    if start_time and end_time and start_time > end_time:
        raise HTTPException(
            status_code=422,
            detail="start_time cannot be later than end_time"
        )

    statement = select(SecurityEvent)

    # Filter by event type
    if event_type:
        statement = statement.where(
            SecurityEvent.event_type == event_type.upper()
        )

    # Filter by source IP
    if source_ip:
        statement = statement.where(
            SecurityEvent.source_ip == source_ip
        )

    # Search by username
    if username:
        statement = statement.where(
            SecurityEvent.username.ilike(f"%{username.strip()}%")
        )

    # General text search
    if search:
        search_term = f"%{search.strip()}%"

        statement = statement.where(
            or_(
                SecurityEvent.username.ilike(search_term),
                SecurityEvent.source_ip.ilike(search_term),
                SecurityEvent.event_type.ilike(search_term),
                SecurityEvent.process.ilike(search_term),
                SecurityEvent.host.ilike(search_term),
                SecurityEvent.raw.ilike(search_term)
            )
        )

    # Filter by start time
    if start_time:
        statement = statement.where(
            SecurityEvent.timestamp >= start_time
        )

    # Filter by end time
    if end_time:
        statement = statement.where(
            SecurityEvent.timestamp <= end_time
        )

    # Sorting and pagination
    statement = (
        statement
        .order_by(
            SecurityEvent.timestamp.desc(),
            SecurityEvent.event_id
        )
        .offset(offset)
        .limit(limit)
    )

    return db.execute(statement).scalars().all()


# ==========================================
# SECURITY EVENT DETAILS
# ==========================================

@router.get(
    "/events/{event_id}",
    response_model=SecurityEventResponse
)
def get_event(
    event_id: str,
    db: Session = Depends(get_db)
):
    """Retrieve a single security event by ID."""

    statement = select(SecurityEvent).where(
        SecurityEvent.event_id == event_id
    )

    event = db.execute(statement).scalar_one_or_none()

    if event is None:
        raise HTTPException(
            status_code=404,
            detail="Security event not found"
        )

    return event


# ==========================================
# SECURITY ALERTS
# ==========================================

@router.get(
    "/alerts",
    response_model=list[AlertResponse]
)
def get_alerts(
    severity: str | None = None,
    status: str | None = None,
    alert_type: str | None = None,
    source_ip: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db)
):
    """Retrieve alerts with optional filters."""

    statement = select(Alert)

    if severity:
        statement = statement.where(
            Alert.severity == severity.upper()
        )

    if status:
        statement = statement.where(
            Alert.status == status.upper()
        )

    if alert_type:
        statement = statement.where(
            Alert.alert_type == alert_type
        )

    if source_ip:
        statement = statement.where(
            Alert.source_ip == source_ip
        )

    statement = (
        statement
        .order_by(
            Alert.created_at.desc(),
            Alert.alert_id
        )
        .offset(offset)
        .limit(limit)
    )

    return db.execute(statement).scalars().all()


# ==========================================
# ALERT DETAILS
# ==========================================

@router.get(
    "/alerts/{alert_id}",
    response_model=AlertResponse
)
def get_alert(
    alert_id: str,
    db: Session = Depends(get_db)
):
    """Retrieve one alert by its ID."""

    statement = select(Alert).where(
        Alert.alert_id == alert_id
    )

    alert = db.execute(statement).scalar_one_or_none()

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return alert


# ==========================================
# EVENTS RELATED TO AN ALERT
# ==========================================

@router.get(
    "/alerts/{alert_id}/events",
    response_model=list[SecurityEventResponse]
)
def get_alert_events(
    alert_id: str,
    db: Session = Depends(get_db)
):
    """Retrieve security events associated with an alert."""

    alert_statement = select(Alert).where(
        Alert.alert_id == alert_id
    )

    alert = db.execute(
        alert_statement
    ).scalar_one_or_none()

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    if not alert.event_ids:
        return []

    events_statement = (
        select(SecurityEvent)
        .where(
            SecurityEvent.event_id.in_(alert.event_ids)
        )
        .order_by(SecurityEvent.timestamp.desc())
    )

    return db.execute(
        events_statement
    ).scalars().all()


# ==========================================
# DASHBOARD STATISTICS
# ==========================================

@router.get("/dashboard/stats")
def get_dashboard_stats(db: Session = Depends(get_db)):

    # Total security events
    total_events = db.scalar(
        select(func.count()).select_from(SecurityEvent)
    )

    # Total alerts
    total_alerts = db.scalar(
        select(func.count()).select_from(Alert)
    )

    # Alerts by severity
    severity_query = (
        select(Alert.severity, func.count())
        .group_by(Alert.severity)
    )

    severity_results = db.execute(severity_query).all()

    severity_stats = {
        severity: count
        for severity, count in severity_results
    }

    # Alerts by status
    status_query = (
        select(Alert.status, func.count())
        .group_by(Alert.status)
    )

    status_results = db.execute(status_query).all()

    status_stats = {
        status: count
        for status, count in status_results
    }

    # Events by type
    event_query = (
        select(SecurityEvent.event_type, func.count())
        .group_by(SecurityEvent.event_type)
    )

    event_results = db.execute(event_query).all()

    event_stats = {
        event_type: count
        for event_type, count in event_results
    }

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "severity": severity_stats,
        "status": status_stats,
        "events_by_type": event_stats
    }
