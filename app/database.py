"""
SQLite database layer for ScamShield (Flask-SQLAlchemy).

Only the MINIMUM information needed for dashboard statistics is stored:
    - Check ID
    - Check type
    - Risk level
    - Risk score
    - Timestamp (UTC)

Full messages, uploaded APKs, images, videos and personal information are
NEVER stored in the database.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func

db = SQLAlchemy()

CHECK_TYPES = ("link", "message", "email", "loan_app", "job_offer", "deepfake")

CHECK_TYPE_LABELS = {
    "link": "Link Check",
    "message": "Message Check",
    "email": "Mail Check",
    "loan_app": "Loan App Check",
    "job_offer": "Job Offer Check",
    "deepfake": "Deepfake Check",
}

RISK_LEVELS = ("SAFE", "SUSPICIOUS", "DANGEROUS")


def utcnow() -> datetime:
    """Current UTC time as a naive datetime (stored in SQLite)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class CheckRecord(db.Model):
    """One completed check. Contains NO user content, only result metadata."""

    __tablename__ = "check_records"

    id = db.Column(db.Integer, primary_key=True)
    check_type = db.Column(db.String(30), nullable=False, index=True)
    risk_level = db.Column(db.String(20), nullable=False, index=True)
    risk_score = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)


def init_db(app) -> None:
    """Create database tables if they do not exist."""
    with app.app_context():
        db.create_all()


def record_check(check_type: str, result: dict) -> CheckRecord:
    """Save a check result's summary (no user content) and return the record."""
    if check_type not in CHECK_TYPES:
        raise ValueError(f"Unknown check type: {check_type}")
    record = CheckRecord(
        check_type=check_type,
        risk_level=str(result.get("risk_level", "SAFE"))[:20],
        risk_score=int(result.get("risk_score", 0)),
        created_at=utcnow(),
    )
    db.session.add(record)
    db.session.commit()
    return record


def _count_by(column) -> dict:
    rows = db.session.query(column, func.count(CheckRecord.id)).group_by(column).all()
    return {key: int(count) for key, count in rows if key is not None}


def get_dashboard_stats(latest_limit: int = 10, days: int = 7) -> dict:
    """Return REAL statistics from the SQLite database for the dashboard."""
    days = max(1, min(int(days), 30))
    latest_limit = max(1, min(int(latest_limit), 50))

    total_checks = int(db.session.query(func.count(CheckRecord.id)).scalar() or 0)

    level_counts = _count_by(CheckRecord.risk_level)
    type_counts = _count_by(CheckRecord.check_type)

    by_type = {check_type: type_counts.get(check_type, 0) for check_type in CHECK_TYPES}
    results_by_risk = {level: level_counts.get(level, 0) for level in RISK_LEVELS}

    today = utcnow().date()
    start_date = today - timedelta(days=days - 1)
    start_dt = datetime(start_date.year, start_date.month, start_date.day)

    daily_rows = (
        db.session.query(func.date(CheckRecord.created_at), func.count(CheckRecord.id))
        .filter(CheckRecord.created_at >= start_dt)
        .group_by(func.date(CheckRecord.created_at))
        .all()
    )
    daily_map: dict[str, int] = {}
    for day_value, count in daily_rows:
        key = str(day_value)[:10]
        daily_map[key] = int(count)

    daily_activity = []
    for offset in range(days):
        day = start_date + timedelta(days=offset)
        key = day.strftime("%Y-%m-%d")
        daily_activity.append({
            "date": key,
            "label": day.strftime("%d %b"),
            "count": daily_map.get(key, 0),
        })

    latest_records = (
        db.session.query(CheckRecord)
        .order_by(CheckRecord.created_at.desc(), CheckRecord.id.desc())
        .limit(latest_limit)
        .all()
    )
    latest_checks = [
        {
            "check_id": record.id,
            "check_type": record.check_type,
            "check_type_label": CHECK_TYPE_LABELS.get(record.check_type, record.check_type),
            "risk_level": record.risk_level,
            "risk_score": int(record.risk_score),
            "timestamp": record.created_at.strftime("%Y-%m-%d %H:%M UTC"),
        }
        for record in latest_records
    ]

    return {
        "total_checks": total_checks,
        "safe": results_by_risk["SAFE"],
        "suspicious": results_by_risk["SUSPICIOUS"],
        "dangerous": results_by_risk["DANGEROUS"],
        "results_by_risk": results_by_risk,
        "by_type": by_type,
        "type_labels": CHECK_TYPE_LABELS,
        "daily_activity": daily_activity,
        "latest_checks": latest_checks,
        "generated_at": utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
