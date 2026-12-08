"""Helpers shared by the API tests."""

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from sleep_api.database import Base
from sleep_api.db_models import CveFindingRecord, DeviceRecord


def memory_engine() -> Engine:
    """An in-memory SQLite database with the API tables and foreign keys on."""
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(dbapi_connection: object, _connection_record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    return engine


def add_finding(
    session: Session,
    device: DeviceRecord,
    cve_id: str,
    severity: str,
    *,
    cvss_score: float = 5.0,
    component: str = "test-component",
) -> None:
    session.add(
        CveFindingRecord(
            organization_id=device.organization_id,
            device_id=device.id,
            cve_id=cve_id,
            title="Test finding",
            component=component,
            installed_version="1.0",
            fixed_version="1.1",
            severity=severity,
            cvss_score=cvss_score,
            epss_probability=0.1,
            exposure="Internal",
            confidence=0.9,
            evidence=[],
            recommended_action="Update the component.",
            detected_at=device.last_seen_at,
        )
    )
