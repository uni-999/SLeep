"""Helpers shared by the API tests."""

from datetime import UTC, datetime

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from sleep_api.database import Base
from sleep_vulndb.database import Base as KnowledgeBase
from sleep_vulndb.db_models import AdvisoryRecord, AffectedPackageRecord, FeedStateRecord, SyncRunRecord
from sleep_api.db_models import CveFindingRecord, DeviceRecord


def memory_engine() -> Engine:
    """An in-memory SQLite database with the API and knowledge-base tables."""
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        # The knowledge base tables live in the schema "vulndb", which SQLite lacks.
        execution_options={"schema_translate_map": {"vulndb": None}},
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(dbapi_connection: object, _connection_record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    KnowledgeBase.metadata.create_all(engine)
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
            detected_at=device.last_seen_at or datetime.now(UTC),
        )
    )


# Knowledge base fixtures ------------------------------------------------------

JAMMY = "Ubuntu:22.04:LTS"


def add_advisory(
    session: Session,
    cve_id: str,
    *,
    package: str = "openssh",
    ecosystem: str = JAMMY,
    introduced: str | None = None,
    fixed: str | None = None,
    last_affected: str | None = None,
    cvss_score: float | None = 8.1,
    severity: str | None = "high",
    advisory_id: str | None = None,
) -> str:
    """One OSV advisory with one vulnerable interval of one source package."""
    source = "osv-ubuntu" if ecosystem.startswith("Ubuntu:") else "osv-debian"
    advisory_id = advisory_id or f"{'UBUNTU' if source == 'osv-ubuntu' else 'DEBIAN'}-{cve_id}"
    if session.get(AdvisoryRecord, advisory_id) is None:
        session.add(
            AdvisoryRecord(
                id=advisory_id,
                source=source,
                cve_id=cve_id,
                title=f"Test advisory {cve_id}",
                details="",
                severity=severity,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" if cvss_score else None,
                cvss_score=cvss_score,
                reference_urls=[],
                modified_at=datetime(2026, 1, 1, tzinfo=UTC),
            )
        )
        session.flush()
    distro, release = ecosystem.split(":")[0].lower(), ecosystem.split(":")[1]
    session.add(
        AffectedPackageRecord(
            advisory_id=advisory_id,
            ecosystem=ecosystem,
            distro=distro,
            release=release,
            package=package,
            introduced=introduced,
            fixed=fixed,
            last_affected=last_affected,
            binaries=[],
        )
    )
    return advisory_id


def mark_synced(
    session: Session,
    *sources: str,
    finished_at: datetime | None = None,
    written: int = 1,
) -> None:
    """Record a successful full sync of the sources, as sleep-vulndb does."""
    finished_at = finished_at or datetime.now(UTC)
    for source in sources:
        state = session.get(FeedStateRecord, source) or FeedStateRecord(source=source, consecutive_failures=0)
        state.last_full_sync_at = finished_at
        state.last_success_at = finished_at
        session.add(state)
        session.add(
            SyncRunRecord(
                source=source,
                mode="full",
                status="succeeded",
                started_at=finished_at,
                finished_at=finished_at,
                records_written=written,
                records_deleted=0,
            )
        )
