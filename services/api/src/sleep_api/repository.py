import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import ColumnElement, Select, case, func, select
from sqlalchemy.orm import Session

from .db_models import (
    AgentTokenRecord,
    CveFindingRecord,
    DeviceRecord,
    InventorySnapshotRecord,
    ProbeJobRecord,
    SecurityEventRecord,
)
from .models import (
    CveFinding,
    Device,
    DeviceStatus,
    EventType,
    Evidence,
    InventorySnapshot,
    ProbeJob,
    SecurityEvent,
    Severity,
    SnapshotOutcome,
)


# The agent reports once an hour by default (docs/cve-minimum.md, 6.7). A
# device is offline after missing two reports, with some slack.
OFFLINE_AFTER = timedelta(minutes=int(os.getenv("SLEEP_DEVICE_OFFLINE_AFTER_MINUTES", "150")))


def device_status(last_seen_at: datetime | None, now: datetime | None = None) -> DeviceStatus:
    """online/offline from the last time the agent reported (decision 10)."""
    if last_seen_at is None:
        return DeviceStatus.OFFLINE
    if last_seen_at.tzinfo is None:  # SQLite returns naive UTC timestamps
        last_seen_at = last_seen_at.replace(tzinfo=UTC)
    return DeviceStatus.ONLINE if (now or datetime.now(UTC)) - last_seen_at <= OFFLINE_AFTER else DeviceStatus.OFFLINE


def active_finding() -> ColumnElement[bool]:
    """Findings that still apply. Resolved ones are kept as history (decision 7)."""
    return CveFindingRecord.resolved_at.is_(None)


@dataclass(frozen=True)
class AgentIdentity:
    """Who sent an agent request, as established by its token."""

    token_id: str
    organization_id: str
    device_id: str


class SqlRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def list_devices(self, organization_id: str) -> list[Device]:
        rows = self.session.execute(
            self._devices_with_cve_counts(organization_id).order_by(DeviceRecord.name)
        ).all()
        return [self._device(*row) for row in rows]

    def get_device(self, organization_id: str, device_id: str) -> Device | None:
        row = self.session.execute(
            self._devices_with_cve_counts(organization_id).where(DeviceRecord.external_id == device_id)
        ).first()
        if row is None:
            return None
        return self._device(*row)

    def list_cves(
        self,
        organization_id: str,
        device_id: str,
        severity: Severity | None,
    ) -> list[CveFinding]:
        device = self._device_record(organization_id, device_id)
        if device is None:
            return []

        statement = (
            select(CveFindingRecord)
            .where(
                CveFindingRecord.organization_id == organization_id,
                CveFindingRecord.device_id == device.id,
                active_finding(),
            )
            .order_by(
                CveFindingRecord.priority_score.desc().nulls_last(),
                CveFindingRecord.cvss_score.desc().nulls_last(),
                CveFindingRecord.cve_id,
            )
        )
        if severity is not None:
            statement = statement.where(CveFindingRecord.severity == severity.value)

        return [self._cve(record, device.external_id) for record in self.session.scalars(statement).all()]

    def get_cve(
        self,
        organization_id: str,
        device_id: str,
        cve_id: str,
    ) -> CveFinding | None:
        device = self._device_record(organization_id, device_id)
        if device is None:
            return None
        record = self.session.scalar(
            select(CveFindingRecord).where(
                CveFindingRecord.organization_id == organization_id,
                CveFindingRecord.device_id == device.id,
                CveFindingRecord.cve_id == cve_id,
                active_finding(),
            )
        )
        return self._cve(record, device.external_id) if record else None

    def list_events(
        self,
        organization_id: str,
        device_id: str,
        event_type: EventType | None,
    ) -> list[SecurityEvent]:
        device = self._device_record(organization_id, device_id)
        if device is None:
            return []

        statement = (
            select(SecurityEventRecord)
            .where(
                SecurityEventRecord.organization_id == organization_id,
                SecurityEventRecord.device_id == device.id,
            )
            .order_by(SecurityEventRecord.last_seen_at.desc())
        )
        if event_type is not None:
            statement = statement.where(SecurityEventRecord.event_type == event_type.value)

        return [self._event(record, device.external_id) for record in self.session.scalars(statement).all()]

    def queue_probe(
        self,
        organization_id: str,
        device_id: str,
        cve_id: str,
        probe: str,
    ) -> ProbeJob:
        device = self._device_record(organization_id, device_id)
        if device is None:
            raise ValueError("Device not found")
        finding = self.session.scalar(
            select(CveFindingRecord).where(
                CveFindingRecord.organization_id == organization_id,
                CveFindingRecord.device_id == device.id,
                CveFindingRecord.cve_id == cve_id,
                active_finding(),
            )
        )
        if finding is None:
            raise ValueError("CVE finding not found")

        record = ProbeJobRecord(
            id=f"probe-{uuid4()}",
            organization_id=organization_id,
            device_id=device.id,
            cve_finding_id=finding.id,
            probe=probe,
            status="queued",
            created_at=datetime.now(UTC),
        )
        self.session.add(record)
        self.session.commit()
        self.session.refresh(record)
        return ProbeJob(
            id=record.id,
            organization_id=record.organization_id,
            device_id=device.external_id,
            cve_id=finding.cve_id,
            probe=record.probe,
            status=record.status,
            created_at=record.created_at,
        )

    def authenticate_agent(self, token_hash: str) -> AgentIdentity | None:
        """Find the device of an active token. Unknown or revoked → None.

        Ends its transaction before returning: the caller reads the request
        body next, and a slow upload must not hold a pooled connection
        "idle in transaction" (ingest_snapshot re-checks the token).
        """
        try:
            token = self.session.scalar(
                select(AgentTokenRecord).where(
                    AgentTokenRecord.token_hash == token_hash,
                    AgentTokenRecord.revoked_at.is_(None),
                )
            )
            if token is None:
                return None
            return AgentIdentity(token_id=token.id, organization_id=token.organization_id, device_id=token.device_id)
        finally:
            self.session.rollback()

    def ingest_snapshot(
        self,
        agent: AgentIdentity,
        snapshot: InventorySnapshot,
        content_hash: str,
    ) -> SnapshotOutcome | None:
        """Store an inventory snapshot of the agent's own device.

        A snapshot equal to the latest one only refreshes ``last_seen_at``.
        Content seen before but not latest (a package was upgraded and then
        downgraded back) makes that stored snapshot the latest again instead
        of duplicating it. Matching happens later, in the matcher process
        (decision 3). Returns None if the token was revoked meanwhile.
        """
        now = datetime.now(UTC)
        # Lock the device row: concurrent snapshots of one device are applied
        # one after another (a no-op on SQLite, which locks the whole database).
        device = self.session.scalar(
            select(DeviceRecord)
            .where(
                DeviceRecord.organization_id == agent.organization_id,
                DeviceRecord.id == agent.device_id,
            )
            .with_for_update()
        )
        token = self.session.scalar(
            select(AgentTokenRecord).where(
                AgentTokenRecord.id == agent.token_id,
                AgentTokenRecord.revoked_at.is_(None),
            )
        )
        if device is None or token is None:
            self.session.rollback()
            return None

        token.last_used_at = now
        device.last_seen_at = now
        device.platform = self._platform(snapshot)
        if snapshot.host.addresses:
            device.address = snapshot.host.addresses[0]

        snapshots = select(InventorySnapshotRecord).where(
            InventorySnapshotRecord.organization_id == agent.organization_id,
            InventorySnapshotRecord.device_id == agent.device_id,
        )
        latest = self.session.scalar(
            snapshots.order_by(InventorySnapshotRecord.created_at.desc(), InventorySnapshotRecord.id).limit(1)
        )
        if latest is not None and latest.content_hash == content_hash:
            self.session.commit()
            return SnapshotOutcome.UNCHANGED

        inventory = snapshot.model_dump(mode="json")
        seen_before = self.session.scalar(snapshots.where(InventorySnapshotRecord.content_hash == content_hash))
        if seen_before is not None:
            seen_before.inventory = inventory
            seen_before.collected_at = snapshot.collected_at
            seen_before.created_at = now
        else:
            self.session.add(
                InventorySnapshotRecord(
                    organization_id=agent.organization_id,
                    device_id=agent.device_id,
                    content_hash=content_hash,
                    schema_version=snapshot.schema_version,
                    inventory=inventory,
                    collected_at=snapshot.collected_at,
                    created_at=now,
                )
            )
        self.session.commit()
        return SnapshotOutcome.ACCEPTED

    @staticmethod
    def _platform(snapshot: InventorySnapshot) -> str:
        os = snapshot.os
        if os.pretty_name:
            return os.pretty_name
        return " ".join(part for part in (os.id, os.version_id) if part)

    def _device_record(self, organization_id: str, device_id: str) -> DeviceRecord | None:
        return self.session.scalar(
            select(DeviceRecord).where(
                DeviceRecord.organization_id == organization_id,
                DeviceRecord.external_id == device_id,
            )
        )

    @staticmethod
    def _devices_with_cve_counts(organization_id: str) -> Select:
        """Select tenant devices with values derived from their active findings.

        CVE counters, the risk score and the finding that sets it are never
        stored on the device row (invariant 7), so they cannot drift from the
        findings they summarize. The risk is the highest finding priority
        (docs/cve-minimum.md, 6.5): one finding explains it.
        """
        counts = (
            select(
                CveFindingRecord.device_id.label("device_id"),
                func.count(CveFindingRecord.id).label("cve_count"),
                func.sum(
                    case((CveFindingRecord.severity == Severity.CRITICAL.value, 1), else_=0)
                ).label("critical_cve_count"),
                func.max(CveFindingRecord.priority_score).label("risk_score"),
            )
            .where(CveFindingRecord.organization_id == organization_id, active_finding())
            .group_by(CveFindingRecord.device_id)
            .subquery()
        )
        # Ties go to the lowest CVE id, so the answer is deterministic.
        risk_finding = (
            select(CveFindingRecord.cve_id)
            .where(
                CveFindingRecord.organization_id == DeviceRecord.organization_id,
                CveFindingRecord.device_id == DeviceRecord.id,
                CveFindingRecord.priority_score.is_not(None),
                active_finding(),
            )
            .order_by(CveFindingRecord.priority_score.desc(), CveFindingRecord.cve_id)
            .limit(1)
            .correlate(DeviceRecord)
            .scalar_subquery()
        )
        return (
            select(
                DeviceRecord,
                func.coalesce(counts.c.cve_count, 0),
                func.coalesce(counts.c.critical_cve_count, 0),
                func.coalesce(counts.c.risk_score, 0),
                risk_finding,
            )
            .outerjoin(counts, counts.c.device_id == DeviceRecord.id)
            .where(DeviceRecord.organization_id == organization_id)
        )

    @staticmethod
    def _device(
        record: DeviceRecord,
        cve_count: int,
        critical_cve_count: int,
        risk_score: int,
        risk_finding: str | None,
    ) -> Device:
        return Device(
            id=record.external_id,
            organization_id=record.organization_id,
            name=record.name,
            platform=record.platform,
            role=record.role,
            address=record.address,
            status=device_status(record.last_seen_at),
            risk_score=int(risk_score),
            risk_finding=risk_finding,
            cve_count=int(cve_count),
            critical_cve_count=int(critical_cve_count),
            last_seen_at=record.last_seen_at,
        )

    @staticmethod
    def _cve(record: CveFindingRecord, device_external_id: str) -> CveFinding:
        return CveFinding(
            id=record.cve_id,
            organization_id=record.organization_id,
            device_id=device_external_id,
            title=record.title,
            component=record.component,
            installed_version=record.installed_version,
            fixed_version=record.fixed_version,
            severity=Severity(record.severity),
            cvss_score=record.cvss_score,
            epss_probability=record.epss_probability,
            exposure=record.exposure,
            confidence=record.confidence,
            priority_score=record.priority_score,
            priority_reasons=list(record.priority_reasons or []),
            evidence=[Evidence.model_validate(item) for item in record.evidence],
            recommended_action=record.recommended_action,
            detected_at=record.detected_at,
            updated_at=record.updated_at,
        )

    @staticmethod
    def _event(record: SecurityEventRecord, device_external_id: str) -> SecurityEvent:
        return SecurityEvent(
            id=record.external_id,
            organization_id=record.organization_id,
            device_id=device_external_id,
            event_type=EventType(record.event_type),
            severity=Severity(record.severity),
            title=record.title,
            summary=record.summary,
            actor=record.actor,
            correlation_key=record.correlation_key,
            first_seen_at=record.first_seen_at,
            last_seen_at=record.last_seen_at,
            record_count=record.record_count,
            raw_record_refs=record.raw_record_refs,
        )
