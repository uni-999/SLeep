from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    false,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


def new_id() -> str:
    return str(uuid4())


def now_utc() -> datetime:
    return datetime.now(UTC)


# Kept in step with models.MatchStatus and models.Severity.
MATCH_STATUSES = ("ok", "no_inventory", "unsupported_os", "knowledge_base_not_ready", "error")
FINDING_SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(value) for value in values)})"


class OrganizationRecord(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


# Kept in step with models.UserRole.
USER_ROLES = ("admin", "analyst")


class UserRecord(Base):
    """An analyst account. Accounts are created by the admin CLI.

    The e-mail is stored in lower case and is unique across organizations:
    it is the login, and the organization comes from the account. A user
    without a password hash cannot sign in until one is set.
    """

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("organization_id", "email"),
        UniqueConstraint("organization_id", "id", name="uq_users_organization_id_id"),
        CheckConstraint(_in("role", USER_ROLES), name="ck_users_role"),
        CheckConstraint("failed_logins >= 0", name="ck_users_failed_logins"),
        Index("uq_users_email", "email", unique=True),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    # External id shown by the API (invariant 8), e.g. "usr-3f9c2a71b0".
    public_id: Mapped[str] = mapped_column(String(32), unique=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(320))
    display_name: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32))
    # argon2id hash; NULL means the account cannot sign in yet.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Consecutive failed sign-ins and the lock they caused (auth.MAX_FAILED_LOGINS).
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class UserSessionRecord(Base):
    """A signed-in browser session of an analyst.

    The browser holds the session token in an HttpOnly cookie; only its
    SHA-256 is stored (the token carries 256 random bits, like agent tokens).
    The organization and the role come from the session's user, never from a
    request header. Sessions expire after inactivity and after a maximum age,
    and are revoked on sign-out, password change, or account deactivation.
    """

    __tablename__ = "user_sessions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "user_id"],
            ["users.organization_id", "users.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint("length(token_hash) = 64", name="ck_user_sessions_token_hash"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    # External id shown in the account page, e.g. "ses-0c8f2b9e41d7".
    public_id: Mapped[str] = mapped_column(String(32), unique=True)
    organization_id: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[str] = mapped_column(String(36), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_agent: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeviceRecord(Base):
    __tablename__ = "devices"
    __table_args__ = (
        UniqueConstraint("organization_id", "external_id"),
        UniqueConstraint("organization_id", "id"),
        CheckConstraint(_in("match_status", MATCH_STATUSES), name="ck_devices_match_status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    external_id: Mapped[str] = mapped_column(String(255))
    name: Mapped[str] = mapped_column(String(255))
    platform: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(255))
    address: Mapped[str] = mapped_column(String(255))
    # online/offline (decision 10) and the risk score (6.5) are derived on
    # read from last_seen_at and the active findings (invariant 7).
    # NULL until the device's agent sends its first snapshot.
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Result of the last CVE matching run (docs/cve-minimum.md, 6.4). The
    # matcher re-runs when the latest snapshot is not matched_snapshot_id or
    # the knowledge base is newer than matched_knowledge_version.
    os_ecosystem: Mapped[str | None] = mapped_column(String(64), nullable=True)
    match_status: Mapped[str] = mapped_column(String(32), default="no_inventory", server_default="no_inventory")
    match_detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # The snapshot the findings were computed from. Not a foreign key: it is a
    # marker the matcher compares with the latest snapshot id, and snapshots
    # are only deleted together with their device.
    matched_snapshot_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    matched_knowledge_version: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    matched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)


class InventorySnapshotRecord(Base):
    __tablename__ = "inventory_snapshots"
    __table_args__ = (
        UniqueConstraint("device_id", "content_hash"),
        ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint("schema_version >= 1", name="ck_inventory_snapshots_schema_version"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    content_hash: Mapped[str] = mapped_column(String(64))
    schema_version: Mapped[int] = mapped_column(Integer, default=1)
    inventory: Mapped[dict[str, object]] = mapped_column(JSON)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class AgentTokenRecord(Base):
    """Bearer token of one device's agent (docs/cve-minimum.md, decision 6).

    Only the SHA-256 of the token is stored: the token carries 256 random bits,
    so a slow password hash adds nothing. The organization comes from the
    token, never from a request header. A device has at most one active
    (not revoked) token; issuing a new one revokes the previous one.
    """

    __tablename__ = "agent_tokens"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint("length(token_hash) = 64", name="ck_agent_tokens_token_hash"),
        Index(
            "uq_agent_tokens_active_device",
            "device_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
            sqlite_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[str] = mapped_column(String(36))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CveFindingRecord(Base):
    __tablename__ = "cve_findings"
    __table_args__ = (
        UniqueConstraint("device_id", "cve_id"),
        UniqueConstraint("organization_id", "id"),
        UniqueConstraint("organization_id", "device_id", "id"),
        ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint(_in("severity", FINDING_SEVERITIES), name="ck_cve_findings_severity"),
        CheckConstraint("cvss_score BETWEEN 0 AND 10", name="ck_cve_findings_cvss_score"),
        CheckConstraint("epss_probability BETWEEN 0 AND 1", name="ck_cve_findings_epss_probability"),
        CheckConstraint("epss_percentile BETWEEN 0 AND 1", name="ck_cve_findings_epss_percentile"),
        CheckConstraint("confidence BETWEEN 0 AND 1", name="ck_cve_findings_confidence"),
        CheckConstraint("priority_score BETWEEN 0 AND 100", name="ck_cve_findings_priority_score"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(500))
    component: Mapped[str] = mapped_column(String(255))
    installed_version: Mapped[str] = mapped_column(String(255))
    fixed_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    # Knowledge-base values are copied into the finding and refreshed by every
    # matching run (decision 8). Missing data stays NULL, never invented.
    advisory_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    advisory_source: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(255), nullable=True)
    epss_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    known_exploited: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    exposure: Mapped[str | None] = mapped_column(String(500), nullable=True)
    reason: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    confidence: Mapped[float] = mapped_column(Float)
    confidence_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # The priority formula (docs/cve-minimum.md, 6.5, sleep_api.risk); NULL
    # only for findings the matcher has not recomputed yet.
    priority_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    priority_reasons: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    evidence: Mapped[list[dict[str, object]]] = mapped_column(JSON, default=list)
    recommended_action: Mapped[str] = mapped_column(String(1000))
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # Set when the vulnerability no longer applies; cleared if it applies
    # again, keeping detected_at (decision 7). Findings are never deleted.
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_matched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)


class SecurityEventRecord(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("organization_id", "external_id"),
        ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "event_type IN ('auth', 'process', 'network', 'package', 'service')",
            name="ck_security_events_event_type",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_security_events_severity",
        ),
        CheckConstraint("record_count >= 1", name="ck_security_events_record_count"),
        CheckConstraint("last_seen_at >= first_seen_at", name="ck_security_events_seen_range"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    external_id: Mapped[str] = mapped_column(String(64))
    event_type: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    title: Mapped[str] = mapped_column(String(500))
    summary: Mapped[str] = mapped_column(String(2000))
    actor: Mapped[str | None] = mapped_column(String(500), nullable=True)
    correlation_key: Mapped[str] = mapped_column(String(1000), index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    record_count: Mapped[int] = mapped_column(Integer, default=1)
    raw_record_refs: Mapped[list[str]] = mapped_column(JSON, default=list)


class ProbeJobRecord(Base):
    __tablename__ = "probe_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "device_id", "cve_finding_id"],
            ["cve_findings.organization_id", "cve_findings.device_id", "cve_findings.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint("probe = 'safe'", name="ck_probe_jobs_probe"),
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_probe_jobs_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    organization_id: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    cve_finding_id: Mapped[str] = mapped_column(String(36), index=True)
    probe: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
