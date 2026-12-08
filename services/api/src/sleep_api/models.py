from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints


class DeviceStatus(StrEnum):
    """Derived from last_seen_at on read, never stored (decision 10)."""

    ONLINE = "online"
    OFFLINE = "offline"


class MatchStatus(StrEnum):
    """Outcome of the last CVE matching run of a device (decision 9).

    Anything but OK means the findings may be stale or missing: the device
    must not be shown as having no vulnerabilities.
    """

    OK = "ok"
    NO_INVENTORY = "no_inventory"
    UNSUPPORTED_OS = "unsupported_os"
    KNOWLEDGE_BASE_NOT_READY = "knowledge_base_not_ready"
    ERROR = "error"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    # The knowledge base has neither a CVSS score nor a vendor severity.
    UNKNOWN = "unknown"


class EventType(StrEnum):
    AUTH = "auth"
    PROCESS = "process"
    NETWORK = "network"
    PACKAGE = "package"
    SERVICE = "service"


class Device(BaseModel):
    id: str
    organization_id: str
    name: str
    platform: str
    role: str
    address: str
    status: DeviceStatus
    # The highest priority among active findings, 0 without findings
    # (docs/cve-minimum.md, 6.5); risk_finding is the CVE that sets it.
    risk_score: int = Field(ge=0, le=100)
    risk_finding: str | None = None
    cve_count: int = Field(ge=0)
    critical_cve_count: int = Field(ge=0)
    # None until the agent has sent its first snapshot.
    last_seen_at: datetime | None
    # When the content of the latest snapshot was first received.
    last_snapshot_at: datetime | None = None
    # The OSV ecosystem of the device's OS, e.g. "Ubuntu:22.04:LTS".
    os_ecosystem: str | None = None
    # Anything but "ok" means the findings may be missing or stale and must
    # not be shown as "no vulnerabilities" (decision 9); match_detail says why.
    match_status: MatchStatus = MatchStatus.NO_INVENTORY
    match_detail: str | None = None
    matched_at: datetime | None = None


class Evidence(BaseModel):
    """Why a finding applies: an inventory record or a knowledge-base record.

    Every entry has kind, source and summary; the other fields depend on the
    kind ("package": the installed package; "advisory": the OSV record and the
    vulnerable interval).
    """

    kind: str
    summary: str
    source: str
    package: str | None = None
    version: str | None = None
    binary_packages: list[str] | None = None
    snapshot_id: str | None = None
    advisory_id: str | None = None
    url: str | None = None
    ecosystem: str | None = None
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    reason: str | None = None


class CveFinding(BaseModel):
    id: str
    organization_id: str
    device_id: str
    title: str
    component: str
    installed_version: str
    fixed_version: str | None
    severity: Severity
    advisory_id: str | None = None
    # The advisory on osv.dev.
    advisory_url: str | None = None
    cvss_score: float | None = Field(ge=0, le=10)
    cvss_vector: str | None = None
    epss_probability: float | None = Field(ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)
    known_exploited: bool = False
    exposure: str | None
    # Why the installed version is affected, e.g. "1:8.9p1-3ubuntu0.6 < 1:8.9p1-3ubuntu0.10 (fixed version)".
    reason: str | None = None
    confidence: float = Field(ge=0, le=1)
    confidence_reason: str | None = None
    # None until the matcher has computed it (docs/cve-minimum.md, 6.5).
    priority_score: int | None = Field(default=None, ge=0, le=100)
    priority_reasons: list[str] = Field(default_factory=list)
    evidence: list[Evidence]
    recommended_action: str
    detected_at: datetime
    # Set when the finding no longer applies; resolved findings are history.
    resolved_at: datetime | None = None
    last_matched_at: datetime | None = None
    updated_at: datetime


class CvePage(BaseModel):
    """One page of a device's findings, highest priority first."""

    items: list[CveFinding]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


class KnowledgeSourceStatus(BaseModel):
    source: str
    last_success_at: datetime | None
    last_full_sync_at: datetime | None
    consecutive_failures: int = Field(ge=0)


class KnowledgeBaseStatus(BaseModel):
    """Freshness of the global vulnerability knowledge base (no tenant data)."""

    # When the knowledge base last changed; findings are recomputed after it.
    version: datetime | None
    sources: list[KnowledgeSourceStatus]


class SecurityEvent(BaseModel):
    id: str
    organization_id: str
    device_id: str
    event_type: EventType
    severity: Severity
    title: str
    summary: str
    actor: str | None
    correlation_key: str
    first_seen_at: datetime
    last_seen_at: datetime
    record_count: int = Field(ge=1)
    raw_record_refs: list[str]


class ProbeRequest(BaseModel):
    probe: str = Field(default="safe", pattern="^safe$")


class ProbeJob(BaseModel):
    id: str
    organization_id: str
    device_id: str
    cve_id: str
    probe: str
    status: str
    created_at: datetime


# Inventory snapshot sent by the agent (docs/cve-minimum.md, 6.1).
#
# Limits protect the API and the matcher from oversized input; the request
# body itself is capped separately (MAX_SNAPSHOT_BYTES). Version syntax is not
# checked here: the matcher skips versions dpkg would reject and counts them.

MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024
MAX_SNAPSHOT_PACKAGES = 20_000
MAX_SNAPSHOT_ADDRESSES = 64

SnapshotText = Annotated[str, StringConstraints(min_length=1, max_length=255)]
OptionalSnapshotText = Annotated[str, StringConstraints(max_length=255)] | None


class SnapshotModel(BaseModel):
    # Unknown fields are rejected rather than dropped: a new field means a new
    # schema_version, so an agent never sends data the server silently loses.
    model_config = ConfigDict(extra="forbid")


class SnapshotHost(SnapshotModel):
    hostname: SnapshotText
    machine_id: OptionalSnapshotText = None
    addresses: list[SnapshotText] = Field(default_factory=list, max_length=MAX_SNAPSHOT_ADDRESSES)


class SnapshotOs(SnapshotModel):
    """Fields of /etc/os-release plus the kernel and architecture.

    The cloud maps them to an OSV ecosystem (decision 2), so only ``id`` is
    required: Debian testing, for example, has no VERSION_ID.
    """

    id: SnapshotText
    version_id: OptionalSnapshotText = None
    version_codename: OptionalSnapshotText = None
    pretty_name: OptionalSnapshotText = None
    kernel: OptionalSnapshotText = None
    arch: OptionalSnapshotText = None


class SnapshotPackage(SnapshotModel):
    """One installed dpkg package with its source package (decision 1)."""

    name: SnapshotText
    version: SnapshotText
    source_name: SnapshotText
    source_version: SnapshotText
    arch: SnapshotText


class InventorySnapshot(SnapshotModel):
    schema_version: Literal[1]
    agent_version: SnapshotText
    collected_at: AwareDatetime
    host: SnapshotHost
    os: SnapshotOs
    packages: list[SnapshotPackage] = Field(max_length=MAX_SNAPSHOT_PACKAGES)


class SnapshotOutcome(StrEnum):
    ACCEPTED = "accepted"
    UNCHANGED = "unchanged"


class SnapshotReceipt(BaseModel):
    snapshot: SnapshotOutcome
