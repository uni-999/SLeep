"""CVE matching: inventory snapshot + vulnerability knowledge base → cve_findings.

docs/cve-minimum.md, 6.4. For one device, in one transaction:

1. the latest inventory snapshot (none → ``no_inventory``);
2. its OS → an OSV ecosystem such as ``Ubuntu:22.04:LTS`` (decision 2;
   unknown → ``unsupported_os``);
3. the knowledge base must be ready for that ecosystem: a successful full
   sync of its source and at least one record for the release (decision 9;
   otherwise ``knowledge_base_not_ready``);
4. one batch lookup of every (source package, source version) pair;
5. one finding per CVE: new ones are opened, existing ones refreshed (and
   reopened if they had been resolved, keeping ``detected_at``), and active
   findings that no longer apply are resolved (decision 7).

When matching cannot run (statuses other than ``ok``) the findings are left
as they are: a missing or half-loaded knowledge base must never "fix" every
vulnerability at once. Every decision is a rule and is explained in the
finding: ``reason``, ``confidence_reason`` and ``evidence``.

The API reads the knowledge base only through the sleep-vulndb package
(decision 5): ``find_affecting_many`` and its read-only models.

    python -m sleep_api.matcher once                      # every device
    python -m sleep_api.matcher once --org org-demo --device prod-web-01

The polling loop (``matcher run``) comes with step 3.
"""

import argparse
import logging
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from sleep_vulndb.db_models import AffectedPackageRecord, FeedStateRecord, SyncRunRecord
from sleep_vulndb.lookup import AffectingVulnerability, find_affecting_many

from .db_models import CveFindingRecord, DeviceRecord, InventorySnapshotRecord
from .models import InventorySnapshot, MatchStatus, Severity, SnapshotOs


logger = logging.getLogger(__name__)

OSV_URL = "https://osv.dev/vulnerability/{advisory_id}"

CONFIDENT = 0.95
CONFIDENT_REASON = "Версия dpkg точно в уязвимом интервале"
UNFIXED = 0.7
UNFIXED_REASON = "Дистрибутив не выпустил исправление; статус может быть не разобран"
NO_FIX_ACTION = "Исправление не выпущено: ограничить доступ к компоненту, следить за обновлениями дистрибутива."

_UBUNTU_VERSION = re.compile(r"^(\d{2})\.(\d{2})$")
_DEBIAN_VERSION = re.compile(r"^\d+$")


# Ecosystems and readiness -----------------------------------------------------


def os_ecosystem(os: SnapshotOs) -> str | None:
    """The OSV ecosystem of an OS release, or None if it is not supported.

    Ubuntu LTS releases (even year, April) are ``Ubuntu:22.04:LTS``, other
    Ubuntu releases ``Ubuntu:23.10``; Debian is ``Debian:12``. Debian testing
    and unstable have no VERSION_ID and no OSV ecosystem of their own. The
    rule lives in the cloud, so fixing it needs no agent update.
    """
    distro = os.id.strip().lower()
    version = (os.version_id or "").strip()
    if distro == "ubuntu":
        parsed = _UBUNTU_VERSION.match(version)
        if parsed is None:
            return None
        year, month = int(parsed[1]), parsed[2]
        lts = month == "04" and year % 2 == 0
        return f"Ubuntu:{version}:LTS" if lts else f"Ubuntu:{version}"
    if distro == "debian" and _DEBIAN_VERSION.match(version):
        return f"Debian:{version}"
    return None


def advisory_source(ecosystem: str) -> str:
    return "osv-ubuntu" if ecosystem.startswith("Ubuntu:") else "osv-debian"


def readiness_problem(session: Session, ecosystem: str) -> str | None:
    """Why the knowledge base cannot answer for this ecosystem, or None if it can."""
    source = advisory_source(ecosystem)
    state = session.get(FeedStateRecord, source)
    if state is None or state.last_full_sync_at is None:
        return f"База знаний ещё не загружена: нет успешной полной синхронизации {source}"
    has_records = session.scalar(
        select(AffectedPackageRecord.id).where(AffectedPackageRecord.ecosystem == ecosystem).limit(1)
    )
    if has_records is None:
        # A real release always has thousands of records: an empty one means
        # the release is not loaded (SLEEP_VULNDB_OSV_ECOSYSTEMS) or the load
        # went wrong. Either way "no vulnerabilities" would be a false answer.
        return f"В базе знаний нет записей для {ecosystem}"
    return None


def knowledge_version(session: Session) -> datetime | None:
    """When the knowledge base last changed (docs/cve-minimum.md, 6.4).

    The finish time of the latest successful sync run that wrote or deleted
    something. A device matched against an older version is matched again.
    """
    version = session.scalar(
        select(func.max(SyncRunRecord.finished_at)).where(
            SyncRunRecord.status == "succeeded",
            (SyncRunRecord.records_written > 0) | (SyncRunRecord.records_deleted > 0),
        )
    )
    return _aware(version)


# Matching one device ----------------------------------------------------------


@dataclass
class MatchResult:
    organization_id: str
    device_id: str
    status: MatchStatus
    detail: str | None = None
    ecosystem: str | None = None
    opened: list[str] = field(default_factory=list)
    reopened: list[str] = field(default_factory=list)
    refreshed: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    # Packages whose version dpkg would reject: not checked, which is not the
    # same as "not vulnerable".
    skipped_packages: int = 0

    def summary(self) -> str:
        text = f"{self.organization_id}/{self.device_id}: {self.status.value}"
        if self.status is MatchStatus.OK:
            text += (
                f" ({self.ecosystem}; opened {len(self.opened)}, reopened {len(self.reopened)},"
                f" refreshed {len(self.refreshed)}, resolved {len(self.resolved)}"
                f", skipped packages {self.skipped_packages})"
            )
        elif self.detail:
            text += f" ({self.detail})"
        return text


def match_device(session: Session, organization_id: str, device_id: str, now: datetime | None = None) -> MatchResult:
    """Match the latest snapshot of one device and commit the result.

    ``device_id`` is the internal id. The device row is locked for the whole
    transaction, so a concurrent snapshot or another matcher waits.
    """
    now = now or datetime.now(UTC)
    device = session.scalar(
        select(DeviceRecord)
        .where(DeviceRecord.organization_id == organization_id, DeviceRecord.id == device_id)
        .with_for_update()
    )
    if device is None:
        session.rollback()
        raise LookupError(f"Device {device_id} not found in {organization_id}")

    version = knowledge_version(session)
    result = MatchResult(organization_id=organization_id, device_id=device.external_id, status=MatchStatus.OK)
    snapshot_record = session.scalar(
        select(InventorySnapshotRecord)
        .where(
            InventorySnapshotRecord.organization_id == organization_id,
            InventorySnapshotRecord.device_id == device.id,
        )
        .order_by(InventorySnapshotRecord.created_at.desc(), InventorySnapshotRecord.id)
        .limit(1)
    )

    def finish(status: MatchStatus, detail: str | None) -> MatchResult:
        result.status, result.detail = status, detail
        device.match_status = status.value
        device.match_detail = _clip(detail, 500)
        device.os_ecosystem = result.ecosystem
        device.matched_snapshot_id = snapshot_record.id if snapshot_record is not None else None
        # Remembered even when matching could not run: a newer knowledge base
        # (or snapshot) is the signal to try again.
        device.matched_knowledge_version = version
        device.matched_at = now
        session.commit()
        return result

    if snapshot_record is None:
        return finish(MatchStatus.NO_INVENTORY, "Агент ещё не присылал снимков")
    try:
        snapshot = InventorySnapshot.model_validate(snapshot_record.inventory)
    except ValidationError:
        return finish(MatchStatus.NO_INVENTORY, "Последний снимок не в формате версии 1; ждём новый снимок агента")

    result.ecosystem = os_ecosystem(snapshot.os)
    if result.ecosystem is None:
        name = " ".join(part for part in (snapshot.os.id, snapshot.os.version_id) if part)
        return finish(MatchStatus.UNSUPPORTED_OS, f"ОС {name} не поддерживается: только Ubuntu и Debian")
    problem = readiness_problem(session, result.ecosystem)
    if problem is not None:
        return finish(MatchStatus.KNOWLEDGE_BASE_NOT_READY, problem)

    # Source package and version → the binary packages built from it (decision 1).
    binaries: dict[tuple[str, str], list[str]] = {}
    for package in snapshot.packages:
        binaries.setdefault((package.source_name, package.source_version), []).append(package.name)
    lookup = find_affecting_many(session, result.ecosystem, binaries)
    result.skipped_packages = sum(len(binaries[pair]) for pair in lookup.invalid_versions)

    matches: dict[str, list[AffectingVulnerability]] = {}
    for items in lookup.affected.values():
        for item in items:
            matches.setdefault(item.cve_id, []).append(item)

    existing = {
        finding.cve_id: finding
        for finding in session.scalars(
            select(CveFindingRecord).where(
                CveFindingRecord.organization_id == organization_id,
                CveFindingRecord.device_id == device.id,
            )
        )
    }
    for cve_id in sorted(matches):
        values = _finding_values(matches[cve_id], binaries, snapshot_record.id)
        finding = existing.get(cve_id)
        if finding is None:
            session.add(
                CveFindingRecord(
                    organization_id=organization_id,
                    device_id=device.id,
                    cve_id=cve_id,
                    detected_at=now,
                    last_matched_at=now,
                    **values,
                )
            )
            result.opened.append(cve_id)
            continue
        if finding.resolved_at is not None:
            finding.resolved_at = None
            result.reopened.append(cve_id)
        else:
            result.refreshed.append(cve_id)
        for name, value in values.items():
            if getattr(finding, name) != value:
                setattr(finding, name, value)
        finding.last_matched_at = now

    for cve_id, finding in sorted(existing.items()):
        if cve_id not in matches and finding.resolved_at is None:
            finding.resolved_at = now
            result.resolved.append(cve_id)

    detail = None
    if result.skipped_packages:
        detail = f"Пропущено пакетов с недопустимой версией: {result.skipped_packages}"
    return finish(MatchStatus.OK, detail)


def _finding_values(
    items: list[AffectingVulnerability],
    binaries: dict[tuple[str, str], list[str]],
    snapshot_id: str,
) -> dict[str, object]:
    """Columns of one finding from every (package, advisory) match of its CVE.

    A CVE may affect several source packages of the device (or several
    installed versions of one, such as two kernels): ``evidence`` keeps one
    package entry and one advisory entry for each.
    """
    items = sorted(items, key=lambda item: (item.package, item.installed_version, item.advisory_id))
    # Advisory-level values come from one advisory, chosen deterministically.
    primary = min(items, key=lambda item: item.advisory_id)
    packages = list(dict.fromkeys(item.package for item in items))
    installed = list(dict.fromkeys(item.installed_version for item in items))
    fixed = list(dict.fromkeys(item.fixed_version for item in items if item.fixed_version))
    bounded = all(item.fixed_version or item.last_affected for item in items)

    evidence: list[dict[str, object]] = []
    for item in items:
        package_binaries = sorted(binaries.get((item.package, item.installed_version), []))
        evidence.append(
            {
                "kind": "package",
                "source": "inventory",
                "summary": (
                    f"Установлен {', '.join(package_binaries)} — исходный пакет "
                    f"{item.package} {item.installed_version}"
                ),
                "package": item.package,
                "version": item.installed_version,
                "binary_packages": package_binaries,
                "snapshot_id": snapshot_id,
            }
        )
        evidence.append(
            {
                "kind": "advisory",
                "source": item.source,
                "summary": f"{item.advisory_id}: {item.reason}",
                "advisory_id": item.advisory_id,
                "url": OSV_URL.format(advisory_id=item.advisory_id),
                "ecosystem": item.ecosystem,
                "introduced": item.introduced,
                "fixed": item.fixed_version,
                "last_affected": item.last_affected,
                "reason": item.reason,
            }
        )

    return {
        "title": _clip(primary.title, 500),
        "component": _clip(", ".join(packages), 255),
        "installed_version": _clip(", ".join(installed), 255),
        "fixed_version": _clip(", ".join(fixed), 255) if fixed else None,
        "severity": primary.severity if primary.severity in set(Severity) else Severity.UNKNOWN.value,
        "advisory_id": primary.advisory_id,
        "advisory_source": primary.source,
        "cvss_score": primary.cvss_score,
        "cvss_vector": primary.cvss_vector,
        "epss_probability": primary.epss_probability,
        "epss_percentile": primary.epss_percentile,
        "known_exploited": primary.known_exploited,
        "reason": _clip("; ".join(dict.fromkeys(item.reason for item in items)), 1000),
        "confidence": CONFIDENT if bounded else UNFIXED,
        "confidence_reason": CONFIDENT_REASON if bounded else UNFIXED_REASON,
        "evidence": evidence,
        "recommended_action": _clip(_recommendation(items, binaries), 1000),
    }


def _recommendation(items: list[AffectingVulnerability], binaries: dict[tuple[str, str], list[str]]) -> str:
    targets: dict[str, str] = {}
    upgrade: list[str] = []
    unfixed = False
    for item in items:
        if item.fixed_version:
            targets.setdefault(item.package, item.fixed_version)
        elif item.last_affected:
            targets.setdefault(item.package, f"версии новее {item.last_affected}")
        else:
            unfixed = True
            continue
        upgrade.extend(binaries.get((item.package, item.installed_version), []))
    parts = []
    if targets:
        what = ", ".join(f"{package} до {target}" for package, target in targets.items())
        command = " ".join(sorted(set(upgrade)))
        parts.append(f"Обновить {what} (apt-get install --only-upgrade {command}).")
    if unfixed:
        parts.append(NO_FIX_ACTION)
    return " ".join(parts)


# Matching every device --------------------------------------------------------


def match_all(
    sessions: sessionmaker[Session],
    *,
    organization_id: str | None = None,
    device_external_id: str | None = None,
    now: datetime | None = None,
) -> list[MatchResult]:
    """Match devices one by one, each in its own transaction.

    A failure on one device marks it ``error`` and does not stop the others.
    """
    with sessions() as session:
        query = select(DeviceRecord.organization_id, DeviceRecord.id, DeviceRecord.external_id)
        if organization_id is not None:
            query = query.where(DeviceRecord.organization_id == organization_id)
        if device_external_id is not None:
            query = query.where(DeviceRecord.external_id == device_external_id)
        devices = session.execute(query.order_by(DeviceRecord.organization_id, DeviceRecord.external_id)).all()

    results = []
    for org_id, internal_id, external_id in devices:
        with sessions() as session:
            try:
                results.append(match_device(session, org_id, internal_id, now))
            except Exception as error:
                session.rollback()
                logger.exception("Matching failed for %s/%s", org_id, external_id)
                results.append(_mark_error(session, org_id, internal_id, external_id, error, now))
    return results


def _mark_error(
    session: Session, organization_id: str, device_id: str, external_id: str, error: Exception, now: datetime | None
) -> MatchResult:
    detail = _clip(f"{type(error).__name__}: {error}", 500)
    device = session.get(DeviceRecord, device_id)
    if device is not None and device.organization_id == organization_id:
        device.match_status = MatchStatus.ERROR.value
        device.match_detail = detail
        device.matched_at = now or datetime.now(UTC)
        session.commit()
    return MatchResult(organization_id=organization_id, device_id=external_id, status=MatchStatus.ERROR, detail=detail)


# Helpers and command line -----------------------------------------------------


def _clip(text: str | None, limit: int) -> str | None:
    if text is None or len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:  # SQLite returns naive UTC
        return value.replace(tzinfo=UTC)
    return value


def run(arguments: Sequence[str], sessions: sessionmaker[Session]) -> int:
    parser = argparse.ArgumentParser(prog="python -m sleep_api.matcher", description="SLeep CVE matching")
    commands = parser.add_subparsers(dest="command", required=True)
    once = commands.add_parser("once", help="match devices once and exit")
    once.add_argument("--org", dest="organization_id", help="only this organization")
    once.add_argument("--device", dest="device_id", help="only this device (external id)")
    options = parser.parse_args(arguments)

    results = match_all(sessions, organization_id=options.organization_id, device_external_id=options.device_id)
    for result in results:
        print(result.summary())
    if not results:
        print("No devices to match", file=sys.stderr)
    return 1 if any(result.status is MatchStatus.ERROR for result in results) else 0


def main() -> None:
    from .database import SessionLocal

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    sys.exit(run(sys.argv[1:], SessionLocal))


if __name__ == "__main__":
    main()
