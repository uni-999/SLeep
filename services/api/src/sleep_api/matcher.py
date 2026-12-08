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
   findings that no longer apply are resolved (decision 7). Each finding gets
   its priority (``risk.finding_priority``, 6.5).

When matching cannot run (statuses other than ``ok``) the findings are left
as they are: a missing or half-loaded knowledge base must never "fix" every
vulnerability at once. Every decision is a rule and is explained in the
finding: ``reason``, ``confidence_reason`` and ``evidence``.

The API reads the knowledge base only through the sleep-vulndb package
(decision 5): ``find_affecting_many`` and its read-only models.

    python -m sleep_api.matcher run                       # the service loop (compose: matcher)
    python -m sleep_api.matcher once                      # every device, once
    python -m sleep_api.matcher once --org org-demo --device prod-web-01
    python -m sleep_api.matcher health                    # container healthcheck

``run`` (docs/cve-minimum.md, step 3) re-matches a device when its latest
snapshot is not the one it was matched against, when the knowledge base is
newer than the version it was matched against, or when it was never matched
(decision 3: one path for both reasons, the API only stores snapshots).
"""

import argparse
import json
import logging
import os
import re
import signal
import sys
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from sleep_vulndb.db_models import AffectedPackageRecord, FeedStateRecord, SyncRunRecord
from sleep_vulndb.lookup import AffectingVulnerability, find_affecting_many

from .db_models import CveFindingRecord, DeviceRecord, InventorySnapshotRecord
from .models import InventorySnapshot, MatchStatus, Severity, SnapshotOs
from .risk import finding_priority


# A fixed name: under "python -m" __name__ would be "__main__".
logger = logging.getLogger("sleep_api.matcher")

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

    severity = primary.severity if primary.severity in set(Severity) else Severity.UNKNOWN.value
    priority = finding_priority(
        cvss_score=primary.cvss_score,
        severity=severity,
        known_exploited=primary.known_exploited,
        epss_percentile=primary.epss_percentile,
    )
    return {
        "title": _clip(primary.title, 500),
        "component": _clip(", ".join(packages), 255),
        "installed_version": _clip(", ".join(installed), 255),
        "fixed_version": _clip(", ".join(fixed), 255) if fixed else None,
        "severity": severity,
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
        "priority_score": priority.score,
        "priority_reasons": priority.reasons,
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

    return match_devices(sessions, [(org_id, internal_id, external_id) for org_id, internal_id, external_id in devices], now)


def match_devices(
    sessions: sessionmaker[Session],
    devices: Sequence[tuple[str, str, str]],
    now: datetime | None = None,
) -> list[MatchResult]:
    """Match the given (organization, internal id, external id) devices."""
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


# The service loop -------------------------------------------------------------


@dataclass(frozen=True)
class LoopSettings:
    # A new snapshot is matched within about one tick (criterion 2: a minute).
    tick_seconds: int = 15
    # A device whose matching failed is retried after this pause, not every tick.
    error_retry_minutes: int = 5
    heartbeat_path: str = "/tmp/sleep-matcher.heartbeat"
    # One tick longer than this marks the container unhealthy (a hung run).
    max_tick_minutes: int = 30

    @classmethod
    def from_env(cls) -> "LoopSettings":
        defaults = cls()
        return cls(
            tick_seconds=_positive_int("SLEEP_MATCHER_TICK_SECONDS", defaults.tick_seconds),
            error_retry_minutes=_positive_int("SLEEP_MATCHER_ERROR_RETRY_MINUTES", defaults.error_retry_minutes),
            heartbeat_path=os.getenv("SLEEP_MATCHER_HEARTBEAT_PATH") or defaults.heartbeat_path,
            max_tick_minutes=_positive_int("SLEEP_MATCHER_MAX_TICK_MINUTES", defaults.max_tick_minutes),
        )


@dataclass(frozen=True)
class DeviceMatchState:
    organization_id: str
    device_id: str
    external_id: str
    latest_snapshot_id: str | None
    matched_snapshot_id: str | None
    matched_knowledge_version: datetime | None
    match_status: str
    matched_at: datetime | None


def needs_matching(
    device: DeviceMatchState,
    current_version: datetime | None,
    now: datetime,
    error_retry: timedelta,
) -> bool:
    """Whether the device's findings may be out of date."""
    matched_at = _aware(device.matched_at)
    if matched_at is None:
        return True
    if device.match_status == MatchStatus.ERROR.value and now - matched_at < error_retry:
        return False
    if device.latest_snapshot_id != device.matched_snapshot_id:
        return True
    matched_version = _aware(device.matched_knowledge_version)
    if current_version is not None and (matched_version is None or matched_version < current_version):
        return True
    # An error is retried even when nothing changed: it may have been transient.
    return device.match_status == MatchStatus.ERROR.value


def device_states(session: Session) -> list[DeviceMatchState]:
    latest_snapshot = (
        select(InventorySnapshotRecord.id)
        .where(
            InventorySnapshotRecord.organization_id == DeviceRecord.organization_id,
            InventorySnapshotRecord.device_id == DeviceRecord.id,
        )
        .order_by(InventorySnapshotRecord.created_at.desc(), InventorySnapshotRecord.id)
        .limit(1)
        .correlate(DeviceRecord)
        .scalar_subquery()
    )
    rows = session.execute(
        select(
            DeviceRecord.organization_id,
            DeviceRecord.id,
            DeviceRecord.external_id,
            latest_snapshot,
            DeviceRecord.matched_snapshot_id,
            DeviceRecord.matched_knowledge_version,
            DeviceRecord.match_status,
            DeviceRecord.matched_at,
        ).order_by(DeviceRecord.organization_id, DeviceRecord.external_id)
    ).all()
    return [DeviceMatchState(*row) for row in rows]


def run_tick(sessions: sessionmaker[Session], settings: LoopSettings, now: datetime | None = None) -> list[MatchResult]:
    """Match every device whose findings may be out of date."""
    now = now or datetime.now(UTC)
    with sessions() as session:
        current_version = knowledge_version(session)
        due = [
            (state.organization_id, state.device_id, state.external_id)
            for state in device_states(session)
            if needs_matching(state, current_version, now, timedelta(minutes=settings.error_retry_minutes))
        ]
    return match_devices(sessions, due, now)


def run_forever(sessions: sessionmaker[Session], settings: LoopSettings, stop: threading.Event) -> None:
    """Tick until stopped. The heartbeat is refreshed only by a completed tick,
    so a loop that cannot reach the database turns the container unhealthy."""
    logger.info("Matcher started: tick %d s", settings.tick_seconds)
    while not stop.is_set():
        started = datetime.now(UTC)
        write_heartbeat(settings.heartbeat_path, tick_started=started)
        completed = False
        try:
            for result in run_tick(sessions, settings, started):
                log = logger.warning if result.status is MatchStatus.ERROR else logger.info
                log("%s", result.summary())
            completed = True
        except OperationalError as error:
            # The database is unavailable (starting, restarting): one line per
            # tick, not a traceback that would bury the rest of the log.
            message = str(error.orig or error).splitlines()[0]
            logger.warning("Database unavailable, retrying in %d s: %s", settings.tick_seconds, message)
        except Exception:
            logger.exception("Matcher tick failed; retrying in %d s", settings.tick_seconds)
        # A failed tick leaves the last completion time as it was, so the
        # heartbeat goes stale while the failures last.
        write_heartbeat(settings.heartbeat_path, completed=completed)
        stop.wait(settings.tick_seconds)
    logger.info("Matcher stopped")


def write_heartbeat(path: str, *, tick_started: datetime | None = None, completed: bool = False) -> None:
    """Atomically record the tick in progress (``tick_started``) or the end of
    a tick; ``completed`` moves the last successful completion time."""
    payload: dict[str, str | None] = {
        "tick_started_at": tick_started.isoformat() if tick_started else None,
        "completed_at": datetime.now(UTC).isoformat() if completed else _read_heartbeat(path).get("completed_at"),
    }
    temporary = f"{path}.tmp"
    try:
        with open(temporary, "w", encoding="utf-8") as stream:
            json.dump(payload, stream)
        os.replace(temporary, path)
    except OSError:
        logger.exception("Cannot write heartbeat file %s", path)


def heartbeat_problem(settings: LoopSettings, now: datetime | None = None) -> str | None:
    """Why the loop looks dead or stuck, or None when it is healthy."""
    now = now or datetime.now(UTC)
    payload = _read_heartbeat(settings.heartbeat_path)
    if not payload:
        return "the matcher loop has not written a heartbeat yet"
    tick_started = _parse_time(payload.get("tick_started_at"))
    completed = _parse_time(payload.get("completed_at"))
    if tick_started is not None and now - tick_started > timedelta(minutes=settings.max_tick_minutes):
        minutes = int((now - tick_started).total_seconds() // 60)
        return f"the current tick has been running for {minutes} min (limit {settings.max_tick_minutes} min)"
    if tick_started is not None:
        return None  # a tick is in progress and within its limit
    # Idle between ticks: allow one missed tick and some slack.
    limit = timedelta(seconds=2 * settings.tick_seconds + 60)
    if completed is None or now - completed > limit:
        return f"no tick completed since {completed.isoformat() if completed else 'start'}"
    return None


def _read_heartbeat(path: str) -> dict[str, str | None]:
    try:
        with open(path, encoding="utf-8") as stream:
            payload = json.load(stream)
        return payload if isinstance(payload, dict) else {}
    except (OSError, ValueError):
        return {}


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return _aware(datetime.fromisoformat(value))
    except ValueError:
        return None


def _positive_int(variable: str, default: int) -> int:
    value = os.getenv(variable, "").strip()
    if not value:
        return default
    if not value.isdigit() or int(value) < 1:
        raise ValueError(f"{variable} must be a positive integer, got {value!r}")
    return int(value)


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
    commands.add_parser("run", help="re-match devices whose snapshot or knowledge base changed, until stopped")
    once = commands.add_parser("once", help="match devices once and exit")
    once.add_argument("--org", dest="organization_id", help="only this organization")
    once.add_argument("--device", dest="device_id", help="only this device (external id)")
    commands.add_parser("health", help="container healthcheck: the loop's heartbeat")
    options = parser.parse_args(arguments)

    if options.command == "health":
        problem = heartbeat_problem(LoopSettings.from_env())
        if problem:
            print(f"unhealthy: {problem}", file=sys.stderr)
            return 1
        print("healthy")
        return 0
    if options.command == "run":
        stop = threading.Event()

        def request_stop(signum: int, _frame: object) -> None:
            logger.info("Received signal %d, finishing the current tick", signum)
            stop.set()

        signal.signal(signal.SIGTERM, request_stop)
        signal.signal(signal.SIGINT, request_stop)
        run_forever(sessions, LoopSettings.from_env(), stop)
        return 0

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
