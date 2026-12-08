"""The matcher service loop: what triggers re-matching, heartbeat, health (step 3)."""

import logging
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

import sleep_api.matcher as matcher
from sleep_api.admin import create_device, create_organization
from sleep_api.db_models import CveFindingRecord, DeviceRecord
from sleep_api.matcher import DeviceMatchState, LoopSettings, MatchStatus, needs_matching, run_tick
from support import add_advisory, mark_synced, memory_engine
from test_matcher import OPENSSH_NEW, OPENSSH_OLD, T0, send_snapshot

Sessions = sessionmaker[Session]
RETRY = timedelta(minutes=5)


@pytest.fixture
def sessions() -> Iterator[Sessions]:
    engine = memory_engine()
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as session:
        create_organization(session, "org-a", "A")
        create_device(session, "org-a", "web-01")
        add_advisory(session, "CVE-2024-6387", fixed="1:8.9p1-3ubuntu0.10")
        mark_synced(session, "osv-ubuntu", finished_at=T0)
        session.commit()
    yield sessions
    engine.dispose()


@pytest.fixture
def settings(tmp_path: Path) -> LoopSettings:
    return LoopSettings(tick_seconds=15, heartbeat_path=str(tmp_path / "heartbeat"))


def active_cves(sessions: Sessions) -> list[str]:
    with sessions() as session:
        return sorted(
            session.scalars(select(CveFindingRecord.cve_id).where(CveFindingRecord.resolved_at.is_(None))).all()
        )


def ticked(results: list[matcher.MatchResult]) -> list[str]:
    return [result.device_id for result in results]


# What triggers matching ----------------------------------------------------------


def state(**changes: object) -> DeviceMatchState:
    values: dict[str, object] = {
        "organization_id": "org-a",
        "device_id": "device-1",
        "external_id": "web-01",
        "latest_snapshot_id": "snapshot-2",
        "matched_snapshot_id": "snapshot-2",
        "matched_knowledge_version": T0,
        "match_status": "ok",
        "matched_at": T0,
    }
    values.update(changes)
    return DeviceMatchState(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("device", "version", "now", "expected"),
    [
        (state(), T0, T0 + timedelta(hours=1), False),
        (state(matched_at=None), T0, T0, True),
        (state(matched_snapshot_id="snapshot-1"), T0, T0, True),
        (state(latest_snapshot_id=None, matched_snapshot_id=None, match_status="no_inventory"), T0, T0, False),
        (state(), T0 + timedelta(minutes=1), T0, True),
        (state(matched_knowledge_version=None), T0, T0, True),
        (state(matched_knowledge_version=None), None, T0, False),
        (state(), None, T0, False),  # the journal was pruned: nothing newer to match against
        (state(match_status="error", matched_snapshot_id="old"), T0, T0 + timedelta(minutes=1), False),
        (state(match_status="error"), T0, T0 + timedelta(minutes=6), True),
        (state(match_status="knowledge_base_not_ready"), T0, T0 + timedelta(hours=1), False),
    ],
    ids=[
        "up-to-date",
        "never-matched",
        "new-snapshot",
        "still-no-snapshot",
        "newer-knowledge-base",
        "unknown-matched-version",
        "no-knowledge-version",
        "journal-pruned",
        "error-backoff",
        "error-retry",
        "not-ready-waits-for-changes",
    ],
)
def test_needs_matching(device: DeviceMatchState, version: datetime | None, now: datetime, expected: bool) -> None:
    assert needs_matching(device, version, now, RETRY) is expected


def test_new_snapshot_is_matched_on_the_next_tick(sessions: Sessions, settings: LoopSettings) -> None:
    assert ticked(run_tick(sessions, settings, T0)) == ["web-01"]  # never matched: no_inventory
    assert ticked(run_tick(sessions, settings, T0)) == []

    send_snapshot(sessions, "org-a", OPENSSH_OLD)
    assert ticked(run_tick(sessions, settings, T0 + timedelta(seconds=15))) == ["web-01"]
    assert active_cves(sessions) == ["CVE-2024-6387"]
    assert ticked(run_tick(sessions, settings, T0 + timedelta(seconds=30))) == []

    send_snapshot(sessions, "org-a", OPENSSH_NEW, at=T0 + timedelta(hours=1))
    run_tick(sessions, settings, T0 + timedelta(hours=1))
    assert active_cves(sessions) == []


def test_knowledge_base_update_rematches_without_a_new_snapshot(sessions: Sessions, settings: LoopSettings) -> None:
    """docs/cve-minimum.md, criterion 4."""
    send_snapshot(sessions, "org-a", OPENSSH_NEW)
    run_tick(sessions, settings, T0)
    assert active_cves(sessions) == []

    with sessions() as session:
        add_advisory(session, "CVE-2099-0001", package="bash", fixed="5.1-6ubuntu1.2")
        mark_synced(session, "osv-ubuntu", finished_at=T0 + timedelta(hours=1))
        session.commit()
    results = run_tick(sessions, settings, T0 + timedelta(hours=1, seconds=15))

    assert [(item.device_id, item.opened) for item in results] == [("web-01", ["CVE-2099-0001"])]
    assert active_cves(sessions) == ["CVE-2099-0001"]
    with sessions() as session:
        device = session.scalar(select(DeviceRecord))
    assert device is not None
    assert matcher._aware(device.matched_knowledge_version) == T0 + timedelta(hours=1)


def test_knowledge_base_becoming_ready_triggers_matching(settings: LoopSettings) -> None:
    engine = memory_engine()
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as session:
        create_organization(session, "org-a", "A")
        create_device(session, "org-a", "web-01")
    send_snapshot(sessions, "org-a", OPENSSH_OLD)
    [first] = run_tick(sessions, settings, T0)
    assert first.status is MatchStatus.KNOWLEDGE_BASE_NOT_READY
    assert run_tick(sessions, settings, T0 + timedelta(seconds=15)) == []

    with sessions() as session:
        add_advisory(session, "CVE-2024-6387", fixed="1:8.9p1-3ubuntu0.10")
        mark_synced(session, "osv-ubuntu", finished_at=T0 + timedelta(minutes=5))
        session.commit()
    [second] = run_tick(sessions, settings, T0 + timedelta(minutes=5, seconds=15))

    assert (second.status, second.opened) == (MatchStatus.OK, ["CVE-2024-6387"])
    engine.dispose()


def test_failed_device_is_retried_after_a_pause(
    sessions: Sessions, settings: LoopSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    send_snapshot(sessions, "org-a", OPENSSH_OLD)

    def broken(*_arguments: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(matcher, "find_affecting_many", broken)
    [failed] = run_tick(sessions, settings, T0)
    assert failed.status is MatchStatus.ERROR
    assert run_tick(sessions, settings, T0 + timedelta(minutes=1)) == []

    monkeypatch.undo()
    [retried] = run_tick(sessions, settings, T0 + timedelta(minutes=6))
    assert (retried.status, retried.opened) == (MatchStatus.OK, ["CVE-2024-6387"])


# Heartbeat and health ------------------------------------------------------------


def test_health_follows_the_heartbeat(settings: LoopSettings) -> None:
    now = datetime.now(UTC)
    assert matcher.heartbeat_problem(settings, now) == "the matcher loop has not written a heartbeat yet"

    matcher.write_heartbeat(settings.heartbeat_path, tick_started=now)
    assert matcher.heartbeat_problem(settings, now + timedelta(minutes=10)) is None  # a long tick
    assert "running for 31 min" in str(matcher.heartbeat_problem(settings, now + timedelta(minutes=31)))

    matcher.write_heartbeat(settings.heartbeat_path, completed=True)
    assert matcher.heartbeat_problem(settings) is None
    assert "no tick completed since" in str(matcher.heartbeat_problem(settings, now + timedelta(minutes=5)))


def test_failed_ticks_make_the_loop_unhealthy(settings: LoopSettings, tmp_path: Path) -> None:
    """With the database unreachable the loop keeps running but stops completing ticks."""

    def unreachable() -> Session:
        raise OSError("database is down")

    stop = threading.Event()
    ticks = 0
    original_wait = stop.wait

    def wait_once(timeout: float | None = None) -> bool:
        nonlocal ticks
        ticks += 1
        stop.set()
        return original_wait(0)

    stop.wait = wait_once  # type: ignore[method-assign]
    matcher.run_forever(unreachable, settings, stop)  # type: ignore[arg-type]

    assert ticks == 1
    payload = matcher._read_heartbeat(settings.heartbeat_path)
    assert (payload["tick_started_at"], payload["completed_at"]) == (None, None)
    assert matcher.heartbeat_problem(settings) == "no tick completed since start"


def test_unavailable_database_is_one_log_line(settings: LoopSettings, caplog: pytest.LogCaptureFixture) -> None:
    def unavailable() -> Session:
        raise OperationalError("SELECT 1", {}, Exception("connection refused\nis the server running?"))

    stop = threading.Event()
    original_wait = stop.wait

    def wait_once(timeout: float | None = None) -> bool:
        stop.set()
        return original_wait(0)

    stop.wait = wait_once  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING, logger="sleep_api.matcher"):
        matcher.run_forever(unavailable, settings, stop)  # type: ignore[arg-type]

    [record] = [item for item in caplog.records if item.levelno >= logging.WARNING]
    assert record.getMessage() == "Database unavailable, retrying in 15 s: connection refused"
    assert record.exc_info is None


def test_loop_completes_ticks_and_stops(sessions: Sessions, settings: LoopSettings) -> None:
    send_snapshot(sessions, "org-a", OPENSSH_OLD)
    stop = threading.Event()
    original_wait = stop.wait

    def wait_once(timeout: float | None = None) -> bool:
        stop.set()
        return original_wait(0)

    stop.wait = wait_once  # type: ignore[method-assign]
    matcher.run_forever(sessions, settings, stop)

    assert active_cves(sessions) == ["CVE-2024-6387"]
    assert matcher.heartbeat_problem(settings) is None


def test_health_command(settings: LoopSettings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("SLEEP_MATCHER_HEARTBEAT_PATH", settings.heartbeat_path)
    assert matcher.run(["health"], sessionmaker()) == 1
    assert "unhealthy" in capsys.readouterr().err

    matcher.write_heartbeat(settings.heartbeat_path, completed=True)
    assert matcher.run(["health"], sessionmaker()) == 0


def test_settings_reject_invalid_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SLEEP_MATCHER_TICK_SECONDS", "0")
    with pytest.raises(ValueError, match="SLEEP_MATCHER_TICK_SECONDS"):
        LoopSettings.from_env()
