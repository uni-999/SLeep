"""CVE matching: snapshots + knowledge base → cve_findings (docs/cve-minimum.md, 6.4)."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

import sleep_api.matcher as matcher
from sleep_api.admin import create_device, create_organization
from sleep_api.agent import snapshot_content_hash
from sleep_api.database import get_session
from sleep_api.db_models import CveFindingRecord, DeviceRecord, InventorySnapshotRecord
from sleep_api.main import app
from sleep_api.matcher import knowledge_version, match_all, os_ecosystem
from sleep_api.models import InventorySnapshot, MatchStatus, SnapshotOs
from sleep_api.seed import seed_demo
from sleep_vulndb.db_models import AdvisoryRecord, AffectedPackageRecord, EpssScoreRecord, KevEntryRecord
from sleep_vulndb.sources.osv import OSV_SOURCES
from support import JAMMY, SessionClient, add_advisory, mark_synced, memory_engine

Sessions = sessionmaker[Session]
VULNDB_FIXTURES = Path(__file__).resolve().parents[2] / "vulndb" / "tests" / "fixtures"
T0 = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)


def package(name: str, version: str, source: str | None = None, source_version: str | None = None) -> dict[str, str]:
    return {
        "name": name,
        "version": version,
        "source_name": source or name,
        "source_version": source_version or version,
        "arch": "amd64",
    }


OPENSSH_OLD = [
    package("openssh-server", "1:8.9p1-3ubuntu0.6", "openssh"),
    package("openssh-client", "1:8.9p1-3ubuntu0.6", "openssh"),
    package("bash", "5.1-6ubuntu1.1"),
]
OPENSSH_NEW = [
    package("openssh-server", "1:8.9p1-3ubuntu0.10", "openssh"),
    package("openssh-client", "1:8.9p1-3ubuntu0.10", "openssh"),
    package("bash", "5.1-6ubuntu1.1"),
]


@pytest.fixture
def sessions() -> Iterator[Sessions]:
    engine = memory_engine()
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as session:
        create_organization(session, "org-a", "A")
        create_organization(session, "org-b", "B")
        create_device(session, "org-a", "web-01")
        create_device(session, "org-b", "web-01")
    yield sessions
    engine.dispose()


@pytest.fixture
def knowledge(sessions: Sessions) -> Sessions:
    """CVE-2024-6387 in openssh, fixed in 1:8.9p1-3ubuntu0.10; KB fully synced."""
    with sessions() as session:
        add_advisory(session, "CVE-2024-6387", fixed="1:8.9p1-3ubuntu0.10")
        mark_synced(session, "osv-ubuntu", "osv-debian", "epss", "kev", finished_at=T0)
        session.add(EpssScoreRecord(cve_id="CVE-2024-6387", probability=0.39, percentile=0.97))
        session.commit()
    return sessions


def device_id(sessions: Sessions, organization_id: str, external_id: str = "web-01") -> str:
    with sessions() as session:
        value = session.scalar(
            select(DeviceRecord.id).where(
                DeviceRecord.organization_id == organization_id, DeviceRecord.external_id == external_id
            )
        )
    assert value is not None
    return value


def send_snapshot(
    sessions: Sessions,
    organization_id: str,
    packages: list[dict[str, str]],
    *,
    os: dict[str, Any] | None = None,
    at: datetime = T0,
) -> None:
    snapshot = InventorySnapshot.model_validate(
        {
            "schema_version": 1,
            "agent_version": "test",
            "collected_at": at,
            "host": {"hostname": "web-01"},
            "os": os or {"id": "ubuntu", "version_id": "22.04", "version_codename": "jammy"},
            "packages": packages,
        }
    )
    with sessions() as session:
        session.add(
            InventorySnapshotRecord(
                organization_id=organization_id,
                device_id=device_id(sessions, organization_id),
                content_hash=snapshot_content_hash(snapshot),
                schema_version=1,
                inventory=snapshot.model_dump(mode="json"),
                collected_at=at,
                created_at=at,
            )
        )
        session.commit()


def match(sessions: Sessions, organization_id: str = "org-a", at: datetime = T0) -> matcher.MatchResult:
    with sessions() as session:
        return matcher.match_device(session, organization_id, device_id(sessions, organization_id), now=at)


def findings(sessions: Sessions, organization_id: str = "org-a") -> dict[str, CveFindingRecord]:
    with sessions() as session:
        return {
            record.cve_id: record
            for record in session.scalars(
                select(CveFindingRecord).where(CveFindingRecord.organization_id == organization_id)
            )
        }


def device(sessions: Sessions, organization_id: str = "org-a") -> DeviceRecord:
    with sessions() as session:
        record = session.get(DeviceRecord, device_id(sessions, organization_id))
    assert record is not None
    return record


def aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


# Findings -------------------------------------------------------------------------


def test_vulnerable_package_becomes_an_explained_finding(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)

    result = match(knowledge)

    assert (result.status, result.opened, result.resolved) == (MatchStatus.OK, ["CVE-2024-6387"], [])
    finding = findings(knowledge)["CVE-2024-6387"]
    assert (finding.component, finding.installed_version, finding.fixed_version) == (
        "openssh",
        "1:8.9p1-3ubuntu0.6",
        "1:8.9p1-3ubuntu0.10",
    )
    assert (finding.severity, finding.cvss_score, finding.cvss_vector is not None) == ("high", 8.1, True)
    assert (finding.epss_probability, finding.epss_percentile, finding.known_exploited) == (0.39, 0.97, False)
    assert (finding.advisory_id, finding.advisory_source) == ("UBUNTU-CVE-2024-6387", "osv-ubuntu")
    assert finding.reason == "1:8.9p1-3ubuntu0.6 < 1:8.9p1-3ubuntu0.10 (fixed version)"
    assert (finding.confidence, finding.confidence_reason) == (0.95, matcher.CONFIDENT_REASON)
    assert finding.recommended_action == (
        "Обновить openssh до 1:8.9p1-3ubuntu0.10 (apt-get install --only-upgrade openssh-client openssh-server)."
    )
    assert finding.exposure is None
    assert finding.priority_score == 79  # 100 × 0.81 × 0.97 = 78.57
    assert finding.priority_reasons == [
        "CVSS 8.1 → ущерб 0.81",
        "не в KEV, EPSS-перцентиль 0.97 → вероятность 0.97",
        "приоритет = 100 × 0.81 × 0.97 = 79",
    ]
    assert (aware(finding.detected_at), finding.resolved_at) == (T0, None)

    [package_evidence, advisory_evidence] = finding.evidence
    assert package_evidence["kind"] == "package"
    assert package_evidence["binary_packages"] == ["openssh-client", "openssh-server"]
    assert package_evidence["snapshot_id"]
    assert advisory_evidence["url"] == "https://osv.dev/vulnerability/UBUNTU-CVE-2024-6387"
    assert (advisory_evidence["fixed"], advisory_evidence["reason"]) == ("1:8.9p1-3ubuntu0.10", finding.reason)

    state = device(knowledge)
    assert (state.match_status, state.os_ecosystem, state.match_detail) == ("ok", JAMMY, None)
    assert aware(state.matched_knowledge_version) == T0
    assert aware(state.matched_at) == T0


def test_upgrade_resolves_and_downgrade_reopens_the_finding(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    match(knowledge)

    send_snapshot(knowledge, "org-a", OPENSSH_NEW, at=T0 + timedelta(hours=1))
    upgraded = match(knowledge, at=T0 + timedelta(hours=1))
    resolved = findings(knowledge)["CVE-2024-6387"]

    assert upgraded.resolved == ["CVE-2024-6387"]
    assert aware(resolved.resolved_at) == T0 + timedelta(hours=1)

    send_snapshot(knowledge, "org-a", OPENSSH_OLD + [package("tzdata", "2024a-0ubuntu0.22.04")],
                  at=T0 + timedelta(hours=2))
    reopened = match(knowledge, at=T0 + timedelta(hours=2))
    finding = findings(knowledge)["CVE-2024-6387"]

    assert reopened.reopened == ["CVE-2024-6387"]
    assert finding.resolved_at is None
    assert aware(finding.detected_at) == T0  # first detection is kept
    assert aware(finding.last_matched_at) == T0 + timedelta(hours=2)
    with knowledge() as session:
        assert session.scalar(select(func.count()).select_from(CveFindingRecord)) == 1


def test_repeated_matching_refreshes_knowledge_base_values(knowledge: Sessions) -> None:
    """EPSS and KEV are copies (decision 8): a new run updates them."""
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    match(knowledge)
    with knowledge() as session:
        epss = session.get(EpssScoreRecord, "CVE-2024-6387")
        assert epss is not None
        epss.percentile = 0.5
        session.add(
            KevEntryRecord(
                cve_id="CVE-2024-6387", vendor_project="OpenBSD", product="OpenSSH", name="regreSSHion",
                short_description="", required_action="Update", date_added=T0.date(), known_ransomware_use=False,
            )
        )
        session.commit()

    result = match(knowledge, at=T0 + timedelta(minutes=5))

    assert (result.opened, result.refreshed) == ([], ["CVE-2024-6387"])
    finding = findings(knowledge)["CVE-2024-6387"]
    assert (finding.epss_percentile, finding.known_exploited) == (0.5, True)
    assert finding.priority_score == 81  # in KEV: likelihood 1.0
    assert aware(finding.detected_at) == T0


def test_unfixed_vulnerability_has_lower_confidence(knowledge: Sessions) -> None:
    with knowledge() as session:
        add_advisory(session, "CVE-2026-0100", package="bash", cvss_score=None, severity=None)
        session.commit()
    send_snapshot(knowledge, "org-a", OPENSSH_NEW)

    match(knowledge)

    finding = findings(knowledge)["CVE-2026-0100"]
    assert (finding.confidence, finding.confidence_reason) == (0.7, matcher.UNFIXED_REASON)
    assert finding.fixed_version is None
    assert finding.recommended_action == matcher.NO_FIX_ACTION
    # Missing knowledge stays missing instead of being invented.
    assert (finding.severity, finding.cvss_score, finding.epss_probability) == ("unknown", None, None)


def test_last_affected_bound_is_a_confident_match(knowledge: Sessions) -> None:
    with knowledge() as session:
        add_advisory(session, "CVE-2026-0101", package="bash", last_affected="5.1-6ubuntu1.1")
        session.commit()
    send_snapshot(knowledge, "org-a", OPENSSH_NEW)

    match(knowledge)

    finding = findings(knowledge)["CVE-2026-0101"]
    assert finding.confidence == 0.95
    assert finding.reason == "5.1-6ubuntu1.1 <= 5.1-6ubuntu1.1 (last affected version)"
    assert finding.recommended_action.startswith("Обновить bash до версии новее 5.1-6ubuntu1.1")


def test_one_cve_in_several_packages_is_one_finding(knowledge: Sessions) -> None:
    with knowledge() as session:
        advisory = add_advisory(session, "CVE-2026-0200", package="openssl", fixed="3.0.2-0ubuntu1.16")
        add_advisory(session, "CVE-2026-0200", package="openssl1.1", fixed="1.1.1f-1ubuntu2.23", advisory_id=advisory)
        session.commit()
    send_snapshot(knowledge, "org-a", OPENSSH_NEW + [
        package("libssl3", "3.0.2-0ubuntu1.15", "openssl"),
        package("libssl1.1", "1.1.1f-1ubuntu2.22", "openssl1.1"),
    ])

    match(knowledge)

    finding = findings(knowledge)["CVE-2026-0200"]
    assert finding.component == "openssl, openssl1.1"
    assert finding.installed_version == "3.0.2-0ubuntu1.15, 1.1.1f-1ubuntu2.22"
    assert [item["kind"] for item in finding.evidence] == ["package", "advisory", "package", "advisory"]
    assert "libssl1.1 libssl3" in finding.recommended_action


@pytest.mark.parametrize(
    ("installed", "fixed", "affected"),
    [
        ("1:2.0-1", "2.5-1", False),  # the epoch outweighs the upstream version
        ("2.5-1", "1:2.0-1", True),
        ("2.0~rc1-1", "2.0-1", True),  # a tilde sorts before the release
        ("2.0-1", "2.0~rc1-1", False),
        ("2.0-1+b1", "2.0-1+b2", True),
    ],
)
def test_versions_are_compared_like_dpkg(knowledge: Sessions, installed: str, fixed: str, affected: bool) -> None:
    with knowledge() as session:
        add_advisory(session, "CVE-2026-0300", package="libfoo", fixed=fixed)
        session.commit()
    send_snapshot(knowledge, "org-a", [package("libfoo1", installed, "libfoo")])

    match(knowledge)

    assert ("CVE-2026-0300" in findings(knowledge)) is affected


def test_source_version_is_matched_not_the_binary_one(knowledge: Sessions) -> None:
    """A binNMU (+b1) gives the binary a different version than its source (decision 1)."""
    send_snapshot(knowledge, "org-a", [package("openssh-server", "1:8.9p1-3ubuntu0.10+b1", "openssh",
                                               "1:8.9p1-3ubuntu0.6")])
    match(knowledge)
    assert "CVE-2024-6387" in findings(knowledge)


def test_invalid_versions_are_skipped_and_counted(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD + [package("broken", "not a version!")])

    result = match(knowledge)

    assert (result.status, result.skipped_packages) == (MatchStatus.OK, 1)
    assert device(knowledge).match_detail == "Пропущено пакетов с недопустимой версией: 1"
    assert "CVE-2024-6387" in findings(knowledge)


def test_corrected_interval_resolves_the_finding(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    match(knowledge)
    with knowledge() as session:
        session.execute(
            AffectedPackageRecord.__table__.update().values(fixed="1:8.9p1-3ubuntu0.5")  # type: ignore[attr-defined]
        )
        session.commit()

    result = match(knowledge, at=T0 + timedelta(minutes=1))

    assert result.resolved == ["CVE-2024-6387"]


def test_withdrawn_advisory_resolves_the_finding(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    match(knowledge)
    with knowledge() as session:
        advisory = session.get(AdvisoryRecord, "UBUNTU-CVE-2024-6387")
        assert advisory is not None
        advisory.withdrawn_at = T0
        session.commit()

    result = match(knowledge, at=T0 + timedelta(minutes=1))

    assert result.resolved == ["CVE-2024-6387"]


# Matching that cannot run leaves the findings alone (decision 9) -------------------


def test_device_without_snapshots_has_no_inventory(knowledge: Sessions) -> None:
    result = match(knowledge)
    assert (result.status, device(knowledge).match_status) == (MatchStatus.NO_INVENTORY, "no_inventory")
    assert device(knowledge).match_detail == "Агент ещё не присылал снимков"


def test_snapshot_in_an_old_format_is_not_matched(knowledge: Sessions) -> None:
    with knowledge() as session:
        session.add(
            InventorySnapshotRecord(
                organization_id="org-a", device_id=device_id(knowledge, "org-a"), content_hash="e" * 64,
                schema_version=1, inventory={"packages": [{"name": "openssh-server", "version": "1"}]},
                collected_at=T0, created_at=T0,
            )
        )
        session.commit()
    assert match(knowledge).status is MatchStatus.NO_INVENTORY


def test_unsupported_os_keeps_findings(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    match(knowledge)
    send_snapshot(knowledge, "org-a", OPENSSH_NEW, os={"id": "rhel", "version_id": "9.4"}, at=T0 + timedelta(hours=1))

    result = match(knowledge, at=T0 + timedelta(hours=1))

    assert result.status is MatchStatus.UNSUPPORTED_OS
    assert device(knowledge).match_detail == "ОС rhel 9.4 не поддерживается: только Ubuntu и Debian"
    assert findings(knowledge)["CVE-2024-6387"].resolved_at is None


@pytest.mark.parametrize("state", ["never-synced", "release-not-loaded"])
def test_knowledge_base_not_ready_keeps_findings(sessions: Sessions, state: str) -> None:
    with sessions() as session:
        add_advisory(session, "CVE-2024-6387", fixed="1:8.9p1-3ubuntu0.10")
        mark_synced(session, "osv-ubuntu", finished_at=T0)
        session.commit()
    send_snapshot(sessions, "org-a", OPENSSH_OLD)
    assert match(sessions).opened == ["CVE-2024-6387"]

    # A later snapshot shows the package upgraded, but the knowledge base
    # cannot answer: the finding must not be closed.
    with sessions() as session:
        if state == "never-synced":
            session.execute(
                matcher.FeedStateRecord.__table__.update().values(last_full_sync_at=None)  # type: ignore[attr-defined]
            )
        else:
            session.execute(AffectedPackageRecord.__table__.delete())  # type: ignore[attr-defined]
        session.commit()
    send_snapshot(sessions, "org-a", OPENSSH_NEW, at=T0 + timedelta(hours=1))

    result = match(sessions, at=T0 + timedelta(hours=1))

    assert result.status is MatchStatus.KNOWLEDGE_BASE_NOT_READY
    assert findings(sessions)["CVE-2024-6387"].resolved_at is None
    detail = device(sessions).match_detail
    assert detail is not None and ("osv-ubuntu" in detail or JAMMY in detail)


def test_failure_marks_the_device_and_does_not_stop_others(
    knowledge: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    send_snapshot(knowledge, "org-b", OPENSSH_OLD)
    match(knowledge)
    original = matcher.find_affecting_many

    def flaky(session: Session, ecosystem: str, packages: Any) -> Any:
        if flaky.calls == 0:  # type: ignore[attr-defined]
            flaky.calls += 1  # type: ignore[attr-defined]
            raise RuntimeError("knowledge base connection lost")
        return original(session, ecosystem, packages)

    flaky.calls = 0  # type: ignore[attr-defined]
    monkeypatch.setattr(matcher, "find_affecting_many", flaky)
    send_snapshot(knowledge, "org-a", OPENSSH_NEW, at=T0 + timedelta(hours=1))

    results = match_all(knowledge)

    assert [(item.organization_id, item.status) for item in results] == [
        ("org-a", MatchStatus.ERROR),
        ("org-b", MatchStatus.OK),
    ]
    assert device(knowledge, "org-a").match_detail == "RuntimeError: knowledge base connection lost"
    assert findings(knowledge, "org-a")["CVE-2024-6387"].resolved_at is None
    assert "CVE-2024-6387" in findings(knowledge, "org-b")


# Tenant isolation -------------------------------------------------------------------


def test_matching_one_organization_never_touches_another(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    send_snapshot(knowledge, "org-b", OPENSSH_OLD)
    match(knowledge, "org-a")
    match(knowledge, "org-b")
    send_snapshot(knowledge, "org-a", OPENSSH_NEW, at=T0 + timedelta(hours=1))

    match(knowledge, "org-a", at=T0 + timedelta(hours=1))

    assert findings(knowledge, "org-a")["CVE-2024-6387"].resolved_at is not None
    other = findings(knowledge, "org-b")["CVE-2024-6387"]
    assert other.resolved_at is None
    assert other.device_id == device_id(knowledge, "org-b")
    assert device(knowledge, "org-b").matched_at is not None
    assert aware(device(knowledge, "org-b").matched_at) == T0


# Rules ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("os", "expected"),
    [
        ({"id": "ubuntu", "version_id": "22.04"}, "Ubuntu:22.04:LTS"),
        ({"id": "ubuntu", "version_id": "24.04"}, "Ubuntu:24.04:LTS"),
        ({"id": "ubuntu", "version_id": "23.10"}, "Ubuntu:23.10"),
        ({"id": "ubuntu", "version_id": "23.04"}, "Ubuntu:23.04"),
        ({"id": "Ubuntu", "version_id": "20.04"}, "Ubuntu:20.04:LTS"),
        ({"id": "debian", "version_id": "12"}, "Debian:12"),
        ({"id": "debian"}, None),  # testing / unstable
        ({"id": "debian", "version_id": "12.5"}, None),
        ({"id": "ubuntu", "version_id": "22.04.4"}, None),
        ({"id": "rhel", "version_id": "9.4"}, None),
        ({"id": "linuxmint", "version_id": "21.3"}, None),
    ],
)
def test_os_release_maps_to_an_osv_ecosystem(os: dict[str, str], expected: str | None) -> None:
    assert os_ecosystem(SnapshotOs.model_validate(os)) == expected


def test_knowledge_version_is_the_last_run_that_changed_data(sessions: Sessions) -> None:
    with sessions() as session:
        assert knowledge_version(session) is None
        mark_synced(session, "osv-ubuntu", finished_at=T0)
        mark_synced(session, "kev", finished_at=T0 + timedelta(hours=1), written=0)  # nothing new
        session.commit()
        assert knowledge_version(session) == T0


# End to end ---------------------------------------------------------------------------


def test_seed_snapshot_matches_the_real_osv_record() -> None:
    """The demo snapshot against the real UBUNTU-CVE-2024-6387 record, through the API."""
    engine = memory_engine()
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    record = json.loads((VULNDB_FIXTURES / "UBUNTU-CVE-2024-6387.json").read_text())
    parsed = OSV_SOURCES["osv-ubuntu"].parse(record, None)
    assert parsed is not None
    with sessions() as session:
        seed_demo(session)
        for affected in parsed.affected:
            add_advisory(
                session, parsed.cve_id, package=affected.package, ecosystem=affected.ecosystem,
                introduced=affected.introduced, fixed=affected.fixed, last_affected=affected.last_affected,
                cvss_score=parsed.cvss_score, severity=parsed.severity, advisory_id=parsed.id,
            )
        mark_synced(session, "osv-ubuntu")
        session.commit()

    results = {item.device_id: item for item in match_all(sessions)}

    assert results["prod-web-01"].opened == ["CVE-2024-6387"]
    assert results["finance-db-01"].status is MatchStatus.NO_INVENTORY

    def override() -> Iterator[Session]:
        with sessions() as session:
            yield session

    app.dependency_overrides[get_session] = override
    try:
        client = SessionClient(app, sessions)
        headers = {"X-Organization-ID": "org-demo"}
        [cve] = client.get("/v1/devices/prod-web-01/cves", headers=headers).json()["items"]
        listed = {item["id"]: item for item in client.get("/v1/devices", headers=headers).json()}
    finally:
        app.dependency_overrides.clear()
        engine.dispose()

    assert (cve["id"], cve["component"], cve["severity"]) == ("CVE-2024-6387", "openssh", "high")
    assert cve["fixed_version"] == "1:8.9p1-3ubuntu0.10"
    assert (listed["prod-web-01"]["cve_count"], listed["prod-web-01"]["critical_cve_count"]) == (1, 0)


def test_command_matches_devices_and_reports(knowledge: Sessions, capsys: pytest.CaptureFixture[str]) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)

    code = matcher.run(["once", "--org", "org-a"], knowledge)

    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith("org-a/web-01: ok (Ubuntu:22.04:LTS; opened 1,")
    assert "org-b" not in out
