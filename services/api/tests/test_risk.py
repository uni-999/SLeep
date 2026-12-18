"""Finding priority and device risk (docs/cve-minimum.md, 6.5; step 4)."""

import itertools
from collections.abc import Iterator
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sleep_api.database import get_session
from sleep_api.db_models import CveFindingRecord, DeviceRecord
from sleep_api.main import app
from sleep_api.risk import SEVERITY_IMPACT, finding_priority
from sleep_api.seed import seed_demo
from sleep_vulndb.db_models import EpssScoreRecord
from support import SessionClient, add_advisory, add_finding, mark_synced, memory_engine
from test_matcher import OPENSSH_OLD, T0, findings, match, package, send_snapshot

Sessions = sessionmaker[Session]


# The formula -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cvss", "severity", "kev", "epss", "expected"),
    [
        (8.1, "high", False, 0.87, 70),  # the example of 6.5: 100 × 0.81 × 0.87 = 70.47
        (8.1, "high", True, 0.87, 81),  # KEV overrides EPSS: likelihood 1.0
        (8.1, "high", False, None, 41),  # no EPSS: likelihood 0.5 → 40.5, rounded up
        (9.8, "critical", True, None, 98),
        (10.0, "critical", False, 1.0, 100),
        (5.0, "medium", False, 0.25, 13),  # 12.5: halves are rounded up, not to even
        (0.0, "info", True, 1.0, 0),
        (None, "critical", False, 0.5, 48),  # 0.95 × 0.5 = 47.5
        (None, "high", False, 1.0, 80),
        (None, "medium", True, None, 55),
        (None, "low", False, 1.0, 25),
        (None, "info", True, None, 0),
        (None, "unknown", False, None, 25),
    ],
)
def test_priority_formula(cvss: float | None, severity: str, kev: bool, epss: float | None, expected: int) -> None:
    priority = finding_priority(cvss_score=cvss, severity=severity, known_exploited=kev, epss_percentile=epss)
    assert priority.score == expected
    assert priority.reasons[-1].endswith(f"= {expected}")


def test_reasons_name_every_factor() -> None:
    assert finding_priority(cvss_score=8.1, severity="high", known_exploited=False, epss_percentile=0.87).reasons == [
        "CVSS 8.1 → ущерб 0.81",
        "не в KEV, EPSS-перцентиль 0.87 → вероятность 0.87",
        "приоритет = 100 × 0.81 × 0.87 = 70",
    ]
    assert finding_priority(cvss_score=None, severity="unknown", known_exploited=True, epss_percentile=0.1).reasons == [
        "CVSS нет, severity unknown → ущерб 0.5",
        "в каталоге KEV (эксплуатируется) → вероятность 1.0",
        "приоритет = 100 × 0.5 × 1.0 = 50",
    ]
    assert finding_priority(cvss_score=None, severity="low", known_exploited=False, epss_percentile=None).reasons[1] == (
        "не в KEV, EPSS нет → вероятность 0.5"
    )


def test_priority_is_deterministic_and_bounded() -> None:
    cvss_values = [None, 0.0, 0.1, 3.7, 5.0, 7.5, 8.1, 9.8, 10.0]
    epss_values = [None, 0.0, 0.0001, 0.33, 0.5, 0.87, 0.999, 1.0]
    for cvss, severity, kev, epss in itertools.product(cvss_values, SEVERITY_IMPACT, (False, True), epss_values):
        first = finding_priority(cvss_score=cvss, severity=severity, known_exploited=kev, epss_percentile=epss)
        second = finding_priority(cvss_score=cvss, severity=severity, known_exploited=kev, epss_percentile=epss)
        assert first == second
        assert 0 <= first.score <= 100


# Through the matcher ----------------------------------------------------------------


@pytest.fixture
def knowledge() -> Iterator[Sessions]:
    engine = memory_engine()
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as session:
        from sleep_api.admin import create_device, create_organization

        create_organization(session, "org-a", "A")
        create_device(session, "org-a", "web-01")
        add_advisory(session, "CVE-2024-6387", fixed="1:8.9p1-3ubuntu0.10")
        add_advisory(session, "CVE-2026-0010", package="bash", cvss_score=5.0, severity="medium")
        mark_synced(session, "osv-ubuntu", finished_at=T0)
        session.add(EpssScoreRecord(cve_id="CVE-2024-6387", probability=0.39, percentile=0.97))
        session.commit()
    yield sessions
    engine.dispose()


def test_same_inputs_give_the_same_priorities_and_reasons(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    match(knowledge)
    first = {cve: (item.priority_score, item.priority_reasons) for cve, item in findings(knowledge).items()}

    match(knowledge, at=T0 + timedelta(hours=1))
    again = {cve: (item.priority_score, item.priority_reasons) for cve, item in findings(knowledge).items()}

    assert first == again
    assert first["CVE-2024-6387"][0] == 79
    assert first["CVE-2026-0010"][0] == 25  # CVSS 5.0, no EPSS: 100 × 0.5 × 0.5


def test_priority_follows_the_knowledge_base(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD)
    match(knowledge)
    with knowledge() as session:
        epss = session.get(EpssScoreRecord, "CVE-2024-6387")
        assert epss is not None
        epss.percentile = 0.1
        session.commit()

    match(knowledge, at=T0 + timedelta(minutes=5))

    finding = findings(knowledge)["CVE-2024-6387"]
    assert finding.priority_score == 8  # 100 × 0.81 × 0.1
    assert "EPSS-перцентиль 0.1" in finding.priority_reasons[1]


# Device risk, derived on read -------------------------------------------------------


@pytest.fixture
def api() -> Iterator[tuple[TestClient, Sessions]]:
    engine = memory_engine()
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as session:
        seed_demo(session)

    def override() -> Iterator[Session]:
        with sessions() as session:
            yield session

    app.dependency_overrides[get_session] = override
    with SessionClient(app, sessions) as client:
        yield client, sessions
    app.dependency_overrides.clear()
    engine.dispose()


def add_prioritized(sessions: Sessions, external_id: str, cve_id: str, priority: int | None) -> None:
    with sessions() as session:
        device = session.scalar(select(DeviceRecord).where(DeviceRecord.external_id == external_id))
        assert device is not None
        add_finding(session, device, cve_id, "high")
        session.flush()
        finding = session.scalar(select(CveFindingRecord).where(CveFindingRecord.cve_id == cve_id))
        assert finding is not None
        finding.priority_score = priority
        finding.priority_reasons = [] if priority is None else [f"test priority {priority}"]
        session.commit()


def devices(client: TestClient) -> dict[str, tuple[int, str | None]]:
    response = client.get("/v1/devices", headers={"X-Organization-ID": "org-demo"})
    assert response.status_code == 200
    return {item["id"]: (item["risk_score"], item["risk_finding"]) for item in response.json()}


def test_device_risk_is_the_highest_active_priority(api: tuple[TestClient, Sessions]) -> None:
    client, sessions = api
    assert devices(client) == {"prod-web-01": (0, None), "finance-db-01": (0, None)}

    add_prioritized(sessions, "prod-web-01", "CVE-2026-0001", 40)
    add_prioritized(sessions, "prod-web-01", "CVE-2026-0002", 79)
    add_prioritized(sessions, "prod-web-01", "CVE-2026-0003", None)  # not recomputed yet
    add_prioritized(sessions, "finance-db-01", "CVE-2026-0004", 12)

    assert devices(client) == {"prod-web-01": (79, "CVE-2026-0002"), "finance-db-01": (12, "CVE-2026-0004")}
    single = client.get("/v1/devices/prod-web-01", headers={"X-Organization-ID": "org-demo"}).json()
    assert (single["risk_score"], single["risk_finding"]) == (79, "CVE-2026-0002")

    # A resolved finding no longer sets the risk.
    with sessions() as session:
        finding = session.scalar(select(CveFindingRecord).where(CveFindingRecord.cve_id == "CVE-2026-0002"))
        assert finding is not None
        finding.resolved_at = T0
        session.commit()
    assert devices(client)["prod-web-01"] == (40, "CVE-2026-0001")


def test_equal_priorities_pick_the_lowest_cve_id(api: tuple[TestClient, Sessions]) -> None:
    client, sessions = api
    add_prioritized(sessions, "prod-web-01", "CVE-2026-0200", 50)
    add_prioritized(sessions, "prod-web-01", "CVE-2026-0100", 50)
    assert devices(client)["prod-web-01"] == (50, "CVE-2026-0100")


def test_cves_are_listed_by_priority_with_reasons(api: tuple[TestClient, Sessions]) -> None:
    client, sessions = api
    add_prioritized(sessions, "prod-web-01", "CVE-2026-0001", 40)
    add_prioritized(sessions, "prod-web-01", "CVE-2026-0002", 79)
    add_prioritized(sessions, "prod-web-01", "CVE-2026-0003", None)

    response = client.get("/v1/devices/prod-web-01/cves", headers={"X-Organization-ID": "org-demo"})

    listed = [(item["id"], item["priority_score"], item["priority_reasons"]) for item in response.json()["items"]]
    assert listed == [
        ("CVE-2026-0002", 79, ["test priority 79"]),
        ("CVE-2026-0001", 40, ["test priority 40"]),
        ("CVE-2026-0003", None, []),
    ]


def test_risk_of_another_organization_is_not_mixed_in(api: tuple[TestClient, Sessions]) -> None:
    client, sessions = api
    from sleep_api.admin import create_device, create_organization

    with sessions() as session:
        create_organization(session, "org-other", "Other")
        create_device(session, "org-other", "prod-web-01")
    with sessions() as session:
        other = session.scalar(select(DeviceRecord).where(DeviceRecord.organization_id == "org-other"))
        assert other is not None
        add_finding(session, other, "CVE-2026-0999", "critical")
        session.flush()
        session.execute(CveFindingRecord.__table__.update().values(priority_score=99))  # type: ignore[attr-defined]
        session.commit()

    assert devices(client)["prod-web-01"] == (0, None)
    other_view = client.get("/v1/devices", headers={"X-Organization-ID": "org-other"}).json()
    assert [(item["risk_score"], item["risk_finding"]) for item in other_view] == [(99, "CVE-2026-0999")]


def test_seed_device_risk_comes_from_matching(knowledge: Sessions) -> None:
    send_snapshot(knowledge, "org-a", OPENSSH_OLD + [package("tzdata", "2024a-0ubuntu0.22.04")])
    match(knowledge)
    with knowledge() as session:
        from sleep_api.repository import SqlRepository

        device = SqlRepository(session).get_device("org-a", "web-01")
    assert device is not None
    assert (device.risk_score, device.risk_finding, device.cve_count) == (79, "CVE-2024-6387", 2)
