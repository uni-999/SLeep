"""API for the analyst workspace (docs/cve-minimum.md, 6.6; step 5)."""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sleep_api import openapi
from sleep_api.admin import create_device
from sleep_api.database import get_session
from sleep_api.db_models import CveFindingRecord
from sleep_api.main import app
from sleep_api.matcher import match_all
from sleep_api.seed import seed_demo
from sleep_vulndb.db_models import EpssScoreRecord, KevEntryRecord
from support import SessionClient, add_advisory, mark_synced, memory_engine
from test_matcher import T0

Sessions = sessionmaker[Session]
HEADERS = {"X-Organization-ID": "org-demo"}
OTHER = {"X-Organization-ID": "org-other"}
CVES = "/v1/devices/prod-web-01/cves"


@pytest.fixture
def workspace() -> Iterator[tuple[TestClient, Sessions]]:
    """The demo seed matched against a small knowledge base.

    prod-web-01 has openssh 1:8.9p1-3ubuntu0.7, openssl 3.0.2-0ubuntu1.15 and
    bash 5.1-6ubuntu1.1 (seed.demo_snapshot).
    """
    engine = memory_engine()
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as session:
        seed_demo(session)
        add_advisory(session, "CVE-2024-6387", fixed="1:8.9p1-3ubuntu0.10")
        add_advisory(session, "CVE-2026-1000", package="openssl", fixed="3.0.2-0ubuntu1.16", cvss_score=9.8,
                     severity="critical")
        add_advisory(session, "CVE-2026-2000", package="bash", cvss_score=None, severity="low")  # no fix
        add_advisory(session, "CVE-2026-3000", package="openssl", fixed="3.0.2-0ubuntu1.17", cvss_score=5.3,
                     severity="medium")
        mark_synced(session, "osv-ubuntu", "kev", finished_at=T0)
        session.add(EpssScoreRecord(cve_id="CVE-2024-6387", probability=0.39, percentile=0.97))
        session.add(
            KevEntryRecord(cve_id="CVE-2026-1000", vendor_project="OpenSSL", product="OpenSSL", name="Test",
                           short_description="", required_action="Update", date_added=T0.date(),
                           known_ransomware_use=False)
        )
        session.commit()
    match_all(sessions, now=T0)

    def override() -> Iterator[Session]:
        with sessions() as session:
            yield session

    app.dependency_overrides[get_session] = override
    with SessionClient(app, sessions) as client:
        yield client, sessions
    app.dependency_overrides.clear()
    engine.dispose()


def ids(response_json: dict[str, object]) -> list[str]:
    items = response_json["items"]
    assert isinstance(items, list)
    return [item["id"] for item in items]


# Devices ----------------------------------------------------------------------------


def test_devices_report_their_matching_state(workspace: tuple[TestClient, Sessions]) -> None:
    client, sessions = workspace
    with sessions() as session:
        create_device(session, "org-demo", "new-host-01")

    devices = {item["id"]: item for item in client.get("/v1/devices", headers=HEADERS).json()}

    web = devices["prod-web-01"]
    assert (web["match_status"], web["os_ecosystem"], web["match_detail"]) == ("ok", "Ubuntu:22.04:LTS", None)
    assert web["last_snapshot_at"] is not None and web["matched_at"] is not None
    assert (web["risk_score"], web["risk_finding"]) == (98, "CVE-2026-1000")  # 9.8, in KEV
    assert (web["cve_count"], web["critical_cve_count"]) == (4, 1)

    windows = devices["finance-db-01"]
    assert (windows["match_status"], windows["last_snapshot_at"]) == ("no_inventory", None)
    assert windows["match_detail"] == "Агент ещё не присылал снимков"

    new = devices["new-host-01"]
    assert (new["match_status"], new["matched_at"], new["status"]) == ("no_inventory", None, "offline")


# The CVE list -----------------------------------------------------------------------


def test_cves_are_paged_by_priority(workspace: tuple[TestClient, Sessions]) -> None:
    client, _ = workspace
    first = client.get(CVES, params={"limit": 2}, headers=HEADERS).json()
    second = client.get(CVES, params={"limit": 2, "offset": 2}, headers=HEADERS).json()

    assert (first["total"], first["limit"], first["offset"]) == (4, 2, 0)
    assert ids(first) == ["CVE-2026-1000", "CVE-2024-6387"]  # 98, 79
    assert ids(second) == ["CVE-2026-3000", "CVE-2026-2000"]  # 27, 13
    assert client.get(CVES, params={"offset": 10}, headers=HEADERS).json()["items"] == []


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"kev": "true"}, ["CVE-2026-1000"]),
        ({"kev": "false"}, ["CVE-2024-6387", "CVE-2026-3000", "CVE-2026-2000"]),
        ({"has_fix": "false"}, ["CVE-2026-2000"]),
        ({"has_fix": "true", "severity": "medium"}, ["CVE-2026-3000"]),
        ({"severity": "unknown"}, []),
        ({"q": "OPENSSH"}, ["CVE-2024-6387"]),  # component, case-insensitive
        ({"q": "2026-3"}, ["CVE-2026-3000"]),  # CVE id
        ({"q": "advisory cve-2026-2000"}, ["CVE-2026-2000"]),  # title
        ({"q": "%"}, []),  # LIKE wildcards are literal
        ({"q": "_"}, []),
    ],
)
def test_cve_filters(workspace: tuple[TestClient, Sessions], params: dict[str, str], expected: list[str]) -> None:
    client, _ = workspace
    response = client.get(CVES, params=params, headers=HEADERS)
    assert response.status_code == 200
    assert ids(response.json()) == expected
    assert response.json()["total"] == len(expected)


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 201}, {"offset": -1}, {"kev": "maybe"}, {"q": "x" * 101}])
def test_invalid_list_parameters_are_rejected(workspace: tuple[TestClient, Sessions], params: dict[str, object]) -> None:
    client, _ = workspace
    assert client.get(CVES, params=params, headers=HEADERS).status_code == 422


def test_resolved_findings_are_listed_only_on_request(workspace: tuple[TestClient, Sessions]) -> None:
    client, sessions = workspace
    with sessions() as session:
        finding = session.scalar(select(CveFindingRecord).where(CveFindingRecord.cve_id == "CVE-2026-1000"))
        assert finding is not None
        finding.resolved_at = T0 + timedelta(hours=1)
        session.commit()

    active = client.get(CVES, headers=HEADERS).json()
    everything = client.get(CVES, params={"include_resolved": "true"}, headers=HEADERS).json()

    assert "CVE-2026-1000" not in ids(active)
    # Active findings first, then the resolved one, even with a higher priority.
    assert ids(everything) == ["CVE-2024-6387", "CVE-2026-3000", "CVE-2026-2000", "CVE-2026-1000"]
    assert everything["items"][-1]["resolved_at"] is not None


# The finding card ---------------------------------------------------------------------


def test_finding_card_explains_the_finding(workspace: tuple[TestClient, Sessions]) -> None:
    client, _ = workspace
    response = client.get(f"{CVES}/CVE-2024-6387", headers=HEADERS)

    assert response.status_code == 200
    card = response.json()
    assert card["advisory_url"] == "https://osv.dev/vulnerability/UBUNTU-CVE-2024-6387"
    assert (card["cvss_score"], card["epss_percentile"], card["known_exploited"]) == (8.1, 0.97, False)
    assert card["reason"] == "1:8.9p1-3ubuntu0.7 < 1:8.9p1-3ubuntu0.10 (fixed version)"
    assert (card["confidence"], card["confidence_reason"]) == (0.95, "Версия dpkg точно в уязвимом интервале")
    assert card["priority_score"] == 79 and len(card["priority_reasons"]) == 3
    package, advisory = card["evidence"]
    assert (package["kind"], package["package"], package["binary_packages"]) == (
        "package",
        "openssh",
        ["openssh-client", "openssh-server", "openssh-sftp-server"],
    )
    assert (advisory["kind"], advisory["fixed"], advisory["url"]) == (
        "advisory",
        "1:8.9p1-3ubuntu0.10",
        "https://osv.dev/vulnerability/UBUNTU-CVE-2024-6387",
    )


def test_resolved_finding_card_is_available(workspace: tuple[TestClient, Sessions]) -> None:
    client, sessions = workspace
    with sessions() as session:
        session.execute(CveFindingRecord.__table__.update().values(resolved_at=T0))  # type: ignore[attr-defined]
        session.commit()
    card = client.get(f"{CVES}/CVE-2024-6387", headers=HEADERS)
    assert card.status_code == 200
    assert card.json()["resolved_at"] is not None


@pytest.mark.parametrize(
    ("path", "headers"),
    [
        (f"{CVES}/CVE-0000-0000", HEADERS),
        (f"{CVES}/CVE-2024-6387", OTHER),
        ("/v1/devices/missing/cves/CVE-2024-6387", HEADERS),
    ],
)
def test_unknown_or_foreign_finding_is_404(
    workspace: tuple[TestClient, Sessions], path: str, headers: dict[str, str]
) -> None:
    client, _ = workspace
    assert client.get(path, headers=headers).status_code == 404


# Knowledge-base freshness -------------------------------------------------------------


def test_knowledge_base_status(workspace: tuple[TestClient, Sessions]) -> None:
    client, _ = workspace
    response = client.get("/v1/knowledge-base/status", headers=HEADERS)

    assert response.status_code == 200
    status = response.json()
    assert status["version"].startswith("2026-12-08T09:00:00")
    sources = {item["source"]: item for item in status["sources"]}
    assert list(sources) == ["osv-debian", "osv-ubuntu", "epss", "kev"]
    assert sources["osv-ubuntu"]["last_success_at"].startswith("2026-12-08T09:00:00")
    assert sources["osv-debian"] == {
        "source": "osv-debian",
        "last_success_at": None,
        "last_full_sync_at": None,
        "consecutive_failures": 0,
    }


def test_empty_knowledge_base_status() -> None:
    engine = memory_engine()
    sessions = sessionmaker(bind=engine)

    def override() -> Iterator[Session]:
        with sessions() as session:
            yield session

    app.dependency_overrides[get_session] = override
    try:
        status = SessionClient(app, sessions).get("/v1/knowledge-base/status", headers=HEADERS).json()
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
    assert status["version"] is None
    assert all(item["last_success_at"] is None for item in status["sources"])


# The OpenAPI schema the web app's types are generated from -----------------------------


def test_committed_openapi_schema_is_current() -> None:
    committed = Path(__file__).resolve().parents[1] / "openapi.json"
    assert committed.read_text(encoding="utf-8") == openapi.render(), (
        "services/api/openapi.json is out of date: run `python -m sleep_api.openapi > openapi.json` "
        "in services/api, then `pnpm gen:api` in apps/web"
    )
