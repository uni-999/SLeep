"""Snapshot ingestion: POST /v1/agent/snapshots (docs/cve-minimum.md, 6.1–6.2)."""

import asyncio
import copy
import gzip
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from sleep_api.admin import create_device, create_organization, issue_token, revoke_tokens
from sleep_api.agent import hash_token, snapshot_content_hash
from sleep_api.db_models import AgentTokenRecord, DeviceRecord, InventorySnapshotRecord
from sleep_api.main import MAX_REPORTED_ERRORS
from sleep_api.models import MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_PACKAGES, InventorySnapshot
from sleep_api.repository import SqlRepository

Api = tuple[TestClient, sessionmaker[Session]]
PATH = "/v1/agent/snapshots"


def snapshot_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema_version": 1,
        "agent_version": "0.1.0",
        "collected_at": "2026-12-08T09:15:00Z",
        "host": {"hostname": "prod-web-01", "machine_id": "1f0c", "addresses": ["10.24.3.18"]},
        "os": {
            "id": "ubuntu",
            "version_id": "22.04",
            "version_codename": "jammy",
            "pretty_name": "Ubuntu 22.04.5 LTS",
            "kernel": "5.15.0-105-generic",
            "arch": "amd64",
        },
        "packages": [
            {
                "name": "openssh-server",
                "version": "1:8.9p1-3ubuntu0.10",
                "source_name": "openssh",
                "source_version": "1:8.9p1-3ubuntu0.10",
                "arch": "amd64",
            },
            {
                "name": "bash",
                "version": "5.1-6ubuntu1.1",
                "source_name": "bash",
                "source_version": "5.1-6ubuntu1.1",
                "arch": "amd64",
            },
        ],
    }
    body.update(overrides)
    return body


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def snapshot_count(sessions: sessionmaker[Session], organization_id: str, device_id: str) -> int:
    with sessions() as session:
        return session.scalar(
            select(func.count())
            .select_from(InventorySnapshotRecord)
            .join(DeviceRecord, DeviceRecord.id == InventorySnapshotRecord.device_id)
            .where(DeviceRecord.organization_id == organization_id, DeviceRecord.external_id == device_id)
        ) or 0


def device_record(sessions: sessionmaker[Session], organization_id: str, device_id: str) -> DeviceRecord:
    with sessions() as session:
        device = session.scalar(
            select(DeviceRecord).where(
                DeviceRecord.organization_id == organization_id, DeviceRecord.external_id == device_id
            )
        )
        assert device is not None
        return device


@pytest.fixture
def token(api: Api) -> str:
    """Agent token of prod-web-01 in org-demo."""
    _, sessions = api
    with sessions() as session:
        return issue_token(session, "org-demo", "prod-web-01")


@pytest.fixture
def other_token(api: Api) -> str:
    """Agent token of a device with the same external id in another organization."""
    _, sessions = api
    with sessions() as session:
        create_organization(session, "org-other", "Other organization")
        return create_device(session, "org-other", "prod-web-01")


def test_new_snapshot_is_accepted_and_stored(api: Api, token: str) -> None:
    client, sessions = api
    before = device_record(sessions, "org-demo", "prod-web-01").last_seen_at

    response = client.post(PATH, json=snapshot_body(), headers=bearer(token))

    assert response.status_code == 202
    assert response.json() == {"snapshot": "accepted"}
    assert snapshot_count(sessions, "org-demo", "prod-web-01") == 2
    device = device_record(sessions, "org-demo", "prod-web-01")
    assert device.last_seen_at.replace(tzinfo=UTC) > before.replace(tzinfo=UTC)
    assert device.platform == "Ubuntu 22.04.5 LTS"
    with sessions() as session:
        latest = session.scalar(
            select(InventorySnapshotRecord)
            .where(InventorySnapshotRecord.device_id == device.id)
            .order_by(InventorySnapshotRecord.created_at.desc())
            .limit(1)
        )
        token_record = session.scalar(select(AgentTokenRecord).where(AgentTokenRecord.token_hash == hash_token(token)))
    assert latest is not None
    assert latest.inventory["packages"][0]["source_name"] == "openssh"
    assert latest.content_hash == snapshot_content_hash(InventorySnapshot.model_validate(snapshot_body()))
    assert token_record is not None and token_record.last_used_at is not None


def test_repeated_snapshot_only_refreshes_last_seen(api: Api, token: str) -> None:
    client, sessions = api
    assert client.post(PATH, json=snapshot_body(), headers=bearer(token)).status_code == 202
    first_seen = device_record(sessions, "org-demo", "prod-web-01").last_seen_at

    # Another collection time, host data and package order: same content.
    repeated = snapshot_body(collected_at="2026-12-08T10:15:00Z", host={"hostname": "renamed"})
    repeated["packages"].reverse()
    response = client.post(PATH, json=repeated, headers=bearer(token))

    assert response.status_code == 200
    assert response.json() == {"snapshot": "unchanged"}
    assert snapshot_count(sessions, "org-demo", "prod-web-01") == 2
    assert device_record(sessions, "org-demo", "prod-web-01").last_seen_at >= first_seen


def test_content_seen_before_becomes_latest_again(api: Api, token: str) -> None:
    client, sessions = api
    upgraded = snapshot_body()
    downgraded = copy.deepcopy(upgraded)
    downgraded["packages"][0]["version"] = downgraded["packages"][0]["source_version"] = "1:8.9p1-3ubuntu0.6"

    for body in (upgraded, downgraded, upgraded):
        assert client.post(PATH, json=body, headers=bearer(token)).status_code == 202

    assert snapshot_count(sessions, "org-demo", "prod-web-01") == 3  # seed + two distinct contents
    with sessions() as session:
        latest = session.scalar(
            select(InventorySnapshotRecord)
            .join(DeviceRecord, DeviceRecord.id == InventorySnapshotRecord.device_id)
            .where(DeviceRecord.external_id == "prod-web-01", DeviceRecord.organization_id == "org-demo")
            .order_by(InventorySnapshotRecord.created_at.desc())
            .limit(1)
        )
    assert latest is not None
    assert latest.inventory["packages"][0]["source_version"] == "1:8.9p1-3ubuntu0.10"


def test_gzip_body_is_accepted(api: Api, token: str) -> None:
    client, _ = api
    response = client.post(
        PATH,
        content=gzip.compress(json.dumps(snapshot_body()).encode()),
        headers={**bearer(token), "Content-Type": "application/json", "Content-Encoding": "gzip"},
    )
    assert response.status_code == 202


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer"},
        {"Authorization": "Basic YW5hbHlzdDpzbGVlcC1sb2NhbA=="},
        {"Authorization": "Bearer not-a-token"},
        {"Authorization": "Bearer slp_" + "A" * 43},
    ],
    ids=["missing", "empty", "basic", "malformed", "unknown"],
)
def test_requests_without_a_valid_token_are_rejected(api: Api, token: str, headers: dict[str, str]) -> None:
    client, sessions = api
    response = client.post(PATH, json=snapshot_body(), headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert snapshot_count(sessions, "org-demo", "prod-web-01") == 1


def test_token_is_checked_before_the_body(api: Api) -> None:
    client, _ = api
    response = client.post(PATH, content=b"{not json", headers={"Content-Type": "application/json"})
    assert response.status_code == 401


def test_revoked_token_is_rejected(api: Api, token: str) -> None:
    client, sessions = api
    with sessions() as session:
        assert revoke_tokens(session, "org-demo", "prod-web-01") == 1
    response = client.post(PATH, json=snapshot_body(), headers=bearer(token))
    assert response.status_code == 401


def test_new_token_revokes_the_previous_one(api: Api, token: str) -> None:
    client, sessions = api
    with sessions() as session:
        new_token = issue_token(session, "org-demo", "prod-web-01")
    assert client.post(PATH, json=snapshot_body(), headers=bearer(token)).status_code == 401
    assert client.post(PATH, json=snapshot_body(), headers=bearer(new_token)).status_code == 202


def test_organization_comes_from_the_token_not_the_header(api: Api, token: str, other_token: str) -> None:
    client, sessions = api
    # The org-demo token with a header that names the other organization.
    response = client.post(
        PATH, json=snapshot_body(), headers={**bearer(token), "X-Organization-ID": "org-other"}
    )
    assert response.status_code == 202
    assert snapshot_count(sessions, "org-demo", "prod-web-01") == 2
    assert snapshot_count(sessions, "org-other", "prod-web-01") == 0

    # The other organization's device with the same external id gets its own data.
    response = client.post(
        PATH, json=snapshot_body(), headers={**bearer(other_token), "X-Organization-ID": "org-demo"}
    )
    assert response.status_code == 202
    assert snapshot_count(sessions, "org-other", "prod-web-01") == 1
    assert snapshot_count(sessions, "org-demo", "prod-web-01") == 2
    assert device_record(sessions, "org-demo", "prod-web-01").platform == "Ubuntu 22.04.5 LTS"


def test_database_rejects_a_token_for_another_organizations_device(api: Api, other_token: str) -> None:
    _, sessions = api
    demo_device = device_record(sessions, "org-demo", "prod-web-01")
    with sessions() as session:
        session.add(
            AgentTokenRecord(organization_id="org-other", device_id=demo_device.id, token_hash="a" * 64)
        )
        with pytest.raises(IntegrityError):
            session.commit()


def test_database_rejects_a_snapshot_for_another_organizations_device(api: Api, other_token: str) -> None:
    _, sessions = api
    demo_device = device_record(sessions, "org-demo", "prod-web-01")
    with sessions() as session:
        session.add(
            InventorySnapshotRecord(
                organization_id="org-other",
                device_id=demo_device.id,
                content_hash="b" * 64,
                schema_version=1,
                inventory={},
                collected_at=datetime.now(UTC),
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()


def test_database_allows_one_active_token_per_device(api: Api, token: str) -> None:
    _, sessions = api
    device = device_record(sessions, "org-demo", "prod-web-01")
    with sessions() as session:
        session.add(AgentTokenRecord(organization_id="org-demo", device_id=device.id, token_hash="c" * 64))
        with pytest.raises(IntegrityError):
            session.commit()


def test_tokens_are_stored_as_hashes(api: Api, token: str) -> None:
    _, sessions = api
    with sessions() as session:
        hashes = session.scalars(select(AgentTokenRecord.token_hash)).all()
    assert hash_token(token) in hashes
    assert token not in hashes


@pytest.mark.parametrize(
    "body",
    [
        snapshot_body(schema_version=2),
        snapshot_body(collected_at="2026-12-08T09:15:00"),  # no time zone
        snapshot_body(os={"version_id": "22.04"}),  # no os.id
        snapshot_body(unexpected="field"),
        snapshot_body(packages=[{"name": "bash", "version": "5.1"}]),  # no source package
        snapshot_body(host={"hostname": "h" * 256}),
    ],
    ids=["schema-version", "naive-time", "no-os-id", "extra-field", "no-source", "long-string"],
)
def test_snapshots_outside_the_schema_are_rejected(api: Api, token: str, body: dict[str, Any]) -> None:
    client, sessions = api
    response = client.post(PATH, json=body, headers=bearer(token))
    assert response.status_code == 422
    assert snapshot_count(sessions, "org-demo", "prod-web-01") == 1


def test_invalid_json_is_rejected(api: Api, token: str) -> None:
    client, _ = api
    response = client.post(PATH, content=b"{not json", headers={**bearer(token), "Content-Type": "application/json"})
    assert response.status_code == 422


def test_validation_errors_are_capped(api: Api, token: str) -> None:
    client, _ = api
    # Every package misses four required fields: 80 000 errors in total.
    body = snapshot_body(packages=[{"name": "bash"}] * MAX_SNAPSHOT_PACKAGES)
    response = client.post(PATH, json=body, headers=bearer(token))
    assert response.status_code == 422
    assert len(response.json()["detail"]) == MAX_REPORTED_ERRORS
    assert response.json()["error_count"] == 4 * MAX_SNAPSHOT_PACKAGES
    assert len(response.content) < 50_000


def test_snapshot_is_stored_outside_the_event_loop(
    api: Api, token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Parsing and the database work must not block other requests."""
    client, _ = api
    original = SqlRepository.ingest_snapshot
    loops: list[bool] = []

    def ingest(self: SqlRepository, *arguments: Any) -> Any:
        try:
            asyncio.get_running_loop()
            loops.append(True)
        except RuntimeError:
            loops.append(False)
        return original(self, *arguments)

    monkeypatch.setattr(SqlRepository, "ingest_snapshot", ingest)
    assert client.post(PATH, json=snapshot_body(), headers=bearer(token)).status_code == 202
    assert loops == [False]


def test_authentication_releases_the_database_connection(api: Api, token: str) -> None:
    """The body is read after authentication: no transaction may stay open."""
    _, sessions = api
    with sessions() as session:
        repository = SqlRepository(session)
        assert repository.authenticate_agent(hash_token(token)) is not None
        assert not session.in_transaction()
        assert repository.authenticate_agent("d" * 64) is None
        assert not session.in_transaction()


def test_too_many_packages_are_rejected_without_echoing_them(api: Api, token: str) -> None:
    client, _ = api
    package = snapshot_body()["packages"][1]
    body = snapshot_body(packages=[package] * (MAX_SNAPSHOT_PACKAGES + 1))
    response = client.post(PATH, json=body, headers=bearer(token))
    assert response.status_code == 422
    assert len(response.content) < 2_000


def test_oversized_body_is_rejected(api: Api, token: str) -> None:
    client, _ = api
    oversized = b" " * (MAX_SNAPSHOT_BYTES + 1)
    response = client.post(PATH, content=oversized, headers={**bearer(token), "Content-Type": "application/json"})
    assert response.status_code == 413


def test_oversized_body_without_content_length_is_rejected(api: Api, token: str) -> None:
    client, _ = api

    def chunks() -> Any:
        for _ in range(11):
            yield b" " * (1024 * 1024)

    response = client.post(PATH, content=chunks(), headers={**bearer(token), "Content-Type": "application/json"})
    assert response.status_code == 413


def test_gzip_bomb_is_rejected(api: Api, token: str) -> None:
    client, _ = api
    bomb = gzip.compress(b" " * (MAX_SNAPSHOT_BYTES + 1))
    assert len(bomb) < 100_000
    response = client.post(
        PATH,
        content=bomb,
        headers={**bearer(token), "Content-Type": "application/json", "Content-Encoding": "gzip"},
    )
    assert response.status_code == 413


@pytest.mark.parametrize(
    ("headers", "content", "expected"),
    [
        ({"Content-Type": "application/json", "Content-Encoding": "br"}, b"{}", 415),
        ({"Content-Type": "text/plain"}, b"{}", 415),
        ({"Content-Type": "application/json", "Content-Encoding": "gzip"}, b"not gzip", 400),
        ({"Content-Type": "application/json", "Content-Encoding": "gzip"}, gzip.compress(b"{}")[:-8], 400),
        (
            {"Content-Type": "application/json", "Content-Encoding": "gzip"},
            gzip.compress(json.dumps(snapshot_body()).encode()) + gzip.compress(b"more"),
            400,
        ),
        ({"Content-Type": "application/jsonx"}, json.dumps(snapshot_body()).encode(), 415),
        ({"Content-Type": "application/json; charset=utf-8"}, json.dumps(snapshot_body()).encode(), 202),
    ],
    ids=["brotli", "text", "bad-gzip", "truncated-gzip", "gzip-trailer", "jsonx", "charset"],
)
def test_unsupported_bodies_are_rejected(
    api: Api, token: str, headers: dict[str, str], content: bytes, expected: int
) -> None:
    client, _ = api
    response = client.post(PATH, content=content, headers={**bearer(token), **headers})
    assert response.status_code == expected


def test_content_hash_ignores_collection_details_and_package_order() -> None:
    base = InventorySnapshot.model_validate(snapshot_body())
    reordered_body = snapshot_body(
        collected_at=(datetime(2026, 12, 8, tzinfo=UTC) + timedelta(hours=5)).isoformat(),
        agent_version="0.2.0",
        host={"hostname": "elsewhere", "addresses": []},
    )
    reordered_body["packages"].reverse()
    changed_body = snapshot_body()
    changed_body["packages"][0]["source_version"] = "1:8.9p1-3ubuntu0.6"

    assert snapshot_content_hash(InventorySnapshot.model_validate(reordered_body)) == snapshot_content_hash(base)
    assert snapshot_content_hash(InventorySnapshot.model_validate(changed_body)) != snapshot_content_hash(base)
    assert snapshot_content_hash(InventorySnapshot.model_validate(snapshot_body(os={"id": "debian"}))) != (
        snapshot_content_hash(base)
    )


def test_openapi_documents_the_snapshot_body(api: Api) -> None:
    client, _ = api
    schema = client.get("/openapi.json").json()
    request = schema["paths"][PATH]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert request == {"$ref": "#/components/schemas/InventorySnapshot"}
    for name in ("InventorySnapshot", "SnapshotPackage", "SnapshotOs", "SnapshotHost"):
        assert name in schema["components"]["schemas"]
