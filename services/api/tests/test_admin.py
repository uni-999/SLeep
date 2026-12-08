"""python -m sleep_api.admin: organizations, devices and agent tokens."""

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import sleep_api.admin

from sleep_api.admin import run
from sleep_api.agent import hash_token, is_well_formed_token
from sleep_api.db_models import AgentTokenRecord, DeviceRecord
from support import memory_engine


@pytest.fixture
def engine() -> Engine:
    return memory_engine()


def admin(engine: Engine, capsys: pytest.CaptureFixture[str], *arguments: str) -> tuple[int, str, str]:
    with Session(engine, expire_on_commit=False) as session:
        code = run(arguments, session)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_device_lifecycle(engine: Engine, capsys: pytest.CaptureFixture[str]) -> None:
    assert admin(engine, capsys, "org", "create", "--id", "org-acme", "--name", "ACME")[0] == 0

    code, out, _ = admin(engine, capsys, "device", "create", "--org", "org-acme", "--id", "web-01", "--role", "Веб")
    first = out.strip()
    assert code == 0
    # stdout carries the token alone, so it can go straight to the agent's file.
    assert out == first + "\n" and is_well_formed_token(first)

    code, out, _ = admin(engine, capsys, "device", "token", "--org", "org-acme", "--id", "web-01")
    second = out.strip()
    assert code == 0 and is_well_formed_token(second) and second != first

    with Session(engine) as session:
        tokens = {record.token_hash: record for record in session.scalars(select(AgentTokenRecord))}
        device = session.scalar(select(DeviceRecord).where(DeviceRecord.external_id == "web-01"))
    assert device is not None and (device.organization_id, device.role, device.match_status) == (
        "org-acme",
        "Веб",
        "no_inventory",
    )
    assert tokens[hash_token(first)].revoked_at is not None
    assert tokens[hash_token(second)].revoked_at is None

    code, out, err = admin(engine, capsys, "device", "revoke", "--org", "org-acme", "--id", "web-01")
    assert (code, out) == (0, "")
    assert "Revoked 1" in err
    with Session(engine) as session:
        assert session.scalar(select(AgentTokenRecord).where(AgentTokenRecord.revoked_at.is_(None))) is None


@pytest.mark.parametrize(
    "arguments",
    [
        ("device", "create", "--org", "org-missing", "--id", "web-01"),
        ("device", "token", "--org", "org-acme", "--id", "missing"),
        ("device", "revoke", "--org", "org-acme", "--id", "missing"),
        ("device", "create", "--org", "org-acme", "--id", "web-01"),
        ("org", "create", "--id", "org-acme", "--name", "Again"),
    ],
    ids=["unknown-org", "token-unknown-device", "revoke-unknown-device", "duplicate-device", "duplicate-org"],
)
def test_errors_are_reported_without_a_token(
    engine: Engine, capsys: pytest.CaptureFixture[str], arguments: tuple[str, ...]
) -> None:
    admin(engine, capsys, "org", "create", "--id", "org-acme", "--name", "ACME")
    admin(engine, capsys, "device", "create", "--org", "org-acme", "--id", "web-01")

    code, out, err = admin(engine, capsys, *arguments)

    assert code == 1
    assert out == ""
    assert err.startswith("error: ")


def test_devices_are_looked_up_within_the_organization(engine: Engine, capsys: pytest.CaptureFixture[str]) -> None:
    for organization in ("org-a", "org-b"):
        admin(engine, capsys, "org", "create", "--id", organization, "--name", organization)
    admin(engine, capsys, "device", "create", "--org", "org-a", "--id", "web-01")

    code, out, _ = admin(engine, capsys, "device", "token", "--org", "org-b", "--id", "web-01")

    assert (code, out) == (1, "")


def test_new_device_has_not_been_seen(engine: Engine, capsys: pytest.CaptureFixture[str]) -> None:
    admin(engine, capsys, "org", "create", "--id", "org-acme", "--name", "ACME")
    admin(engine, capsys, "device", "create", "--org", "org-acme", "--id", "web-01")
    with Session(engine) as session:
        device = session.scalar(select(DeviceRecord).where(DeviceRecord.external_id == "web-01"))
    assert device is not None and device.last_seen_at is None


def test_concurrent_change_is_reported_without_a_traceback(
    engine: Engine, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    admin(engine, capsys, "org", "create", "--id", "org-acme", "--name", "ACME")
    admin(engine, capsys, "device", "create", "--org", "org-acme", "--id", "web-01")

    def conflicting(*_arguments: object) -> str:
        raise IntegrityError("INSERT INTO agent_tokens", {}, Exception("unique violation"))

    monkeypatch.setattr(sleep_api.admin, "issue_token", conflicting)
    code, out, err = admin(engine, capsys, "device", "token", "--org", "org-acme", "--id", "web-01")

    assert (code, out) == (1, "")
    assert err.startswith("error: a concurrent change")
