"""Analyst sign-in, sessions, the account and organization administration.

The organization and the role come from the session cookie (CLAUDE.md,
invariant 2); X-Organization-ID is ignored.
"""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from sleep_api import auth
from sleep_api.admin import run as admin_run
from sleep_api.db_models import UserRecord, UserSessionRecord
from sleep_api.seed import DEMO_ADMIN_EMAIL, DEMO_ANALYST_EMAIL, DEMO_PASSWORD
from support import CSRF, sign_in_as

Api = tuple[TestClient, sessionmaker[Session]]


def cookie(token: str) -> dict[str, str]:
    return {"Cookie": f"{auth.SESSION_COOKIE}={token}", **CSRF}


def login(client: TestClient, email: str, password: str = DEMO_PASSWORD) -> str:
    response = client.post("/v1/auth/login", json={"email": email, "password": password}, headers=CSRF)
    assert response.status_code == 200, response.text
    token = response.cookies[auth.SESSION_COOKIE]
    assert auth.is_well_formed_session_token(token)
    return token


# Sign-in --------------------------------------------------------------------------


def test_login_sets_a_session_cookie_and_returns_the_account(api: Api) -> None:
    client, _ = api
    response = client.post(
        "/v1/auth/login", json={"email": " Admin@Sleep.Local ", "password": DEMO_PASSWORD}, headers=CSRF
    )

    assert response.status_code == 200
    account = response.json()
    assert (account["email"], account["role"], account["organization"]["id"]) == (
        DEMO_ADMIN_EMAIL,
        "admin",
        "org-demo",
    )
    assert account["id"].startswith("usr-")
    set_cookie = response.headers["set-cookie"].lower()
    assert "httponly" in set_cookie and "samesite=strict" in set_cookie and "path=/" in set_cookie

    token = response.cookies[auth.SESSION_COOKIE]
    me = client.get("/v1/account", headers=cookie(token))
    assert me.status_code == 200 and me.json()["last_login_at"] is not None


def test_login_requires_the_csrf_header(api: Api) -> None:
    client, _ = api
    response = client.post("/v1/auth/login", json={"email": DEMO_ADMIN_EMAIL, "password": DEMO_PASSWORD})
    assert response.status_code == 403


@pytest.mark.parametrize(
    ("email", "password"),
    [(DEMO_ADMIN_EMAIL, "wrong-password"), ("nobody@sleep.local", DEMO_PASSWORD)],
)
def test_wrong_credentials_get_the_same_answer(api: Api, email: str, password: str) -> None:
    client, _ = api
    response = client.post("/v1/auth/login", json={"email": email, "password": password}, headers=CSRF)
    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid e-mail or password"}
    assert auth.SESSION_COOKIE not in response.cookies


def test_repeated_failures_lock_the_account_without_revealing_it(api: Api) -> None:
    client, sessions = api
    for _ in range(auth.MAX_FAILED_LOGINS):
        bad = {"email": DEMO_ANALYST_EMAIL, "password": "wrong-password"}
        assert client.post("/v1/auth/login", json=bad, headers=CSRF).status_code == 401

    good = {"email": DEMO_ANALYST_EMAIL, "password": DEMO_PASSWORD}
    locked = client.post("/v1/auth/login", json=good, headers=CSRF)
    # The same answer as a wrong password: a lock does not reveal the e-mail.
    assert locked.status_code == 401
    assert locked.json() == {"detail": "Invalid e-mail or password"}
    with sessions() as session:
        user = auth.find_user(session, DEMO_ANALYST_EMAIL)
        assert user is not None and user.locked_until is not None
        user.locked_until = auth.now_utc() - timedelta(seconds=1)
        session.commit()
    assert client.post("/v1/auth/login", json=good, headers=CSRF).status_code == 200


def test_too_many_failures_from_one_address_are_refused(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    """Password spraying: one password against many e-mails from one address."""
    client, _ = api
    monkeypatch.setattr(auth.login_throttle, "limit", 3)
    for index in range(3):
        sprayed = {"email": f"user{index}@sleep.local", "password": DEMO_PASSWORD}
        assert client.post("/v1/auth/login", json=sprayed, headers=CSRF).status_code == 401

    good = {"email": DEMO_ANALYST_EMAIL, "password": DEMO_PASSWORD}
    throttled = client.post("/v1/auth/login", json=good, headers=CSRF)
    assert throttled.status_code == 429
    assert 0 < int(throttled.headers["retry-after"]) <= auth.LOGIN_WINDOW.total_seconds()

    # Another address is not affected.
    other = client.post("/v1/auth/login", json=good, headers={**CSRF, "X-Forwarded-For": "203.0.113.7"})
    assert other.status_code == 200


def test_signing_in_again_ends_the_previous_session(api: Api) -> None:
    client, _ = api
    first = login(client, DEMO_ANALYST_EMAIL)
    response = client.post(
        "/v1/auth/login",
        json={"email": DEMO_ADMIN_EMAIL, "password": DEMO_PASSWORD},
        headers=cookie(first),
    )
    assert response.status_code == 200
    second = response.cookies[auth.SESSION_COOKIE]
    assert client.get("/v1/account", headers=cookie(first)).status_code == 401
    assert client.get("/v1/account", headers=cookie(second)).json()["email"] == DEMO_ADMIN_EMAIL


def test_finished_sessions_are_deleted_after_the_retention_period(api: Api) -> None:
    client, sessions = api
    old = login(client, DEMO_ANALYST_EMAIL)
    recent = login(client, DEMO_ANALYST_EMAIL)
    with sessions() as session:
        long_ago = auth.now_utc() - auth.SESSION_RETENTION - timedelta(days=1)
        for token, revoked_at in ((old, long_ago), (recent, auth.now_utc())):
            record = session.scalar(
                select(UserSessionRecord).where(UserSessionRecord.token_hash == auth.hash_session_token(token))
            )
            assert record is not None
            record.revoked_at = revoked_at
        session.commit()

    login(client, DEMO_ANALYST_EMAIL)
    with sessions() as session:
        hashes = set(session.scalars(select(UserSessionRecord.token_hash)).all())
    assert auth.hash_session_token(old) not in hashes
    assert auth.hash_session_token(recent) in hashes


def test_a_correct_password_resets_the_failure_counter(api: Api) -> None:
    client, sessions = api
    bad = {"email": DEMO_ANALYST_EMAIL, "password": "wrong-password"}
    for _ in range(auth.MAX_FAILED_LOGINS - 1):
        client.post("/v1/auth/login", json=bad, headers=CSRF)
    login(client, DEMO_ANALYST_EMAIL)
    with sessions() as session:
        user = auth.find_user(session, DEMO_ANALYST_EMAIL)
        assert user is not None and user.failed_logins == 0


def test_an_account_without_a_password_cannot_sign_in(api: Api) -> None:
    client, sessions = api
    with sessions() as session:
        auth.create_user(session, "org-demo", "new@sleep.local", "New")
    response = client.post("/v1/auth/login", json={"email": "new@sleep.local", "password": "x" * 12}, headers=CSRF)
    assert response.status_code == 401


# Sessions ---------------------------------------------------------------------------


def test_requests_without_a_valid_session_are_rejected(api: Api) -> None:
    client, _ = api
    for headers in ({}, cookie("not-a-token"), cookie("sls_" + "A" * 43)):
        assert client.get("/v1/devices", headers=headers).status_code == 401
    assert client.get("/v1/knowledge-base/status").status_code == 401


def test_the_organization_header_is_ignored(api: Api) -> None:
    client, _ = api
    token = login(client, DEMO_ANALYST_EMAIL)

    # A plain client: SessionClient would turn the header into a session.
    plain = TestClient(client.app)
    spoofed = plain.get("/v1/devices", headers={**cookie(token), "X-Organization-ID": "org-other"})
    assert {device["id"] for device in spoofed.json()} == {"prod-web-01", "finance-db-01"}
    # The header alone is no credential.
    assert plain.get("/v1/devices", headers={"X-Organization-ID": "org-demo"}).status_code == 401


def test_changes_need_the_csrf_header(api: Api) -> None:
    client, _ = api
    token = login(client, DEMO_ANALYST_EMAIL)
    response = client.post(
        "/v1/devices/prod-web-01/cves/CVE-2024-6387/probes",
        json={"probe": "safe"},
        headers={"Cookie": f"{auth.SESSION_COOKIE}={token}"},
    )
    assert response.status_code == 403
    assert client.get("/v1/devices", headers={"Cookie": f"{auth.SESSION_COOKIE}={token}"}).status_code == 200


def test_logout_ends_the_session(api: Api) -> None:
    client, _ = api
    token = login(client, DEMO_ANALYST_EMAIL)

    response = client.post("/v1/auth/logout", headers=cookie(token))
    assert response.status_code == 204
    assert 'sleep_session=""' in response.headers["set-cookie"] or "max-age=0" in response.headers["set-cookie"].lower()
    assert client.get("/v1/account", headers=cookie(token)).status_code == 401
    # Signing out twice, or without a session, is harmless.
    assert client.post("/v1/auth/logout", headers=CSRF).status_code == 204


@pytest.mark.parametrize("expiry", ["idle", "max_age", "revoked"])
def test_sessions_expire(api: Api, expiry: str) -> None:
    client, sessions = api
    token = login(client, DEMO_ANALYST_EMAIL)
    with sessions() as session:
        record = session.scalar(
            select(UserSessionRecord).where(UserSessionRecord.token_hash == auth.hash_session_token(token))
        )
        assert record is not None
        now = auth.now_utc()
        if expiry == "idle":
            record.last_seen_at = now - auth.SESSION_IDLE - timedelta(seconds=1)
        elif expiry == "max_age":
            record.expires_at = now - timedelta(seconds=1)
        else:
            record.revoked_at = now
        session.commit()
    assert client.get("/v1/account", headers=cookie(token)).status_code == 401


def test_only_the_session_hash_is_stored(api: Api) -> None:
    client, sessions = api
    token = login(client, DEMO_ANALYST_EMAIL)
    with sessions() as session:
        hashes = session.scalars(select(UserSessionRecord.token_hash)).all()
    assert auth.hash_session_token(token) in hashes and token not in hashes


def test_database_rejects_a_session_for_a_user_of_another_organization(api: Api) -> None:
    client, sessions = api
    sign_in_as(sessions, "org-other")
    with sessions() as session:
        user = auth.find_user(session, DEMO_ANALYST_EMAIL)
        assert user is not None
        session.add(
            UserSessionRecord(
                public_id=auth.new_session_public_id(),
                organization_id="org-other",
                user_id=user.id,
                token_hash="0" * 64,
                expires_at=auth.now_utc() + timedelta(days=1),
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()


# The account ------------------------------------------------------------------------


def test_profile_can_be_renamed(api: Api) -> None:
    client, _ = api
    token = login(client, DEMO_ANALYST_EMAIL)
    response = client.patch("/v1/account", json={"display_name": "  Анна  "}, headers=cookie(token))
    assert response.status_code == 200 and response.json()["display_name"] == "Анна"
    assert client.patch("/v1/account", json={"display_name": "   "}, headers=cookie(token)).status_code == 422


def test_password_change_ends_the_other_sessions(api: Api) -> None:
    client, _ = api
    current = login(client, DEMO_ANALYST_EMAIL)
    other = login(client, DEMO_ANALYST_EMAIL)
    new_password = "a-much-better-password"

    wrong = client.post(
        "/v1/account/password",
        json={"current_password": "wrong", "new_password": new_password},
        headers=cookie(current),
    )
    short = client.post(
        "/v1/account/password",
        json={"current_password": DEMO_PASSWORD, "new_password": "short"},
        headers=cookie(current),
    )
    assert (wrong.status_code, short.status_code) == (400, 400)

    changed = client.post(
        "/v1/account/password",
        json={"current_password": DEMO_PASSWORD, "new_password": new_password},
        headers=cookie(current),
    )
    assert changed.status_code == 204
    assert client.get("/v1/account", headers=cookie(current)).status_code == 200
    assert client.get("/v1/account", headers=cookie(other)).status_code == 401
    assert client.post(
        "/v1/auth/login", json={"email": DEMO_ANALYST_EMAIL, "password": DEMO_PASSWORD}, headers=CSRF
    ).status_code == 401
    login(client, DEMO_ANALYST_EMAIL, new_password)


def test_wrong_current_passwords_lock_the_account(api: Api) -> None:
    """A stolen session cannot guess the password without limit."""
    client, _ = api
    token = login(client, DEMO_ANALYST_EMAIL)
    change = {"current_password": "wrong-guess", "new_password": "a-much-better-password"}
    for _ in range(auth.MAX_FAILED_LOGINS):
        assert client.post("/v1/account/password", json=change, headers=cookie(token)).status_code == 400

    right = {"current_password": DEMO_PASSWORD, "new_password": "a-much-better-password"}
    locked = client.post("/v1/account/password", json=right, headers=cookie(token))
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 0
    good = {"email": DEMO_ANALYST_EMAIL, "password": DEMO_PASSWORD}
    assert client.post("/v1/auth/login", json=good, headers=CSRF).status_code == 401


def test_sessions_can_be_listed_and_ended(api: Api) -> None:
    client, _ = api
    current = login(client, DEMO_ANALYST_EMAIL)
    other = login(client, DEMO_ANALYST_EMAIL)
    foreign = login(client, DEMO_ADMIN_EMAIL)

    listed = client.get("/v1/account/sessions", headers=cookie(current)).json()
    assert len(listed) == 2 and sum(item["current"] for item in listed) == 1
    other_id = next(item["id"] for item in listed if not item["current"])
    foreign_id = next(item["id"] for item in client.get("/v1/account/sessions", headers=cookie(foreign)).json())

    assert client.delete(f"/v1/account/sessions/{foreign_id}", headers=cookie(current)).status_code == 404
    assert client.delete(f"/v1/account/sessions/{other_id}", headers=cookie(current)).status_code == 204
    assert client.get("/v1/account", headers=cookie(other)).status_code == 401
    assert client.get("/v1/account", headers=cookie(foreign)).status_code == 200

    current_id = next(item["id"] for item in listed if item["current"])
    ended = client.delete(f"/v1/account/sessions/{current_id}", headers=cookie(current))
    assert ended.status_code == 204 and auth.SESSION_COOKIE in ended.headers["set-cookie"]
    assert client.get("/v1/account", headers=cookie(current)).status_code == 401


# Organization administration --------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("GET", "/v1/users", None),
        ("PATCH", "/v1/users/usr-0000000000", {"active": False}),
        ("POST", "/v1/devices", {"id": "web-02"}),
        ("POST", "/v1/devices/prod-web-01/token", None),
        ("DELETE", "/v1/devices/prod-web-01/token", None),
    ],
)
def test_administration_needs_the_admin_role(api: Api, method: str, path: str, body: object) -> None:
    client, _ = api
    token = login(client, DEMO_ANALYST_EMAIL)
    response = client.request(method, path, json=body, headers=cookie(token))
    assert response.status_code == 403


def test_admin_registers_a_device_whose_agent_token_works(api: Api) -> None:
    client, _ = api
    token = login(client, DEMO_ADMIN_EMAIL)

    created = client.post("/v1/devices", json={"id": "web-02", "role": "Веб"}, headers=cookie(token))
    assert created.status_code == 201
    agent_token = created.json()["token"]
    duplicate = client.post("/v1/devices", json={"id": "web-02"}, headers=cookie(token))
    assert duplicate.status_code == 409
    assert client.post("/v1/devices", json={"id": "Bad Id"}, headers=cookie(token)).status_code == 422

    device = client.get("/v1/devices/web-02", headers=cookie(token)).json()
    assert device["agent_token_created_at"] is not None and device["last_seen_at"] is None

    snapshot = {
        "schema_version": 1,
        "agent_version": "test",
        "collected_at": "2026-12-18T00:00:00Z",
        "host": {"hostname": "web-02"},
        "os": {"id": "ubuntu", "version_id": "22.04"},
        "packages": [],
    }
    accepted = client.post("/v1/agent/snapshots", json=snapshot, headers={"Authorization": f"Bearer {agent_token}"})
    assert accepted.status_code == 202

    reissued = client.post("/v1/devices/web-02/token", headers=cookie(token))
    assert reissued.status_code == 200 and reissued.json()["token"] != agent_token
    old = client.post("/v1/agent/snapshots", json=snapshot, headers={"Authorization": f"Bearer {agent_token}"})
    assert old.status_code == 401

    assert client.delete("/v1/devices/web-02/token", headers=cookie(token)).status_code == 204
    assert client.get("/v1/devices/web-02", headers=cookie(token)).json()["agent_token_created_at"] is None
    assert client.post("/v1/devices/missing/token", headers=cookie(token)).status_code == 404


def test_admin_manages_the_accounts_of_their_organization_only(api: Api) -> None:
    client, sessions = api
    sign_in_as(sessions, "org-other")
    token = login(client, DEMO_ADMIN_EMAIL)
    analyst_session = login(client, DEMO_ANALYST_EMAIL)

    users = client.get("/v1/users", headers=cookie(token)).json()
    assert {user["email"] for user in users} == {DEMO_ADMIN_EMAIL, DEMO_ANALYST_EMAIL}
    analyst = next(user for user in users if user["email"] == DEMO_ANALYST_EMAIL)
    with sessions() as session:
        foreign = session.scalar(select(UserRecord).where(UserRecord.organization_id == "org-other"))
        assert foreign is not None
    assert client.patch(f"/v1/users/{foreign.public_id}", json={"active": False}, headers=cookie(token)).status_code == 404

    disabled = client.patch(f"/v1/users/{analyst['id']}", json={"active": False}, headers=cookie(token))
    assert disabled.status_code == 200 and disabled.json()["active"] is False
    assert client.get("/v1/account", headers=cookie(analyst_session)).status_code == 401
    assert client.post(
        "/v1/auth/login", json={"email": DEMO_ANALYST_EMAIL, "password": DEMO_PASSWORD}, headers=CSRF
    ).status_code == 401

    enabled = client.patch(f"/v1/users/{analyst['id']}", json={"active": True, "role": "admin"}, headers=cookie(token))
    assert enabled.json()["active"] is True and enabled.json()["role"] == "admin"
    login(client, DEMO_ANALYST_EMAIL)


def test_admin_cannot_demote_or_disable_themselves(api: Api) -> None:
    client, _ = api
    token = login(client, DEMO_ADMIN_EMAIL)
    me = client.get("/v1/account", headers=cookie(token)).json()
    for change in ({"role": "analyst"}, {"active": False}):
        assert client.patch(f"/v1/users/{me['id']}", json=change, headers=cookie(token)).status_code == 409
    assert client.patch(f"/v1/users/{me['id']}", json={"role": "admin"}, headers=cookie(token)).status_code == 200


# Admin CLI --------------------------------------------------------------------------


def test_cli_creates_accounts_and_resets_passwords(api: Api, capsys: pytest.CaptureFixture[str]) -> None:
    client, sessions = api
    with sessions() as session:
        code = admin_run(
            ["user", "create", "--org", "org-demo", "--email", "Lead@Sleep.Local", "--name", "Lead", "--role", "admin"],
            session,
        )
    password = capsys.readouterr().out.strip()
    assert code == 0 and len(password) >= auth.MIN_PASSWORD_LENGTH
    first = login(client, "lead@sleep.local", password)

    with sessions() as session:
        duplicate = admin_run(["user", "create", "--org", "org-demo", "--email", "lead@sleep.local", "--name", "X"], session)
        assert duplicate == 1
        assert admin_run(["user", "password", "--email", "lead@sleep.local"], session) == 0
    new_password = capsys.readouterr().out.strip()
    assert new_password and new_password != password
    assert client.get("/v1/account", headers=cookie(first)).status_code == 401
    login(client, "lead@sleep.local", new_password)

    with sessions() as session:
        assert admin_run(["user", "disable", "--email", "lead@sleep.local"], session) == 0
    response = client.post(
        "/v1/auth/login", json={"email": "lead@sleep.local", "password": new_password}, headers=CSRF
    )
    assert response.status_code == 401


def test_cli_warns_when_nobody_can_sign_in(api: Api, capsys: pytest.CaptureFixture[str]) -> None:
    _, sessions = api
    with sessions() as session:
        assert admin_run(["user", "check"], session) == 0
        assert capsys.readouterr().err == ""
        for email in (DEMO_ADMIN_EMAIL, DEMO_ANALYST_EMAIL):
            user = auth.find_user(session, email)
            assert user is not None
            user.password_hash = None
        session.commit()
        assert admin_run(["user", "check"], session) == 0
    assert "no account can sign in" in capsys.readouterr().err
