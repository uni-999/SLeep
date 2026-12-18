"""Administration commands: organizations, analyst accounts, devices and agent tokens.

    python -m sleep_api.admin org create --id org-acme --name "ACME"
    python -m sleep_api.admin user create --org org-acme --email anna@acme.example --name "Анна" --role admin
    python -m sleep_api.admin user password --email anna@acme.example      # new random password
    python -m sleep_api.admin user disable --email anna@acme.example
    python -m sleep_api.admin user enable --email anna@acme.example
    python -m sleep_api.admin user check     # warn when nobody can sign in
    python -m sleep_api.admin device create --org org-acme --id prod-web-01
    python -m sleep_api.admin device token --org org-acme --id prod-web-01
    python -m sleep_api.admin device revoke --org org-acme --id prod-web-01

``device create`` and ``device token`` print the new agent token on stdout
and nothing else, so it can be piped into the agent's token file. It is shown
only once: the database keeps its SHA-256. Issuing a token revokes the
device's previous one.

``user create`` and ``user password`` print a generated password on stdout,
shown once; with ``--password-stdin`` they read it from stdin instead and
print nothing. Setting a password unlocks the account and ends its
sessions. Messages go to stderr.
"""

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import auth
from .agent import generate_token, hash_token
from .db_models import AgentTokenRecord, DeviceRecord, OrganizationRecord


class AdminError(Exception):
    """A command cannot be carried out; the message is for the operator."""


def create_organization(session: Session, organization_id: str, name: str) -> None:
    if session.get(OrganizationRecord, organization_id) is not None:
        raise AdminError(f"Organization {organization_id} already exists")
    session.add(OrganizationRecord(id=organization_id, name=name))
    session.commit()


def create_device(
    session: Session,
    organization_id: str,
    device_id: str,
    *,
    name: str | None = None,
    role: str = "",
) -> str:
    """Register a device and return its first agent token.

    Platform, address and last_seen_at stay empty until the first snapshot:
    a device that never reported must not look recently seen.
    """
    if session.get(OrganizationRecord, organization_id) is None:
        raise AdminError(f"Organization {organization_id} does not exist")
    if _device(session, organization_id, device_id) is not None:
        raise AdminError(f"Device {device_id} already exists in {organization_id}")
    session.add(
        DeviceRecord(
            organization_id=organization_id,
            external_id=device_id,
            name=name or device_id,
            platform="",
            role=role,
            address="",
                last_seen_at=None,
        )
    )
    session.flush()
    return issue_token(session, organization_id, device_id)


def issue_token(session: Session, organization_id: str, device_id: str) -> str:
    """Issue a new agent token for the device, revoking the previous one."""
    device = _require_device(session, organization_id, device_id)
    _revoke_active(session, device)
    token = generate_token()
    session.add(
        AgentTokenRecord(
            organization_id=organization_id,
            device_id=device.id,
            token_hash=hash_token(token),
        )
    )
    session.commit()
    return token


def revoke_tokens(session: Session, organization_id: str, device_id: str) -> int:
    """Revoke the device's active token. Returns how many were revoked."""
    device = _require_device(session, organization_id, device_id)
    revoked = _revoke_active(session, device)
    session.commit()
    return revoked


def _revoke_active(session: Session, device: DeviceRecord) -> int:
    result = session.execute(
        update(AgentTokenRecord)
        .where(
            AgentTokenRecord.organization_id == device.organization_id,
            AgentTokenRecord.device_id == device.id,
            AgentTokenRecord.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(UTC))
    )
    # The partial unique index allows one active token per device, so the
    # revocation must reach the database before a new token is inserted.
    session.flush()
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


def _device(session: Session, organization_id: str, device_id: str) -> DeviceRecord | None:
    return session.scalar(
        select(DeviceRecord).where(
            DeviceRecord.organization_id == organization_id,
            DeviceRecord.external_id == device_id,
        )
    )


def _require_device(session: Session, organization_id: str, device_id: str) -> DeviceRecord:
    device = _device(session, organization_id, device_id)
    if device is None:
        raise AdminError(f"Device {device_id} does not exist in {organization_id}")
    return device


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m sleep_api.admin", description="SLeep administration")
    objects = parser.add_subparsers(dest="object", required=True)

    org = objects.add_parser("org", help="organizations").add_subparsers(dest="command", required=True)
    org_create = org.add_parser("create", help="create an organization")
    org_create.add_argument("--id", required=True, dest="organization_id")
    org_create.add_argument("--name", required=True)

    user = objects.add_parser("user", help="analyst accounts").add_subparsers(dest="command", required=True)
    user_create = user.add_parser("create", help="create an account and print its password")
    user_create.add_argument("--org", required=True, dest="organization_id")
    user_create.add_argument("--email", required=True)
    user_create.add_argument("--name", required=True)
    user_create.add_argument("--role", choices=["admin", "analyst"], default="analyst")
    user_password = user.add_parser("password", help="set a new password (unlocks, ends sessions)")
    user_disable = user.add_parser("disable", help="deactivate the account and end its sessions")
    user_enable = user.add_parser("enable", help="reactivate the account")
    user.add_parser("check", help="warn on stderr when no account can sign in (always exits 0)")
    for command in (user_password, user_disable, user_enable):
        command.add_argument("--email", required=True)
    for command in (user_create, user_password):
        command.add_argument(
            "--password-stdin", action="store_true", help="read the password from stdin instead of generating one"
        )

    device = objects.add_parser("device", help="devices and their agent tokens").add_subparsers(
        dest="command", required=True
    )
    device_create = device.add_parser("create", help="register a device and print its agent token")
    device_token = device.add_parser("token", help="issue a new agent token (revokes the previous one)")
    device_revoke = device.add_parser("revoke", help="revoke the device's agent token")
    for command in (device_create, device_token, device_revoke):
        command.add_argument("--org", required=True, dest="organization_id")
        command.add_argument("--id", required=True, dest="device_id")
    device_create.add_argument("--name", help="display name (default: the id)")
    device_create.add_argument("--role", default="", help="what the device is for, e.g. 'Веб-приложение'")
    return parser


def run(arguments: Sequence[str], session: Session) -> int:
    options = build_parser().parse_args(arguments)
    try:
        if options.object == "org":
            create_organization(session, options.organization_id, options.name)
            print(f"Organization {options.organization_id} created", file=sys.stderr)
        elif options.object == "user":
            run_user_command(session, options)
        elif options.command == "create":
            token = create_device(
                session, options.organization_id, options.device_id, name=options.name, role=options.role
            )
            print(f"Device {options.device_id} created. Agent token (shown once):", file=sys.stderr)
            print(token)
        elif options.command == "token":
            token = issue_token(session, options.organization_id, options.device_id)
            print(f"New agent token for {options.device_id} (shown once; the previous one is revoked):", file=sys.stderr)
            print(token)
        else:
            revoked = revoke_tokens(session, options.organization_id, options.device_id)
            print(f"Revoked {revoked} token(s) of {options.device_id}", file=sys.stderr)
    except (AdminError, auth.AuthError) as error:
        session.rollback()
        print(f"error: {error}", file=sys.stderr)
        return 1
    except IntegrityError:
        # Another command changed the same organization, device or token at
        # the same moment (e.g. two concurrent `device token` runs): the
        # database constraints rejected this one.
        session.rollback()
        print("error: a concurrent change conflicted with this command; run it again", file=sys.stderr)
        return 1
    return 0


NOBODY_CAN_SIGN_IN = """\
warning: no account can sign in: no active user has a password.
Existing users get one with
    docker compose exec api python -m sleep_api.admin user password --email <e-mail>
or create an administrator with
    docker compose exec api python -m sleep_api.admin user create --org <org> --email <e-mail> --name <name> --role admin
(docs/self-hosting.md, "Analyst accounts")."""


def run_user_command(session: Session, options: argparse.Namespace) -> None:
    if options.command == "check":
        if auth.users_who_can_sign_in(session) == 0:
            print(NOBODY_CAN_SIGN_IN, file=sys.stderr)
        return
    if options.command in ("create", "password"):
        password = sys.stdin.readline().rstrip("\n") if options.password_stdin else auth.generate_password()
    if options.command == "create":
        auth.create_user(
            session, options.organization_id, options.email, options.name, options.role, password=password
        )
        print(f"User {options.email} created", file=sys.stderr)
    else:
        user = auth.find_user(session, options.email)
        if user is None:
            raise AdminError(f"User {options.email} does not exist")
        if options.command == "password":
            auth.set_password(session, user, password)
            print(f"New password for {options.email} set; the account's sessions are ended", file=sys.stderr)
        else:
            auth.set_disabled(session, user, options.command == "disable")
            print(f"User {options.email} {options.command}d", file=sys.stderr)
            return
    if options.password_stdin:
        return
    print("Password (shown once):", file=sys.stderr)
    print(password)


def main() -> None:
    from .database import SessionLocal

    with SessionLocal() as session:
        sys.exit(run(sys.argv[1:], session))


if __name__ == "__main__":
    main()
