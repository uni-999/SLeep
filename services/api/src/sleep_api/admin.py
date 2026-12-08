"""Administration commands: organizations, devices and agent tokens.

    python -m sleep_api.admin org create --id org-acme --name "ACME"
    python -m sleep_api.admin device create --org org-acme --id prod-web-01
    python -m sleep_api.admin device token --org org-acme --id prod-web-01
    python -m sleep_api.admin device revoke --org org-acme --id prod-web-01

``device create`` and ``device token`` print the new agent token on stdout
and nothing else, so it can be piped into the agent's token file. It is shown
only once: the database keeps its SHA-256. Issuing a token revokes the
device's previous one. Messages go to stderr.
"""

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .agent import generate_token, hash_token
from .db_models import AgentTokenRecord, DeviceRecord, OrganizationRecord
from .models import DeviceStatus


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
            status=DeviceStatus.OFFLINE.value,
            risk_score=0,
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
    except AdminError as error:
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


def main() -> None:
    from .database import SessionLocal

    with SessionLocal() as session:
        sys.exit(run(sys.argv[1:], session))


if __name__ == "__main__":
    main()
