from datetime import UTC, datetime, timedelta
from functools import cache

from sqlalchemy import select
from sqlalchemy.orm import Session

from .agent import snapshot_content_hash
from .auth import hash_password, new_user_public_id
from .database import SessionLocal
from .db_models import (
    DeviceRecord,
    InventorySnapshotRecord,
    OrganizationRecord,
    SecurityEventRecord,
    UserRecord,
)
from .models import InventorySnapshot


DEMO_ORGANIZATION_ID = "org-demo"
# Demo accounts for local runs only (SLEEP_SEED_DEMO=true): the password is
# public, so a real installation never seeds them.
DEMO_ADMIN_EMAIL = "admin@sleep.local"
DEMO_ANALYST_EMAIL = "analyst@sleep.local"
DEMO_PASSWORD = "sleep-local-demo"


def demo_snapshot(collected_at: datetime) -> InventorySnapshot:
    """Snapshot of prod-web-01 in the agent's format (schema version 1).

    Ubuntu 22.04 packages with their source packages: matching uses the source
    name and version (openssh, not openssh-server). openssh 1:8.9p1-3ubuntu0.7
    is affected by CVE-2024-6387 (fixed in 1:8.9p1-3ubuntu0.10).
    """
    packages = [
        ("openssh-server", "1:8.9p1-3ubuntu0.7", "openssh", "1:8.9p1-3ubuntu0.7", "amd64"),
        ("openssh-client", "1:8.9p1-3ubuntu0.7", "openssh", "1:8.9p1-3ubuntu0.7", "amd64"),
        ("openssh-sftp-server", "1:8.9p1-3ubuntu0.7", "openssh", "1:8.9p1-3ubuntu0.7", "amd64"),
        ("libssl3", "3.0.2-0ubuntu1.15", "openssl", "3.0.2-0ubuntu1.15", "amd64"),
        ("openssl", "3.0.2-0ubuntu1.15", "openssl", "3.0.2-0ubuntu1.15", "amd64"),
        ("bash", "5.1-6ubuntu1.1", "bash", "5.1-6ubuntu1.1", "amd64"),
        ("tzdata", "2024a-0ubuntu0.22.04", "tzdata", "2024a-0ubuntu0.22.04", "all"),
    ]
    return InventorySnapshot.model_validate(
        {
            "schema_version": 1,
            "agent_version": "0.1.0",
            "collected_at": collected_at,
            "host": {"hostname": "prod-web-01", "machine_id": None, "addresses": ["10.24.3.18"]},
            "os": {
                "id": "ubuntu",
                "version_id": "22.04",
                "version_codename": "jammy",
                "pretty_name": "Ubuntu 22.04.4 LTS",
                "kernel": "5.15.0-105-generic",
                "arch": "amd64",
            },
            "packages": [
                {"name": name, "version": version, "source_name": source, "source_version": source_version, "arch": arch}
                for name, version, source, source_version, arch in packages
            ],
        }
    )


@cache
def demo_password_hash() -> str:
    """Hashed once per process: argon2 is slow on purpose, and tests seed often."""
    return hash_password(DEMO_PASSWORD)


def seed_demo(session: Session) -> bool:
    if session.scalar(select(OrganizationRecord.id).where(OrganizationRecord.id == DEMO_ORGANIZATION_ID)):
        return False

    now = datetime.now(UTC)
    organization = OrganizationRecord(id=DEMO_ORGANIZATION_ID, name="Demo organization")
    admin = UserRecord(
        public_id=new_user_public_id(),
        organization_id=DEMO_ORGANIZATION_ID,
        email=DEMO_ADMIN_EMAIL,
        display_name="Администратор SOC",
        role="admin",
        password_hash=demo_password_hash(),
    )
    analyst = UserRecord(
        public_id=new_user_public_id(),
        organization_id=DEMO_ORGANIZATION_ID,
        email=DEMO_ANALYST_EMAIL,
        display_name="Аналитик SOC",
        role="analyst",
        password_hash=demo_password_hash(),
    )
    web_device = DeviceRecord(
        organization_id=DEMO_ORGANIZATION_ID,
        external_id="prod-web-01",
        name="prod-web-01",
        platform="Ubuntu 22.04.4 LTS",
        role="Веб-приложение",
        address="10.24.3.18",
        last_seen_at=now - timedelta(seconds=18),
    )
    database_device = DeviceRecord(
        organization_id=DEMO_ORGANIZATION_ID,
        external_id="finance-db-01",
        name="finance-db-01",
        platform="Windows Server 2022",
        role="База данных",
        address="10.24.8.4",
        last_seen_at=now - timedelta(seconds=31),
    )
    session.add(organization)
    session.flush()
    session.add_all([admin, analyst, web_device, database_device])
    session.flush()

    snapshot = demo_snapshot(collected_at=now - timedelta(minutes=24))
    session.add(
        InventorySnapshotRecord(
            organization_id=DEMO_ORGANIZATION_ID,
            device_id=web_device.id,
            content_hash=snapshot_content_hash(snapshot),
            schema_version=snapshot.schema_version,
            inventory=snapshot.model_dump(mode="json"),
            collected_at=snapshot.collected_at,
            created_at=snapshot.collected_at,
        )
    )
    # No CVE findings here: they are created by matching the snapshot against
    # the vulnerability knowledge base (docs/cve-minimum.md, step 2).
    session.add(
        SecurityEventRecord(
            organization_id=DEMO_ORGANIZATION_ID,
            device_id=web_device.id,
            external_id="evt-01842",
            event_type="auth",
            severity="high",
            title="Серия неуспешных SSH-входов",
            summary="Попытки входа под root и deploy с одного внешнего адреса.",
            actor="185.17.42.91",
            correlation_key="auth:failed:185.17.42.91:root,deploy",
            first_seen_at=now - timedelta(minutes=5),
            last_seen_at=now - timedelta(minutes=2),
            record_count=487,
            raw_record_refs=["lake://demo/auth/1842"],
        )
    )
    session.commit()
    return True


def main() -> None:
    with SessionLocal() as session:
        created = seed_demo(session)
    print("Demo data created" if created else "Demo data already exists")


if __name__ == "__main__":
    main()
