import os
from pathlib import Path
import subprocess
import sys

import pytest
from sqlalchemy import create_engine, text


SERVICE_ROOT = Path(__file__).resolve().parents[1]


def run_alembic(database_url: str, *arguments: str) -> None:
    environment = os.environ.copy()
    environment["SLEEP_DATABASE_URL"] = database_url
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", "alembic.ini", *arguments],
        cwd=SERVICE_ROOT,
        env=environment,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.fail(f"alembic {' '.join(arguments)} failed:\n{result.stdout}\n{result.stderr}")


def test_migration_chain_on_sqlite(tmp_path: Path) -> None:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'migrations.db'}"

    run_alembic(database_url, "upgrade", "head")
    run_alembic(database_url, "check")
    run_alembic(database_url, "downgrade", "base")


def test_cve_counter_downgrade_restores_values(tmp_path: Path) -> None:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'counters.db'}"
    run_alembic(database_url, "upgrade", "head")

    engine = create_engine(database_url)
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO organizations (id, name, created_at) VALUES ('org-a', 'A', CURRENT_TIMESTAMP)")
        )
        connection.execute(
            text(
                "INSERT INTO devices (id, organization_id, external_id, name, platform, role, address,"
                " last_seen_at, created_at, updated_at)"
                " VALUES ('device-1', 'org-a', 'web-01', 'web-01', 'Ubuntu', 'web', '10.0.0.1',"
                " CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            )
        )
        for index, severity in enumerate(["critical", "high", "critical"]):
            connection.execute(
                text(
                    "INSERT INTO cve_findings (id, organization_id, device_id, cve_id, title, component,"
                    " installed_version, fixed_version, severity, cvss_score, epss_probability, exposure,"
                    " confidence, evidence, recommended_action, detected_at, updated_at)"
                    " VALUES (:id, 'org-a', 'device-1', :cve_id, 'title', 'component', '1.0', NULL,"
                    " :severity, 5.0, 0.1, 'internal', 0.9, '[]', 'update', CURRENT_TIMESTAMP,"
                    " CURRENT_TIMESTAMP)"
                ),
                {"id": f"finding-{index}", "cve_id": f"CVE-2026-000{index}", "severity": severity},
            )
    engine.dispose()

    run_alembic(database_url, "downgrade", "20260916_0003")

    with engine.connect() as connection:
        counters = connection.execute(
            text("SELECT cve_count, critical_cve_count FROM devices WHERE id = 'device-1'")
        ).one()
    engine.dispose()
    assert tuple(counters) == (3, 2)


def test_last_seen_downgrade_fills_devices_that_never_reported(tmp_path: Path) -> None:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'last-seen.db'}"
    run_alembic(database_url, "upgrade", "head")

    engine = create_engine(database_url)
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO organizations (id, name, created_at) VALUES ('org-a', 'A', CURRENT_TIMESTAMP)")
        )
        connection.execute(
            text(
                "INSERT INTO devices (id, organization_id, external_id, name, platform, role, address,"
                " last_seen_at, created_at, updated_at)"
                " VALUES ('device-1', 'org-a', 'web-01', 'web-01', '', '', '',"
                " NULL, '2026-12-01 10:00:00', CURRENT_TIMESTAMP)"
            )
        )
    engine.dispose()

    run_alembic(database_url, "downgrade", "20261011_0004")

    with engine.connect() as connection:
        last_seen = connection.execute(text("SELECT last_seen_at FROM devices WHERE id = 'device-1'")).scalar_one()
    engine.dispose()
    assert str(last_seen).startswith("2026-12-01 10:00:00")


def test_risk_migration_recomputes_and_restores(tmp_path: Path) -> None:
    database_url = f"sqlite+pysqlite:///{tmp_path / 'risk.db'}"
    run_alembic(database_url, "upgrade", "20261208_0006")

    engine = create_engine(database_url)
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO organizations (id, name, created_at) VALUES ('org-a', 'A', CURRENT_TIMESTAMP)")
        )
        connection.execute(
            text(
                "INSERT INTO devices (id, organization_id, external_id, name, platform, role, address,"
                " risk_score, last_seen_at, created_at, updated_at, match_status, matched_knowledge_version)"
                " VALUES ('device-1', 'org-a', 'web-01', 'web-01', '', '', '', 0, CURRENT_TIMESTAMP,"
                " CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'ok', '2026-12-01 10:00:00')"
            )
        )
        for index, (priority, resolved) in enumerate([(30, None), (79, None), (95, "2026-12-02 10:00:00")]):
            connection.execute(
                text(
                    "INSERT INTO cve_findings (id, organization_id, device_id, cve_id, title, component,"
                    " installed_version, severity, confidence, evidence, recommended_action, detected_at,"
                    " updated_at, priority_score, resolved_at)"
                    " VALUES (:id, 'org-a', 'device-1', :cve_id, 't', 'c', '1', 'high', 0.9, '[]', 'u',"
                    " CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, :priority, :resolved)"
                ),
                {"id": f"f-{index}", "cve_id": f"CVE-2026-000{index}", "priority": priority, "resolved": resolved},
            )
    engine.dispose()

    # Upgrade: the matcher is made to recompute every device.
    run_alembic(database_url, "upgrade", "head")
    with engine.connect() as connection:
        version = connection.execute(text("SELECT matched_knowledge_version FROM devices")).scalar_one()
    assert version is None

    # Downgrade: the stored score is the highest active priority.
    run_alembic(database_url, "downgrade", "20261208_0006")
    with engine.connect() as connection:
        risk = connection.execute(text("SELECT risk_score FROM devices")).scalar_one()
    engine.dispose()
    assert risk == 79


@pytest.mark.postgres
def test_migration_chain_on_postgres() -> None:
    database_url = os.getenv("SLEEP_TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("SLEEP_TEST_DATABASE_URL is not configured")

    run_alembic(database_url, "upgrade", "head")
    run_alembic(database_url, "check")
    run_alembic(database_url, "downgrade", "base")


def test_auth_migration_prepares_existing_users(tmp_path: Path) -> None:
    """0008: existing users get an external id, a lower-case e-mail and a known role."""
    database_url = f"sqlite+pysqlite:///{tmp_path / 'users.db'}"
    run_alembic(database_url, "upgrade", "20261208_0007")

    engine = create_engine(database_url)
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO organizations (id, name, created_at) VALUES ('org-a', 'A', CURRENT_TIMESTAMP)")
        )
        connection.execute(
            text(
                "INSERT INTO users (id, organization_id, email, display_name, role, created_at)"
                " VALUES ('user-1', 'org-a', 'SOC@Example.Local', 'SOC', 'soc_analyst', CURRENT_TIMESTAMP)"
            )
        )
    engine.dispose()

    run_alembic(database_url, "upgrade", "head")
    with engine.connect() as connection:
        user = connection.execute(
            text("SELECT public_id, email, role, password_hash, failed_logins FROM users WHERE id = 'user-1'")
        ).one()
    engine.dispose()
    assert user.public_id.startswith("usr-")
    assert (user.email, user.role, user.password_hash, user.failed_logins) == ("soc@example.local", "analyst", None, 0)

    run_alembic(database_url, "downgrade", "20261208_0007")


def test_auth_migration_refuses_duplicate_logins(tmp_path: Path) -> None:
    """E-mails become logins: duplicates across organizations or by case are listed, not crashed on."""
    database_url = f"sqlite+pysqlite:///{tmp_path / 'duplicates.db'}"
    run_alembic(database_url, "upgrade", "20261208_0007")

    engine = create_engine(database_url)
    with engine.begin() as connection:
        for org in ("org-a", "org-b"):
            connection.execute(
                text("INSERT INTO organizations (id, name, created_at) VALUES (:id, :id, CURRENT_TIMESTAMP)"),
                {"id": org},
            )
        for user_id, org, email in (("u1", "org-a", "Soc@Example.Local"), ("u2", "org-b", "soc@example.local")):
            connection.execute(
                text(
                    "INSERT INTO users (id, organization_id, email, display_name, role, created_at)"
                    " VALUES (:id, :org, :email, 'SOC', 'soc_analyst', CURRENT_TIMESTAMP)"
                ),
                {"id": user_id, "org": org, "email": email},
            )
    engine.dispose()

    environment = os.environ.copy()
    environment["SLEEP_DATABASE_URL"] = database_url
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "head"],
        cwd=SERVICE_ROOT,
        env=environment,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "soc@example.local (2)" in result.stderr
