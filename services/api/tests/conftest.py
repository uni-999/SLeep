from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sleep_api import auth
from sleep_api.database import Base, get_session
from sleep_api.db_models import DeviceRecord
from sleep_api.main import app
from sleep_api.seed import seed_demo
from support import SessionClient, add_finding, memory_engine


@pytest.fixture(autouse=True)
def reset_login_throttle() -> Iterator[None]:
    """The per-address sign-in counter lives in memory: start every test clean."""
    auth.login_throttle.reset()
    yield
    auth.login_throttle.reset()


@pytest.fixture
def api() -> Iterator[tuple[TestClient, sessionmaker[Session]]]:
    """The API on an in-memory SQLite database with the demo seed.

    The seed has no CVE findings (they come from matching), so the fixture
    adds one test finding, CVE-2024-6387 on prod-web-01, for the read and
    probe tests.
    """
    engine = memory_engine()
    testing_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with testing_sessions() as session:
        seed_demo(session)
        web = session.scalar(select(DeviceRecord).where(DeviceRecord.external_id == "prod-web-01"))
        assert web is not None
        add_finding(session, web, "CVE-2024-6387", "high", cvss_score=8.1, component="openssh")
        session.commit()

    def override_session() -> Iterator[Session]:
        with testing_sessions() as session:
            yield session

    app.dependency_overrides[get_session] = override_session
    with SessionClient(app, testing_sessions) as client:
        yield client, testing_sessions
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()
