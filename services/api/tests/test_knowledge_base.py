"""The API reads the vulnerability knowledge base through the sleep-vulndb package.

CVE matching (docs/cve-minimum.md) will call ``find_affecting_many`` from the
API's environment. This test pins that the package is installed with the API
and that its tables can live next to the API's tables in a test database.
"""

from datetime import UTC, datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from sleep_vulndb.database import Base as KnowledgeBase
from sleep_vulndb.database import schema_translate_map
from sleep_vulndb.db_models import AdvisoryRecord, AffectedPackageRecord
from sleep_vulndb.lookup import find_affecting_many


JAMMY = "Ubuntu:22.04:LTS"


def test_knowledge_base_is_queried_through_sleep_vulndb() -> None:
    url = "sqlite+pysqlite:///:memory:"
    # SQLite has no schemas: drop "vulndb." the same way the vulndb tests do.
    engine = create_engine(url, execution_options={"schema_translate_map": schema_translate_map(url)})
    KnowledgeBase.metadata.create_all(engine)

    with Session(engine) as session:
        session.add(
            AdvisoryRecord(
                id="UBUNTU-CVE-2024-6387",
                source="osv-ubuntu",
                cve_id="CVE-2024-6387",
                title="Race condition in the OpenSSH server",
                details="",
                severity="high",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score=8.1,
                reference_urls=[],
                modified_at=datetime(2026, 2, 4, tzinfo=UTC),
            )
        )
        session.add(
            AffectedPackageRecord(
                advisory_id="UBUNTU-CVE-2024-6387",
                ecosystem=JAMMY,
                distro="ubuntu",
                release="22.04",
                package="openssh",
                fixed="1:8.9p1-3ubuntu0.10",
                binaries=["openssh-server"],
            )
        )
        session.commit()

        result = find_affecting_many(
            session,
            JAMMY,
            [("openssh", "1:8.9p1-3ubuntu0.7"), ("openssh-server", "1:8.9p1-3ubuntu0.7")],
        )
    engine.dispose()

    [finding] = result.affected[("openssh", "1:8.9p1-3ubuntu0.7")]
    assert (finding.cve_id, finding.fixed_version) == ("CVE-2024-6387", "1:8.9p1-3ubuntu0.10")
    # Matching works on source package names only: an inventory snapshot that
    # reports the binary name finds nothing (docs/cve-minimum.md, decision 1).
    assert ("openssh-server", "1:8.9p1-3ubuntu0.7") not in result.affected
