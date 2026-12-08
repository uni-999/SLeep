"""CVE matching: finding provenance and lifecycle, device match state.

docs/cve-minimum.md, 6.3. Findings get the advisory, CVSS vector, EPSS
percentile, KEV flag, reason, confidence reason, priority fields and the
resolved_at / last_matched_at lifecycle; values the knowledge base may lack
become nullable and severity gains "unknown". Devices get the result of the
last matching run, and devices.status is dropped: online/offline is derived
from last_seen_at (decision 10).

Revision ID: 20261208_0006
Revises: 20261208_0005
Create Date: 2026-12-08
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = "20261208_0006"
down_revision: str | None = "20261208_0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


MATCH_STATUSES = "'ok', 'no_inventory', 'unsupported_os', 'knowledge_base_not_ready', 'error'"


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.drop_constraint("ck_devices_status", type_="check")
        batch.drop_column("status")
        batch.add_column(sa.Column("os_ecosystem", sa.String(length=64), nullable=True))
        batch.add_column(
            sa.Column("match_status", sa.String(length=32), nullable=False, server_default="no_inventory")
        )
        batch.add_column(sa.Column("match_detail", sa.String(length=500), nullable=True))
        batch.add_column(sa.Column("matched_snapshot_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("matched_knowledge_version", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("matched_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_check_constraint("ck_devices_match_status", f"match_status IN ({MATCH_STATUSES})")

    with op.batch_alter_table("cve_findings") as batch:
        batch.drop_constraint("ck_cve_findings_severity", type_="check")
        batch.create_check_constraint(
            "ck_cve_findings_severity",
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
        )
        batch.alter_column("cvss_score", existing_type=sa.Float(), nullable=True)
        batch.alter_column("epss_probability", existing_type=sa.Float(), nullable=True)
        batch.alter_column("exposure", existing_type=sa.String(length=500), nullable=True)
        batch.add_column(sa.Column("advisory_id", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("advisory_source", sa.String(length=32), nullable=True))
        batch.add_column(sa.Column("cvss_vector", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("epss_percentile", sa.Float(), nullable=True))
        batch.add_column(sa.Column("known_exploited", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("reason", sa.String(length=1000), nullable=True))
        batch.add_column(sa.Column("confidence_reason", sa.String(length=500), nullable=True))
        batch.add_column(sa.Column("priority_score", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("priority_reasons", sa.JSON(), nullable=False, server_default="[]"))
        batch.add_column(sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("last_matched_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_check_constraint("ck_cve_findings_epss_percentile", "epss_percentile BETWEEN 0 AND 1")
        batch.create_check_constraint("ck_cve_findings_priority_score", "priority_score BETWEEN 0 AND 100")


def downgrade() -> None:
    # The old schema cannot hold missing values or the "unknown" severity.
    op.execute("UPDATE cve_findings SET severity = 'info' WHERE severity = 'unknown'")
    op.execute("UPDATE cve_findings SET cvss_score = 0 WHERE cvss_score IS NULL")
    op.execute("UPDATE cve_findings SET epss_probability = 0 WHERE epss_probability IS NULL")
    op.execute("UPDATE cve_findings SET exposure = '' WHERE exposure IS NULL")

    with op.batch_alter_table("cve_findings") as batch:
        batch.drop_constraint("ck_cve_findings_priority_score", type_="check")
        batch.drop_constraint("ck_cve_findings_epss_percentile", type_="check")
        for column in (
            "last_matched_at",
            "resolved_at",
            "priority_reasons",
            "priority_score",
            "confidence_reason",
            "reason",
            "known_exploited",
            "epss_percentile",
            "cvss_vector",
            "advisory_source",
            "advisory_id",
        ):
            batch.drop_column(column)
        batch.alter_column("exposure", existing_type=sa.String(length=500), nullable=False)
        batch.alter_column("epss_probability", existing_type=sa.Float(), nullable=False)
        batch.alter_column("cvss_score", existing_type=sa.Float(), nullable=False)
        batch.drop_constraint("ck_cve_findings_severity", type_="check")
        batch.create_check_constraint(
            "ck_cve_findings_severity",
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
        )

    with op.batch_alter_table("devices") as batch:
        batch.drop_constraint("ck_devices_match_status", type_="check")
        for column in (
            "matched_at",
            "matched_knowledge_version",
            "matched_snapshot_id",
            "match_detail",
            "match_status",
            "os_ecosystem",
        ):
            batch.drop_column(column)
        batch.add_column(sa.Column("status", sa.String(length=32), nullable=False, server_default="offline"))

    with op.batch_alter_table("devices") as batch:
        batch.alter_column("status", existing_type=sa.String(length=32), server_default=None)
        batch.create_check_constraint("ck_devices_status", "status IN ('online', 'degraded', 'offline')")
