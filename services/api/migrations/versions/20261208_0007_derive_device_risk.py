"""Derive the device risk score from finding priorities instead of storing it.

docs/cve-minimum.md, 6.5: the risk of a device is the highest priority_score
among its active findings, computed on read like the CVE counters
(invariant 7), so it cannot drift from the findings.

Findings matched before the priority formula existed have no priority yet:
forgetting the knowledge-base version each device was matched against makes
the matcher recompute every device on its next tick.

Revision ID: 20261208_0007
Revises: 20261208_0006
Create Date: 2026-12-08
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = "20261208_0007"
down_revision: str | None = "20261208_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.drop_constraint("ck_devices_risk_score", type_="check")
        batch.drop_column("risk_score")
    op.execute("UPDATE devices SET matched_knowledge_version = NULL")


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.add_column(sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"))

    op.execute(
        """
        UPDATE devices SET risk_score = COALESCE((
            SELECT MAX(cve_findings.priority_score) FROM cve_findings
            WHERE cve_findings.device_id = devices.id
              AND cve_findings.resolved_at IS NULL
        ), 0)
        """
    )

    with op.batch_alter_table("devices") as batch:
        batch.alter_column("risk_score", existing_type=sa.Integer(), server_default=None)
        batch.create_check_constraint("ck_devices_risk_score", "risk_score BETWEEN 0 AND 100")
