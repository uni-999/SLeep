"""Add agent tokens for snapshot ingestion.

Devices registered by the admin command have not been seen yet, so
devices.last_seen_at becomes nullable.

Revision ID: 20261208_0005
Revises: 20261011_0004
Create Date: 2026-12-08
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = "20261208_0005"
down_revision: str | None = "20261011_0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.alter_column("last_seen_at", existing_type=sa.DateTime(timezone=True), nullable=True)

    op.create_table(
        "agent_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=64), nullable=False),
        sa.Column("device_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("length(token_hash) = 64", name="ck_agent_tokens_token_hash"),
        sa.ForeignKeyConstraint(
            ["organization_id", "device_id"],
            ["devices.organization_id", "devices.id"],
            name="fk_agent_tokens_tenant_device",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="uq_agent_tokens_token_hash"),
    )
    op.create_index("ix_agent_tokens_organization_id", "agent_tokens", ["organization_id"])
    # At most one active token per device.
    op.create_index(
        "uq_agent_tokens_active_device",
        "agent_tokens",
        ["device_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
        sqlite_where=sa.text("revoked_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_agent_tokens_active_device", table_name="agent_tokens")
    op.drop_index("ix_agent_tokens_organization_id", table_name="agent_tokens")
    op.drop_table("agent_tokens")

    # A device that never reported gets its registration time.
    op.execute("UPDATE devices SET last_seen_at = created_at WHERE last_seen_at IS NULL")
    with op.batch_alter_table("devices") as batch:
        batch.alter_column("last_seen_at", existing_type=sa.DateTime(timezone=True), nullable=False)
