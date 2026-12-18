"""Add analyst sign-in: passwords, roles and browser sessions.

Analysts sign in with an e-mail and a password; the organization and the
role come from the session, no longer from X-Organization-ID (CLAUDE.md,
invariant 2). The e-mail becomes the login, so it is lower-cased and unique
across organizations. Existing users get an external id and keep no
password: an administrator sets one with `sleep_api.admin user password`.
Roles are reduced to admin and analyst (the demo role soc_analyst becomes
analyst).

Revision ID: 20261218_0008
Revises: 20261208_0007
Create Date: 2026-12-18
"""

import secrets
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = "20261218_0008"
down_revision: str | None = "20261208_0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("public_id", sa.String(length=32), nullable=True))
        batch.add_column(sa.Column("password_hash", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("failed_logins", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True))

    connection = op.get_bind()
    # The e-mail becomes the login, unique across organizations. Before, it
    # was unique per organization and case-sensitive: refuse with the list of
    # conflicts rather than fail on the index with a bare IntegrityError.
    duplicates = connection.execute(
        sa.text(
            "SELECT lower(trim(email)) AS login, COUNT(*) AS accounts FROM users"
            " GROUP BY lower(trim(email)) HAVING COUNT(*) > 1"
        )
    ).all()
    if duplicates:
        listed = ", ".join(f"{row.login} ({row.accounts})" for row in duplicates)
        raise RuntimeError(
            "Several users share an e-mail (ignoring case or across organizations): "
            f"{listed}. Give each a distinct e-mail, then run the migration again."
        )

    users = sa.table(
        "users",
        sa.column("id", sa.String),
        sa.column("public_id", sa.String),
        sa.column("email", sa.String),
        sa.column("role", sa.String),
    )
    for user_id, email, role in connection.execute(sa.select(users.c.id, users.c.email, users.c.role)).all():
        connection.execute(
            users.update()
            .where(users.c.id == user_id)
            .values(
                public_id=f"usr-{secrets.token_hex(5)}",
                email=email.strip().lower(),
                role="admin" if role == "admin" else "analyst",
            )
        )

    with op.batch_alter_table("users") as batch:
        batch.alter_column("public_id", existing_type=sa.String(length=32), nullable=False)
        batch.create_unique_constraint("uq_users_public_id", ["public_id"])
        batch.create_unique_constraint("uq_users_organization_id_id", ["organization_id", "id"])
        batch.create_check_constraint("ck_users_role", "role IN ('admin', 'analyst')")
        batch.create_check_constraint("ck_users_failed_logins", "failed_logins >= 0")
    op.create_index("uq_users_email", "users", ["email"], unique=True)

    op.create_table(
        "user_sessions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("public_id", sa.String(length=32), nullable=False),
        sa.Column("organization_id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("user_agent", sa.String(length=255), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("length(token_hash) = 64", name="ck_user_sessions_token_hash"),
        sa.ForeignKeyConstraint(
            ["organization_id", "user_id"],
            ["users.organization_id", "users.id"],
            name="fk_user_sessions_tenant_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("public_id", name="uq_user_sessions_public_id"),
        sa.UniqueConstraint("token_hash", name="uq_user_sessions_token_hash"),
    )
    op.create_index("ix_user_sessions_organization_id", "user_sessions", ["organization_id"])
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_user_sessions_user_id", table_name="user_sessions")
    op.drop_index("ix_user_sessions_organization_id", table_name="user_sessions")
    op.drop_table("user_sessions")

    op.drop_index("uq_users_email", table_name="users")
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("ck_users_failed_logins", type_="check")
        batch.drop_constraint("ck_users_role", type_="check")
        batch.drop_constraint("uq_users_organization_id_id", type_="unique")
        batch.drop_constraint("uq_users_public_id", type_="unique")
        batch.drop_column("last_login_at")
        batch.drop_column("locked_until")
        batch.drop_column("failed_logins")
        batch.drop_column("disabled_at")
        batch.drop_column("password_hash")
        batch.drop_column("public_id")
