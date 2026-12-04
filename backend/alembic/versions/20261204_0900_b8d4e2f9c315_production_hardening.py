"""production hardening: plan queue, secret vault, jurisdiction profiles, provider egress

Revision ID: b8d4e2f9c315
Revises: a7c3d9e1b204
Create Date: 2026-12-04 09:00:00

生产升级必须走 Alembic；本地开发库由 create_schema_local 自动建表/补列。
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b8d4e2f9c315"
down_revision: Union[str, None] = "a7c3d9e1b204"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("model_providers") as batch:
        batch.add_column(sa.Column("data_residency_region", sa.String(40), nullable=True,
                                   server_default=""))
        batch.add_column(sa.Column("egress_allowed", sa.Boolean(), nullable=True,
                                   server_default=sa.false()))

    op.create_table(
        "jurisdiction_profiles",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("code", sa.String(40), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("rules", sa.JSON(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=True, server_default=sa.true()),
        sa.Column("is_default", sa.Boolean(), nullable=True, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("organization_id", "code", name="uq_jurisdiction_org_code"),
    )
    op.create_index("ix_jurisdiction_profiles_organization_id", "jurisdiction_profiles",
                    ["organization_id"])
    op.create_index("ix_jurisdiction_profiles_code", "jurisdiction_profiles", ["code"])

    op.create_table(
        "encrypted_secrets",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("ref", sa.String(160), nullable=False),
        sa.Column("name", sa.String(160), nullable=True, server_default=""),
        sa.Column("ciphertext", sa.Text(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=True, server_default="1"),
        sa.Column("created_by", sa.String(36), nullable=True),
        sa.Column("rotated_by", sa.String(36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("organization_id", "ref", name="uq_secret_org_ref"),
    )
    op.create_index("ix_encrypted_secrets_organization_id", "encrypted_secrets",
                    ["organization_id"])
    op.create_index("ix_encrypted_secrets_ref", "encrypted_secrets", ["ref"])

    op.create_table(
        "plan_execution_queue",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("plan_id", sa.String(36), nullable=False),
        sa.Column("status", sa.String(20), nullable=True, server_default="queued"),
        sa.Column("lease_owner", sa.String(80), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempt_count", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True, server_default=""),
        sa.Column("payload", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True,
                  server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["plan_id"], ["agent_plans.id"]),
        sa.UniqueConstraint("plan_id", name="uq_plan_execution_queue_plan"),
    )
    op.create_index("ix_plan_execution_queue_plan_id", "plan_execution_queue", ["plan_id"])
    op.create_index("ix_plan_execution_queue_status", "plan_execution_queue", ["status"])
    op.create_index("ix_plan_execution_queue_organization_id", "plan_execution_queue",
                    ["organization_id"])


def downgrade() -> None:
    op.drop_index("ix_plan_execution_queue_organization_id", table_name="plan_execution_queue")
    op.drop_index("ix_plan_execution_queue_status", table_name="plan_execution_queue")
    op.drop_index("ix_plan_execution_queue_plan_id", table_name="plan_execution_queue")
    op.drop_table("plan_execution_queue")

    op.drop_index("ix_encrypted_secrets_ref", table_name="encrypted_secrets")
    op.drop_index("ix_encrypted_secrets_organization_id", table_name="encrypted_secrets")
    op.drop_table("encrypted_secrets")

    op.drop_index("ix_jurisdiction_profiles_code", table_name="jurisdiction_profiles")
    op.drop_index("ix_jurisdiction_profiles_organization_id", table_name="jurisdiction_profiles")
    op.drop_table("jurisdiction_profiles")

    with op.batch_alter_table("model_providers") as batch:
        batch.drop_column("egress_allowed")
        batch.drop_column("data_residency_region")
