"""knowledge repository sync scope columns

Revision ID: a7c3d9e1b204
Revises: f1bf1a87e3a6
Create Date: 2026-12-03 12:00:00

生产升级必须走 Alembic；本地开发库由 create_schema_local 自动补列（仅新增列）。
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a7c3d9e1b204"
down_revision: Union[str, None] = "f1bf1a87e3a6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("knowledge_repositories") as batch:
        batch.add_column(sa.Column("file_include", sa.String(500), nullable=True, server_default=""))
        batch.add_column(sa.Column("file_exclude", sa.String(500), nullable=True, server_default=""))
        batch.add_column(sa.Column("max_depth", sa.Integer(), nullable=True, server_default="8"))
        batch.add_column(sa.Column("auto_sync", sa.Boolean(), nullable=True, server_default=sa.false()))
        batch.add_column(sa.Column("sync_interval_hours", sa.Integer(), nullable=True, server_default="24"))


def downgrade() -> None:
    with op.batch_alter_table("knowledge_repositories") as batch:
        batch.drop_column("sync_interval_hours")
        batch.drop_column("auto_sync")
        batch.drop_column("max_depth")
        batch.drop_column("file_exclude")
        batch.drop_column("file_include")
