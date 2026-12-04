"""connector / multi-source intel / AI analysis / observability / supply chain

Revision ID: c4e8f1a2d670
Revises: b8d4e2f9c315
Create Date: 2026-12-04 12:00:00

新增表全部带 organization_id，用于多租户隔离；知识条目与连接器执行记录
保留来源、哈希、许可证、证据与同步断点。
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c4e8f1a2d670"
down_revision: Union[str, None] = "b8d4e2f9c315"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _org_index(table: str) -> None:
    op.create_index(f"ix_{table}_organization_id", table, ["organization_id"])


def upgrade() -> None:
    op.create_table(
        "external_connectors",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("connector_key", sa.String(80), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("connector_type", sa.String(20), nullable=True, server_default="api"),
        sa.Column("vendor", sa.String(80), nullable=True, server_default=""),
        sa.Column("version", sa.String(40), nullable=True, server_default=""),
        sa.Column("base_url", sa.String(500), nullable=True, server_default=""),
        sa.Column("health_path", sa.String(200), nullable=True, server_default="/health"),
        sa.Column("auth_type", sa.String(20), nullable=True, server_default="none"),
        sa.Column("credential_ref", sa.String(160), nullable=True, server_default=""),
        sa.Column("required_permissions", sa.JSON(), nullable=True),
        sa.Column("supported_operations", sa.JSON(), nullable=True),
        sa.Column("input_schema", sa.JSON(), nullable=True),
        sa.Column("output_schema", sa.JSON(), nullable=True),
        sa.Column("timeout_seconds", sa.Integer(), nullable=True, server_default="30"),
        sa.Column("rate_limit_per_minute", sa.Integer(), nullable=True, server_default="30"),
        sa.Column("enabled", sa.Boolean(), nullable=True, server_default=sa.false()),
        sa.Column("verify_tls", sa.Boolean(), nullable=True, server_default=sa.true()),
        sa.Column("status", sa.String(20), nullable=True, server_default="unknown"),
        sa.Column("last_health_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True, server_default=""),
        sa.Column("config", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("organization_id", "connector_key", name="uq_connector_org_key"),
    )
    _org_index("external_connectors")
    op.create_index("ix_external_connectors_connector_key", "external_connectors", ["connector_key"])

    op.create_table(
        "connector_executions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("connector_id", sa.String(36), nullable=False),
        sa.Column("operation", sa.String(100), nullable=True, server_default=""),
        sa.Column("request", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(20), nullable=True, server_default="running"),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("response", sa.JSON(), nullable=True),
        sa.Column("normalized", sa.JSON(), nullable=True),
        sa.Column("evidence_id", sa.String(36), nullable=True),
        sa.Column("error_code", sa.String(80), nullable=True, server_default=""),
        sa.Column("error_detail", sa.Text(), nullable=True, server_default=""),
        sa.Column("actor_id", sa.String(36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["connector_id"], ["external_connectors.id"]),
    )
    _org_index("connector_executions")
    op.create_index("ix_connector_executions_connector_id", "connector_executions", ["connector_id"])
    op.create_index("ix_connector_executions_status", "connector_executions", ["status"])

    op.create_table(
        "knowledge_sources",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("source_key", sa.String(80), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("source_type", sa.String(40), nullable=True, server_default="vulnerability"),
        sa.Column("base_url", sa.String(500), nullable=True, server_default=""),
        sa.Column("auth_type", sa.String(20), nullable=True, server_default="none"),
        sa.Column("credential_ref", sa.String(160), nullable=True, server_default=""),
        sa.Column("sync_mode", sa.String(20), nullable=True, server_default="incremental"),
        sa.Column("interval_minutes", sa.Integer(), nullable=True, server_default="1440"),
        sa.Column("license", sa.String(160), nullable=True, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=True, server_default=sa.true()),
        sa.Column("status", sa.String(20), nullable=True, server_default="unknown"),
        sa.Column("checkpoint", sa.JSON(), nullable=True),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True, server_default=""),
        sa.Column("source_version", sa.String(80), nullable=True, server_default=""),
        sa.Column("config", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("organization_id", "source_key", name="uq_knowledge_source_org_key"),
    )
    _org_index("knowledge_sources")
    op.create_index("ix_knowledge_sources_source_key", "knowledge_sources", ["source_key"])

    op.create_table(
        "knowledge_items",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("source_id", sa.String(36), nullable=False),
        sa.Column("external_id", sa.String(160), nullable=False),
        sa.Column("item_type", sa.String(40), nullable=True, server_default="vulnerability"),
        sa.Column("title", sa.String(500), nullable=True, server_default=""),
        sa.Column("summary", sa.Text(), nullable=True, server_default=""),
        sa.Column("content", sa.Text(), nullable=True, server_default=""),
        sa.Column("url", sa.String(800), nullable=True, server_default=""),
        sa.Column("severity", sa.String(20), nullable=True, server_default="unknown"),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_version", sa.String(80), nullable=True, server_default=""),
        sa.Column("content_hash", sa.String(64), nullable=True, server_default=""),
        sa.Column("review_status", sa.String(20), nullable=True, server_default="pending"),
        sa.Column("license", sa.String(160), nullable=True, server_default=""),
        sa.Column("tags", sa.JSON(), nullable=True),
        sa.Column("cve_ids", sa.JSON(), nullable=True),
        sa.Column("cwe_ids", sa.JSON(), nullable=True),
        sa.Column("cpe", sa.JSON(), nullable=True),
        sa.Column("affected", sa.JSON(), nullable=True),
        sa.Column("raw", sa.JSON(), nullable=True),
        sa.Column("index_status", sa.String(20), nullable=True, server_default="not_indexed"),
        sa.Column("reviewed_by", sa.String(36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["source_id"], ["knowledge_sources.id"]),
        sa.UniqueConstraint("organization_id", "source_id", "external_id",
                            name="uq_knowledge_item_source_external"),
    )
    _org_index("knowledge_items")
    op.create_index("ix_knowledge_items_source_id", "knowledge_items", ["source_id"])
    op.create_index("ix_knowledge_items_external_id", "knowledge_items", ["external_id"])
    op.create_index("ix_knowledge_items_item_type", "knowledge_items", ["item_type"])
    op.create_index("ix_knowledge_items_content_hash", "knowledge_items", ["content_hash"])
    op.create_index("ix_knowledge_items_review_status", "knowledge_items", ["review_status"])

    op.create_table(
        "knowledge_sync_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("source_id", sa.String(36), nullable=False),
        sa.Column("status", sa.String(20), nullable=True, server_default="running"),
        sa.Column("mode", sa.String(20), nullable=True, server_default="incremental"),
        sa.Column("fetched", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("created", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("updated", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("skipped", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("error", sa.Text(), nullable=True, server_default=""),
        sa.Column("checkpoint_before", sa.JSON(), nullable=True),
        sa.Column("checkpoint_after", sa.JSON(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["source_id"], ["knowledge_sources.id"]),
    )
    _org_index("knowledge_sync_runs")
    op.create_index("ix_knowledge_sync_runs_source_id", "knowledge_sync_runs", ["source_id"])
    op.create_index("ix_knowledge_sync_runs_status", "knowledge_sync_runs", ["status"])

    op.create_table(
        "rag_eval_cases",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("case_key", sa.String(120), nullable=False),
        sa.Column("category", sa.String(40), nullable=True, server_default="keyword"),
        sa.Column("question", sa.Text(), nullable=False),
        sa.Column("expected_source", sa.String(80), nullable=True, server_default=""),
        sa.Column("expected_terms", sa.JSON(), nullable=True),
        sa.Column("forbidden_terms", sa.JSON(), nullable=True),
        sa.Column("must_cite", sa.Boolean(), nullable=True, server_default=sa.true()),
        sa.Column("max_age_days", sa.Integer(), nullable=True),
        sa.Column("top_k", sa.Integer(), nullable=True, server_default="10"),
        sa.Column("active", sa.Boolean(), nullable=True, server_default=sa.true()),
        sa.Column("notes", sa.Text(), nullable=True, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("organization_id", "case_key", name="uq_rag_eval_case_org_key"),
    )
    _org_index("rag_eval_cases")
    op.create_index("ix_rag_eval_cases_case_key", "rag_eval_cases", ["case_key"])

    op.create_table(
        "rag_eval_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("status", sa.String(20), nullable=True, server_default="running"),
        sa.Column("total", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("passed", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("recall_at_k", sa.Float(), nullable=True, server_default="0"),
        sa.Column("citation_accuracy", sa.Float(), nullable=True, server_default="0"),
        sa.Column("stale_recognition", sa.Float(), nullable=True, server_default="0"),
        sa.Column("tenant_leak", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("unsupported_answers", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("degraded_runs", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("thresholds", sa.JSON(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    _org_index("rag_eval_runs")
    op.create_index("ix_rag_eval_runs_status", "rag_eval_runs", ["status"])

    op.create_table(
        "ai_analysis_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("mode", sa.String(20), nullable=True, server_default="single"),
        sa.Column("task_type", sa.String(60), nullable=True, server_default="security_analysis"),
        sa.Column("status", sa.String(20), nullable=True, server_default="running"),
        sa.Column("input_hash", sa.String(64), nullable=True, server_default=""),
        sa.Column("question", sa.Text(), nullable=True, server_default=""),
        sa.Column("consensus_score", sa.Float(), nullable=True, server_default="0"),
        sa.Column("needs_review", sa.Boolean(), nullable=True, server_default=sa.false()),
        sa.Column("summary", sa.Text(), nullable=True, server_default=""),
        sa.Column("citations", sa.JSON(), nullable=True),
        sa.Column("results", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True, server_default=""),
        sa.Column("created_by", sa.String(36), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    _org_index("ai_analysis_runs")
    op.create_index("ix_ai_analysis_runs_status", "ai_analysis_runs", ["status"])

    op.create_table(
        "ai_analysis_results",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("run_id", sa.String(36), nullable=False),
        sa.Column("model_id", sa.String(80), nullable=True, server_default=""),
        sa.Column("status", sa.String(20), nullable=True, server_default="success"),
        sa.Column("output", sa.JSON(), nullable=True),
        sa.Column("normalized", sa.JSON(), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True, server_default="0"),
        sa.Column("duration_ms", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("input_tokens", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("error", sa.Text(), nullable=True, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["ai_analysis_runs.id"]),
    )
    _org_index("ai_analysis_results")
    op.create_index("ix_ai_analysis_results_run_id", "ai_analysis_results", ["run_id"])

    op.create_table(
        "platform_alerts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("severity", sa.String(20), nullable=True, server_default="medium"),
        sa.Column("source", sa.String(80), nullable=True, server_default=""),
        sa.Column("alert_key", sa.String(160), nullable=True, server_default=""),
        sa.Column("title", sa.String(300), nullable=True, server_default=""),
        sa.Column("detail", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(20), nullable=True, server_default="open"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_by", sa.String(36), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolution_note", sa.Text(), nullable=True, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
    )
    _org_index("platform_alerts")
    op.create_index("ix_platform_alerts_severity", "platform_alerts", ["severity"])
    op.create_index("ix_platform_alerts_source", "platform_alerts", ["source"])
    op.create_index("ix_platform_alerts_alert_key", "platform_alerts", ["alert_key"])
    op.create_index("ix_platform_alerts_status", "platform_alerts", ["status"])

    op.create_table(
        "supply_chain_components",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("component_key", sa.String(120), nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("component_type", sa.String(30), nullable=True, server_default="tool"),
        sa.Column("vendor", sa.String(120), nullable=True, server_default=""),
        sa.Column("version", sa.String(80), nullable=True, server_default=""),
        sa.Column("latest_version", sa.String(80), nullable=True, server_default=""),
        sa.Column("homepage", sa.String(500), nullable=True, server_default=""),
        sa.Column("download_url", sa.String(500), nullable=True, server_default=""),
        sa.Column("repository_url", sa.String(500), nullable=True, server_default=""),
        sa.Column("sha256", sa.String(64), nullable=True, server_default=""),
        sa.Column("license", sa.String(120), nullable=True, server_default=""),
        sa.Column("dependencies", sa.JSON(), nullable=True),
        sa.Column("supported_os", sa.JSON(), nullable=True),
        sa.Column("required_privileges", sa.JSON(), nullable=True),
        sa.Column("risk_level", sa.String(20), nullable=True, server_default="medium"),
        sa.Column("install_status", sa.String(20), nullable=True, server_default="not_installed"),
        sa.Column("update_status", sa.String(20), nullable=True, server_default="unknown"),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=True, server_default=sa.true()),
        sa.Column("config", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("organization_id", "component_key", name="uq_supply_chain_org_key"),
    )
    _org_index("supply_chain_components")
    op.create_index("ix_supply_chain_components_component_key", "supply_chain_components",
                    ["component_key"])


def downgrade() -> None:
    op.drop_table("supply_chain_components")
    op.drop_table("platform_alerts")
    op.drop_table("ai_analysis_results")
    op.drop_table("ai_analysis_runs")
    op.drop_table("rag_eval_runs")
    op.drop_table("rag_eval_cases")
    op.drop_table("knowledge_sync_runs")
    op.drop_table("knowledge_items")
    op.drop_table("knowledge_sources")
    op.drop_table("connector_executions")
    op.drop_table("external_connectors")
