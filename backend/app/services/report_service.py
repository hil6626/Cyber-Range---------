"""报告服务：真实生成 HTML / Markdown / CSV / JSON / PDF 文件并登记哈希。

PDF 使用 reportlab（可选依赖）；未安装时该格式明确失败，不回退成伪造 PDF。
报告内容只包含蓝方可见的脱敏字段，不写入凭据与红方内部规划细节。
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from html import escape
from typing import List, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found, validation_error
from app.models.blue import RemediationRecord, RetestRecord, RiskRecord
from app.models.red import AgentPlan, Asset, AssetProfile, EvidenceRecord, ReportExport
from app.models.system import AsyncJob
from app.services import storage_service


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def create_job(db: AsyncSession, principal: dict, payload: dict) -> AsyncJob:
    job = AsyncJob(
        organization_id=principal["organization_id"],
        job_type=payload.get("report_type", "risk"),
        status="queued", progress=0,
        message="报告任务已登记", payload=payload,
        created_by=principal["user_id"], created_at=_now(),
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)
    return job


async def get_job(db: AsyncSession, organization_id: str, job_id: str) -> AsyncJob:
    job = (await db.execute(
        select(AsyncJob).where(AsyncJob.id == job_id, AsyncJob.organization_id == organization_id)
    )).scalar_one_or_none()
    if job is None:
        raise not_found("任务")
    return job


async def _collect(db: AsyncSession, organization_id: str, filters: dict) -> dict:
    risk_stmt = select(RiskRecord).where(RiskRecord.organization_id == organization_id)
    if filters.get("status"):
        risk_stmt = risk_stmt.where(RiskRecord.status == filters["status"])
    if filters.get("severity"):
        risk_stmt = risk_stmt.where(RiskRecord.severity == filters["severity"])
    if filters.get("asset_id"):
        risk_stmt = risk_stmt.where(RiskRecord.asset_id == filters["asset_id"])
    risks = (await db.execute(risk_stmt.order_by(RiskRecord.created_at.desc()).limit(1000))).scalars().all()
    risk_ids = [r.id for r in risks]
    remediations = []
    retests = []
    if risk_ids:
        remediations = (await db.execute(
            select(RemediationRecord).where(RemediationRecord.risk_id.in_(risk_ids))
        )).scalars().all()
        retests = (await db.execute(
            select(RetestRecord).where(RetestRecord.risk_id.in_(risk_ids))
        )).scalars().all()
    assets = (await db.execute(
        select(Asset).where(Asset.organization_id == organization_id).limit(2000)
    )).scalars().all()
    profiles = (await db.execute(
        select(AssetProfile).where(AssetProfile.organization_id == organization_id).limit(1000)
    )).scalars().all()
    evidence_count = await db.scalar(
        select(func.count()).select_from(EvidenceRecord)
        .where(EvidenceRecord.organization_id == organization_id)
    )
    plans = (await db.execute(
        select(AgentPlan).where(AgentPlan.organization_id == organization_id)
        .order_by(AgentPlan.created_at.desc()).limit(50)
    )).scalars().all()
    by_severity = {}
    for risk in risks:
        by_severity[risk.severity] = by_severity.get(risk.severity, 0) + 1
    return {
        "generated_at": _now().isoformat(),
        "filters": filters,
        "summary": {
            "assets": len(assets), "risks": len(risks), "by_severity": by_severity,
            "profiles": len(profiles), "evidence": evidence_count or 0,
            "remediations": len(remediations), "retests": len(retests),
            "plans": len(plans),
        },
        "risks": [{
            "id": r.id, "title": r.title, "severity": r.severity, "category": r.category,
            "status": r.status, "description": r.description[:1000],
            "asset_id": r.asset_id, "created_at": r.created_at.isoformat() if r.created_at else "",
            "evidence_ids": r.evidence_ids,
        } for r in risks],
        "assets": [{"id": a.id, "name": a.name, "hostname": a.hostname,
                    "ip_address": a.ip_address, "asset_type": a.asset_type} for a in assets],
        "remediations": [{"id": m.id, "risk_id": m.risk_id, "status": m.status,
                          "owner": getattr(m, "owner", ""), "due_at": str(getattr(m, "due_at", ""))}
                         for m in remediations],
        "retests": [{"id": t.id, "risk_id": t.risk_id, "status": t.status,
                     "conclusion": getattr(t, "conclusion", "")} for t in retests],
        "plans": [{"id": p.id, "name": p.name, "status": p.status,
                   "version": p.version} for p in plans],
    }


def _render_markdown(data: dict) -> str:
    lines = ["# 安全评估报告", "",
             f"生成时间：{data['generated_at']}", "",
             "## 概览", "",
             f"- 资产：{data['summary']['assets']}",
             f"- 风险：{data['summary']['risks']}",
             f"- 画像：{data['summary']['profiles']}",
             f"- 证据：{data['summary']['evidence']}",
             f"- 风险等级分布：{json.dumps(data['summary']['by_severity'], ensure_ascii=False)}", "",
             "## 风险清单", "", "| 等级 | 标题 | 分类 | 状态 |", "| --- | --- | --- | --- |"]
    for risk in data["risks"]:
        lines.append(f"| {risk['severity']} | {risk['title']} | {risk['category']} | {risk['status']} |")
    lines += ["", "## 资产清单", ""]
    for asset in data["assets"]:
        lines.append(f"- {asset['name']}（{asset['hostname'] or asset['ip_address']}，{asset['asset_type']}）")
    lines += ["", "> 本报告仅用于已授权资产的安全评估，不含利用代码与凭据信息。", ""]
    return "\n".join(lines)


def _render_html(data: dict) -> str:
    rows = "".join(
        f"<tr><td>{escape(r['severity'])}</td><td>{escape(r['title'])}</td>"
        f"<td>{escape(r['category'])}</td><td>{escape(r['status'])}</td>"
        f"<td>{escape(r['description'][:200])}</td></tr>"
        for r in data["risks"]
    )
    assets = "".join(
        f"<li>{escape(a['name'])} — {escape(a['hostname'] or a['ip_address'] or '')}</li>"
        for a in data["assets"]
    )
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>安全评估报告</title>
<style>body{{font-family:-apple-system,Segoe UI,Microsoft YaHei,sans-serif;margin:40px;color:#1f2937}}
h1{{border-bottom:3px solid #2563eb;padding-bottom:8px}}table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #d1d5db;padding:8px;text-align:left;font-size:13px}}
th{{background:#f3f4f6}}.meta{{color:#6b7280;font-size:13px}}.note{{margin-top:24px;color:#6b7280;font-size:12px}}</style>
</head><body>
<h1>安全评估报告</h1>
<p class="meta">生成时间：{escape(data['generated_at'])}　资产 {data['summary']['assets']}　风险 {data['summary']['risks']}　证据 {data['summary']['evidence']}</p>
<h2>风险等级分布</h2><p>{escape(json.dumps(data['summary']['by_severity'], ensure_ascii=False))}</p>
<h2>风险清单</h2>
<table><thead><tr><th>等级</th><th>标题</th><th>分类</th><th>状态</th><th>描述</th></tr></thead>
<tbody>{rows or '<tr><td colspan="5">暂无风险</td></tr>'}</tbody></table>
<h2>资产清单</h2><ul>{assets or '<li>暂无资产</li>'}</ul>
<p class="note">本报告仅用于已授权资产的安全评估，不含利用代码与凭据信息。</p>
</body></html>"""


def _render_csv(data: dict) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["等级", "标题", "分类", "状态", "资产ID", "创建时间"])
    for risk in data["risks"]:
        writer.writerow([risk["severity"], risk["title"], risk["category"], risk["status"],
                         risk["asset_id"], risk["created_at"]])
    return buffer.getvalue().encode("utf-8-sig")


def _render_pdf(data: dict) -> bytes:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib import colors
    except ImportError as exc:
        raise validation_error("PDF 生成依赖 reportlab 未安装，请使用 HTML/Markdown/CSV 或安装依赖") from exc

    pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, title="安全评估报告")
    styles = getSampleStyleSheet()
    styles["Title"].fontName = "STSong-Light"
    styles["BodyText"].fontName = "STSong-Light"
    story = [Paragraph("安全评估报告", styles["Title"]), Spacer(1, 12),
             Paragraph(f"生成时间：{data['generated_at']}", styles["BodyText"]),
             Paragraph(f"资产 {data['summary']['assets']} / 风险 {data['summary']['risks']} / 证据 {data['summary']['evidence']}",
                       styles["BodyText"]), Spacer(1, 12)]
    table_data = [["等级", "标题", "分类", "状态"]]
    for risk in data["risks"][:200]:
        table_data.append([risk["severity"], risk["title"][:60], risk["category"], risk["status"]])
    table = Table(table_data, colWidths=[60, 260, 100, 80])
    table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), "STSong-Light"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("BACKGROUND", (0, 0), (-1, 0), colors.whitesmoke),
    ]))
    story.append(table)
    doc.build(story)
    return buffer.getvalue()


async def generate(db: AsyncSession, principal: dict, job_id: str) -> ReportExport:
    job = await get_job(db, principal["organization_id"], job_id)
    payload = job.payload or {}
    report_type = payload.get("report_type", "risk")
    fmt = (payload.get("format") or "html").lower()
    if fmt not in ("html", "markdown", "md", "csv", "json", "pdf"):
        raise validation_error("不支持的导出格式")

    job.status = "running"
    job.progress = 20
    job.message = "正在汇总数据"
    job.updated_at = _now()
    await db.commit()

    try:
        data = await _collect(db, principal["organization_id"], payload.get("filters", {}))
        data["report_type"] = report_type
        if fmt == "html":
            content = _render_html(data).encode("utf-8")
            ext, mime = "html", "text/html"
        elif fmt in ("markdown", "md"):
            content = _render_markdown(data).encode("utf-8")
            ext, mime = "md", "text/markdown"
        elif fmt == "csv":
            content = _render_csv(data)
            ext, mime = "csv", "text/csv"
        elif fmt == "pdf":
            content = _render_pdf(data)
            ext, mime = "pdf", "application/pdf"
        else:
            content = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            ext, mime = "json", "application/json"

        name = f"{report_type}_report_{datetime.now(timezone.utc):%Y%m%d_%H%M%S}.{ext}"
        ref, size = storage_service.put_bytes("reports", name, content)
        digest = __import__("hashlib").sha256(content).hexdigest()
        record = ReportExport(
            organization_id=principal["organization_id"], job_id=job.id,
            report_type=report_type, format=ext, status="completed",
            storage_ref=ref, sha256=digest, size_bytes=size,
            filters=payload.get("filters", {}), created_by=principal["user_id"],
        )
        db.add(record)
        job.status = "completed"
        job.progress = 100
        job.message = f"报告已生成（{ext.upper()}，{size} 字节）"
        job.result = {"report_id": record.id, "format": ext, "size": size, "sha256": digest}
        job.updated_at = _now()
        await db.commit()
        await db.refresh(record)
        return record
    except Exception as exc:  # noqa: BLE001
        job.status = "failed"
        job.message = f"报告生成失败: {exc}"
        job.updated_at = _now()
        await db.commit()
        raise


async def get_export(db: AsyncSession, organization_id: str, report_id: str) -> ReportExport:
    row = (await db.execute(
        select(ReportExport).where(ReportExport.id == report_id,
                                   ReportExport.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is None:
        raise not_found("报告")
    return row

