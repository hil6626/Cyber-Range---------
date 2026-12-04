"""资产中心 API。"""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import not_found
from app.core.permissions import require_permission
from app.core.responses import ok, paginated
from app.models.core import AuthorizationRecord
from app.models.red import Asset, AssetGroup, AssetProfile, AssetService, AssetDependency
from app.models.blue import RiskRecord
from app.schemas.common import PaginationParams
from app.schemas.domain import AssetCreate
from app.api.deps import pagination_params
from app.services import asset_service

router = APIRouter(prefix="/assets", tags=["资产中心"])


class ServiceCreate(BaseModel):
    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    service_name: str = ""
    version: str = ""
    status: str = "open"


@router.get("/groups")
async def list_groups(principal: dict = Depends(require_permission("red.assets.read")),
                      db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(AssetGroup).where(AssetGroup.organization_id == principal["organization_id"])
    )).scalars().all()
    counts = {}
    for group in rows:
        counts[group.id] = await db.scalar(
            select(__import__("sqlalchemy").func.count()).select_from(Asset)
            .where(Asset.group_id == group.id)
        ) or 0
    return ok([{"group_id": g.id, "name": g.name, "description": g.description,
                "parent_id": g.parent_id, "asset_count": counts.get(g.id, 0)} for g in rows])


@router.post("/groups", status_code=201)
async def create_group(payload: dict,
                       principal: dict = Depends(require_permission("red.assets.manage")),
                       db: AsyncSession = Depends(get_db)):
    group = AssetGroup(organization_id=principal["organization_id"],
                       name=payload["name"][:120], description=payload.get("description", ""),
                       parent_id=payload.get("parent_id"))
    db.add(group)
    await db.flush()
    if payload.get("asset_ids"):
        await db.execute(Asset.__table__.update().where(Asset.id.in_(payload["asset_ids"]))
                         .values(group_id=group.id))
    await db.commit()
    return ok({"group_id": group.id}, code="CREATED")


@router.get("")
async def list_assets(
    principal: dict = Depends(require_permission("red.assets.read")),
    db: AsyncSession = Depends(get_db),
    params: PaginationParams = Depends(pagination_params),
):
    assets, total = await asset_service.list_assets(db, principal["organization_id"], params)
    return paginated([{
        "id": a.id, "name": a.name, "hostname": a.hostname, "ip_address": a.ip_address,
        "asset_type": a.asset_type, "environment": a.environment, "status": a.status,
        "criticality": a.criticality,
    } for a in assets], params.page, params.page_size, total)


@router.get("/topology")
async def topology(principal: dict = Depends(require_permission("red.assets.read")),
                   db: AsyncSession = Depends(get_db)):
    """资产拓扑：只展示当前有效的授权资产，及与这些资产直接关联的服务/依赖/风险。"""
    org = principal["organization_id"]
    now = datetime.now(timezone.utc)

    def _auth_valid(record: AuthorizationRecord) -> bool:
        if record is None or record.status != "active" or not (record.operation_scope or []):
            return False
        if record.expires_at is None:
            return True
        expires = record.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return expires >= now

    authorization_rows = (await db.execute(
        select(AuthorizationRecord).where(AuthorizationRecord.organization_id == org)
        .order_by(AuthorizationRecord.authorization_version.desc())
    )).scalars().all()
    authorizations: dict = {}
    for record in authorization_rows:
        if record.asset_id in authorizations:
            continue
        if _auth_valid(record):
            authorizations[record.asset_id] = record

    # 未授权、已撤销、已过期或 scope 为空的资产不进入拓扑，也不关联其风险/服务
    asset_result = await db.execute(select(Asset).where(Asset.organization_id == org))
    assets = [a for a in asset_result.scalars().all() if a.id in authorizations]
    asset_ids = [a.id for a in assets]

    service_rows: list = []
    dep_rows: list = []
    if asset_ids:
        service_rows = (await db.execute(
            select(AssetService).where(AssetService.asset_id.in_(asset_ids))
        )).scalars().all()
        dep_rows = (await db.execute(
            select(AssetDependency).where(AssetDependency.asset_id.in_(asset_ids),
                                          AssetDependency.depends_on_asset_id.in_(asset_ids))
        )).scalars().all()

    profile_rows = (await db.execute(
        select(AssetProfile).where(AssetProfile.organization_id == org,
                                   AssetProfile.asset_id.in_(asset_ids)) if asset_ids else
        select(AssetProfile).where(AssetProfile.organization_id == org,
                                   AssetProfile.asset_id == "__none__")
    )).scalars().all()
    profiles = {p.asset_id: p for p in profile_rows}
    risk_rows = []
    if asset_ids:
        risk_rows = (await db.execute(
            select(RiskRecord).where(RiskRecord.organization_id == org,
                                     RiskRecord.asset_id.in_(asset_ids))
        )).scalars().all()
    risk_by_asset: dict = {}
    for r in risk_rows:
        risk_by_asset.setdefault(r.asset_id, []).append(r)

    def _is_verified(risk: RiskRecord) -> bool:
        snapshot = risk.summary_snapshot or {}
        return snapshot.get("verify_result") == "success" or bool(risk.evidence_ids)

    def _risk_kind(asset_id: str) -> str:
        risks = risk_by_asset.get(asset_id, [])
        if any(_is_verified(r) for r in risks):
            return "verified"
        if risks:
            return "possible"
        if profiles.get(asset_id) is None:
            return "unprobed"
        return "business"

    def _role(asset: Asset) -> str:
        host = f"{asset.name} {asset.hostname}".lower()
        if asset.asset_type in ("mobile", "sandbox", "emulator") or "android" in host:
            return "endpoint"
        if any(k in host for k in ("gateway", "waf", "lb", "proxy", "网关")):
            return "gateway"
        if asset.asset_type in ("database", "db", "cache", "storage"):
            return "backend"
        if asset.asset_type in ("web", "site", "api", "service"):
            return "web"
        if any(k in host for k in ("web", "http", "网站", "api", "站点")):
            return "web"
        return "web" if any(s.protocol in ("http", "https") for s in service_rows
                            if s.asset_id == asset.id) else "backend"

    nodes = []
    for a in assets:
        risks = risk_by_asset.get(a.id, [])
        profile = profiles.get(a.id)
        auth = authorizations.get(a.id)
        auth_state = "有效"
        nodes.append({
            "id": a.id, "label": a.name, "type": "asset", "role": _role(a),
            "criticality": a.criticality, "status": a.status,
            "authorized": bool(auth and auth_state == "有效"),
            "authorization": {"state": auth_state,
                              "expires_at": auth.expires_at.isoformat() if auth and auth.expires_at else None,
                              "scope": (auth.operation_scope or []) if auth else [],
                              "version": auth.authorization_version if auth else None},
            "profile_status": ("已完成" if profile and profile.verification_status == "verified"
                               else "画像中" if profile else "待画像"),
            "risk_count": len(risks),
            "verified_risk_count": sum(1 for r in risks if _is_verified(r)),
            "data": {"hostname": a.hostname, "ip_address": a.ip_address, "asset_type": a.asset_type,
                     "environment": a.environment, "group_id": a.group_id},
        })

    edges = []
    # 风险节点：真实风险数据映射为图节点，连线颜色由 kind 决定（不臆造攻击路径）
    for risk in risk_rows:
        kind = "verified" if _is_verified(risk) else "possible"
        nodes.append({
            "id": f"risk-{risk.id}", "label": risk.title[:60], "type": "risk",
            "role": "marker", "status": risk.status, "severity": risk.severity,
            "data": {"risk_id": risk.id, "category": risk.category,
                     "severity": risk.severity, "evidence_count": len(risk.evidence_ids or [])},
        })
        edges.append({"id": f"e-risk-{risk.id}", "source": risk.asset_id,
                      "target": f"risk-{risk.id}", "relation": "has_risk", "kind": kind})
    for s in service_rows:
        nodes.append({
            "id": f"svc-{s.id}", "label": f"{s.service_name or s.protocol}:{s.port}",
            "type": "service", "role": "service", "status": s.status,
            "data": {"port": s.port, "protocol": s.protocol, "version": s.version,
                     "asset_id": s.asset_id},
        })
        edges.append({"id": f"e-svc-{s.id}", "source": s.asset_id, "target": f"svc-{s.id}",
                      "relation": "exposes", "kind": "business"})
    for d in dep_rows:
        edges.append({"id": f"e-dep-{d.id}", "source": d.asset_id,
                      "target": d.depends_on_asset_id, "relation": d.relation_type,
                      "kind": "business"})

    # 资产-沙箱/终端 关联：若资产配置了沙箱联动关系则保留；此处按角色补终端节点占位不伪造
    summary = {
        "assets": len(assets),
        "services": len(service_rows),
        "verified_assets": sum(1 for a in assets if _risk_kind(a.id) == "verified"),
        "unprobed_assets": sum(1 for a in assets if profiles.get(a.id) is None),
    }
    return ok({"nodes": nodes, "edges": edges, "summary": summary,
               "legend": {"business": "已知业务链路", "verified": "已验证风险资产",
                          "possible": "存在未验证风险", "unprobed": "已授权未画像"},
               "note": "仅展示经授权与审核的资产/服务/依赖关系；未授权资产不入图"})


@router.get("/{asset_id}")
async def get_asset(asset_id: str, principal: dict = Depends(require_permission("red.assets.read")),
                    db: AsyncSession = Depends(get_db)):
    a = await asset_service.get_asset(db, principal["organization_id"], asset_id)
    return ok({
        "id": a.id, "name": a.name, "hostname": a.hostname, "ip_address": a.ip_address,
        "asset_type": a.asset_type, "environment": a.environment, "status": a.status,
        "criticality": a.criticality, "description": a.description,
    })


@router.post("", status_code=201)
async def create_asset(
    payload: AssetCreate,
    principal: dict = Depends(require_permission("red.assets.manage")),
    db: AsyncSession = Depends(get_db),
):
    asset = await asset_service.create_asset(
        db, principal["organization_id"], payload.model_dump(), principal["user_id"]
    )
    return ok({"id": asset.id, "name": asset.name}, code="CREATED", message="资产已创建")


@router.patch("/{asset_id}")
async def update_asset(asset_id: str, payload: dict,
                       principal: dict = Depends(require_permission("red.assets.manage")),
                       db: AsyncSession = Depends(get_db)):
    asset = await asset_service.get_asset(db, principal["organization_id"], asset_id)
    for key in ("name", "hostname", "ip_address", "asset_type", "environment",
                "status", "group_id", "criticality", "description"):
        if key in payload:
            setattr(asset, key, payload[key])
    await db.commit()
    return ok({"id": asset.id}, message="资产已更新")


@router.get("/{asset_id}/services")
async def list_services(asset_id: str,
                        principal: dict = Depends(require_permission("red.assets.read")),
                        db: AsyncSession = Depends(get_db)):
    await asset_service.get_asset(db, principal["organization_id"], asset_id)
    rows = (await db.execute(select(AssetService).where(AssetService.asset_id == asset_id))).scalars().all()
    return ok([{"service_id": s.id, "port": s.port, "protocol": s.protocol,
                "service_name": s.service_name, "version": s.version, "status": s.status}
               for s in rows])


@router.post("/{asset_id}/services", status_code=201)
async def add_service(asset_id: str, payload: ServiceCreate,
                      principal: dict = Depends(require_permission("red.assets.manage")),
                      db: AsyncSession = Depends(get_db)):
    await asset_service.get_asset(db, principal["organization_id"], asset_id)
    service = AssetService(organization_id=principal["organization_id"], asset_id=asset_id,
                           **payload.model_dump())
    db.add(service)
    await db.commit()
    await db.refresh(service)
    return ok({"service_id": service.id}, code="CREATED")


@router.delete("/{asset_id}/services/{service_id}")
async def delete_service(asset_id: str, service_id: str,
                         principal: dict = Depends(require_permission("red.assets.manage")),
                         db: AsyncSession = Depends(get_db)):
    service = (await db.execute(
        select(AssetService).where(AssetService.id == service_id,
                                   AssetService.asset_id == asset_id,
                                   AssetService.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if service is None:
        raise not_found("资产服务")
    await db.delete(service)
    await db.commit()
    return ok({"deleted": service_id})
