"""资产中心 API。"""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok, paginated
from app.models.red import Asset, AssetService, AssetDependency
from app.schemas.common import PaginationParams
from app.schemas.domain import AssetCreate
from app.api.deps import pagination_params
from app.services import asset_service

router = APIRouter(prefix="/assets", tags=["资产中心"])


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
    org = principal["organization_id"]
    asset_result = await db.execute(select(Asset).where(Asset.organization_id == org))
    assets = asset_result.scalars().all()
    asset_ids = [a.id for a in assets]

    service_rows: list = []
    dep_rows: list = []
    if asset_ids:
        service_result = await db.execute(select(AssetService).where(AssetService.asset_id.in_(asset_ids)))
        service_rows = service_result.scalars().all()
        dep_result = await db.execute(select(AssetDependency).where(AssetDependency.asset_id.in_(asset_ids)))
        dep_rows = dep_result.scalars().all()

    nodes = [
        {
            "id": a.id, "label": a.name, "type": "asset",
            "criticality": a.criticality, "status": a.status,
            "data": {"hostname": a.hostname, "ip_address": a.ip_address, "asset_type": a.asset_type},
        }
        for a in assets
    ]
    edges = []
    for s in service_rows:
        nodes.append({
            "id": f"svc-{s.id}", "label": f"{s.service_name}:{s.port}", "type": "service",
            "status": s.status,
            "data": {"port": s.port, "protocol": s.protocol, "version": s.version},
        })
        edges.append({"id": f"e-svc-{s.id}", "source": s.asset_id, "target": f"svc-{s.id}",
                      "relation": "exposes"})
    for d in dep_rows:
        edges.append({"id": f"e-dep-{d.id}", "source": d.asset_id, "target": d.depends_on_asset_id,
                      "relation": d.relation_type})
    return ok({"nodes": nodes, "edges": edges, "note": "仅展示经授权与审核的资产/服务/依赖关系"})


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
