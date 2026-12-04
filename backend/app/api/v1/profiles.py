"""资产画像 API（红方操作台）。"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok, paginated
from app.schemas.common import PaginationParams
from app.schemas.profile import ProfileUpsert, ProfileUpdate
from app.services import profile_service
from app.api.deps import pagination_params

router = APIRouter(prefix="/red/assets/profiles", tags=["资产画像"])


def _profile_dict(p) -> dict:
    snapshot = p.snapshot or {}
    return {
        "profile_id": p.id, "asset_id": p.asset_id, "plan_id": snapshot.get("plan_id", ""),
        "snapshot": snapshot,
        "basic_info": snapshot.get("basic_info", {}),
        "discovery_list": snapshot.get("discovery_list", []),
        "dependency_list": snapshot.get("dependency_list", []),
        "risk_list": snapshot.get("risk_list", []),
        "sandbox_records": snapshot.get("sandbox_records", []),
        "attempt_history": snapshot.get("attempt_history", []),
        "review_summary": snapshot.get("review_summary", ""),
        "risk_summary": p.risk_summary, "verification_status": p.verification_status,
        "source": p.source, "version": p.version, "created_at": p.created_at,
        "updated_at": p.updated_at, "is_archived": bool(snapshot.get("is_archived", False)),
    }


@router.get("")
async def list_profiles(principal: dict = Depends(require_permission("red.profiles.read")),
                        db: AsyncSession = Depends(get_db),
                        params: PaginationParams = Depends(pagination_params)):
    items, total = await profile_service.list_profiles(db, principal["organization_id"], params)
    return paginated([_profile_dict(p) for p in items], params.page, params.page_size, total)


@router.post("", status_code=201)
async def upsert_profile(payload: ProfileUpsert,
                         principal: dict = Depends(require_permission("red.profiles.read")),
                         db: AsyncSession = Depends(get_db)):
    p = await profile_service.upsert_profile(db, principal, payload.model_dump())
    return ok(_profile_dict(p), code="CREATED", message="画像已归档")


@router.get("/by-asset/{asset_id}")
async def get_by_asset(asset_id: str,
                       principal: dict = Depends(require_permission("red.profiles.read")),
                       db: AsyncSession = Depends(get_db)):
    from sqlalchemy import select
    from app.models.red import AssetProfile
    from app.core.exceptions import not_found
    profile = (await db.execute(
        select(AssetProfile).where(AssetProfile.asset_id == asset_id,
                                   AssetProfile.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if profile is None:
        raise not_found("资产画像")
    return ok(_profile_dict(profile))


@router.get("/{profile_id}")
async def get_profile(profile_id: str, principal: dict = Depends(require_permission("red.profiles.read")),
                      db: AsyncSession = Depends(get_db)):
    p = await profile_service.get_profile(db, principal["organization_id"], profile_id)
    return ok(_profile_dict(p))


@router.put("/{profile_id}")
async def update_profile(profile_id: str, payload: ProfileUpdate,
                         principal: dict = Depends(require_permission("red.profiles.read")),
                         db: AsyncSession = Depends(get_db)):
    p = await profile_service.update_profile(db, principal, profile_id, payload.model_dump(exclude_unset=True))
    return ok(_profile_dict(p), message="画像已更新")
