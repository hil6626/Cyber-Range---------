"""通用分页参数解析依赖。"""
from fastapi import Query

from app.schemas.common import PaginationParams


def pagination_params(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    sort_by: str = Query("created_at"),
    sort_order: str = Query("desc"),
    keyword: str | None = Query(None),
) -> PaginationParams:
    return PaginationParams(
        page=page, page_size=page_size, sort_by=sort_by,
        sort_order=sort_order, keyword=keyword,
    )
