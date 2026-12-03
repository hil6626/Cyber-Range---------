"""统一响应构造助手。"""
from typing import Any, Optional

from app.schemas.common import ApiResponse


def ok(data: Any = None, code: str = "OK", message: str = "请求成功", request_id: Optional[str] = None) -> ApiResponse:
    return ApiResponse(success=True, code=code, message=message, request_id=request_id, data=data)


def paginated(items: list, page: int, page_size: int, total: int, request_id: Optional[str] = None) -> ApiResponse:
    total_pages = (total + page_size - 1) // page_size if page_size else 0
    from app.schemas.common import PaginationMeta, PaginatedData
    data = PaginatedData(
        items=items,
        pagination=PaginationMeta(
            page=page, page_size=page_size, total=total, total_pages=total_pages,
            has_next=page < total_pages, has_previous=page > 1,
        ),
    )
    return ApiResponse(success=True, code="OK", request_id=request_id, data=data)
