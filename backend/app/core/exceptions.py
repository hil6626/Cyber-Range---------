"""统一业务异常与错误码（对齐第二部分交付 3.5）。"""
from typing import Any, Dict, Optional


class AppError(Exception):
    """业务异常基类。code 对齐统一错误码字典，不向前端泄露内部堆栈/秘密。"""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 400,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}


# 常用错误码快捷构造
def auth_invalid_token(message: str = "Token 无效") -> AppError:
    return AppError("AUTH_INVALID_TOKEN", message, 401)


def auth_token_expired(message: str = "Token 已过期") -> AppError:
    return AppError("AUTH_TOKEN_EXPIRED", message, 401)


def permission_denied(required: Optional[str] = None) -> AppError:
    details = {"required_permission": required} if required else {}
    return AppError("AUTH_PERMISSION_DENIED", "当前用户没有执行该操作的权限", 403, details)


def org_mismatch() -> AppError:
    return AppError("AUTH_ORG_MISMATCH", "组织不匹配", 403)


def scope_denied() -> AppError:
    return AppError("AUTH_SCOPE_DENIED", "资产授权范围不允许", 403)


def authorization_revoked() -> AppError:
    return AppError("AUTHORIZATION_REVOKED", "授权已撤销", 403)


def authorization_version_changed() -> AppError:
    return AppError("AUTHORIZATION_VERSION_CHANGED", "授权版本已变化", 409)


def not_found(resource: str = "资源") -> AppError:
    return AppError("RESOURCE_NOT_FOUND", f"{resource}不存在", 404)


def resource_conflict(message: str = "资源状态冲突") -> AppError:
    return AppError("RESOURCE_CONFLICT", message, 409)


def validation_error(message: str = "参数验证失败", details: Optional[Dict[str, Any]] = None) -> AppError:
    return AppError("VALIDATION_ERROR", message, 422, details)


def policy_denied(reason: str = "策略引擎拒绝") -> AppError:
    return AppError("POLICY_DENIED", reason, 403)


def approval_required() -> AppError:
    return AppError("AGENT_APPROVAL_REQUIRED", "需要人工审批", 409)


def service_unavailable(code: str, message: str) -> AppError:
    return AppError(code, message, 503)
