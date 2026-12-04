"""对象/文件存储：本地写一次存储（默认）与 S3 兼容后端（可选）。

- 本地：`storage/<category>/<yyyy>/<mm>/<uuid>_<name>`，写后只读（POSIX）。
- S3：需要 boto3 且配置齐全；未安装/未配置时明确抛错，不回退为静默成功。
- 所有键都做路径穿越校验；证据哈希由上层计算后校验。
"""
from __future__ import annotations

import os
import re
import uuid
import hashlib
import mimetypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

from app.core.config import settings
from app.core.exceptions import AppError


class StorageUnavailable(AppError):
    def __init__(self, message: str):
        super().__init__("STORAGE_UNAVAILABLE", message, 503)


class StorageValidationError(AppError):
    def __init__(self, message: str):
        super().__init__("STORAGE_VALIDATION_FAILED", message, 400)


# 普通知识/证据类上传白名单；样本与恶意文件走 quarantine 独立目录，绝不与知识文档共用下载权限。
ALLOWED_EXTENSIONS = {
    ".txt", ".md", ".json", ".jsonl", ".csv", ".yaml", ".yml", ".xml", ".html", ".pdf",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".zip", ".tar", ".gz",
    ".docx", ".xlsx", ".pptx",
}
QUARANTINE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".js", ".vbs",
    ".apk", ".dex", ".jar", ".elf", ".bin", ".so", ".dylib", ".msi", ".hta",
}
MAX_OBJECT_BYTES = 256 * 1024 * 1024


def _safe_name(name: str) -> str:
    name = os.path.basename(name or "artifact.bin")
    name = re.sub(r"[^A-Za-z0-9._\-\u4e00-\u9fff]+", "_", name)
    return name[:120] or "artifact.bin"


def _local_path(ref: str) -> Path:
    root = settings.storage_path
    candidate = (root / ref).resolve()
    if root not in candidate.parents and candidate != root:
        raise ValueError("存储引用越界")
    return candidate


def init_storage() -> None:
    for path in (settings.storage_path, settings.evidence_path, settings.report_path,
                 settings.backup_path, settings.vector_path,
                 settings.storage_path / "quarantine", settings.storage_path / "knowledge"):
        path.mkdir(parents=True, exist_ok=True)


def _validate_upload(name: str, content: bytes, max_bytes: Optional[int],
                     quarantine: bool) -> Tuple[str, str]:
    if not content:
        raise StorageValidationError("上传内容为空")
    limit = min(int(max_bytes or settings.max_upload_bytes), MAX_OBJECT_BYTES)
    if len(content) > limit:
        raise StorageValidationError(f"上传内容超过上限 {limit} 字节")
    safe = _safe_name(name)
    suffix = Path(safe).suffix.lower()
    if quarantine:
        if suffix and suffix not in QUARANTINE_EXTENSIONS:
            raise StorageValidationError("隔离样本类型不在允许清单内，请确认文件类型")
        mime = "application/octet-stream"
    else:
        if suffix and suffix not in ALLOWED_EXTENSIONS:
            raise StorageValidationError(f"文件类型 {suffix or 'unknown'} 不允许进入普通存储")
        mime = mimetypes.guess_type(safe)[0] or "application/octet-stream"
    return safe, mime


def put_secure(category: str, name: str, content: bytes, *, max_bytes: Optional[int] = None,
               quarantine: bool = False) -> dict:
    """带类型/大小校验、SHA-256 与隔离区策略的上传入口。"""
    safe, mime = _validate_upload(name, content, max_bytes, quarantine)
    ref, size = put_bytes("quarantine" if quarantine else category, safe, content)
    return {"storage_ref": ref, "size_bytes": size,
            "sha256": hashlib.sha256(content).hexdigest(), "mime_type": mime,
            "quarantined": quarantine, "original_name": safe}


def init_bucket() -> dict:
    """初始化私有对象桶、版本控制与生命周期；未配置 S3 时明确返回 local。"""
    if not (settings.s3_endpoint and settings.s3_bucket):
        return {"backend": "local", "bucket": None, "configured": False}
    client = _s3_client()
    bucket = settings.s3_bucket
    try:
        client.head_bucket(Bucket=bucket)
    except Exception:  # noqa: BLE001
        client.create_bucket(Bucket=bucket)
    try:
        client.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                            "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        )
        client.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        client.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration={"Rules": [
                {"ID": "expire-quarantine", "Status": "Enabled",
                 "Filter": {"Prefix": "quarantine/"},
                 "Expiration": {"Days": int((settings.s3_quarantine_retention_days or 30))}},
                {"ID": "expire-evidence", "Status": "Enabled",
                 "Filter": {"Prefix": "evidence/"},
                 "Expiration": {"Days": int((settings.s3_evidence_retention_days or 365))}},
                {"ID": "expire-reports", "Status": "Enabled",
                 "Filter": {"Prefix": "reports/"},
                 "Expiration": {"Days": int((settings.s3_evidence_retention_days or 365))}},
                {"ID": "abort-incomplete", "Status": "Enabled",
                 "Filter": {"Prefix": ""},
                 "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}},
            ]},
        )
    except Exception as exc:  # noqa: BLE001
        raise StorageUnavailable(f"S3 桶安全策略配置失败: {exc.__class__.__name__}") from exc
    return {"backend": "s3", "bucket": bucket, "configured": True,
            "private": True, "versioning": True}


def s3_health() -> dict:
    """真实 S3/MinIO 只读健康检查：head_bucket；未配置或缺少 boto3 时明确返回不可用。"""
    if not (settings.s3_endpoint and settings.s3_bucket):
        return {"configured": False, "healthy": False, "detail": "未配置 S3_ENDPOINT/S3_BUCKET"}
    try:
        client = _s3_client()
        client.head_bucket(Bucket=settings.s3_bucket)
        return {"configured": True, "healthy": True, "detail": "head_bucket 成功",
                "bucket": settings.s3_bucket}
    except Exception as exc:  # noqa: BLE001
        return {"configured": True, "healthy": False,
                "detail": f"{exc.__class__.__name__}: {str(exc)[:160]}",
                "bucket": settings.s3_bucket}


def presign(ref: str, expires_seconds: int = 600) -> Optional[str]:
    """生成短期下载链接；本地存储不暴露文件路径，返回 None 由上层走鉴权下载接口。"""
    if not ref.startswith("s3://"):
        return None
    bucket, key = ref.replace("s3://", "", 1).split("/", 1)
    client = _s3_client()
    return client.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": key},
                                         ExpiresIn=min(max(int(expires_seconds), 60), 3600))


def put_bytes(category: str, name: str, content: bytes) -> Tuple[str, int]:
    """写入文件并返回 (storage_ref, size)。同内容重复写入会生成新键（证据不可覆盖）。"""
    if settings.s3_endpoint and settings.s3_bucket:
        return _s3_put(category, name, content)

    now = datetime.now(timezone.utc)
    rel = Path(category) / f"{now:%Y}" / f"{now:%m}" / f"{uuid.uuid4().hex}_{_safe_name(name)}"
    target = _local_path(str(rel))
    target.parent.mkdir(parents=True, exist_ok=True)
    # O_EXCL：绝不覆盖已有证据文件
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content)
    if settings.evidence_immutable:
        try:
            os.chmod(target, 0o440)
        except OSError:
            pass
    return str(rel).replace("\\", "/"), len(content)


def get_bytes(ref: str) -> bytes:
    if ref.startswith("s3://"):
        return _s3_get(ref)
    path = _local_path(ref)
    if not path.exists():
        raise StorageUnavailable("存储对象不存在或已不可用")
    return path.read_bytes()


def exists(ref: str) -> bool:
    if ref.startswith("s3://"):
        return _s3_exists(ref)
    try:
        return _local_path(ref).exists()
    except ValueError:
        return False


def delete(ref: str) -> None:
    """仅备份/临时产物允许删除；证据目录禁止删除。"""
    if ref.startswith("evidence/") or ref.startswith("s3://"):
        raise ValueError("证据对象不可删除")
    path = _local_path(ref)
    if path.exists():
        path.unlink()


def usage() -> dict:
    total = 0
    files = 0
    if settings.storage_path.exists():
        for item in settings.storage_path.rglob("*"):
            if item.is_file():
                files += 1
                total += item.stat().st_size
    return {"storage_root": str(settings.storage_path), "files": files, "bytes": total,
            "backend": "s3" if settings.s3_endpoint and settings.s3_bucket else "local"}


# ---------------- S3（可选） ----------------

def _s3_client():
    try:
        import boto3  # type: ignore
    except ImportError as exc:
        raise StorageUnavailable("已配置 S3 但未安装 boto3，S3 存储不可用") from exc
    if not (settings.s3_access_key and settings.s3_secret_key):
        raise StorageUnavailable("S3 凭据未配置")
    return boto3.client(
        "s3",
        endpoint_url=settings.s3_endpoint,
        aws_access_key_id=settings.s3_access_key,
        aws_secret_access_key=settings.s3_secret_key,
        region_name=settings.data_residence_region if settings.data_residence_region != "local" else "us-east-1",
    )


def _s3_put(category: str, name: str, content: bytes) -> Tuple[str, int]:
    key = f"{category}/{datetime.now(timezone.utc):%Y/%m}/{uuid.uuid4().hex}_{_safe_name(name)}"
    client = _s3_client()
    try:
        client.put_object(Bucket=settings.s3_bucket, Key=key, Body=content,
                          Metadata={"immutable": "true"})
    except Exception as exc:  # noqa: BLE001
        raise StorageUnavailable(f"S3 写入失败: {exc.__class__.__name__}") from exc
    return f"s3://{settings.s3_bucket}/{key}", len(content)


def _s3_get(ref: str) -> bytes:
    bucket, key = ref.replace("s3://", "", 1).split("/", 1)
    client = _s3_client()
    try:
        obj = client.get_object(Bucket=bucket, Key=key)
        return obj["Body"].read()
    except Exception as exc:  # noqa: BLE001
        raise StorageUnavailable(f"S3 读取失败: {exc.__class__.__name__}") from exc


def _s3_exists(ref: str) -> bool:
    bucket, key = ref.replace("s3://", "", 1).split("/", 1)
    client = _s3_client()
    try:
        client.head_object(Bucket=bucket, Key=key)
        return True
    except Exception:  # noqa: BLE001
        return False
