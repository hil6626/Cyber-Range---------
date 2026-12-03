"""对象/文件存储：本地写一次存储（默认）与 S3 兼容后端（可选）。

- 本地：`storage/<category>/<yyyy>/<mm>/<uuid>_<name>`，写后只读（POSIX）。
- S3：需要 boto3 且配置齐全；未安装/未配置时明确抛错，不回退为静默成功。
- 所有键都做路径穿越校验；证据哈希由上层计算后校验。
"""
from __future__ import annotations

import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

from app.core.config import settings
from app.core.exceptions import AppError


class StorageUnavailable(AppError):
    def __init__(self, message: str):
        super().__init__("STORAGE_UNAVAILABLE", message, 503)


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
                 settings.backup_path, settings.vector_path):
        path.mkdir(parents=True, exist_ok=True)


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
