"""GitHub / 本地镜像知识同步：抓取、安全解包、切片、抽取、入库。

真实执行：
- GitHub 归档通过 codeload 下载（可选 PAT），带大小上限与超时；
- 本地目录/`file://` 仅用于离线演练与自动化测试（真实文件读取）；
- 增量：按 commit SHA 与文件内容哈希跳过未变化文件；
- 审核门禁：新文档一律 pending，审核通过后才进入向量库/检索范围；
- 任何失败写入 AsyncJob.message，不伪造成功。
"""
from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import io
import os
import re
import shutil
import tarfile
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import urlparse

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models.ai import (
    KnowledgeDocument,
    KnowledgeEntity,
    KnowledgeRelation,
    KnowledgeRepository,
    SourceCodeChunk,
)
from app.models.system import AsyncJob
from app.services import cve_osv_service, rag_service, secret_service, source_extractor, vector_store


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _repo_github_token(repo: KnowledgeRepository) -> str:
    """按仓库 credential_ref 解析 PAT；生产无引用时禁止回退全局 Token。"""
    ref = (getattr(repo, "credential_ref", "") or "").strip()
    if ref:
        async with AsyncSessionLocal() as db:
            token = await secret_service.get_secret(db, repo.organization_id, ref)
        if not token:
            raise RuntimeError(f"仓库凭据引用 {ref} 不存在或已失效")
        return token
    if settings.is_production:
        raise RuntimeError("生产环境仓库必须配置 credential_ref；禁止使用全局 GITHUB_TOKEN")
    return settings.github_token or ""


def _parse_github(url: str) -> Optional[Tuple[str, str]]:
    parsed = urlparse(url)
    if "github.com" not in parsed.netloc:
        return None
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        return None
    return parts[0], parts[1].replace(".git", "")


async def _github_commit(owner: str, repo: str, branch: str, token: str = "") -> str:
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"{settings.github_api_base_url.rstrip('/')}/repos/{owner}/{repo}/commits/{branch}"
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(url, headers=headers)
            if resp.status_code == 200:
                return resp.json().get("sha", "")
    except Exception:  # noqa: BLE001
        pass
    return ""


async def _download_archive(owner: str, repo: str, branch: str, target: Path,
                            token: str = "") -> None:
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"https://codeload.github.com/{owner}/{repo}/tar.gz/{branch}"
    async with httpx.AsyncClient(timeout=120, follow_redirects=True) as client:
        async with client.stream("GET", url, headers=headers) as resp:
            if resp.status_code != 200:
                raise RuntimeError(f"GitHub 归档下载失败 HTTP {resp.status_code}")
            size = 0
            with target.open("wb") as handle:
                async for chunk in resp.aiter_bytes(64 * 1024):
                    size += len(chunk)
                    if size > settings.github_max_repo_bytes:
                        raise RuntimeError("仓库归档超过大小上限")
                    handle.write(chunk)


def _safe_extract(archive: Path, dest: Path) -> None:
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            member_path = (dest / member.name).resolve()
            if dest.resolve() not in member_path.parents and member_path != dest.resolve():
                raise RuntimeError("归档包含越界路径，已拒绝解包")
            if member.issym() or member.islnk():
                continue
        tar.extractall(dest, filter="data")


def _repo_root(extracted: Path) -> Path:
    entries = [p for p in extracted.iterdir() if p.is_dir()]
    if len(entries) == 1:
        return entries[0]
    return extracted


async def _prepare_source(repo: KnowledgeRepository) -> tuple[Path, Optional[Path], str]:
    """返回 (扫描根目录, 临时目录, commit_sha)。调用方负责清理临时目录。"""
    url = repo.repository_url.strip()
    parsed = urlparse(url)
    if parsed.scheme == "file":
        root = Path(parsed.path.lstrip("/")) if os.name != "nt" else Path(parsed.path.lstrip("/"))
        if not root.exists() and Path(url.replace("file://", "")).exists():
            root = Path(url.replace("file://", ""))
        if not root.exists():
            raise RuntimeError("本地镜像路径不存在")
        return (root if root.is_dir() else root.parent), None, ""
    local = Path(url)
    if local.exists():
        return (local if local.is_dir() else local.parent), None, ""

    owner_repo = _parse_github(url)
    if not owner_repo:
        raise RuntimeError("仅支持 GitHub 仓库或本地镜像路径")
    owner, name = owner_repo
    token = await _repo_github_token(repo)
    commit_sha = await _github_commit(owner, name, repo.branch, token)
    tmp = Path(tempfile.mkdtemp(prefix="kn_sync_"))
    archive = tmp / "repo.tar.gz"
    await _download_archive(owner, name, repo.branch, archive, token)
    extracted = tmp / "src"
    extracted.mkdir()
    await asyncio.to_thread(_safe_extract, archive, extracted)
    return _repo_root(extracted), tmp, commit_sha


def _repo_patterns(raw: str) -> list[str]:
    return [p.strip().lower() for p in (raw or "").replace(";", ",").split(",") if p.strip()]


def _matches(path: str, patterns: list[str]) -> bool:
    path = path.lower()
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch("/" + path, "/" + p)
               or p in path for p in patterns)


def _apply_repo_filters(files: list, repo, root: Path) -> list:
    """按仓库级 include/exclude 与最大目录深度过滤待同步文件。

    include 为空时沿用全局支持后缀；exclude 命中即排除（支持 glob 与子串）。
    """
    include = _repo_patterns(getattr(repo, "file_include", "") or "")
    exclude = _repo_patterns(getattr(repo, "file_exclude", "")
                             or "test/,tests/,node_modules/,vendor/,dist/,build/")
    max_depth = int(getattr(repo, "max_depth", 0) or 0)

    result = []
    for path, text in files:
        rel = str(path.relative_to(root)).replace("\\", "/").lower()
        if max_depth and rel.count("/") + 1 > max_depth:
            continue
        if include and not _matches(rel, include):
            continue
        if exclude and _matches(rel, exclude):
            continue
        result.append((path, text))
    return result


async def auto_sync_tick() -> list:
    """自动同步巡检：仅处理 auto_sync=True 且到期（或从未同步）的仓库。

    每次同步都创建 AsyncJob，日志留在本地数据库；失败不回滚其他仓库。
    """
    triggered = []
    async with AsyncSessionLocal() as db:
        repos = (await db.execute(
            select(KnowledgeRepository).where(KnowledgeRepository.auto_sync == True,  # noqa: E712
                                              KnowledgeRepository.enabled == True)  # noqa: E712
        )).scalars().all()
        now = _now()
        due = []
        for repo in repos:
            interval = max(1, int(repo.sync_interval_hours or 24))
            last = repo.last_sync_at
            if last is not None and last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            if last is None or (now - last) >= timedelta(hours=interval):
                due.append(repo)
        for repo in due:
            job = AsyncJob(organization_id=repo.organization_id, job_type="knowledge_sync",
                           status="queued", progress=0, message="自动同步排队",
                           payload={"repository_id": repo.id, "auto": True},
                           created_by=None, created_at=now)
            db.add(job)
            await db.commit()
            await db.refresh(job)
            triggered.append({"repository_id": repo.id, "job_id": job.id})
    for item in triggered:
        repo = (await _get_repo(item["repository_id"]))
        if repo is None:
            continue
        try:
            await run_sync(repo.organization_id, repo.id, item["job_id"], force=False)
        except Exception:  # noqa: BLE001
            # 失败已写入 AsyncJob，继续处理下一个仓库
            continue
    return triggered


async def _get_repo(repo_id: str):
    async with AsyncSessionLocal() as db:
        return (await db.execute(
            select(KnowledgeRepository).where(KnowledgeRepository.id == repo_id)
        )).scalar_one_or_none()


async def run_sync(organization_id: str, repo_id: str, job_id: Optional[str],
                   force: bool = False) -> dict:
    async with AsyncSessionLocal() as db:
        repo = (await db.execute(
            select(KnowledgeRepository).where(
                KnowledgeRepository.id == repo_id,
                KnowledgeRepository.organization_id == organization_id,
            )
        )).scalar_one_or_none()
        if repo is None:
            raise RuntimeError("知识仓库不存在")

        job = None
        if job_id:
            job = (await db.execute(select(AsyncJob).where(AsyncJob.id == job_id))).scalar_one_or_none()
            if job:
                job.status = "running"
                job.progress = 5
                job.message = "正在抓取仓库"
                await db.commit()

        temp_dir: Optional[Path] = None
        try:
            root, temp_dir, commit_sha = await _prepare_source(repo)
            if not force and commit_sha and commit_sha == repo.last_commit_sha:
                if job:
                    job.status = "completed"
                    job.progress = 100
                    job.message = "commit 未变化，跳过增量同步"
                    job.result = {"skipped": True, "commit_sha": commit_sha}
                    job.updated_at = _now()
                    await db.commit()
                return {"skipped": True, "commit_sha": commit_sha}

            files = _apply_repo_filters(list(source_extractor.iter_source_files(root)),
                                        repo, root)
            total = max(1, len(files))
            rel_paths = {str(p.relative_to(root)).replace("\\", "/") for p, _ in files}
            created = updated = skipped = withdrawn = 0
            entity_total = 0
            processed = 0

            for path, text in files:
                rel = str(path.relative_to(root)).replace("\\", "/")
                content_hash = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
                existing = (await db.execute(
                    select(KnowledgeDocument).where(
                        KnowledgeDocument.repository_id == repo.id,
                        KnowledgeDocument.file_path == rel,
                        KnowledgeDocument.organization_id == organization_id,
                    )
                )).scalar_one_or_none()
                if existing and existing.content_hash == content_hash:
                    skipped += 1
                    processed += 1
                    continue

                extraction = await source_extractor.extract_with_llm(db, organization_id, path, text, repo.repository_url)
                mode = "llm"
                if extraction is None:
                    extraction = source_extractor.extract_rule_based(path, text, repo.repository_url)
                    mode = "rule_based"

                if extraction.get("dependency_list"):
                    extraction["dependency_list"] = await cve_osv_service.enrich_dependencies(
                        extraction["dependency_list"], rel)
                    extra_cves = [c for dep in extraction["dependency_list"]
                                  for c in dep.get("cve_refs", [])]
                    if extra_cves:
                        extraction["cve_refs"] = sorted(set((extraction.get("cve_refs") or []) + extra_cves))[:30]

                if existing:
                    doc = existing
                    doc.version += 1
                    doc.review_status = "pending"  # 内容变更必须重新审核
                    doc.content_hash = content_hash
                    doc.size_bytes = len(text.encode("utf-8"))
                    doc.summary = ",".join(extraction.get("scene_tags") or [])[:500]
                    doc.extraction_mode = mode
                    doc.commit_sha = commit_sha
                    await db.execute(delete(SourceCodeChunk).where(SourceCodeChunk.document_id == doc.id))
                    await db.execute(delete(KnowledgeEntity).where(KnowledgeEntity.document_id == doc.id))
                    await vector_store.delete_document(organization_id, doc.id)
                    updated += 1
                else:
                    doc = KnowledgeDocument(
                        organization_id=organization_id,
                        repository_id=repo.id,
                        file_path=rel,
                        language=source_extractor.detect_language(path),
                        content_hash=content_hash,
                        review_status="pending",
                        version=1,
                        commit_sha=commit_sha,
                        size_bytes=len(text.encode("utf-8")),
                        summary=",".join(extraction.get("scene_tags") or [])[:500],
                        extraction_mode=mode,
                    )
                    db.add(doc)
                    await db.flush()
                    created += 1

                chunks = source_extractor.chunk_code(text)
                chunk_objs: list[SourceCodeChunk] = []
                for chunk in chunks[:60]:
                    obj = SourceCodeChunk(
                        organization_id=organization_id,
                        document_id=doc.id,
                        start_line=chunk["start_line"],
                        end_line=chunk["end_line"],
                        snippet=chunk["snippet"],
                    )
                    db.add(obj)
                    chunk_objs.append(obj)
                await db.flush()

                entity_objs = []
                for entity in (extraction.get("entities") or [])[:80]:
                    obj = KnowledgeEntity(
                        organization_id=organization_id,
                        document_id=doc.id,
                        name=entity["name"],
                        entity_type=entity["entity_type"],
                        attributes=entity.get("attributes", {}),
                        chunk_id=chunk_objs[0].id if chunk_objs else None,
                    )
                    db.add(obj)
                    entity_objs.append(obj)
                for cve in (extraction.get("cve_refs") or [])[:30]:
                    db.add(KnowledgeEntity(
                        organization_id=organization_id, document_id=doc.id,
                        name=str(cve)[:120], entity_type="cve",
                        attributes={"source": "osv" if settings.osv_lookup_enabled else "regex",
                                    "advisory_only": True},
                        chunk_id=chunk_objs[0].id if chunk_objs else None,
                    ))
                for dep in (extraction.get("dependency_list") or [])[:80]:
                    obj = KnowledgeEntity(
                        organization_id=organization_id,
                        document_id=doc.id,
                        name=dep["pkg_name"][:120],
                        entity_type="dependency",
                        attributes={"version_constraint": dep.get("version_constraint", ""),
                                    "affected_range": dep.get("affected_range", ""),
                                    "cve_refs": dep.get("cve_refs", []),
                                    "osv_source": dep.get("osv_source", "")},
                        chunk_id=chunk_objs[0].id if chunk_objs else None,
                    )
                    db.add(obj)
                    entity_objs.append(obj)
                await db.flush()
                entity_total += len(entity_objs)

                dep_entities = [e for e in entity_objs if e.entity_type == "dependency"]
                for entry in [e for e in entity_objs if e.entity_type in
                              ("route", "param", "ssrf", "command_exec", "file_upload", "sql_concat")][:30]:
                    for dep in dep_entities[:5]:
                        db.add(KnowledgeRelation(
                            organization_id=organization_id,
                            source_entity_id=entry.id,
                            target_entity_id=dep.id,
                            relation_type="related_dep",
                        ))

                processed += 1
                if processed % 20 == 0:
                    await db.commit()
                    if job:
                        job.progress = min(95, 10 + int(85 * processed / total))
                        job.message = f"已处理 {processed}/{total} 个文件"
                        job.updated_at = _now()
                        await db.commit()

            # 仓库中已删除（或新被过滤掉）的文件：文档标记 withdrawn，退出检索范围
            repo_docs = (await db.execute(
                select(KnowledgeDocument).where(
                    KnowledgeDocument.repository_id == repo.id,
                    KnowledgeDocument.organization_id == organization_id,
                )
            )).scalars().all()
            for doc in repo_docs:
                if doc.file_path not in rel_paths and doc.review_status != "withdrawn":
                    doc.review_status = "withdrawn"
                    withdrawn += 1
                    await vector_store.delete_document(organization_id, doc.id)

            repo.last_commit_sha = commit_sha or repo.last_commit_sha
            if job:
                job.status = "completed"
                job.progress = 100
                job.message = (f"同步完成：新增 {created}，更新 {updated}，"
                               f"跳过 {skipped}，下线 {withdrawn}")
                job.result = {"created": created, "updated": updated, "skipped": skipped,
                              "withdrawn": withdrawn, "files": len(files),
                              "entities": entity_total,
                              "commit_sha": commit_sha, "review_required": True,
                              "filters": {"include": repo.file_include, "exclude": repo.file_exclude,
                                          "max_depth": repo.max_depth,
                                          "mode": repo.sync_mode}}
                job.updated_at = _now()
            await db.commit()
            return job.result if job else {"created": created, "updated": updated,
                                          "skipped": skipped, "withdrawn": withdrawn}
        except Exception as exc:  # noqa: BLE001
            await db.rollback()
            reason = f"{exc.__class__.__name__}: {exc}"[:300]
            if job:
                job.status = "failed"
                job.message = f"同步失败: {reason}"
                job.updated_at = _now()
                await db.commit()
            # 只在本地通知中心留痕，不外发 webhook/邮件
            try:
                from app.services import notification_service
                await notification_service.notify(
                    db, organization_id, "knowledge_sync",
                    f"知识源同步失败：{repo.name}",
                    f"仓库 {repo.repository_url} 同步失败：{reason}", commit=True,
                )
            except Exception:  # noqa: BLE001
                pass
            raise
        finally:
            if temp_dir and temp_dir.exists():
                shutil.rmtree(temp_dir, ignore_errors=True)
