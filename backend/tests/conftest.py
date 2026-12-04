"""pytest 公共夹具。测试使用本地 SQLite 临时库，不连接任何外部数据设施。"""
import os
from pathlib import Path

# 在导入应用前指定测试库，避免污染开发库；每次会话先删除旧测试库，避免用例互相污染。
TEST_DB_PATH = (Path(__file__).resolve().parent.parent / "test_platform.db").resolve()
for suffix in ("", "-wal", "-shm"):
    Path(str(TEST_DB_PATH) + suffix).unlink(missing_ok=True)
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB_PATH.as_posix()}"
os.environ.setdefault("APP_ENV", "test")
# 测试不拉起/连接本机 Ollama；模型能力由显式 mock 与独立 E2E 脚本覆盖
os.environ.setdefault("OLLAMA_AUTO_START", "false")
os.environ.setdefault("KNOWLEDGE_AUTO_SYNC_WORKER", "false")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def auth_headers(client):
    resp = client.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin@123456"})
    assert resp.status_code == 200, resp.text
    token = resp.json()["data"]["access_token"]
    return {"Authorization": f"Bearer {token}"}
