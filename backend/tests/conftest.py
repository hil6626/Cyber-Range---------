"""pytest 公共夹具。测试使用本地 SQLite 临时库，不连接任何外部数据设施。"""
import os

# 在导入应用前指定测试库，避免污染开发库
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test_platform.db")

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
