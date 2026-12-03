# Cyber Range 红蓝对抗演习平台（工程脚手架）

> 本仓库是依据《总纲.md》与第一~第六部分交付文档落地的**生产栈工程脚手架**（路径 B）。
> 它不是单文件桌面 exe，也不是已上线的生产系统；本地可跑通后端主流程与前端构建，
> 生产级多服务部署、外部数据设施集成与上线验收需在具备对应基础设施的环境继续完成。

## 1. 项目定位

面向**已授权资产**的安全管理、非侵入式检查编排、风险归档与修复复测平台。

- 三面板：AI 管控 / 红方操作台 / 蓝方操作台，外加系统管理域。
- 明确排除：自动化 EXP 利用、绕过防护、横向移动、自主攻击链执行（不纳入可执行能力）。
- 核心机制：RBAC 六角色、资源级授权 + 授权版本执行前复核、Agent 规划/任务状态机、
  人工审批、策略熔断、知识审核门禁、证据 SHA-256、追加式审计、异步 Job + DB 权威状态。

## 2. 技术基线（对齐设计文档）

| 层 | 技术 |
| --- | --- |
| 后端 | Python 3.13 / FastAPI / Pydantic 2 / SQLAlchemy 2 (async) / Alembic / Argon2id / JWT |
| 前端 | React 18 / TypeScript / Vite 5 / Ant Design 5 / React Router 6 / Axios |
| 关系库（生产） | PostgreSQL 17（UUID 主键、TIMESTAMPTZ/UTC、RLS 组织隔离） |
| 数据设施（生产） | Redis（缓存/协调）、Qdrant（向量）、Neo4j（图谱）、S3 兼容对象存储（MinIO） |
| 部署基线 | Docker Compose（应用服务区 / 数据服务区双网络隔离） |

## 3. 目录结构

```
Cyber Range 红蓝对抗演习平台/
├── backend/                    # FastAPI 后端
│   ├── app/
│   │   ├── core/               # 配置、数据库、安全、异常、依赖、权限
│   │   ├── models/             # core/ai/red/blue/audit/system 六域 ORM 实体
│   │   ├── schemas/            # Pydantic 请求/响应模型
│   │   ├── services/           # 业务服务层（认证/授权/策略/Agent/资产/证据/风险/知识/报告/审计/种子）
│   │   ├── api/v1/             # 路由（/api/v1 前缀）
│   │   └── integrations/       # 外部集成适配器（未配置即显式降级，不伪造响应）
│   ├── tests/                  # pytest 测试骨架
│   ├── scripts/smoke_test.py   # 本地冒烟脚本（TestClient 全流程）
│   ├── alembic/                 # 迁移环境（首个 revision 待在 PG 环境生成）
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/                   # React/Vite 前端
│   ├── src/
│   │   ├── api/                # Axios 客户端、统一信封解包、类型
│   │   ├── auth/               # 会话上下文与路由守卫
│   │   ├── layout/             # 三面板布局 + 按权限过滤导航
│   │   ├── pages/              # 登录 / 首页 / 占位业务页 / 404
│   │   └── routes.ts            # 路由元数据（对齐第三部分页面清单）
│   ├── Dockerfile
│   ├── nginx.conf
│   └── package.json
├── deployment/
│   ├── docker-compose.yml       # 7 服务双网络编排
│   └── .env.example            # 环境变量模板（密钥不得提交）
├── 里程碑记录.md                # 各里程碑事实、证据与状态
└── 总纲.md 等七份交付文档
```

## 4. 本地开发快速开始

### 4.1 后端（本地 SQLite 演示库）

```powershell
cd backend
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\uvicorn app.main:app --reload --port 8000
```

- 接口文档：<http://127.0.0.1:8000/api/v1/docs>
- 健康检查：`GET /health/live`、`GET /health/ready`
- 本地演示种子账号：`admin / Admin@123456`（**生产首次登录必须改密**）

### 4.2 前端

```powershell
cd frontend
npm install
npm run dev
```

浏览器访问 <http://127.0.0.1:5173>，开发态 `/api` 由 Vite 代理到 `127.0.0.1:8000`。

### 4.3 测试与冒烟

```powershell
# 后端单元/流程测试（venv 激活后）
python -m pytest -q

# 全流程冒烟（登录 → 资产 → 规划 → 审批 → 风险 → 审计）
python scripts/smoke_test.py
```

## 5. 生产部署（需 Docker 环境，本机未验证）

```powershell
cd deployment
Copy-Item .env.example .env   # 填写强密码、JWT 密钥、对象存储凭据
docker compose --env-file .env up -d --build
```

> 本机未安装 Docker，`compose up`、镜像构建与多服务连通性在此环境为 BLOCKED/NOT RUN，
> 详见《docs/生产差距清单.md》。

## 6. 当前工程状态（如实标注）

- **已实测通过**：后端依赖安装、应用导入、12 项冒烟流程、17 项 pytest 用例、本地真实部署 HTTP 探测 15/15 接口 200、前端 TypeScript 编译与生产构建、开发代理 5173→8000 登录/me 200。
- **脚手架状态**：风险/修复/复测/画像/规划队列/知识检索/工具注册 7 个页面已接真实 API；其余业务页面仍为占位骨架；知识同步/报告/备份 Worker、通知投递、证据对象存储落盘、WebSocket 待实现。
- **未验证 / 阻塞**：PostgreSQL 真实方言与 RLS、Redis/Qdrant/Neo4j/S3 真实集成、性能容量、备份恢复演练、上线签署；本机无 Docker，compose 多服务编排 BLOCKED。
- 依赖补齐与分档清单见《docs/环境补齐与部署清单.md》。
