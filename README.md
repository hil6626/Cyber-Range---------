# Cyber Range 红蓝对抗演习平台（授权安全测试与威胁模拟）

> 项目版本：**v1.1.3**（2026-12-04）。后端、前端、文档与 `VERSION` 已统一到该版本；当前代码事实与目标差距见 **`docs/项目现状与差距总表.md`**（详细审计证据）与 **`docs/当前进度审计与版本说明.md`**（历史审计）。
>
> 本仓库是依据《总纲.md》与第一~第六部分交付文档落地的**可运行工程实现**。
> 本机已验证后端闭环、前端全路由、真实 GitHub 同步、Nuclei/ffuf/自定义脚本，以及 `policy-3.0` 三态策略下的真实授权执行能力；
> 同时已接入**内嵌 Ollama 本地模型**（真实下载、推理、平台网关路由），默认 `qwen2.5:3b`，模型数据不出本机；
> 生产级容器编排、PostgreSQL/RLS、向量/图/对象存储需在目标海外 VPC 完成；
> 商业 EDR、PCAP、完整 Android 动态分析不再作为自建目标，推荐按 **`docs/推荐安全产品技术体系.md`** 接入 Wazuh、Velociraptor、Wireshark、Zeek、Suricata 等成熟技术。
> 当前状态与证据见 **`docs/当前进度审计与版本说明.md`**、**`docs/最终验收报告.md`**，执行能力与 10 模块对照见 **`docs/执行能力升级说明.md`**，本地模型见 **`docs/本地模型接入与落地验证.md`**，生产化补齐见 **`docs/生产化补齐说明-2026-12-04.md`** 与 **`docs/生产化二期-完整能力落地.md`**，推荐安全技术体系见 **`docs/推荐安全产品技术体系.md`**，云端验收清单见 **`docs/云端同步执行与缺口补齐清单.md`**。

## 1. 项目定位

面向**已授权资产**的安全测试、威胁模拟、风险归档与修复复测平台。三态策略：

- `ALLOWED`：只读或本地分析，按授权范围直接执行。
- `CONTROLLED`：主动但非破坏性验证，需审批、限速、证据；模拟类还需实验室隔离。
- `PROHIBITED`：武器化利用、隐蔽 C2、免杀/绕过、真实凭据窃取、后门、隧道外传、真实横向入侵链、恶意样本生成，永远拒绝。

- 三面板：AI 管控 / 红方操作台 / 蓝方操作台，外加系统管理域。
- 明确排除：自动化 EXP 利用、绕过防护、横向移动、自主攻击链执行（不纳入可执行能力）。
- 核心机制：RBAC 六角色、资源级授权 + 授权版本执行前复核、Agent 规划/任务状态机、
  人工审批、策略熔断、知识审核门禁、证据 SHA-256、追加式审计、异步 Job + DB 权威状态。

## 2. 技术基线（对齐设计文档）

| 层 | 技术 |
| --- | --- |
| 后端 | Python 3.13 / FastAPI / Pydantic 2 / SQLAlchemy 2 (async) / Alembic / Argon2id / JWT |
| 前端 | React 18 / TypeScript / Vite 5 / Ant Design 5 / React Router 7 / Axios |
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
│   ├── alembic/                 # 4 个 revision 的迁移链（PG 环境仍需真实执行验证）
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/                   # React/Vite 前端
│   ├── src/
│   │   ├── api/                # Axios 客户端、统一信封解包、类型
│   │   ├── auth/               # 会话上下文与路由守卫
│   │   ├── layout/             # 三面板布局 + 按权限过滤导航
│   │   ├── pages/              # 登录 / 全局首页 / 五个业务面板页面（50 条路由均映射到实际页面）
│   │   └── routes.ts            # 路由元数据（对齐第三部分页面清单）
│   ├── Dockerfile
│   ├── nginx.conf
│   └── package.json
├── deployment/
│   ├── docker-compose.yml       # 13 个服务的双网络编排（监控/本地模型/备份为可选 profile）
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
.venv\Scripts\uvicorn app.main:app --reload --port 18081
```

- 接口文档：<http://127.0.0.1:18081/api/v1/docs>
- 健康检查：`GET /health/live`、`GET /health/ready`
- 本地演示种子账号：`admin / Admin@123456`（**生产首次登录必须改密**）

### 4.2 前端

```powershell
cd frontend
npm install
npm run dev
```

浏览器访问 <http://127.0.0.1:5173>，开发态 `/api` 由 Vite 代理到 `127.0.0.1:18081`；实时交付驾驶舱：<http://127.0.0.1:5173/delivery/live>。

### 4.3 本地 Ollama 模型

- 本机已安装 Ollama `0.40.19`，后端启动时自动探测并按需拉起 `http://127.0.0.1:11434`。
- 预装默认模型：`qwen2.5:3b`（1.9GB，Q4_K_M）；模型目录还提供 `qwen2.5:0.5b/1.5b/7b`、`llama3.2:3b`、`gemma3:4b`、`phi4-mini`、`nomic-embed-text`、`bge-m3` 可选下载。
- 页面：<http://127.0.0.1:5173/ai/local-models>，支持真实下载进度、试运行、设为默认、删除、绑定 5 类分析任务。
- 配置：`backend/.env` 的 `OLLAMA_BASE_URL`、`OLLAMA_CHAT_MODEL`、`OLLAMA_EMBEDDING_MODEL`、`OLLAMA_AUTO_START`。
- 干净机器安装：`backend\scripts\bootstrap_ollama.ps1 -Model qwen2.5:3b`；E2E：`backend\scripts\verify_ollama_local.py`。
- Embedding 默认关闭：现有知识库为 256 维，切换 768/1024 维前必须重建索引。

### 4.4 测试与冒烟

```powershell
# 后端单元/流程测试（venv 激活后）
python -m pytest -q

# 浏览器 UI 冒烟（需后端 18081 + Vite 5173 在线；使用本机 Edge）
cd ..\frontend
npm run build
node scripts\ui-smoke.cjs
```

可选外部工具（未安装时执行返回 `TOOL_NOT_INSTALLED`，不伪造结果）：

```powershell
# 本机已实测版本：Nuclei v3.11.1、ffuf v2.3.0
# 将二进制放入 backend\tools 并把该目录加入 PATH，再启动后端
$env:PATH="E:\A\Cyber-Range---------\backend\tools;$env:PATH"
```

## 5. 生产部署（海外 VPC）

```powershell
cd deployment
Copy-Item .env.example .env   # 填写数据库管理/应用账号 URL、JWT、凭据保险箱密钥、区域代码、初始管理员密码
docker compose --env-file .env up -d --build
```

生产链路由 `postgres`（管理员 owner）→ `backend-migrate`（Alembic + `enable_rls.sql` + 应用角色授权，完成后退出）→ `backend`（以非超级 `app_user` 运行）组成。数据库口令、`DATABASE_ADMIN_URL`/`APP_DATABASE_URL` 必须在目标 VPC 的 `.env` 或密钥管理系统注入，禁止提交。

TLS 以覆盖文件启用：

```powershell
docker compose -f docker-compose.yml -f docker-compose.tls.yml --env-file .env up -d --build
```

证书放 `deployment/certs/fullchain.pem`、`privkey.pem`（不入库）；如使用云负载均衡/企业反向代理终止 TLS，则保留 `docker-compose.yml` 并把 `X-Forwarded-Proto` 正确透传。

## 6. 当前工程状态（v1.1.3，代码与实测证据）

- **代码规模（静态统计）**：后端 7 个模型域 / **66 张 ORM 表** / **32 个路由模块** / **190 条 OpenAPI 路径**；前端 **50 条路由**，`App.tsx` 已为全部路由映射实际页面，未使用 `Placeholder`；Alembic 链为 `f1bf1a87e3a6 → a7c3d9e1b204 → b8d4e2f9c315 → c4e8f1a2d670`。全量规范见 `docs/openapi-1.1.3.json` / `.yaml`。
- **本轮代码级实测（2026-12-04，v1.1.3 复跑）**：独立 SQLite 库 `pytest` **56 passed（53.08s，1 个 Starlette/httpx 兼容 warning）**；`scripts/smoke_test.py` **12/12 PASS**；`scripts/verify_concurrency.py` **PASS**（峰值并发 3/3、6/6，依赖顺序正确）；`scripts/verify_execution_capabilities.py` **PASS**（Web 审计 4 项发现、PE 静态分析未执行、日志 128 条记录、持久化 1 项发现、网络面 32 个 LISTENING/23 个监听端口、合成凭据、分段 `AUTH_SCOPE_DENIED`、Nuclei 9 命中、C2 回环 8 请求/无外联、EDR 成功、行为模拟 4/4）；`scripts/probe_local.ps1` **14/14 PASS**；`python -m compileall` 通过。
- **生产探针（本机）**：`scripts/verify_production.py --base-url http://127.0.0.1:18081` 返回 `PARTIAL`（**7 PASS / 0 FAIL / 7 BLOCKED**）：健康/版本/登录/推荐体系/可观测/模型网关通过，Redis/Qdrant/S3/Sandbox/Neo4j/GitHub 因未配置为 `BLOCKED`，不等于云端通过。
- **前端生产构建（v1.1.3，Node 22.23.5 / npm 10.9.9）**：`npm ci` 安装 170 packages；Vite 6.4.6 下 `tsc --noEmit && vite build` 通过，**3138 modules，18.88s**，产物 `dist/assets/index-D8swt_dl.js` 1,503.15 kB / gzip 474.55 kB；`npm audit` 全依赖扫描 **0 vulnerabilities**。仍有单 chunk 超过 500 kB 的构建警告，尚未做代码分割。
- **已验证的本地能力**：授权/版本校验、规划状态机与持久队列、并发上限、真实 HTTP 与 TCP 探针、Nuclei/ffuf/自定义 Python 脚本执行器、样本静态分析（不执行）、日志完整性哈希链、C2 回环模拟、EDR 原生遥测只读评估、证据 SHA-256、SQLite 在线备份/校验、HTML/Markdown/CSV/JSON/PDF 报告、知识检索与审核门禁、GitHub 仓库同步、Ollama 网关（本轮 `/api/tags` 健康探测成功；未复跑模型下载/推理 E2E）。
- **前后端契约对齐（本轮实测）**：前端 `apiGet/apiPost/apiPatch/apiPut/apiDelete` 共 **137 个调用点 / 104 条唯一路径**，与 190 条 OpenAPI 路径模板匹配后 **0 条 404 风险**；后端有接口但无页面入口的仅 8 处能力（资产编辑 PATCH、授权手动校验、资产画像单点/导出、资产分组、模型调用统计、Ollama 探测/任务、规划版本与事件流），属能力冗余。详见 `docs/项目现状与差距总表.md` §3.4。
- **表读写覆盖（本轮实测）**：66 张表按 ORM 类名统计，**61 张有业务读写，5 张仅定义无引用**（`agent_configs`、`authorization_scopes`、`api_credentials`、`asset_fingerprints`、`agent_feedback`），配置实际走 `runtime_config`/`AuthorizationRecord.scopes`/`system/secrets`/`AssetProfile`/`AgentExperience`。详见 §3.5，清理需一次 Alembic `drop_table`。
- **生产化二期（已实现、待目标环境验证）**：10 个多源情报连接器模板、20 个外部工具连接器模板、RAG 200 条合成基线与质量门禁、四种 AI 多模型分析、平台可观测与四级告警、供应链治理、Qdrant/Redis/MinIO 生产配置、备份恢复脚本、Dependabot/Semgrep/CodeQL/Syft/Grype CI。
- **未执行/未联调**：Docker/Compose 启动、PostgreSQL/RLS 实际策略、Qdrant/MinIO/Redis/Neo4j 真实联调、外部 Wazuh/Defender/Splunk/Zeek/Suricata/Velociraptor 连接、移动沙箱外部编排、PG 在线恢复、TLS 证书、跨实例限速/领导锁、性能与灾备；这些不能称为生产验收。
- **推荐安全技术体系**：商业 EDR/终端取证推荐 Wazuh、Velociraptor；PCAP/网络检测推荐 Wireshark、Zeek、Suricata；SIEM 推荐 Wazuh；授权攻击行为验证推荐 CALDERA、Atomic Red Team；规则与情报推荐 Sigma、ATT&CK。Wazuh/Velociraptor/Zeek/Suricata 走统一连接器，Wireshark 走外部程序；平台不替代产品自身，也不自建完整 Android 动态执行，外部移动沙箱只做隔离编排与证据回流。
- **未完成/边界**：武器化利用、恶意 APK 生成、免杀/规避检测、隐蔽通道、后门持久化、真实凭据窃取、真实横向入侵仍属 `policy-3.0` 的 `PROHIBITED`，不作为待办功能；推荐技术体系只用于防御、取证和授权验证。
- 完整差距、脚本状态与逐项补齐路径见 **`docs/项目现状与差距总表.md`**；历史审计见 **`docs/当前进度审计与版本说明.md`**；生产化说明见 **`docs/生产化补齐说明-2026-12-04.md`** 与 **`docs/生产化二期-完整能力落地.md`**。
