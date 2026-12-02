# Argus 系统架构地图、依赖拓扑与状态所有权全景

> 本文档是 Argus 平台面向人类工程师与多 Agent 并行开发的**单一权威架构地图（Single Source of Truth）**，定义系统模块边界、合法依赖方向、核心状态所有权、标准实现规范与已识别的规范偏离。

## 1. 模块边界与合法依赖拓扑

Argus 采用 **控制面（Control Plane） + 数据面（Data Plane） + 共享契约（Shared Contracts） + 隔离运行时（Yaksha） + 协议代理（MCP）** 五域分离架构：

```mermaid
flowchart TD
    UI["server-ui/<br/>React 19 + AntD 5 管理控制台"]
    MCP_EXT["mcp/<br/>独立 MCP 协议代理 & SDK"]
    SERVER["server/<br/>控制面 API / gRPC / 调度 / 存储 / 云编排"]
    PROTO["shared/proto/<br/>gRPC PB + ScanPlan + ScanPolicy + TargetUtil + ActiveFingerprint"]
    SCANNER["scanner/<br/>CLI + Agent + 扫描引擎内核"]
    YAKSHA["yaksha/<br/>独立进程沙箱 Yaklang EXP 运行时"]
    TOOLS["tools/<br/>静态门禁 (source-size/brand) & 弹药库流水线"]

    UI -->|"/api/v1 REST + SSE + WS"| SERVER
    MCP_EXT -->|"/api/v1 Bearer + Yaksha HTTP"| SERVER
    MCP_EXT -->|"Loopback HTTP"| YAKSHA
    SERVER -->|"内嵌 /mcp 宿主"| MCP_EXT
    SERVER --> PROTO
    SCANNER -->|"gRPC Register/Subscribe/Claim/StreamResult/Egress"| SERVER
    SCANNER --> PROTO
    YAKSHA -->|"Egress Relay PB"| PROTO
```

### 1.1 子系统权威职责与依赖铁律

| 模块 | 权威职责（Single Responsibility） | 允许依赖 | 禁止依赖（防回退红线） |
| :--- | :--- | :--- | :--- |
| `shared/proto/` | 跨模块协议定义（`go/scan`）、扫描阶段与检查点契约（`go/scanplan`）、策略预算与凭据脱敏（`go/scanpolicy`）、主动指纹契约（`go/activefingerprint`）、目标规范化（`go/targetutil`） | 纯标准库 + `gopkg.in/yaml.v3` + Protobuf/gRPC 运行时 | 禁止依赖 `server/*`、`scanner/*`、`mcp/*`、`yaksha/*`；禁止在 `init` 引入可变全局状态 |
| `scanner/cmd/*` | 可执行程序参数入口、信号监听与退出码收敛（`cli`、`agent`、`arsenal-package`、`perf-baseline`） | `scanner/internal/*`、`scanner/ddout`、`scanner/common/report`、`shared/proto/*` | 禁止承载扫描业务逻辑或协议解析 |
| `scanner/internal/engine` | 任务级隔离 `ScanContext`、多阶段 DAG 编排、ResumePlan 裁剪与知识库快照复用 | `scanner/internal/{scanner,vuln,taskstore,finger}`、`scanner/gopocs`、`scanner/ddout`、`scanner/structs`、`shared/proto/*` | 禁止新增对 `structs.Global*` 可变全局状态的读写；禁止反向依赖 `internal/agent` |
| `scanner/internal/agent` | Agent 生命周期、gRPC 会话、容量上报、规则包原子同步、在线调试与 Egress 隧道 | `scanner/internal/{engine,arsenal,timing}`、`shared/proto/*` | 禁止读写 Provider 测绘凭据；禁止绕过 SHA-256/MD5 规则完整性门禁 |
| `scanner/gopocs` | Go 原生协议识别与受控弱口令/专项漏洞检测插件 | `scanner/internal/{scanner/protocol,protocolwire}`、`scanner/structs`、`shared/proto/go/scanpolicy` | 禁止跨任务并发修改无锁全局字典字符串；必须按任务 `RuleConfigDir` 读取字典 |
| `server/internal/db` | GORM 模型、PostgreSQL Schema 校验（`VerifyDatabaseReady`）、事务锁序、结果防洪 `BatchWriter`、覆盖率归并与复用规划、规则目录物化 | `shared/proto/*`、`scanner/internal/arsenal`（仅 SQLite 传输模型） | 禁止在运行期业务路径调用 `AutoMigrate`；禁止跨租户全表无隔离查询 |
| `server/internal/scheduler` | 任务投递队列门面（RabbitMQ 多优先级队列 + 内存优先队列后端），维护投递句柄与 ACK/NACK 语义 | 标准库 + AMQP 客户端 | 禁止依赖 `api` 或 `grpc`；内存后端与 AMQP 后端必须保持一致的 `deliveryID` 与 NACK 重回队契约 |
| `server/internal/grpc` | `scan.AgentService` 服务端：节点注册/会话、订阅通知、任务租约认领、流式结果/覆盖率/计时/日志、紧急转储 | `server/internal/{db,egress,credentialbundle,subdomain*}`、`shared/proto/*` | 禁止绕过租户配额、规则版本门禁或 `CredentialBundle` 绑定校验 |
| `server/internal/api` | `/api/v1` HTTP 路由、JWT/OAuth/AgentSession 认证、RBAC 与项目对象级授权、审计落库、WebSocket Hub、领域编排 | `server/internal/*`、`mcp`、`shared/proto/*` | 禁止未登记 RBAC 规则的新路由；禁止越过 `internal/cloud` 接口直接耦合具体云厂商结构体；禁止非管理员跨项目读取数据 |
| `yaksha/` | 独立 Go Module 的 Yaklang 预热 Worker 池沙箱与受限出站代理 | 标准库 + Yaklang 引擎 + `shared/proto/go/scan` | 禁止并入 `go.work` 或嵌入 `server` 进程 |
| `server-ui/` | React 19 + TypeScript + Ant Design 5 运营控制台 | 仅通过 `src/services/` 类型化客户端访问 `/api/v1` | 禁止组件内裸调 `axios`/`fetch`；禁止外网阻塞字体加载；禁止生产代码显式 `any` |

---

## 2. 核心状态所有权地图（State Ownership Map）

### 2.1 任务生命周期三层状态机

| 实体（数据库表） | 权威所有者 | 核心语义 | 状态域与关键不变量 |
| :--- | :--- | :--- | :--- |
| `RootTask` (`root_tasks`) | `server/internal/db/task_lifecycle.go` (`RefreshRootTaskStatus`) | 用户可见扫描任务聚合根 | 唯一权威聚合器根据未归档 `TaskBatch.latest_attempt_id` 与 `ScanPolicyIntent` 派生阶段乐观锁收敛状态（`Queued` / `Running` / `Paused` / `PartialDone` / `FINISHED` / `Failed` / `Cancelled` / `Timeout`） |
| `TaskBatch` (`task_batches`) | `server/internal/db/task_batch.go` + `api/task_batch_lifecycle.go` | 稳定目标切片单元与人工控制面 | `status` 始终镜像最新 Attempt 执行态；`control_state`（`active`/`paused`/`stopping`/`stopped`）独立保存操作员意图，暂停批次禁止自动追加新 Attempt |
| `SubTask` (`sub_tasks`) | `server/internal/db/task_attempt.go` + `grpc` | 不可变的单次调度执行（Attempt） | 每次重试/拆分/恢复均追加新 Attempt，保留历史 Attempt 的 Agent、版本与失败证据；数据库查询状态集合统一通过 `db/task_status.go` 辅助函数屏蔽历史大小写差异 |

### 2.2 PostgreSQL 行锁层级契约（防死锁铁律）

任何跨表事务加 `FOR UPDATE` 悲观锁时，**必须严格遵守自顶向下单向锁序**：

```text
Node (仅租约提交阶段) -> RootTask -> TaskBatch (按 sequence ASC) -> SubTask (按 id ASC) -> Project -> ScanCoverage -> ScanObservation -> ScanWorkClaim (按 work_key_hash ASC)
```

禁止先锁 `SubTask` 再反向加锁其父 `RootTask`。

### 2.3 规则、结果缓存与前端会话所有权

| 状态域 | 权威来源（SSoT） | 派生/缓存层 | 一致性与失效机制 |
| :--- | :--- | :--- | :--- |
| 数据库 Schema | `deploy/db/init/*.sql` | `db/schema_version.go` (`RequiredSchemaVersion`) + `db/schema_verify.go` | 启动期 `VerifyDatabaseReady` 校验迁移版本、全量表、关键列与索引；严禁运行期 `AutoMigrate` |
| 弹药库规则 | PostgreSQL `arsenals` 表（源码基线：`scanner/common/config/`） | Server 结构化表（`*_rules`）+ Agent SQLite 包物化 `config/` + Engine `knowledgeSnapshot` | 规则变更经 `ValidateRuleCatalogCandidate` 校验、写入 `ArsenalEvent` 审计并在影响已发布规则时推进 `rule_version`；Agent 按 `package_sha256 + rule_version` 原子切换 |
| 扫描结果落库 | PostgreSQL `assets` / `fingerprint_hits` / `vulnerabilities` / `crawl_site_candidates` / `sensitive_findings` | `db.BatchWriter` 内存有界通道（500 条 / 200ms 批刷） | 批内去重 Upsert；重扫命中漏洞不得覆盖人工已处置 `status`（`ignored`/`fixed`）；孤儿 `task_id` 拒绝落入默认租户；停机时执行优雅排水 |
| 幂等账本 | 6 张 `*_idempotencies` / `*_intents` 表 | `db/idempotency_common.go` + `api/idempotency_common.go` | 认证、RBAC 与对象归属校验先于账本读取；仅存 Key 与规范请求的 SHA-256，恒定时间比对，异请求或并发冲突统一返回 HTTP `409 idempotency_conflict` |
| 前端会话与当前项目 | JWT Claims + `SessionContext` (`src/utils/session.ts`) | Header 项目选择器、各业务页筛选上下文、Copilot `_identity` | 登录/登出/401 统一清理会话键；通过自定义事件与响应式 Hook 同步 `active_project_id`；未登录或 `viewer` 角色禁止启动后台 AI 上下文轮询 |
| 前端实时事件流 | 服务端 `api/ws.go` (`WSEventLog` 可回放流) | 前端共享 `WebSocketClient` (`src/services/ws.ts`) | 追踪活跃底层 Socket 防止重连泄漏，动态读取最新 Token，支持 `last_event_id` 断线回放与防抖聚合 |

---

## 3. 十二大工程领域规范偏离与治理清单

| 领域 | 识别到的核心架构熵 / 规范偏离 | 目标标准态（Canonical Implementation） |
| :--- | :--- | :--- |
| 1. UI 组件与设计系统 | `index.css` 外网 Google Fonts 阻塞、嵌套 `ConfigProvider`、6 套冲突的严重度配色表、12 页重复手写 `NetworkCanvas` 页头且后台不暂停动画、`.ant-table-body` 全局硬设 `min-height: 550px` | 本地系统字体栈、单一权威 `constants/severity.ts`、支持 `visibilitychange` 与 `prefers-reduced-motion` 自动休眠的页头骨架、消除全局表格高度污染 |
| 2. 业务逻辑与领域模型 | `engine/runtime_legacy.go` 冗余逐字段拷贝静默丢弃 `Tag` (`"cdn"`) 与 `RiskLevel`；`ScanStageOrchestrator` 混在 `api` 包且派发绕过 `controller_push` | 直接使用类型别名零损传递；统一派生批次走标准派发通道；核心领域逻辑与 HTTP 解耦 |
| 3. API 接口与数据契约 | `api.ts` (1,511L) 与 `typings.d.ts` (1,682L) 巨石堆积、裸 `axios`/`XMLHttpRequest`/`fetch` 绕过拦截器、`Promise.reject(string)` 导致页面吞错、部分路径参数漏 `encodeURIComponent` | 按业务域模块化拆分 `services/domains/*`、类型化 `TypedRequest` + 统一 `getErrorMessage` + 共享 `sse.ts` / 上传 / Blob 下载器、全量路径参数编码 |
| 4. 状态管理与数据流 | 前端 `connectWebSocket` 重连后旧句柄无法关闭新 Socket 导致泄漏、4 个页面开空转 WS、`TaskManagement` `'Running'` vs `'RUNNING'` 大小写失配导致脉冲失效 | 句柄化可销毁 `WebSocketClient`、收紧 `normalizeTaskStatus(): TaskState` 联合类型、统一 `Session` 工具管理登录态与项目切换 |
| 5. 数据访问与缓存 | `BatchWriter` 重置已处置漏洞状态且吞错无停机排水、`AddResultAsync` 未知任务回退 `"default"` 租户、`lockRetryableSubTask` 锁序反转、`rule_catalog` 运行期残留 `AutoMigrate` | 修复 Upsert 列集合与优雅 `FlushBatchWriters`、未知任务失败关闭、严格遵守 `RootTask -> SubTask` 锁序、移除运行期 `AutoMigrate` |
| 6. 配置与环境变量 | `server` 环境变量散落且内嵌 `/mcp` 丢失 `ARGUS_YAKSHA_URL` 硬编码 `127.0.0.1:8790`；Scanner 三处默认值不一致；`gopocs` 忽略 `RuleConfigDir` | 集中化 `ServerConfig` 注入 `YakshaURL`；对齐 Scanner 默认配置与强类型 YAML 规则加载器；`gopocs` 按 `RuleConfigDir` 加载字典并与 `common/config/dict` 同步 |
| 7. 错误处理与重试机制 | `cdn.LookupCNAME` 漏 `continue` 吞错断路；`db/task_backoff.go` 非线程安全 `rand.New` 竞态；内存队列 `NackTask` 空实现丢任务；RabbitMQ `QueueDeclarePassive` 404 关停共享 Channel；失联节点回收漏重签 `CredentialBundle` | 修复 DNS 轮询回退、改用并发安全 `math/rand/v2`、补齐内存队列 `deliveryID` 与 `pendingAcks` 重回队、安全探测专属队列、统一节点租约回收重签 `CredentialBundle` |
| 8. 日志与可观测性 | `common/icmp.go` 向 `stdout` 裸打文本污染 `-ot json` JSONL 流；`AIToolInvocation` 有表有查询 API 但无写入导致审计恒空；部分草稿/字典修改漏写 `ArsenalEvent` | 存活探测日志走 `gologger`/stderr 保持 JSONL 纯净；打通 Copilot 工具调用脱敏审计落库；统一规则治理审计事件 |
| 9. 权限与身份认证 | Copilot 工具漏传非管理员 `accessibleProjectIDs`；被封禁 MCP OAuth Token 可直连 `/api/v1/*`；`dispatch`/`sentinel` 选点漏 `tenant_id` 过滤；JWT 缺 `role` 回退 `"admin"`；部分只读详情/子域字典路由漏配 RBAC | Copilot 工具强制注入项目级授权作用域；`TenantMiddleware` 同步拦截封禁 MCP Token；调度与哨兵选点强制租户隔离；缺省角色 fail-closed 为 `"viewer"`；补齐路由权限表与契约单测 |
| 10. 命名、目录结构与模块边界 | `.source-size-baseline` 存在 46 个超标/过期债务条目（最高 2,762 行）；`server -> scanner/common/report` 与 `api -> cloud/aliyun` 跨层耦合；存在空包 `scanner/embed` 与废弃脚本 | 按深模块原则拆解全部超大文件并清零/收敛 `.source-size-baseline`；将 `SanitizeCredentialEvidence` 下沉至 `shared/proto/go/scanpolicy`；通过 `cloud` 接口隔离阿里云类型 |
| 11. 工具函数与公共基础设施 | 6 套 API/DB 幂等模板代码、8 个重复 `sha256Hex`、6 个 `constantTimeEqual`、4 套在线调试等待逻辑、双份 `protection_*.go` | 提炼单一权威公共基础设施，彻底迁移旧调用方并删除冗余副本 |
| 12. 测试、构建与开发工具链 | `.gitignore` 未锚定规则误伤源码、`ci.yml` 缺 PR/Push 自动触发、`Makefile` 双跑全量 Go 测试、`source-size-check` 单向松弛不防回涨与压行、ESLint 关闭 `no-explicit-any` 且存 16 处 Hook 告警 | 锚定 `.gitignore`、补齐 CI 触发器与单次带覆盖率测试、升级 `source-size-check` 双向棘轮 + 单行长度门禁 + 架构依赖契约测试、修复全部 Lint 告警并开启生产 `no-explicit-any` |
