# 架构降熵与复杂度治理进度及任务池（Governance Backlog & Log）

- **执行分支 / Worktree**：`refactor/arch-entropy-governance`（隔离 Git Worktree，主工作区 `main` 保持零改动）
- **Issue 关联 / 豁免说明**：当前公开上游副本仓库（`TokEat/argus`）无存量 Open Issues；本次任务由维护者通过 `/goal` 指令直接发起全库系统性架构降熵与复杂度治理，按要求在本地隔离 Worktree 中以小步、可验证、独立 commit 闭环推进，不擅自触发远端 GitHub 写操作。

---

## 一、治理批次任务池与执行状态

| 批次 | 状态 | 治理主题 | 核心指标 / 验收门禁 | Commit |
| :--- | :---: | :--- | :--- | :---: |
| **Batch 1** | ✅ 已完成 | 修复 `.gitignore` 未锚定规则导致的仓库构建/测试基线断裂与 macOS 端口扫描测试阻塞 | 全模块 Go 测试、内嵌 Nuclei 预算测试、前端构建与静态检查 100% 恢复通过 | `13e463b` |
| **Batch 2** | ✅ 已完成 | 建立单一权威架构地图（`architecture-map.md`）、ADR 与待确认清单（`adr.md`）、治理任务池（`governance-backlog.md`） | 文档索引闭环，`brand-check` 通过 | `b5c9f2b` |
| **Batch 3** | ✅ 已完成 | 工程门禁强化：升级 `source-size-check` 双向棘轮、清理过期基线、修复 `ci.yml` 自动触发与 `Makefile` 双跑测试、修复构建脚本临时产物残留 | `tools/source-size-check` 单测 + `make source-size-check` 零过期/虚高项 | `2f0c017` |
| **Batch 4** | ✅ 已完成 | Scanner 降熵与并发安全：删除 `runtime_legacy.go` 有损类型拷贝（修复 `Tag`/`RiskLevel` 丢失）、消除 `icmp.go` 与 `gopocs` 全局竞态、修复 `cdn.LookupCNAME` 断路、强类型化 CLI YAML 加载、清理死代码与薄转发层 | `go test -race ./scanner/... ./tools/...` 全绿，新增回归单测覆盖 | `e6be3c7` |
| **Batch 5** | ✅ 已完成 | Scanner / 共享契约 / 工具链深模块拆解：`scanplan/contract.go` (+ `targetutil` IPv6 修复)、`arsenal-sync` `active_fingerprint` 支持与 `materialize` 防软链覆盖、`report/session.go`、`ddout.go` (`useColor` 原子化)、`web/probe.go`、`engine/pipeline.go`、`agent/worker.go` | Scanner、Shared、Tools 全部 9 个超大文件降至 800 行内并移出 `.source-size-baseline` | `64d2b4d` |
| **Batch 6** | ✅ 已完成 | Server 权限、租户隔离与审计加固：Copilot 工具项目级授权隔离 + `AIToolInvocation` 审计落库、`TenantMiddleware` 拦截封禁 MCP Token、`dispatch`/`sentinel` 租户隔离、缺省角色 fail-closed、RBAC 确定性匹配与路由完整性契约测试 | `cd server && go test -race ./internal/api/... ./internal/dispatch/... ./internal/sentinel/...` | `2b8903e` |
| **Batch 7** | ✅ 已完成 | Server 数据与运行时健壮性：闭合 `deploy/db` 迁移版本链与 `VerifyDatabaseReady` 漏检、修复 `task_backoff` 随机数竞态、修复 `BatchWriter` Upsert 与孤儿租户回退、修正 `lockRetryableSubTask` 锁序、补齐 `scheduler` 内存队列 `deliveryID`/NACK 与 RabbitMQ 安全探测、统一节点租约回收重签 `CredentialBundle` | `cd server && go test -race` + 临时 PostgreSQL 容器 `db-verify` 通过 | `b01e8aa` |
| **Batch 8** | ✅ 已完成 | Server 重复实现归一：合并 6 套 API/DB 幂等账本内核、收敛 4 套规则草稿/审批写路径与 `ArsenalEvent` 审计、建立单一 `YakshaURL` 注入修复内嵌 `/mcp`、统一在线调试会话服务、解耦 `api` 对 `cloud/aliyun` 具体类型的直接依赖 | 净减数百行重复样板，修复 `task_append` 并发重放 500 → 409 与 `retryTask` 错误码 | `6720565` |
| **Batch 9** | ✅ 已完成 | Server 超大文件深模块拆解：`db/db.go`、`db/rule_catalog.go`、`grpc/server.go`、`cloud/aliyun/ecs.go` 及 `api/` 下剩余超标业务与测试文件 | Server 全部 Go 文件降至 800 行阈值内并移出 `.source-size-baseline`（Go 债务清零） | `907fb26` |
| **Batch 10** | ✅ 已完成 | Frontend 核心通信与状态归一：修复 `connectWebSocket` 重连泄漏、修复 `normalizeTaskStatus` 脉冲失效、类型化 `request.ts` + 统一错误提取/上传/下载/SSE/路径编码、建立 `session.ts` 与项目同步模块、停止未授权 `GlobalAIProvider` 轮询、按领域拆分 `api.ts` 与 `typings.d.ts` | 37 测试集 222 单测 + `tsc -b && vite build` 全绿 | `de5670e` |
| **Batch 11** | ✅ 已完成 | Frontend 设计系统收敛与超大页面拆解：移除外网字体阻塞、统一 `constants/theme.ts` 与 `constants/severity.ts`、休眠感知 `NetworkCanvas`、修复全部 Hook 告警并开启生产 `no-explicit-any` + `exhaustive-deps` 错误门禁、启用路由 `React.lazy` 按需分包、拆解全部剩余 11 个超 700 行前端文件（`.source-size-baseline` 彻底清零）并扩展 `AppSmoke` | 全仓库 `.source-size-baseline` 0 例外，`npm run lint` 0 error / 0 warning，40 测试集全绿 + Vite 按需分包构建通过 | `319c83d` |
| **Batch 12** | ✅ 已完成 | 架构防回归固化与全链路收官验证：升级 `source-size-check` 零债务（`--max-baseline-entries 0`）与 TS/TSX 单行长度护栏（≤ 600 字符）、重命名 `knowledge_loader.go`、新增 Go/Server/Frontend 三端架构依赖与 SSoT 契约测试、独立子智能体只读复审、全套 `make ci` + 幂等 `db-verify` + `yaksha` + `release-artifacts` 收官闭环 | `.source-size-baseline` 0 例外锁定，全矩阵验证通过 | 已提交 |

---

## 二、分批治理详细记录

### Batch 1 — 基线构建与测试完整性恢复（`13e463b`）
- **根因**：仓库公开副本初始化时，`.gitignore` 中未锚定根目录的 `config/`、`*.html` 以及缺少 `active-fingerprints` 放行规则，导致 `scanner/internal/config`、`scanner/lib/nuclei/pkg/catalog/config`、`scanner/common/config/active-fingerprints/shiro-detect.yaml` 与 `server-ui/index.html` 缺失；同时 `portscan/tcp_test.go` 在非 Linux 平台对未绑定的 `127.0.0.2+` 发起真实 TCP 探测触发 6.5 分钟超时。
- **措施**：锚定 `.gitignore` 根级运行期产物路径，补齐缺失模块/模板/入口文件，同步 `server/internal/db/seed.go` 内置 Shiro 探针哈希白名单，并在非 Linux 测试环境下对合成 `127.x` 地址快速返回 `ECONNREFUSED`（保留 `127.0.0.1` 真实 Socket 探测）。
- **验证**：`go test ./...`、内嵌 Nuclei `TestRequestBudget`、`server`/`mcp`/`yaksha` 全量测试、`server-ui` 生产构建、`source-size-check` 与 `brand-check` 全部通过。

### Batch 2 & Batch 3 — 架构地图、决策记录与双向门禁棘轮（`b5c9f2b` / `2f0c017`）
- **措施**：沉淀 `architecture-map.md`、`adr.md`（含 ADR-001..006 与待确认项 PC-001..005）、`governance-backlog.md`；将 `tools/source-size-check` 升级为双向棘轮（禁止文件缺失、达标未删或虚高上限），清理 `.source-size-baseline` 5 条过期记录并收紧全部 41 条基线至精确行数；为 `.github/workflows/ci.yml` 补充 `push`/`pull_request` 自动触发；重构 `Makefile` `coverage` 目标避免 `make ci` 重复运行全套 Go 测试，并清理 `deploy/build-bundle.sh` 临时产物。

### Batch 4 — Scanner 降熵、并发竞态治理与死代码清理
- **措施**：
  1. 删除 `scanner/internal/engine/runtime_legacy.go` 中 4 个无调用方的 `toStruct*` 与重复的 `toEngineFingerDB`/`toEngineWorkflowDB`，复用 `knowledge_cache.go` 权威克隆函数并以全字段浅拷贝+切片/指针深拷贝实现 `cloneOutputMessage`（修复 `OutputMessage.Tag="cdn"` 与 `WorkFlowEntity.RiskLevel` 在转换中静默丢失的缺陷）。
  2. 将 `scanner/common/icmp.go` 迁移重构为 `scanner/internal/scanner/discovery/icmp.go` 实例隔离的 `icmpProber`（消除全局 `AliveHosts`/`ExistHosts`/`livewg` 并发写竞态、`endflag` 数据竞态、CPU 忙等循环与 `/bin/bash -c` 命令拼接），删除 `scanner/common/icmp.go`。
  3. 合并 `scanner/utils/cdn` 至 `scanner/internal/scanner/cdn`，删除 14 行纯转发层 `check.go`；修复 `LookupCNAME` 首个 DNS 失败即提前返回的断路缺陷、修复阿里云 `kunlun*.com` 与尾部点域名匹配、移除对 `structs.GlobalIPDomainMap` 的隐式回退。
  4. 建立 `scanner/gopocs/dictionaries.go` 只读内嵌基线与按 `HostInfo.DictDir` 解析机制（补齐 `dm.txt`、`kingbase.txt`、`vnc.txt`、`machineKeys.txt` 外部覆盖能力），消除 `initDic` 与 `loadMachineKeys` 对包级字符串的并发写竞态。
  5. 将 `scanner/common/flag.go` 中易 panic 的 `map[string]interface{}` 强转重构为强类型 YAML 解析并保留 `RiskLevel`；删除已确认无调用方的 `scanner/embed`、`tools/convert_arsenal.go`、`tools/import_dict.go`、`DeleteReportWithNoResult`、`ExtractResponse`、`PortTOP100`、`common.Flag()`、`gopoc.Dispatch`/`DispatchMachine`。
- **验证**：`go test -race ./scanner/... ./tools/...`、`make source-size-check`、`make brand-check` 全部通过。

### Batch 5 — Scanner、共享契约与工具链深模块拆解
- **措施**：
  1. 修复 `shared/proto/go/targetutil/targetutil.go` 对 IPv6 URL 归一化缺失方括号的缺陷（改用 `net.JoinHostPort`），并将 `shared/proto/go/scanplan/contract.go` 按计划契约与断点恢复契约拆分为 `contract.go` + `checkpoint.go`。
  2. 为 `tools/arsenal-sync` 补齐 `active_fingerprint` / `active-fingerprints/` 导出、对比与原子替换支持；将防符号链接覆盖（`rejectSymlink`）移植至 `scanner/internal/arsenal/materialize.go`；将 `tools/arsenal-sync/main.go` 拆分为 CLI 编排与 `fs_ops.go`。
  3. 将 `scanner/ddout/color.go` 中包级 `useColor` 升级为 `atomic.Bool`，并将 `scanner/ddout/ddout.go` 拆分为生命周期（`ddout.go`）、Web 聚合块（`web_blocks.go`）与序列化/文本渲染（`format_codec.go`）；将 `scanner/common/report/session.go` 拆分为会话管理与 `normalize.go`。
  4. 将 `scanner/internal/scanner/web/{probe.go,probe_test.go}`、`scanner/internal/engine/pipeline.go`、`scanner/internal/agent/{worker.go,worker_test.go}` 按职责拆解为深模块单元，从 `.source-size-baseline` 彻底移除全部 9 个 Scanner/Shared/Tools 历史债务项（剩余基线由 41 降至 32）。
- **验证**：`go test -race`（覆盖 `shared/proto`、`scanner`、`tools` 全受影响包）、`make source-size-check`、`make brand-check` 全部通过。

### Batch 6 — Server 权限、租户隔离与 Copilot 审计加固
- **措施**：
  1. 新建 `server/internal/api/ai_tool_scope.go`，为 Copilot 工具引入按当前用户项目成员关系计算的 `CopilotToolScope`（约束 `SearchAssetsTool`、`GetTaskInsightTool`、`ExplainVulnerabilityTool`、`SuggestDictionaryStrategyTool`），并通过 `auditedCopilotTool` 包装器将全部 Copilot 工具调用经敏感参数脱敏后持久化至 `ai_tool_invocations` 表，闭合审计断点；同时提取节点容量告警公共辅助函数消除重复计算。
  2. 加固 `TenantMiddleware` 对携带 `client_id` 或 MCP Audience 的令牌执行 `denyIfTenantMCPBlocked` 实时吊销校验；将 `applyJWTClaims` 与 `RBACMiddleware` 缺省角色统一改为最小权限 `viewer`（fail-closed）；让 `cloud_handler` 的 `RequestActor.IsAdmin()` 识别 `BaseRole == "admin"` 的自定义角色；修复 `getProfiles` 直接读取裸 `c.GetString("tenant")` 的不一致。
  3. 在 `middleware_rbac.go` 补齐 `vulns/*`、`vulns/*/ai-review`、`assets/*/lineage`、`fingerprints/*/lineage`、`crawl-site-candidates`、`sensitive-findings`、`projects/*/subdomain-dictionaries*`、`ai/tool-invocations`、`sentinel/*` 等显式权限规则，并对 `matchPermission` 按特异性排序，消除 Go map 随机遍历顺序导致的权限不确定性。
  4. 为 `dispatch.Controller.selectAgent` 以及 `sentinel` 的同质化检测、成功率骤降检测、重扫子任务选取、干净节点挑选补齐严格 `tenant_id` 边界；消除测试运行期在源码目录遗留 `./release` 与 `./data` 的副作用。
- **验证**：`cd server && go test -race ./internal/api/... ./internal/dispatch/... ./internal/sentinel/...`、`make source-size-check`、`make brand-check` 全部通过。

### Batch 7 — Server 数据契约、运行时并发与队列/租约语义治理
- **措施**：
  1. **Schema 迁移与契约门禁闭合**：移除 `deploy/db/legacy/versions.txt` 中混入的 `580..603` 新版本号，为 `deploy/db/init/580..603` 补齐 `schema_migrations` 自记语句；将 `RequiredSchemaVersion` 从滞后的 `"006"` 推进至 `"607"`；将遗漏的 6 张运行期表模型注册进 `schema_runtime.go` 并补齐 `crawl_site_candidates`、`sensitive_findings`、`root_tasks`、`sub_tasks` 结构契约；新增 AST 自动契约测试 `TestAllPackageGORMModelsRegisteredInSchemaModels` 与迁移链最高版本强校验，删除已废弃的 `NotificationRule`、`AssetChangeLog`、`CompleteTask` 与运行期 `tx.AutoMigrate`。
  2. **数据库并发与写入语义修复**：将 `task_backoff.go` 中非并发安全的 `math/rand.NewSource` 升级为无锁并发安全的 `math/rand/v2`；修正 `lockRetryableSubTask` 在缺省 `RootTaskID` 时逆序加锁的死锁隐患，强制 `RootTask -> TaskBatch -> SubTask` 锁序；修复 `BatchWriter` 重扫覆盖人工处置漏洞状态（保留 `status`、补齐 `host`/`port`/`tags`/`cdn`/`source` 并记录写库错误）；拒绝 `AddResultAsync` 对未知孤儿 `SubTask` 回退写入 `default` 租户；将 `subdomainpassive.StoreCache` 改为原子 `ON CONFLICT` Upsert。
  3. **队列与节点回收一致性修复**：为 `scheduler` 内存模式补齐单调 `deliveryID`、`pendingAcks` 追踪与 `NackTask` 原优先级重入队（消除标签不匹配退回时丢任务问题），并将 RabbitMQ `TryPopAgentTask` 未知队列探测改为短生命周期独立 Channel + 本地已声明缓存，防止 404 关闭共享主 Channel；统一 `RecycleNodeRunningTasks` 走 `credentialbundle.AppendRetry` 与 `queuedMarkerForQueue`，对齐 `dispatchQueuedValidations` 的 `controller_push` 路由与代际标记，修复 `Heartbeat`/`Subscribe` 复活云节点时丢失租户绑定与 Spot 终止态保护的问题。
  4. **顺带模块拆解**：将 `scheduler/queue.go` 拆出 `memory_queue.go`、将 `api/scan_stage_orchestrator.go` 拆出 `scan_stage_status.go`、将 `grpc/server.go` 拆出 `node_tenancy.go`，从 `.source-size-baseline` 再移除 2 项（剩余 30 项）。
- **验证**：`cd server && go test -race`（覆盖 `db`、`scheduler`、`credentialbundle`、`subdomainpassive`、`grpc`、`api`）、临时 PostgreSQL 15 容器全量 `deploy/db-init.sh` + `TestVerifyDatabaseReadyOnInitSQLDatabase`、`make source-size-check`、`make brand-check` 全部通过。

### Batch 8 — Server 平行重复实现归一与模块解耦
- **措施**：
  1. **6 套幂等账本内核归一**：提取 `server/internal/db/idempotency_common.go` 与 `server/internal/api/idempotency_common.go`，删除 6 套任务/风险验证/资产分发幂等账本中重复的密钥校验、SHA-256 哈希、常量时间比较与作用域校验代码；修复 `appendTargets` 并发幂等重放竞争落入 500 的缺陷（统一返回 409 `idempotency_conflict`）与 `retryTask` 非法 `Idempotency-Key` 缺失 `invalid_idempotency_key` 错误码的问题，并将 `appendTargets` 拆至 `task_append.go`。
  2. **4 套规则治理写路径归一**：新建 `server/internal/api/arsenal_governance.go`，让 REST Arsenal、字典管理（Workflow / Finger / Dir）、MCP 规则工具与 Copilot 待确认动作统一走 `saveTenantArsenalDraft` / `saveTenantDictionaryYAML` / `approveTenantArsenal` / `deprecateTenantArsenal`，补齐历史版本（`PreviousHash`/`PreviousContent`）、目录候选验证（`ValidateRuleCatalogCandidate`）、不可变审计事件（`ArsenalEvent`）以及 Workflow 编辑时的 `RiskLevel` 保留。
  3. **在线调试会话与配置归一**：在 `debug.go` 提取 `validateOnlineDebugNode`、`startTrackedDebugSession` 与 `abortDebugSession`，收敛 REST/MCP/Copilot 5 处调试入口，修复 `RunSandboxDebugTool` 超时或取消时未向 Agent 发送 `cancel_debug` 及未挂载过期守护的缺陷；在 `mcp/server.go` 与 `RouterDependencies` 打通 `YakshaURL` 注入，消除内嵌 `/mcp` 硬编码 `127.0.0.1:8790` 的问题。
  4. **云资源目录与权限抽象解耦**：新建 `server/internal/cloud/catalog.go` 将规格目录、价格、地域发现与权限自检抽象至 `internal/cloud` 注册表，解除 `internal/api` 业务代码对 `internal/cloud/aliyun` 具体类型的直接耦合；同时将 `handler_mcp.go` 与 `task_lifecycle.go` 移出 `.source-size-baseline`（剩余 28 项）。
- **验证**：`cd mcp && go test ./...`、`cd server && go test ./internal/db/... ./internal/cloud/... ./internal/api/... ./cmd/...`、`make source-size-check`、`make brand-check` 全部通过。

### Batch 9 — Server 超大模块内聚拆解（Go 源码体积债务清零）
- **措施**：
  1. **云驱动层拆解**：将 `server/internal/cloud/aliyun/ecs.go` 按客户端初始化/实例创建与实例生命周期查询回收拆分为 `ecs.go` + `ecs_lifecycle.go`。
  2. **数据访问层拆解**：将 `server/internal/db/db.go` 按核心数据库句柄/节点操作、异步批量写盘（`batch_writer.go`）、扫描结果解析入库（`result_ingest.go`）拆解；将 `rule_catalog.go` 拆分为版本核心、编译物化（`rule_catalog_materialize.go`）与摘要指纹（`rule_catalog_summary.go`）；将 `task_lifecycle_test.go` 拆出重试与租约测试（`task_lifecycle_retry_test.go`）。
  3. **gRPC 调度网关拆解**：将 `server/internal/grpc/server.go` 按双向流会话核心、任务认领派发（`claim_dispatch.go`）、结果落盘结单（`task_complete.go`）拆解，同步将 `server_test.go` 拆出 `server_claim_complete_test.go` 与 `server_emergency_spot_test.go`。
  4. **API 控制器与测试拆解**：按业务子域将 `ai_tools.go`（+ `ai_tools_strategy.go`）、`handler_mcp_rule.go`（+ `handler_mcp_rule_context.go`）、`handler_results.go`（+ `handler_results_profiles.go`）、`handler_tasks.go`（+ `handler_tasks_query.go`）、`risk_validation_preview.go`（+ `risk_validation_estimate.go`）、`task_input.go`（+ `task_target_classify.go`）及对应测试集（`handler_mcp_debug_test.go`、`router_lifecycle_rbac_test.go`、`router_revisions_build_test.go`、`router_logs_copilot_test.go`、`scan_stage_pipeline_test.go`）全部拆解至 800 行阈值以内。
  5. **基线清零**：从 `.source-size-baseline` 移除全部剩余 15 个 Server 条目（28 → 13），实现全仓库 **Go 源码文件零体积豁免**。
- **验证**：`cd server && go test ./...`（全部 18 个包通过）、`make source-size-check`、`make brand-check` 全部通过。

### Batch 10 — Frontend 核心通信协议、会话状态与领域客户端归一
- **措施**：
  1. **单一权威会话与项目状态（`src/utils/session.ts`）**：收敛原本散落在 14 个组件/服务文件中的裸 `localStorage` 会话（`token`、`tenant_id`、`user_id`、`username`）与活动项目（`active_project_id`）读写；支持从 JWT 载荷回退提取 `user_id`/`username`（修复 Copilot `_identity` 用户标识为空的问题），并通过 `argus:session-changed` / `argus:active-project-changed` 自定义事件驱动跨组件即时同步。
  2. **任务状态强类型化与脉冲修复（`src/utils/taskStatus.ts`）**：将 `normalizeTaskStatus` 返回值收紧为 `TaskState` 联合类型，修复 `TaskManagement.tsx` 中 `normalized === 'Running'` 大小写失配导致运行态实时发现脉冲永不生效的缺陷。
  3. **通信基础设施归一（`request.ts` / `ws.ts` / `sse.ts`）**：为 `request.ts` 提供 `TypedHttpClient` 强类型接口、统一错误提取（`extractErrorMsg`）、带 401 守护的二进制下载（`downloadAuthorizedBlob`，消除空令牌 `Bearer null` 请求头）与分片表单上传（`uploadAuthorizedFormData`）；重写 `ws.ts` 修复重连后 `ws.close()` 无法关闭新连接及未清理退避定时器的句柄泄漏，并在每次重连时读取最新令牌；提取 `sse.ts` 统一 `GlobalAIChatDrawer` 与 `aiAnalyzeArsenalStream` 的流式解析，修复跨帧 `currentEvent` 残留问题。
  4. **后台轮询与推送风暴治理**：在 `GlobalAIContext` 中阻止未登录态（`/login`）及无权限角色（`viewer`）的 30s 后台轮询；为 `Dashboard` WebSocket 消息刷新增加 500ms 尾随防抖，消除高频扫描消息触发的并发 HTTP 刷新风暴。
  5. **超大 API 与类型文件领域拆解**：将 `services/api.ts`（1511 行）拆解为 `services/api/{auth,projects,tasks,results,arsenal,ai,cloud,exp}.ts` 8 个领域模块并保留轻量 Barrel 兼容重导出；将 `services/typings.d.ts`（1682 行）拆分为 `typings.d.ts`、`task-typings.d.ts`、`result-typings.d.ts`、`arsenal-ai-typings.d.ts`、`cloud-typings.d.ts`（基线豁免由 13 降至 11）。
- **验证**：`npm --prefix server-ui run lint`（0 error）、`npm --prefix server-ui run test -- --run`（37 测试集 222 用例全绿）、`npm --prefix server-ui run build`、`make source-size-check`、`make brand-check` 全部通过。

### Batch 11 — Frontend 设计系统收敛、严格静态门禁与超大模块清零
- **措施**：
  1. **设计系统与样式令牌归一（`constants/theme.ts` / `constants/severity.ts` / `index.css`）**：移除 `index.css` 中阻塞离线/内网环境的 Google Fonts 外链 `@import` 以及导致弹窗小表格大面积空白的全局 `.ant-table-body { min-height: 550px; }`；新建单一权威 `consoleTheme`（移除 `BasicLayout` 中重复嵌套的 `<ConfigProvider>` 并以 `useRef` 替代 `window.isDraggingAI` 全局可变标志）与 `constants/severity.ts`（统一 `Dashboard`、`ProfilesView`、`TaskResults`、`ProjectData` 四套危害等级归一化与配色实现）。
  2. **渲染性能与按需加载（`NetworkCanvas.tsx` / `routes.tsx`）**：为 `NetworkCanvas` 增加 `visibilitychange` 与 `prefers-reduced-motion: reduce` 监听，标签页后台休眠或无障碍减动效模式下自动停止 `requestAnimationFrame` 空转；将 `routes.tsx` 中 20 个业务页面全面迁移为 `React.lazy` + `<Suspense>` 按需分包加载，显著降低首屏主 Bundle 体积。
  3. **前端模块边界清理与全部 11 个超大文件深模块拆解**：将跨层共享的 `taskResultTabs` 移入 `src/utils/taskResultTabs.ts`（消除 `src/components` 对 `src/pages` 的唯一反向依赖）；将 `PocConfig`、`ArsenalRuleDebugPanel`、`ExploitConfig`（消除 1,800+ 字符单行压缩 JSX 并提取 `useExpStudioWorkspace` 等深模块）、`AIConfig`、`GlobalAIChatDrawer`、`AssetDiscovery`、`TaskManagement`、`TaskResults` 及其超标测试集全部按职责拆解至 700 行阈值以内，同时修复 `TaskResults` 资产与指纹搜索框非受控 `defaultValue` 导致跨页签下钻/清空过滤不同步的缺陷，彻底清空 `.source-size-baseline`（41 → 0）。
  4. **严格类型与 Hook 门禁（`eslint.config.js`）**：补齐 `cloud-typings.d.ts` 精确领域接口并消除生产源码中剩余全部显式 `any`；修复剩余全部 `react-hooks/exhaustive-deps` 依赖缺失告警；在 `eslint.config.js` 中正式将 `@typescript-eslint/no-explicit-any`（生产源码）与 `react-hooks/exhaustive-deps` 升级为 `error` 门禁，并扩展 `AppSmoke.test.tsx`。
- **验证**：`npm --prefix server-ui run lint`（0 error / 0 warning）、`npm --prefix server-ui run test -- --run`（40 测试集全绿）、`npm --prefix server-ui run test:smoke`、`npm --prefix server-ui run build`、`make source-size-check`（0 baseline exceptions）、`make brand-check` 全部通过。

### Batch 12 — 机器可执行架构防回归契约与全矩阵收官验证
- **措施**：
  1. **零债务体积与防压行门禁（`tools/source-size-check` + `Makefile`）**：新增 `--max-baseline-entries` 参数并在 `Makefile` 强制 `--max-baseline-entries 0`，锁死 `.source-size-baseline` 零债务上限；新增 `.ts`/`.tsx` 单行 ≤ 600 字符检查并规范化格式化 `ExpFamilyLibrary.tsx`，防止将多行 JSX 压缩为超长单行绕过行数检查。
  2. **命名清理与三端架构契约测试**：将误导性的 `scanner/internal/engine/runtime_legacy.go`（及测试）重命名为 `knowledge_loader.go`；新增 `scanner/internal/engine/arch_boundaries_test.go`（守护 `shared/proto` / `scanner` 单向依赖与已删除遗留包不复活）、`server/internal/api/arch_boundaries_test.go`（守护 `server` 不直接导入 `scanner`、`internal/api` 不越过 `internal/cloud` 耦合 `cloud/aliyun`）以及 `server-ui/src/architecture.test.ts`（守护前端目录分层单向依赖、`utils/session.ts` 会话存储唯一所有权与 `constants/severity.ts` 唯一严重度归一化实现）。
  3. **独立复审问题清零与全矩阵收官**：根据独立只读子智能体复审反馈，补齐 `sentinel.Executor.ExecuteByIDForTenant` 跨租户与项目级隔离并将 `/sentinel/*` 收敛回 `admin` 权限、补齐 `/vulns/:id/ai-review` 项目级访问校验、补齐 `RecommendWorkflowRulesTool` 与 `mcpContextWorkflowLinks` 的 `FingerprintHit` 项目作用域隔离、补齐 `mcpRuleSave` 全部 5 类规则草稿保存的 `ArsenalEvent.ActorID` 审计归因、在 `.github/workflows/ci.yml` 增加 `shared/proto` 独立模块测试矩阵、清理会话切换/401 过期时的陈旧项目状态；在根目录 `README.md` 挂载 `docs/architecture/*` 权威文档索引，并完成 `make ci`、临时 PostgreSQL 容器双轮幂等 `deploy/db-init.sh` + `VerifyDatabaseReady`、`yaksha` 独立模块测试与 `make release-artifacts` 全矩阵验证。
