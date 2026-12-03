# 架构决策记录（ADR）与待确认事项清单

本文档记录 Argus 系统性架构降熵与规范化治理过程中的关键架构决策（ADR），以及涉及外部契约破坏性变更或产品取舍的**待确认事项（Pending Confirmations）**。

---

## 一、已确立架构决策（Accepted ADRs）

### ADR-001：以双向棘轮（Bidirectional Ratchet）与静态契约测试固化模块复杂度边界
- **背景**：原 `.source-size-baseline` 仅阻止文件超过历史记录值，文件瘦身或删除后基线未自动收紧（如 `TaskManagement.tsx` 实际 1,071 行但基线仍为 2,762 行，且存在 5 个已删除或已达标的残留项），甚至出现单行 2,000+ 字符压缩 JSX 绕过行数检查的现象。
- **决策**：升级 `tools/source-size-check` 为严格零债务双向门禁：① `Makefile` 强制 `--max-baseline-entries 0`，彻底禁止 `.source-size-baseline` 重新积累历史豁免（Go ≤ 800 行、TS/TSX ≤ 700 行）；② 对 `.ts`/`.tsx` 强制单行 ≤ 600 字符上限，防止压缩单行 JSX 绕过行数检查；③ 配合 Go AST 与前端 Vitest 架构依赖边界测试纳入 `make ci`。
- **取舍**：已将全部 41 个历史超标文件按深模块职责拆解完毕，`.source-size-baseline` 已归零并锁定。

### ADR-002：消除 Scanner 全局可变状态，确立 `ScanContext` 与局部实例为唯一执行载体
- **背景**：`scanner/common/icmp.go`（`AliveHosts`/`ExistHosts`/`livewg`）和 `scanner/gopocs`（包级可变字典字符串）在 Agent 多 Worker 并发执行时存在真实数据竞态与跨任务串扰；`engine/runtime_legacy.go` 在已有类型别名情况下仍手写逐字段转换函数，导致 `Tag` 与 `RiskLevel` 字段静默丢失。
- **决策**：① 删除原 `engine/runtime_legacy.go` 中违反 Deletion Test 的冗余逐字段转换函数并将其重命名为语义准确的 `engine/knowledge_loader.go`；② 将 ICMP 探活重构为无全局状态的 `icmpProber` 实例；③ 将 GoPoc 字典加载收敛为并发安全、按 `DictDir` 解析的快照读取，并保持 `scanner/gopocs/dict/` 与 `scanner/common/config/dict/` 单一权威同步。

### ADR-003：在同包或明确领域层内按“深模块（Deep Modules）”拆解巨石文件，禁止引入空心转发层
- **背景**：代码库存在两类反模式并存：一方面 `worker.go` (1,552L)、`grpc/server.go` (1,714L)、`db/db.go` (1,485L)、`TaskResults.tsx` (1,879L) 等巨石文件混杂 5–7 个正交职责；另一方面 `scanner/embed`、`scanner/internal/scanner/cdn`、`scanner/internal/scanner/discovery` 等 10–20 行浅包装包仅做 1 行透传，增加认知负担却不隐藏任何复杂性。
- **决策**：用 Deletion Test 审视每一层抽象——删除无策略价值的浅转发层与死代码；对巨石文件优先按高内聚业务职责切分为窄接口深组件（如 `RuleRegistry`、泛型 `batchFlushWorker`、统一幂等账本内核 `idempotency_common`、规则治理内核、前端领域 API 模块与独立子面板），保持对外包契约与 HTTP/gRPC 协议零破坏。

### ADR-004：安全与租户/项目隔离坚持 Fail-Closed 与显式作用域注入
- **背景**：审计发现 AI Copilot 只读工具未注入非管理员用户的可访问 `project_id` 列表；被禁用/拉黑的 MCP OAuth Token 直连 `/api/v1/*` 未触发封禁拦截；`dispatch` 与 `sentinel` 挑选节点时缺少 `tenant_id` 条件；JWT 缺失 `role` 字段时曾回退为 `"admin"`。
- **决策**：所有修复严格向更安全方向收敛（绝不放宽任何现有权限）：① Copilot 工具强制绑定请求 `Principal` 的租户与可访问项目集合，并持久化脱敏 `AIToolInvocation` 审计；② `TenantMiddleware` 对携带 MCP Claims 的 Token 统一执行租户开关与客户端黑名单检查；③ 调度器与哨兵选点强制限定 `tenant_id`；④ 缺失角色一律 fail-closed 为最低只读层级 `"viewer"`，并由路由契约测试强制 100% `/api/v1` 路由显式声明权限规则。

### ADR-005：调度队列后端契约对齐（RabbitMQ 与 Memory 双后端等价语义）
- **背景**：`scheduler.TaskQueue` 在 `--amqp=""` 内存模式下弹出任务返回空 `deliveryID` 且 `NackTask` 为空操作，导致退回队列的任务直接丢失，且 `grpc.ClaimTask` 因判断 `msgID != ""` 跳过了 Coverage 历史复用与 WorkClaim 在途去重；同时 RabbitMQ `TryPopAgentTask` 使用 `QueueDeclarePassive` 在专属队列不存在时会导致 Broker 关闭共享 Channel。
- **决策**：在 `scheduler` 内部通过清晰的后端接口隔离 AMQP 与 Memory 实现；为 Memory 模式生成合成 `deliveryID` 与 `pendingAcks` 表以完整支持 `AckTask`/`NackTask` 重回队；将 RabbitMQ 专属队列拉取改为不破坏共享消费 Channel 的幂等声明策略。

### ADR-006：前端网络层、会话上下文与设计系统单一化
- **背景**：`server-ui` 存在裸 `axios`/`XMLHttpRequest`/`fetch` 绕过统一拦截器、`Promise.reject(string)` 引发错误提示丢失、`connectWebSocket` 重连句柄泄漏、6 套严重度颜色映射冲突以及 Google Fonts 外网依赖。
- **决策**：① 收敛全部 HTTP/Blob/Multipart/SSE 请求至 `src/services/` 统一基础设施，保留向后兼容错误提取函数 `getErrorMessage`；② 建立句柄安全的 `WebSocketClient` 与 `Session` 管理模块；③ 建立单一权威 `src/constants/severity.ts` 并移除外网字体阻塞与生产代码显式 `any`。

---

## 二、待确认事项（Pending Product / Breaking Migration Confirmations）

以下事项涉及**对外公开 HTTP/gRPC/CLI 契约变更、跨版本 Agent 兼容性或产品策略决策**。遵循“保留现有对外契约与数据兼容性”原则，当前版本**不做破坏性修改**，在此记录供维护者确认：

| 编号 | 事项 | 现状与约束 | 建议演进方向（待维护者确认） |
| :--- | :--- | :--- | :--- |
| **PC-001** | `/api/v1` JSON 字段大小写风格统一（PascalCase vs `snake_case`） | 早期直接序列化 GORM 模型的接口（如 `/projects`、`/tasks` 列表、`/vulns`、`/assets`、`/nodes`）返回 PascalCase（`ID`, `Status`, `Severity`），后期接口返回 `snake_case`。外部脚本与 `mcp/` 客户端依赖现有字段名。 | 在规划 `/api/v2` 或提供显式版本协商 Header 时统一为 `snake_case` DTO；`/api/v1` 维持现状零破坏。 |
| **PC-002** | `/api/v1` 列表分页信封格式完全统一 | 目前存在标准 `paginatedResponse`（`items`）、`getProfiles`（`data`）及少量小规模字典/用户/节点裸数组返回。直接修改会破坏现有调用方反序列化。 | 新增接口一律强制使用 `paginatedResponse`（`items`/`total`/`page`/`page_size`/`has_more`）；存量异构接口待大版本演进时迁移。 |
| **PC-003** | 单条规则 `Arsenal.Hash` 从 MD5 全面升级为 SHA-256 | 规则包整体已通过 `X-Arsenal-SHA256` 强校验 SHA-256，但单条 `Arsenal.Hash`、回滚 `PreviousHash` 与 Agent 风险验证单文件复核仍基于 MD5（兼容已部署 v2.4+ Agent）。 | 双写 `sha256` 列并在 Agent 协议引入 `poc_sha256` 优先校验，待旧版 Agent 淘汰周期结束后下线 MD5 字段。 |
| **PC-004** | 数据库兼容表名 `sub_tasks` 重命名为 `task_attempts` | 领域模型已明确 `TaskBatch` + `Attempt` 语义，但物理表名仍沿用 `sub_tasks` 以保证在线滚动升级与既有 SQL 报表兼容。 | 保持物理表名 `sub_tasks`，在代码层统一通过领域方法封装，除非执行停机大版本 Schema 重构否则不改表名。 |
| **PC-005** | 普通登录 JWT（72h）实时用户禁用吊销策略 | 当前除 EXP 高敏接口实时查库校验 `User.Status == "active"` 与 `exp_authorized` 外，普通只读/常规接口仅验签 JWT 以避免每请求查库开销。 | 待产品确认是否引入短期 Access Token（如 15m）+ Refresh Token 轮换，或进程内短 TTL（如 30s）用户状态缓存。 |
