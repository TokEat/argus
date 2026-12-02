# 架构降熵与复杂度治理进度及任务池（Governance Backlog & Log）

- **执行分支 / Worktree**：`refactor/arch-entropy-governance`（隔离 Git Worktree，主工作区 `main` 保持零改动）
- **Issue 关联 / 豁免说明**：当前公开上游副本仓库（`TokEat/argus`）无存量 Open Issues；本次任务由维护者通过 `/goal` 指令直接发起全库系统性架构降熵与复杂度治理，按要求在本地隔离 Worktree 中以小步、可验证、独立 commit 闭环推进，不擅自触发远端 GitHub 写操作。

---

## 一、治理批次任务池与执行状态

| 批次 | 状态 | 治理主题 | 核心指标 / 验收门禁 | Commit |
| :--- | :---: | :--- | :--- | :---: |
| **Batch 1** | ✅ 已完成 | 修复 `.gitignore` 未锚定规则导致的仓库构建/测试基线断裂与 macOS 端口扫描测试阻塞 | 全模块 Go 测试、内嵌 Nuclei 预算测试、前端构建与静态检查 100% 恢复通过 | `13e463b` |
| **Batch 2** | 🔄 进行中 | 建立单一权威架构地图（`architecture-map.md`）、ADR 与待确认清单（`adr.md`）、治理任务池（`governance-backlog.md`） | 文档索引闭环，`brand-check` 通过 | - |
| **Batch 3** | ⏳ 待执行 | 工程门禁强化：升级 `source-size-check` 双向棘轮 + 单行长度检测、清理过期基线、修复 `ci.yml` 自动触发与 `Makefile` 双跑测试、修复测试目录残留 | `tools/source-size-check` 单测 + `make source-size-check` 零过期/虚高项 | - |
| **Batch 4** | ⏳ 待执行 | Scanner 降熵与并发安全：删除 `runtime_legacy.go` 有损类型拷贝（修复 `Tag`/`RiskLevel` 丢失）、消除 `icmp.go` 与 `gopocs` 全局竞态、修复 `cdn.LookupCNAME` 断路、统一配置默认值与强类型 YAML 加载、清理死代码与薄转发层 | `go test -race ./scanner/...` 全绿，新增回归单测覆盖 | - |
| **Batch 5** | ⏳ 待执行 | Scanner / 共享契约 / 工具链深模块拆解：`scanplan/contract.go` (+ `targetutil` IPv6 修复)、`arsenal-sync` 与 `materialize` 统一、`report/session.go` (`SanitizeCredentialEvidence` 下沉)、`ddout.go`、`web/probe.go`、`engine/pipeline.go`、`agent/worker.go` | Scanner、Shared、Tools 全部文件降至 800 行阈值内并移出 `.source-size-baseline` | - |
| **Batch 6** | ⏳ 待执行 | Server 权限、租户隔离与审计加固：Copilot 工具项目级授权隔离 + `AIToolInvocation` 审计落库、`TenantMiddleware` 拦截封禁 MCP Token、`dispatch`/`sentinel` 租户隔离、缺省角色 fail-closed、RBAC 确定性匹配与路由完整性契约测试 | `cd server && go test -race ./internal/api/... ./internal/dispatch/... ./internal/sentinel/...` | - |
| **Batch 7** | ⏳ 待执行 | Server 数据与运行时健壮性：闭合 `deploy/db` 迁移版本链与 `VerifyDatabaseReady` 漏检、修复 `task_backoff` 随机数竞态、修复 `BatchWriter` Upsert 与孤儿租户回退、修正 `lockRetryableSubTask` 锁序、补齐 `scheduler` 内存队列 `deliveryID`/NACK 与 RabbitMQ 安全探测、统一节点租约回收重签 `CredentialBundle` | `cd server && go test -race ./...` + 临时容器 `db-verify` | - |
| **Batch 8** | ⏳ 待执行 | Server 重复实现归一：合并 6 套 API/DB 幂等账本内核、收敛 4 套规则草稿/审批写路径与 `ArsenalEvent` 审计、建立单一 `ServerConfig` 修复内嵌 `/mcp` `YakshaURL`、统一在线调试会话服务、解耦 `cloud_handler` 阿里云具体类型 | 净删数百行重复样板，修复 `task_append` 并发重放 500 → 409 | - |
| **Batch 9** | ⏳ 待执行 | Server 超大文件深模块拆解：`db/db.go`、`db/rule_catalog.go`、`grpc/server.go`、`scheduler/queue.go`、`cloud/aliyun/ecs.go` 及 `api/` 下超标业务与测试文件 | Server 全部 Go 文件降至 800 行阈值内并移出 `.source-size-baseline` | - |
| **Batch 10** | ⏳ 待执行 | Frontend 核心通信与状态归一：修复 `connectWebSocket` 重连泄漏、修复 `normalizeTaskStatus` 脉冲失效、类型化 `request.ts` + 统一错误提取/上传/下载/SSE/路径编码、建立 `Session` 与项目同步模块、停止未授权 `GlobalAIProvider` 轮询、按领域拆分 `api.ts` 与 `typings.d.ts` | `npm --prefix server-ui run test -- --run` + `tsc -b` 零错误 | - |
| **Batch 11** | ⏳ 待执行 | Frontend 设计系统收敛与超大页面拆解：移除外网字体阻塞、统一 `constants/severity.ts`、休眠感知 `NetworkCanvas`、修复全部 16 处 Hook 告警并开启生产 `no-explicit-any`、启用路由 `React.lazy`、拆解全部超 700 行前端页面/组件并扩展 `AppSmoke` | 前端全部 `.ts/.tsx` 文件降至 700 行内，`npm run lint` 0 error / 0 warning | - |
| **Batch 12** | ⏳ 待执行 | 架构防回归固化与全链路收官验证：`.source-size-baseline` 清零验证、跨模块架构依赖边界自动测试、独立子智能体全量只读复审、全套 CI 门禁与数据库验证闭环 | `.source-size-baseline` 0 例外，`make ci` + `db-verify` 全绿 | - |

---

## 二、分批治理详细记录

### Batch 1 — 基线构建与测试完整性恢复（`13e463b`）
- **根因**：仓库公开副本初始化时，`.gitignore` 中未锚定根目录的 `config/`、`*.html` 以及缺少 `active-fingerprints` 放行规则，导致 `scanner/internal/config`、`scanner/lib/nuclei/pkg/catalog/config`、`scanner/common/config/active-fingerprints/shiro-detect.yaml` 与 `server-ui/index.html` 缺失；同时 `portscan/tcp_test.go` 在非 Linux 平台对未绑定的 `127.0.0.2+` 发起真实 TCP 探测触发 6.5 分钟超时。
- **措施**：锚定 `.gitignore` 根级运行期产物路径，补齐缺失模块/模板/入口文件，同步 `server/internal/db/seed.go` 内置 Shiro 探针哈希白名单，并在非 Linux 测试环境下对合成 `127.x` 地址快速返回 `ECONNREFUSED`（保留 `127.0.0.1` 真实 Socket 探测）。
- **验证**：`go test ./...`、内嵌 Nuclei `TestRequestBudget`、`server`/`mcp`/`yaksha` 全量测试、`server-ui` 生产构建、`source-size-check` 与 `brand-check` 全部通过。
