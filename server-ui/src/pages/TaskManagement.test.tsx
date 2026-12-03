import { describe, expect, it, vi, beforeEach, type Mock } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from 'antd';
import { MemoryRouter } from 'react-router-dom';
import TaskManagement from './TaskManagement';
import { createTask, deleteTask, executeTaskRiskValidation, getTaskConfigRevisions, getTaskDetail, listPocRulesPage, listProjects, listTasks, previewScanPlan, updateTaskConfig, validateTargets } from '../services/api';

const { canAccessRoleMock } = vi.hoisted(() => ({
    canAccessRoleMock: vi.fn(() => true),
}));

vi.mock('../components/NetworkCanvas', () => ({
    default: () => <div data-testid="network-canvas" />,
}));

vi.mock('../contexts/GlobalAIContext', () => ({
    useAutoContext: vi.fn(),
}));

vi.mock('../utils/auth', () => ({
    canAccessRole: canAccessRoleMock,
    getCurrentUserRole: vi.fn(() => 'admin'),
}));

vi.mock('../services/api', () => ({
    listTasks: vi.fn(),
    listProjects: vi.fn().mockResolvedValue([{ ID: 'project-1', Name: '默认项目', Status: 'active' }]),
    getNodes: vi.fn().mockResolvedValue([
        {
            AgentID: 'agent-1',
            Status: 'Alive',
            Tags: '{"cloud":"aliyun","region":"cn-hangzhou","target_type":"all"}',
            Capacity: 4,
            RunningTasks: 1,
        },
    ]),
    createTask: vi.fn().mockResolvedValue({ status: 'ok' }),
    validateTargets: vi.fn().mockResolvedValue({ valid: [], invalid: [], summary: {} }),
    previewTaskSelector: vi.fn().mockResolvedValue({
        matched_nodes: 1,
        available_slots: 3,
        reasons: [],
        effective_selectors: [{ cloud: 'aliyun', target_type: 'all' }],
    }),
    previewScanPlan: vi.fn(),
    listCredentialDictionaries: vi.fn().mockResolvedValue([]),
    listTaskCredentialFindings: vi.fn().mockResolvedValue([]),
    revealCredentialFinding: vi.fn(),
    connectWebSocket: vi.fn(() => ({ close: vi.fn() })),
    deleteTask: vi.fn(),
    purgeTask: vi.fn(),
    cancelTask: vi.fn(),
    stopTask: vi.fn(),
    pauseTask: vi.fn(),
    resumeTask: vi.fn(),
    retryTask: vi.fn(),
    getTaskDetail: vi.fn(),
    previewTaskRiskValidation: vi.fn(),
    executeTaskRiskValidation: vi.fn(),
    listPocRulesPage: vi.fn(),
    getTaskConfigRevisions: vi.fn(),
    updateTaskConfig: vi.fn(),
    appendTargets: vi.fn(),
    pauseTaskBatch: vi.fn(),
    resumeTaskBatch: vi.fn(),
    stopTaskBatch: vi.fn(),
    retryTaskBatch: vi.fn(),
    archiveTaskBatch: vi.fn(),
}));

describe('TaskManagement', () => {
    const listTasksMock = listTasks as unknown as Mock;
    const listProjectsMock = listProjects as unknown as Mock;
    const createTaskMock = createTask as unknown as Mock;
    const deleteTaskMock = deleteTask as unknown as Mock;
    const validateTargetsMock = validateTargets as unknown as Mock;
    const previewScanPlanMock = previewScanPlan as unknown as Mock;
    const getTaskDetailMock = getTaskDetail as unknown as Mock;
    const executeTaskRiskValidationMock = executeTaskRiskValidation as unknown as Mock;
    const listPocRulesPageMock = listPocRulesPage as unknown as Mock;
    const getTaskConfigRevisionsMock = getTaskConfigRevisions as unknown as Mock;
    const updateTaskConfigMock = updateTaskConfig as unknown as Mock;

    beforeEach(() => {
        localStorage.setItem('active_project_id', 'project-1');
        listTasksMock.mockReset();
        listProjectsMock.mockReset();
        listProjectsMock.mockResolvedValue([{ ID: 'project-1', Name: '默认项目', Status: 'active' }]);
        createTaskMock.mockClear();
        deleteTaskMock.mockClear();
        validateTargetsMock.mockReset();
        previewScanPlanMock.mockReset();
        getTaskDetailMock.mockReset();
        executeTaskRiskValidationMock.mockReset();
        listPocRulesPageMock.mockReset();
        getTaskConfigRevisionsMock.mockReset();
        updateTaskConfigMock.mockReset();
        canAccessRoleMock.mockReturnValue(true);
        validateTargetsMock.mockResolvedValue({ valid: [], invalid: [], summary: {} });
        previewScanPlanMock.mockImplementation(async (request: API.ScanPlanPreviewRequest) => {
            if ((request.policy.capabilities.risk_validation || request.policy.capabilities.credential_validation) && !request.policy.authorization.validation_confirmed) {
                throw 'POC or credential validation requires one explicit authorization confirmation';
            }
            return ({
                policy: request.policy,
                policy_hash: 'policy-hash', plan_hash: 'plan-hash', rule_version: 'rules-v1',
                port_count: request.policy.port_profile === 'common-100' ? 134 : request.policy.port_profile === 'all' ? 65535 : 1000,
                target_summary: { total: 1 }, stages: [
                    { id: 'host_discovery', enabled: true }, { id: 'port_scan', enabled: true },
                    { id: 'protocol_identification', enabled: true }, { id: 'fingerprint', enabled: true },
                    { id: 'risk_validation', enabled: request.policy.capabilities.risk_validation },
                    { id: 'credential_validation', enabled: request.policy.capabilities.credential_validation },
                ],
                matched_agents: 1, available_slots: 3, estimated_requests: 1000,
                custom_credential_pairs: 0, credential_pair_limit: 50000,
                validation_budget: { target_concurrency: 2, rate_limit: 10, credential_max_per_target: 50000, risk_budget_basis: 'sealed' },
            });
        });
        listPocRulesPageMock.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 200, has_more: false });
        executeTaskRiskValidationMock.mockResolvedValue({
            status: 'scheduled', task_id: 'task-risk-preview', batch_id: 'batch-risk', attempt_id: 'attempt-risk',
            candidate_count: 1, target_count: 1, poc_count: 1, estimated_requests: 4,
            config_version: 2, rule_version: 'rules-current-v2', dispatch_pending: 0,
        });
        listTasksMock.mockResolvedValue({
            items: [],
            total: 0,
            page: 1,
            page_size: 20,
            has_more: false,
        });
    });

    it('shows a semantic two-column scan plan without host paths or raw scanner JSON', async () => {
        const user = userEvent.setup();
        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);

        await user.click(await screen.findByRole('button', { name: /创建任务/i }));
        expect(screen.getByText('项目与目标')).toBeInTheDocument();
        expect(screen.getByText('实时执行计划')).toBeInTheDocument();
        expect(screen.getByRole('radio', { name: /标准 · Top1000/ })).toBeChecked();
        expect(screen.queryByText('弱口令文件')).not.toBeInTheDocument();
        expect(screen.queryByText('额外 Agent 配置 JSON')).not.toBeInTheDocument();
        expect(screen.queryByText('POC 已与普通资产扫描隔离')).not.toBeInTheDocument();
        expect(screen.getByText('GoPoc 是内部执行框架，不是第三个扫描开关')).toBeInTheDocument();
        expect(screen.getByText(/漏洞类 GoPoc 与 Nuclei 统一归入自动 POC/)).toBeInTheDocument();
    });

    it('creates the task with the exact Server plan hash after one authorization confirmation', async () => {
        const user = userEvent.setup();
        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);

        await user.click(await screen.findByRole('button', { name: /创建任务/i }));
        await user.type(screen.getByPlaceholderText(/192\.168\.1\.10/), 'https://example.test');
        expect(await screen.findByText(/requires one explicit authorization confirmation/)).toBeInTheDocument();
        await user.click(screen.getByRole('checkbox', { name: /我确认全部目标/ }));
        await waitFor(() => expect(screen.getByText('plan-hash'.slice(0, 16) + '…')).toBeInTheDocument());
        await user.click(screen.getByRole('button', { name: '按此计划创建' }));

        await waitFor(() => expect(createTaskMock).toHaveBeenCalledWith(expect.objectContaining({
            project_id: 'project-1', targets: 'https://example.test', plan_hash: 'plan-hash',
            policy: expect.objectContaining({
                schema_version: 'argus.scan-policy/v1', preset: 'standard', port_profile: 'top-1000',
                capabilities: expect.objectContaining({ risk_validation: true, credential_validation: false }),
                authorization: { validation_confirmed: true, allow_high_risk_auto_execution: false },
            }),
        }), expect.any(String)));
    });

    it('keeps weak credentials opt-in and always explains built-in dictionary union', async () => {
        const user = userEvent.setup();
        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);

        await user.click(await screen.findByRole('button', { name: /创建任务/i }));
        expect(screen.queryByText('增量凭据字典')).not.toBeInTheDocument();
        await user.click(getSwitchByFormLabel('弱口令验证'));
        expect(await screen.findByText('内置服务字典始终参与验证')).toBeInTheDocument();
        expect(screen.getByText(/只做增量补充/)).toBeInTheDocument();
        expect(screen.getByRole('button', { name: '管理字典' })).toBeInTheDocument();
    });

    it('requests the next page from the server when table pagination changes', async () => {
        const user = userEvent.setup();
        listTasksMock.mockImplementation(async (params?: unknown) => {
            const page = typeof params === 'object' && params && 'page' in params
                ? Number((params as { page?: number }).page || 1)
                : 1;
            return {
                items: [{
                    ID: `task-${page}`,
                    Name: `Task ${page}`,
                    Status: 'Queued',
                    TotalTargets: 1,
                    CompletedTargets: 0,
                    TotalChunks: 1,
                    CompletedChunks: 0,
                    Priority: 1,
                    CreatedAt: '2026-07-05T08:00:00Z',
                } as API.RootTask],
                total: 25,
                page,
                page_size: 20,
                has_more: page * 20 < 25,
            };
        });

        render(
            <MemoryRouter>
                <App>
                    <TaskManagement />
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Task 1')).toBeInTheDocument();
        await user.click(screen.getByRole('listitem', { name: '2' }));
        expect(await screen.findByText('Task 2')).toBeInTheDocument();
        expect(listTasksMock).toHaveBeenLastCalledWith({
            projectId: 'project-1',
            page: 2,
            pageSize: 20,
        });
    });

    it('shows state-specific task actions in an accessible overflow menu', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [
                {
                    ID: 'task-running',
                    Name: 'Running Task',
                    Status: 'Running',
                    TotalTargets: 1,
                    CompletedTargets: 0,
                    TotalChunks: 1,
                    CompletedChunks: 0,
                    Priority: 1,
                    CreatedAt: '2026-07-05T08:00:00Z',
                } as API.RootTask,
                {
                    ID: 'task-paused',
                    Name: 'Paused Task',
                    Status: 'Paused',
                    TotalTargets: 1,
                    CompletedTargets: 0,
                    TotalChunks: 1,
                    CompletedChunks: 0,
                    Priority: 1,
                    CreatedAt: '2026-07-05T08:00:00Z',
                } as API.RootTask,
                {
                    ID: 'task-completed',
                    Name: 'Completed Task',
                    Status: 'FINISHED',
                    TotalTargets: 1,
                    CompletedTargets: 1,
                    TotalChunks: 1,
                    CompletedChunks: 1,
                    Priority: 1,
                    CreatedAt: '2026-07-05T08:00:00Z',
                } as API.RootTask,
            ],
            total: 3,
            page: 1,
            page_size: 20,
            has_more: false,
        });

        render(
            <MemoryRouter>
                <App>
                    <TaskManagement />
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Running Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: '管理任务 Running Task' }));
        expect(await screen.findByRole('menuitem', { name: /暂停/ })).toBeInTheDocument();
        expect(screen.getByRole('menuitem', { name: /立即停止/ })).toBeInTheDocument();
        expect(screen.queryByRole('menuitem', { name: /归档/ })).not.toBeInTheDocument();

        await user.keyboard('{Escape}');
        await user.click(screen.getByRole('button', { name: '管理任务 Paused Task' }));
        expect(await screen.findByRole('menuitem', { name: /恢复/ })).toBeInTheDocument();
        const openMenus = screen.getAllByRole('menu');
        expect(within(openMenus[openMenus.length - 1]).getByRole('menuitem', { name: /立即停止/ })).toBeInTheDocument();

        await user.keyboard('{Escape}');
        await user.click(screen.getByRole('button', { name: '管理任务 Completed Task' }));
        expect(await screen.findByRole('menuitem', { name: /归档/ })).toBeInTheDocument();
    });

    it('treats legacy pending task state as queued for task actions', async () => {
        listTasksMock.mockResolvedValue({
            items: [
                {
                    ID: 'task-pending',
                    Name: 'Pending Task',
                    Status: 'Pending',
                    TotalTargets: 1,
                    CompletedTargets: 0,
                    TotalChunks: 1,
                    CompletedChunks: 0,
                    Priority: 1,
                    CreatedAt: '2026-07-05T08:00:00Z',
                } as API.RootTask,
            ],
            total: 1,
            page: 1,
            page_size: 20,
            has_more: false,
        });

        render(
            <MemoryRouter>
                <App>
                    <TaskManagement />
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Pending Task')).toBeInTheDocument();
        await userEvent.setup().click(screen.getByRole('button', { name: '管理任务 Pending Task' }));
        expect(screen.getByRole('menuitem', { name: /暂停/ })).toBeInTheDocument();
        expect(screen.queryByRole('menuitem', { name: /归档/ })).not.toBeInTheDocument();
    });

    it('archives terminal tasks with result-preserving confirmation copy', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-archive',
                Name: 'Archive Task',
                Status: 'FINISHED',
                TotalTargets: 1,
                CompletedTargets: 1,
                TotalChunks: 1,
                CompletedChunks: 1,
                Priority: 1,
                CreatedAt: '2026-07-05T08:00:00Z',
            } as API.RootTask],
            total: 1,
            page: 1,
            page_size: 20,
            has_more: false,
        });
        deleteTaskMock.mockResolvedValue({ status: 'archived' });

        render(
            <MemoryRouter>
                <App>
                    <TaskManagement />
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Archive Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: '管理任务 Archive Task' }));
        await user.click(await screen.findByRole('menuitem', { name: /归档/ }));
        const dialog = await screen.findByRole('dialog', { name: '确认归档任务？' });
        expect(within(dialog).getByText(/扫描结果与操作审计会继续保留/)).toBeInTheDocument();
        await user.click(within(dialog).getByRole('button', { name: /确\s*认/ }));
        await waitFor(() => expect(deleteTaskMock).toHaveBeenCalledWith('task-archive'));
    });

    it('loads archived tasks separately from the active task list', async () => {
        const user = userEvent.setup();
        listTasksMock.mockImplementation(async (params?: unknown) => {
            const archived = typeof params === 'object' && params && 'archived' in params
                ? (params as { archived?: string }).archived
                : undefined;
            return {
                items: archived === 'only' ? [{
                    ID: 'task-archived',
                    Name: 'Archived Task',
                    Status: 'FINISHED',
                    ArchivedAt: '2026-08-09T01:00:00Z',
                    TotalTargets: 1,
                    CompletedTargets: 1,
                    TotalChunks: 1,
                    CompletedChunks: 1,
                    Priority: 1,
                    CreatedAt: '2026-07-05T08:00:00Z',
                } as API.RootTask] : [],
                total: archived === 'only' ? 1 : 0,
                page: 1,
                page_size: 20,
                has_more: false,
            };
        });

        render(
            <MemoryRouter>
                <App>
                    <TaskManagement />
                </App>
            </MemoryRouter>,
        );

        await user.click(await screen.findByRole('switch', { name: '查看归档任务' }));
        expect(await screen.findByText('Archived Task')).toBeInTheDocument();
        expect(screen.getAllByText('已归档').length).toBeGreaterThan(0);
        expect(listTasksMock).toHaveBeenLastCalledWith(expect.objectContaining({ archived: 'only', page: 1 }));
        expect(screen.queryByRole('button', { name: '管理任务 Archived Task' })).not.toBeInTheDocument();
    });

    it('creates a new task configuration revision from task details', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-config',
                Name: 'Config Task',
                Status: 'Running',
                TotalTargets: 1,
                CompletedTargets: 0,
                TotalChunks: 1,
                CompletedChunks: 0,
                Priority: 1,
                CurrentConfigVersion: 1,
                ProjectID: 'project-1',
                CreatedAt: '2026-08-09T01:00:00Z',
            } as API.RootTask],
            total: 1,
            page: 1,
            page_size: 20,
            has_more: false,
        });
        const sealedPolicy: API.ScanPolicy = {
            schema_version: 'argus.scan-policy/v1',
            preset: 'standard',
            port_profile: 'top-1000',
            scan_method: 'tcp',
            intensity: 'balanced',
            capabilities: {
                subdomain_discovery: true,
                subdomain_bruteforce: false,
                allow_cdn_assets: false,
                allow_private_resolved_domains: false,
                host_binding: false,
                behavior_probe: true,
                directory_probe: false,
                risk_validation: true,
                credential_validation: false,
                web_crawl: false,
                sensitive_info: false,
            },
            subdomains: { wordlists: [], bruteforce_depth: 0 },
            credentials: { username_books: [], password_books: [], pair_limit: 50000 },
            authorization: { validation_confirmed: true, allow_high_risk_auto_execution: false },
        };
        const detail = {
            task: {
                id: 'task-config', name: 'Config Task', project_id: 'project-1', status: 'Running', priority: 1,
                total_chunks: 1, completed_chunks: 0, total_targets: 1, completed_targets: 0,
                timeout_sec: 60, original_targets: '["https://example.test"]',
                config: { NoPoc: true, WebTimeout: 10 }, rule_version: 'rules-v1', current_config_version: 1,
                created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:00:00Z',
            },
            scan_policy: {
                schema_version: 'argus.scan-policy/v1',
                policy: sealedPolicy,
                policy_hash: 'policy-hash',
                plan_hash: 'plan-hash',
                risk_status: 'pending',
                credential_status: 'skipped',
                authorized_at: '2026-08-09T01:00:00Z',
            },
            sub_tasks: [], status_distribution: {}, reason_stats: [], audits: [],
            result_stats: { assets: 0, fingerprints: 0, vulns: 0, severity: {} },
        } satisfies API.TaskDetailResponse;
        const revisionV1: API.TaskConfigRevision = {
            version: 1,
            config: { NoPoc: true, WebTimeout: 10 },
            config_hash: 'hash-v1',
            priority: 1,
            timeout_sec: 60,
            agent_selector: {},
            agent_selector_rules: {},
            created_by: '1',
            change_note: 'initial configuration',
            created_at: '2026-08-09T01:00:00Z',
        };
        const revisionV2: API.TaskConfigRevision = { ...revisionV1, version: 2, timeout_sec: 120, config_hash: 'hash-v2', change_note: 'increase timeout' };
        getTaskDetailMock.mockResolvedValue(detail);
        getTaskConfigRevisionsMock
            .mockResolvedValueOnce({ task_id: 'task-config', current_config_version: 1, items: [revisionV1] })
            .mockResolvedValue({ task_id: 'task-config', current_config_version: 2, items: [revisionV2, revisionV1] });
        updateTaskConfigMock.mockResolvedValue({
            status: 'configuration_saved', unchanged: false, current_config_version: 2, revision: revisionV2,
        });

        render(
            <MemoryRouter>
                <App>
                    <TaskManagement />
                </App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Config Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: /详情/ }));
        await user.click(await screen.findByRole('button', { name: /更新配置/ }));
        const modalHint = await screen.findByText(/新版本只用于之后新增的批次/);
        const dialog = modalHint.closest('[role="dialog"]') as HTMLElement;
        expect(dialog).toBeTruthy();
        expect(within(dialog).getByText('项目与目标（只读）')).toBeInTheDocument();
        expect(within(dialog).getByDisplayValue('默认项目')).toBeInTheDocument();
        expect(within(dialog).queryByPlaceholderText('选择项目')).not.toBeInTheDocument();
        await user.click(within(dialog).getByText(/结构化专家配置/));
        const timeoutInput = within(dialog).getByLabelText('任务超时（秒）');
        await user.clear(timeoutInput);
        await user.type(timeoutInput, '120');
        await user.type(within(dialog).getByPlaceholderText(/说明本次调整/), 'increase timeout');
        await waitFor(() => expect(within(dialog).getByRole('button', { name: /保存为新版本/ })).toBeEnabled());
        await user.click(within(dialog).getByRole('button', { name: /保存为新版本/ }));

        await waitFor(() => expect(updateTaskConfigMock).toHaveBeenCalledWith('task-config', expect.objectContaining({
            timeout_sec: 120,
            change_note: 'increase timeout',
            plan_hash: 'plan-hash',
            policy: expect.objectContaining({
                schema_version: 'argus.scan-policy/v1',
                preset: 'standard',
            }),
        })));
    });

    it('shows immutable attempt history separately from the current batch', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-history', Name: 'History Task', Status: 'FINISHED', TotalTargets: 1, CompletedTargets: 1,
                TotalChunks: 1, CompletedChunks: 1, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z',
            } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });
        const currentAttempt: API.SubTaskSummary = {
            id: 'batch-1-attempt-2', batch_id: 'batch-1', attempt_no: 2, parent_attempt_id: 'batch-1-attempt-1',
            trigger: 'automatic_retry', status: 'Done', agent_id: 'agent-new', target_count: 1, retry_count: 1,
            max_retry: 3, priority: 1, timeout_sec: 60, config_version: 2, rule_version: 'rules-v2',
            created_at: '2026-08-09T01:01:00Z', updated_at: '2026-08-09T01:02:00Z',
        };
        getTaskDetailMock.mockResolvedValue({
            task: {
                id: 'task-history', name: 'History Task', status: 'FINISHED', priority: 1,
                total_chunks: 1, completed_chunks: 1, total_targets: 1, completed_targets: 1,
                timeout_sec: 60, original_targets: '["https://example.test"]', config: {},
                rule_version: 'rules-v2', current_config_version: 2,
                created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:02:00Z',
            },
            sub_tasks: [currentAttempt],
            attempts: [{
                ...currentAttempt, id: 'batch-1-attempt-1', attempt_no: 1, parent_attempt_id: '', trigger: 'initial',
                status: 'Failed', agent_id: 'agent-old', failure_reason: 'connection reset', config_version: 1, rule_version: 'rules-v1',
            }, currentAttempt],
            status_distribution: { Done: 1 }, reason_stats: [], audits: [],
            result_stats: { assets: 1, fingerprints: 0, vulns: 0, severity: {} },
        } satisfies API.TaskDetailResponse);
        getTaskConfigRevisionsMock.mockResolvedValue({ task_id: 'task-history', current_config_version: 2, items: [] });

        render(
            <MemoryRouter>
                <App><TaskManagement /></App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('History Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: /批次/ }));
        expect(await screen.findByText('执行尝试历史 (2)')).toBeInTheDocument();
        expect(screen.getByRole('button', { name: /批量重试失败批次/ })).toBeDisabled();
        expect(screen.getByText('connection reset')).toBeInTheDocument();
        expect(screen.getByText('失败重试')).toBeInTheDocument();
        expect(screen.getByText('agent-old')).toBeInTheDocument();
    });

    it('explains executed, reused, in-flight, and invalidated scan work', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-coverage', Name: 'Coverage Task', Status: 'FINISHED', TotalTargets: 3, CompletedTargets: 3,
                TotalChunks: 1, CompletedChunks: 1, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z',
            } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });
        getTaskDetailMock.mockResolvedValue({
            task: {
                id: 'task-coverage', name: 'Coverage Task', status: 'FINISHED', priority: 1,
                total_chunks: 1, completed_chunks: 1, total_targets: 3, completed_targets: 3,
                timeout_sec: 60, original_targets: '["https://a.test","https://b.test","https://c.test"]', config: {},
                rule_version: 'rules-v1', current_config_version: 1,
                created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:02:00Z',
            },
            sub_tasks: [], attempts: [], status_distribution: {}, reason_stats: [], audits: [],
            coverage_explanation: {
                schema_version: 'argus.task-coverage-explanation/v1',
                summary: {
                    executed_work_items: 1, reused_stages: 2, in_flight_work_items: 1,
                    skipped_stages: 1, failed_stages: 1,
                    invalidated_stages: 1, not_reusable_stages: 36, expired_stages: 1, saved_stages: 2, saved_targets: 1,
                },
                items: [
                    {
                        link_type: 'executed', status: 'completed', normalized_target: 'https://b.test', stage: 'fingerprint', network_zone: 'public',
                        source: { task_id: 'task-coverage', task_name: 'Coverage Task', batch_id: 'batch-1', attempt_id: 'attempt-1' },
                        reason: 'claimed_for_execution', created_at: '2026-08-09T01:01:00Z',
                    },
                    {
                        link_type: 'reused', status: 'active', normalized_target: 'https://a.test', stage: 'port_scan', network_zone: 'public',
                        source: { task_id: 'task-source', task_name: 'Source Task', batch_id: 'source-batch', attempt_id: 'source-attempt' },
                        reason: 'checkpoint_resume', created_at: '2026-08-09T01:00:30Z',
                    },
                    {
                        link_type: 'in_flight', status: 'waiting', normalized_target: 'https://c.test', stage: 'fingerprint', network_zone: 'public',
                        source: { task_id: 'task-source', task_name: 'Source Task', batch_id: 'source-batch', attempt_id: 'source-attempt' },
                        reason: 'active_work_claim', created_at: '2026-08-09T01:00:20Z',
                    },
                ],
                invalidations: [
                    {
                        normalized_target: 'https://a.test', stage: 'http_probe', status: 'invalidated',
                        reason: 'upstream_content_changed:port_scan',
                        source: { task_id: 'task-source', task_name: 'Source Task', batch_id: 'source-batch', attempt_id: 'source-attempt' },
                        invalidated_at: '2026-08-09T01:03:00Z', valid_until: null,
                    },
                    {
                        normalized_target: 'jslgroup.cn', stage: 'icmp_discovery', status: 'skipped',
                        reason: 'stage_not_executed',
                        source: { task_id: 'task-coverage', task_name: 'Coverage Task', batch_id: 'batch-1', attempt_id: 'attempt-1' },
                        invalidated_at: '2026-08-09T01:03:10Z', valid_until: null,
                    },
                    {
                        normalized_target: 'https://dtry.cn:8088', stage: 'http_probe', status: 'failed',
                        reason: 'http_budget_exhausted',
                        source: { task_id: 'task-coverage', task_name: 'Coverage Task', batch_id: 'batch-1', attempt_id: 'attempt-1' },
                        invalidated_at: '2026-08-09T01:03:20Z', valid_until: null,
                    },
                    {
                        normalized_target: 'https://www.jslgroup.cn:443', stage: 'risk_validation', status: 'not_reusable',
                        reason: 'endpoint_content_unknown',
                        fingerprints: ['DigiCert-Cert', 'Nginx'],
                        matched_pocs: ['nginx-config'],
                        source: { task_id: 'task-coverage', task_name: 'Coverage Task', batch_id: 'batch-1', attempt_id: 'attempt-1' },
                        invalidated_at: '2026-08-09T01:03:30Z', valid_until: null,
                    },
                ],
                items_truncated: false,
                invalidations_truncated: false,
            },
            result_stats: { assets: 3, fingerprints: 1, vulns: 0, severity: {} },
        } satisfies API.TaskDetailResponse);
        getTaskConfigRevisionsMock.mockResolvedValue({ task_id: 'task-coverage', current_config_version: 1, items: [] });

        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);
        expect(await screen.findByText('Coverage Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: /详情/ }));

        expect(await screen.findByText('扫描复用与覆盖')).toBeInTheDocument();
        expect(screen.getByText('已节省 2 个扫描阶段、1 个完整目标')).toBeInTheDocument();
        expect(screen.getByText('实际执行')).toBeInTheDocument();
        expect(screen.getByText('历史复用')).toBeInTheDocument();
        expect(screen.getAllByText('执行中关联').length).toBeGreaterThan(0);
        expect(screen.getAllByText('Source Task').length).toBeGreaterThan(0);
        expect(screen.getByText('有效检查点恢复')).toBeInTheDocument();
        expect(screen.getByText('覆盖缺口与原因')).toBeInTheDocument();
        expect(screen.getByText('上游内容变化（端口扫描）')).toBeInTheDocument();
        expect(screen.getAllByText('已跳过').length).toBeGreaterThan(0);
        expect(screen.getByText('该阶段对本批次不适用或已按策略跳过')).toBeInTheDocument();
        expect(screen.getAllByText('阶段失败').length).toBeGreaterThan(0);
        expect(screen.getByText('HTTP 探测超时，未得到完整响应')).toBeInTheDocument();
        expect(screen.getByText('不可复用')).toBeInTheDocument();
        expect(screen.getByText('风险验证已完成，但未绑定该目标的 HTTP 探测内容版本，下次不能复用')).toBeInTheDocument();
        expect(screen.getByText('Nginx')).toBeInTheDocument();
        expect(screen.getByText('DigiCert-Cert')).toBeInTheDocument();
        expect(screen.getByText('nginx-config')).toBeInTheDocument();
        expect(screen.getByText('已完成不可复用')).toBeInTheDocument();
    });
});

function getFormItemByLabel(label: string): HTMLElement {
    const formItem = screen
        .getAllByText(label)
        .map((node) => node.closest('.ant-form-item'))
        .find(Boolean);
    expect(formItem).toBeTruthy();
    return formItem as HTMLElement;
}

function getSwitchByFormLabel(label: string): HTMLElement {
    return getFormItemByLabel(label).querySelector('[role="switch"]') as HTMLElement;
}
