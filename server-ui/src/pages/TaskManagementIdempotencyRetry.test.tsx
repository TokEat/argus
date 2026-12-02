import { describe, expect, it, vi, beforeEach, type Mock } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from 'antd';
import { MemoryRouter } from 'react-router-dom';
import TaskManagement from './TaskManagement';
import { appendTargets, archiveTaskBatch, createTask, executeTaskRiskValidation, getTaskConfigRevisions, getTaskDetail, listPocRulesPage, listProjects, listTasks, pauseTaskBatch, previewScanPlan, resumeTaskBatch, retryTask, retryTaskBatch, stopTaskBatch, validateTargets } from '../services/api';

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

describe('TaskManagement idempotency, retries, and permissions', () => {
    const listTasksMock = listTasks as unknown as Mock;
    const listProjectsMock = listProjects as unknown as Mock;
    const createTaskMock = createTask as unknown as Mock;
    const validateTargetsMock = validateTargets as unknown as Mock;
    const previewScanPlanMock = previewScanPlan as unknown as Mock;
    const getTaskDetailMock = getTaskDetail as unknown as Mock;
    const executeTaskRiskValidationMock = executeTaskRiskValidation as unknown as Mock;
    const listPocRulesPageMock = listPocRulesPage as unknown as Mock;
    const getTaskConfigRevisionsMock = getTaskConfigRevisions as unknown as Mock;
    const appendTargetsMock = appendTargets as unknown as Mock;
    const retryTaskMock = retryTask as unknown as Mock;
    const pauseTaskBatchMock = pauseTaskBatch as unknown as Mock;
    const resumeTaskBatchMock = resumeTaskBatch as unknown as Mock;
    const stopTaskBatchMock = stopTaskBatch as unknown as Mock;
    const retryTaskBatchMock = retryTaskBatch as unknown as Mock;
    const archiveTaskBatchMock = archiveTaskBatch as unknown as Mock;

    beforeEach(() => {
        localStorage.setItem('active_project_id', 'project-1');
        listTasksMock.mockReset();
        listProjectsMock.mockReset();
        listProjectsMock.mockResolvedValue([{ ID: 'project-1', Name: '默认项目', Status: 'active' }]);
        createTaskMock.mockClear();
        validateTargetsMock.mockReset();
        previewScanPlanMock.mockReset();
        getTaskDetailMock.mockReset();
        executeTaskRiskValidationMock.mockReset();
        listPocRulesPageMock.mockReset();
        getTaskConfigRevisionsMock.mockReset();
        appendTargetsMock.mockReset();
        retryTaskMock.mockReset();
        pauseTaskBatchMock.mockReset();
        resumeTaskBatchMock.mockReset();
        stopTaskBatchMock.mockReset();
        retryTaskBatchMock.mockReset();
        archiveTaskBatchMock.mockReset();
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
        appendTargetsMock.mockResolvedValue({
            status: 'appended', new_subtasks: 1, new_batches: 1, new_targets: 1,
            duplicate_targets: 0, config_version: 1, total_chunks: 2, total_targets: 2,
        });
        retryTaskMock.mockResolvedValue({ status: 'retried', retried_batches: 1, completed_skipped: 0, paused_skipped: 0, dispatch_pending: 0 });
        pauseTaskBatchMock.mockResolvedValue({ status: 'paused' });
        resumeTaskBatchMock.mockResolvedValue({ status: 'resumed' });
        stopTaskBatchMock.mockResolvedValue({ status: 'stop_requested' });
        retryTaskBatchMock.mockResolvedValue({ status: 'retried' });
        archiveTaskBatchMock.mockResolvedValue({ status: 'archived' });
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

    it('reuses one idempotency key after a network failure, then creates a fresh intent after success', async () => {
        const user = userEvent.setup();
        createTaskMock
            .mockRejectedValueOnce(Object.assign(new Error('Network Error'), { code: 'ERR_NETWORK' }))
            .mockResolvedValue({ status: 'ok', task_id: 'task-1' });
        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);

        await user.click(await screen.findByRole('button', { name: /创建任务/i }));
        await user.type(screen.getByPlaceholderText(/192\.168\.1\.10/), 'https://retry.example.test');
        await user.click(screen.getByRole('checkbox', { name: /我确认全部目标/ }));
        await screen.findByText('plan-hash'.slice(0, 16) + '…');
        const create = within(screen.getByRole('dialog', { name: '创建扫描任务' })).getByRole('button', { name: /创\s*建/ });
        await user.click(create);
        await waitFor(() => expect(createTaskMock).toHaveBeenCalledTimes(1));
        const firstKey = createTaskMock.mock.calls[0][1];

        await user.click(create);
        await waitFor(() => expect(createTaskMock).toHaveBeenCalledTimes(2));
        expect(createTaskMock.mock.calls[1][1]).toBe(firstKey);

        await user.click(await screen.findByRole('button', { name: /创建任务/i }));
        await user.type(screen.getByPlaceholderText(/192\.168\.1\.10/), 'https://new-intent.example.test');
        await user.click(screen.getByRole('checkbox', { name: /我确认全部目标/ }));
        await screen.findByText('plan-hash'.slice(0, 16) + '…');
        await user.click(within(screen.getByRole('dialog', { name: '创建扫描任务' })).getByRole('button', { name: /创\s*建/ }));
        await waitFor(() => expect(createTaskMock).toHaveBeenCalledTimes(3));
        expect(createTaskMock.mock.calls[2][1]).not.toBe(firstKey);
    });

    it('clears the key after a 409 conflict before the user creates again', async () => {
        const user = userEvent.setup();
        createTaskMock
            .mockRejectedValueOnce('Idempotency-Key was already used for a different task creation request')
            .mockResolvedValue({ status: 'ok', task_id: 'task-1' });
        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);

        await user.click(await screen.findByRole('button', { name: /创建任务/i }));
        await user.type(screen.getByPlaceholderText(/192\.168\.1\.10/), 'https://conflict.example.test');
        await user.click(screen.getByRole('checkbox', { name: /我确认全部目标/ }));
        await screen.findByText('plan-hash'.slice(0, 16) + '…');
        const create = within(screen.getByRole('dialog', { name: '创建扫描任务' })).getByRole('button', { name: /创\s*建/ });
        await user.click(create);
        await waitFor(() => expect(createTaskMock).toHaveBeenCalledTimes(1));
        const conflictKey = createTaskMock.mock.calls[0][1];
        expect(await screen.findByText(/创建请求冲突/)).toBeInTheDocument();

        await user.click(create);
        await waitFor(() => expect(createTaskMock).toHaveBeenCalledTimes(2));
        expect(createTaskMock.mock.calls[1][1]).not.toBe(conflictKey);
    });

    it('recompiles the pending Server plan when the project changes', async () => {
        const user = userEvent.setup();
        listProjectsMock.mockResolvedValue([
            { ID: 'project-1', Name: '项目一', Status: 'active' },
            { ID: 'project-2', Name: '项目二', Status: 'active' },
        ]);
        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);

        await user.click(await screen.findByRole('button', { name: /创建任务/i }));
        await user.type(screen.getByPlaceholderText(/192\.168\.1\.10/), 'https://valid.example.test');
        await user.click(screen.getByRole('checkbox', { name: /我确认全部目标/ }));
        await waitFor(() => expect(previewScanPlanMock).toHaveBeenCalledWith(expect.objectContaining({ project_id: 'project-1' })));
        const projectSelect = screen.getByRole('combobox', { name: '所属项目' });
        fireEvent.mouseDown(projectSelect);
        await user.click(await screen.findByText('项目二'));
        await waitFor(() => expect(previewScanPlanMock).toHaveBeenLastCalledWith(expect.objectContaining({ project_id: 'project-2' })));
        expect(createTaskMock).not.toHaveBeenCalled();
    });

    it('adds a normalized batch from task details and refreshes the task', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-append', Name: 'Append Task', Status: 'FINISHED', TotalTargets: 1, CompletedTargets: 1,
                TotalChunks: 1, CompletedChunks: 1, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z',
            } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });
        const detail: API.TaskDetailResponse = {
            task: {
                id: 'task-append', name: 'Append Task', status: 'FINISHED', priority: 1,
                total_chunks: 1, completed_chunks: 1, total_targets: 1, completed_targets: 1,
                timeout_sec: 60, original_targets: '["https://existing.test"]', config: { NoPoc: true },
                rule_version: 'rules-v1', current_config_version: 1,
                created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:02:00Z',
            },
            sub_tasks: [], attempts: [], status_distribution: {}, reason_stats: [], audits: [],
            result_stats: { assets: 1, fingerprints: 0, vulns: 0, severity: {} },
        };
        getTaskDetailMock.mockResolvedValue(detail);
        getTaskConfigRevisionsMock.mockResolvedValue({ task_id: 'task-append', current_config_version: 1, items: [] });

        render(
            <MemoryRouter>
                <App><TaskManagement /></App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Append Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: /批次/ }));
        await user.click(await screen.findByRole('button', { name: /增加批次/ }));
        const targetInput = await screen.findByLabelText('新增批次目标');
        const dialog = targetInput.closest('[role="dialog"]') as HTMLElement;
        expect(dialog).toBeTruthy();
        await user.type(targetInput, 'HTTPS://NEW.EXAMPLE.TEST/');
        await user.click(within(dialog).getByRole('button', { name: /增加批次/ }));

        await waitFor(() => expect(appendTargetsMock).toHaveBeenCalledWith('task-append', 'HTTPS://NEW.EXAMPLE.TEST/', expect.any(String)));
        await waitFor(() => expect(getTaskDetailMock).toHaveBeenCalledTimes(2));
    });

    it('reuses an append key after a network failure and clears it after a conflict or edit', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{ ID: 'task-append-intent', Name: 'Append Intent Task', Status: 'FINISHED', TotalTargets: 1, CompletedTargets: 1, TotalChunks: 1, CompletedChunks: 1, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z' } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });
        getTaskDetailMock.mockResolvedValue({
            task: { id: 'task-append-intent', name: 'Append Intent Task', status: 'FINISHED', priority: 1, total_chunks: 1, completed_chunks: 1, total_targets: 1, completed_targets: 1, timeout_sec: 60, original_targets: '[]', config: { NoPoc: true }, rule_version: 'rules-v1', current_config_version: 1, created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:00:00Z' },
            sub_tasks: [], attempts: [], status_distribution: {}, reason_stats: [], audits: [], result_stats: { assets: 0, fingerprints: 0, vulns: 0, severity: {} },
        } satisfies API.TaskDetailResponse);
        getTaskConfigRevisionsMock.mockResolvedValue({ task_id: 'task-append-intent', current_config_version: 1, items: [] });
        appendTargetsMock
            .mockRejectedValueOnce(Object.assign(new Error('Network Error'), { code: 'ERR_NETWORK' }))
            .mockRejectedValueOnce('Idempotency-Key was already used for a different append request')
            .mockResolvedValue({ status: 'unchanged', replayed: false, new_subtasks: 0, new_batches: 0, new_targets: 0, duplicate_targets: 1, config_version: 1, total_chunks: 1, total_targets: 1 });

        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);
        await user.click(await screen.findByRole('button', { name: /批次/ }));
        await user.click(await screen.findByRole('button', { name: /增加批次/ }));
        const input = await screen.findByLabelText('新增批次目标');
        const dialog = input.closest('[role="dialog"]') as HTMLElement;
        const submit = within(dialog).getByRole('button', { name: /增加批次/ });
        await user.type(input, 'https://retry.example.test');
        await user.click(submit);
        await waitFor(() => expect(appendTargetsMock).toHaveBeenCalledTimes(1));
        const firstKey = appendTargetsMock.mock.calls[0][2];

        await user.click(submit);
        await waitFor(() => expect(appendTargetsMock).toHaveBeenCalledTimes(2));
        expect(appendTargetsMock.mock.calls[1][2]).toBe(firstKey);
        expect(await screen.findByText(/追加请求冲突/)).toBeInTheDocument();

        await user.type(input, '\nhttps://edited.example.test');
        await user.click(submit);
        await waitFor(() => expect(appendTargetsMock).toHaveBeenCalledTimes(3));
        expect(appendTargetsMock.mock.calls[2][2]).not.toBe(firstKey);
    });

    it('manages a batch from task details with an explicit confirmation', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-batches', Name: 'Batch Control Task', Status: 'Running', TotalTargets: 2, CompletedTargets: 0,
                TotalChunks: 2, CompletedChunks: 0, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z',
            } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });
        const batch: API.TaskBatchSummary = {
            id: 'batch-pending', sequence: 0, kind: 'asset_scan', target_type: 'url', target_count: 1,
            status: 'Failed', display_status: 'Failed', control_state: 'active', config_version: 1,
            rule_version: 'rules-v1', priority: 1, timeout_sec: 60, current_attempt_no: 1, attempt_count: 1,
            latest_attempt_id: 'batch-pending-attempt-1', retry_count: 0, max_retry: 3,
            created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:00:00Z',
        };
        const detail: API.TaskDetailResponse = {
            task: {
                id: 'task-batches', name: 'Batch Control Task', status: 'Running', priority: 1,
                total_chunks: 2, completed_chunks: 0, total_targets: 2, completed_targets: 0,
                timeout_sec: 60, original_targets: '["https://one.test","https://two.test"]', config: { NoPoc: true },
                rule_version: 'rules-v1', current_config_version: 1,
                created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:00:00Z',
            },
            sub_tasks: [], batches: [batch, { ...batch, id: 'batch-archived', sequence: 1, status: 'Done', display_status: 'Done', archived_at: '2026-08-09T02:00:00Z' }],
            attempts: [], status_distribution: { Pending: 1 }, reason_stats: [], audits: [],
            result_stats: { assets: 0, fingerprints: 0, vulns: 0, severity: {} },
        };
        getTaskDetailMock.mockResolvedValue(detail);
        getTaskConfigRevisionsMock.mockResolvedValue({ task_id: 'task-batches', current_config_version: 1, items: [] });
        retryTaskBatchMock
            .mockRejectedValueOnce(Object.assign(new Error('Network Error'), { code: 'ERR_NETWORK' }))
            .mockResolvedValueOnce({ status: 'retried', replayed: true, dispatch_pending: 1 });

        render(
            <MemoryRouter>
                <App><TaskManagement /></App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Batch Control Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: /批次/ }));
        expect(screen.getByRole('button', { name: /批量重试失败批次/ })).toBeDisabled();
        await user.click(await screen.findByRole('button', { name: '管理批次 batch-pending' }));
        await user.click(await screen.findByText('重试批次'));
        const confirmationText = await screen.findByText(/将保留历史执行/);
        const dialog = confirmationText.closest('[role="dialog"]') as HTMLElement;
        expect(dialog).toBeTruthy();
        await user.click(within(dialog).getByRole('button', { name: '确 认' }));

        await waitFor(() => expect(retryTaskBatchMock).toHaveBeenCalledWith('task-batches', 'batch-pending', expect.any(String)));
        const firstKey = retryTaskBatchMock.mock.calls[0][2];
        expect(await screen.findByText(/批次重试未确认完成/)).toBeInTheDocument();
        await user.click(screen.getByLabelText('Close'));
        await user.click(screen.getByRole('button', { name: /批次/ }));
        await screen.findByRole('button', { name: '管理批次 batch-pending' });
        await user.click(await screen.findByRole('button', { name: '管理批次 batch-pending' }));
        const retryActions = await screen.findAllByText('重试批次');
        await user.click(retryActions.at(-1) as HTMLElement);
        const retryDescriptions = await screen.findAllByText(/将保留历史执行/);
        const retryDialog = retryDescriptions.at(-1)?.closest('[role="dialog"]') as HTMLElement;
        await user.click(within(retryDialog).getByRole('button', { name: /确?认/ }));
        await waitFor(() => expect(retryTaskBatchMock).toHaveBeenCalledTimes(2));
        expect(retryTaskBatchMock.mock.calls[1][2]).toBe(firstKey);
        expect(await screen.findByText(/批次重试已确认，已复用此前结果.*等待队列恢复/)).toBeInTheDocument();
        await waitFor(() => expect(getTaskDetailMock).toHaveBeenCalledTimes(3));
        expect(screen.queryByRole('button', { name: '管理批次 batch-archived' })).not.toBeInTheDocument();
    });

    it('retries only unsuccessful batches from a failed task', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-failed', Name: 'Failed Task', Status: 'Failed', TotalTargets: 2, CompletedTargets: 1,
                TotalChunks: 2, CompletedChunks: 1, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z',
            } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });

        render(
            <MemoryRouter>
                <App><TaskManagement /></App>
            </MemoryRouter>,
        );

        expect(await screen.findByText('Failed Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: '管理任务 Failed Task' }));
        await user.click(await screen.findByText('重试失败批次'));
        const confirmationText = await screen.findByText(/成功批次不会重复扫描/);
        const dialog = confirmationText.closest('[role="dialog"]') as HTMLElement;
        expect(dialog).toBeTruthy();
        await user.click(within(dialog).getByRole('button', { name: '确 认' }));

        await waitFor(() => expect(retryTaskMock).toHaveBeenCalledWith('task-failed', expect.any(String)));
        await waitFor(() => expect(listTasksMock).toHaveBeenCalledTimes(2));
    });

    it('bulk-retries failed batches from the batch drawer of a partial task', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-partial', Name: 'Partial Task', Status: 'PartialDone', TotalTargets: 4, CompletedTargets: 2,
                TotalChunks: 4, CompletedChunks: 2, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z',
            } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });
        getTaskDetailMock.mockResolvedValue({
            task: {
                id: 'task-partial', name: 'Partial Task', status: 'PartialDone', priority: 1,
                total_chunks: 4, completed_chunks: 2, total_targets: 4, completed_targets: 2,
                timeout_sec: 60, original_targets: '[]', config: {},
                rule_version: 'rules-v1', current_config_version: 1,
                created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:02:00Z',
            },
            sub_tasks: [],
            batches: [{
                id: 'batch-failed', sequence: 0, kind: 'risk_validation', target_type: 'risk_validation', target_count: 2,
                status: 'FAILED', display_status: 'FAILED', control_state: 'active', config_version: 1,
                rule_version: 'rules-v1', priority: 1, timeout_sec: 60, current_attempt_no: 1, attempt_count: 1,
                latest_attempt_id: 'batch-failed-attempt-1', retry_count: 0, max_retry: 3,
                created_at: '2026-08-09T01:00:00Z', updated_at: '2026-08-09T01:01:00Z',
            }],
            attempts: [], status_distribution: { FAILED: 1 }, reason_stats: [], audits: [],
            result_stats: { assets: 1, fingerprints: 1, vulns: 0, severity: {} },
        } satisfies API.TaskDetailResponse);
        getTaskConfigRevisionsMock.mockResolvedValue({ task_id: 'task-partial', current_config_version: 1, items: [] });
        retryTaskMock.mockResolvedValue({ status: 'retried', replayed: false, retried_batches: 1, completed_skipped: 1, paused_skipped: 0, dispatch_pending: 0 });

        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);
        await user.click(await screen.findByRole('button', { name: /批次/ }));
        await user.click(await screen.findByRole('button', { name: /批量重试失败批次/ }));
        const dialog = (await screen.findByText(/成功批次不会重复扫描/)).closest('[role="dialog"]') as HTMLElement;
        await user.click(within(dialog).getByRole('button', { name: '确 认' }));
        await waitFor(() => expect(retryTaskMock).toHaveBeenCalledWith('task-partial', expect.any(String)));
    });

    it('reuses a retry key after a network failure', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-retry-intent', Name: 'Retry Intent Task', Status: 'Failed', TotalTargets: 1, CompletedTargets: 0,
                TotalChunks: 1, CompletedChunks: 0, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z',
            } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });
        retryTaskMock
            .mockRejectedValueOnce(Object.assign(new Error('Network Error'), { code: 'ERR_NETWORK' }))
            .mockResolvedValueOnce({ status: 'retried', replayed: true, retried_batches: 1, completed_skipped: 0, paused_skipped: 0, dispatch_pending: 1 });

        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);
        expect(await screen.findByText('Retry Intent Task')).toBeInTheDocument();
        const openRetryConfirm = async () => {
            await user.click(screen.getByRole('button', { name: '管理任务 Retry Intent Task' }));
            await user.click(await screen.findByText('重试失败批次'));
            const confirmationText = await screen.findByText(/成功批次不会重复扫描/);
            return confirmationText.closest('[role="dialog"]') as HTMLElement;
        };

        const dialog = await openRetryConfirm();
        fireEvent.click(within(dialog).getByRole('button', { name: /确 认/ }));
        await waitFor(() => expect(retryTaskMock).toHaveBeenCalledTimes(1));
        const firstKey = retryTaskMock.mock.calls[0][1];
        fireEvent.click(within(dialog).getByRole('button', { name: /确 认/ }));
        await waitFor(() => expect(retryTaskMock).toHaveBeenCalledTimes(2));
        expect(retryTaskMock.mock.calls[1][1]).toBe(firstKey);
        await waitFor(() => expect(screen.getByText(/已复用此前结果.*等待队列恢复/)).toBeInTheDocument());
    });

    it('clears retry intent after a conflict and prevents duplicate pending submits', async () => {
        const user = userEvent.setup();
        listTasksMock.mockResolvedValue({
            items: [{ ID: 'task-retry-guard', Name: 'Retry Guard Task', Status: 'Failed', TotalTargets: 1, CompletedTargets: 0, TotalChunks: 1, CompletedChunks: 0, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z' } as API.RootTask],
            total: 1, page: 1, page_size: 20, has_more: false,
        });
        let resolvePending!: (value: API.TaskRetryResponse) => void;
        retryTaskMock
            .mockRejectedValueOnce('Idempotency-Key was already used for a different retry request')
            .mockImplementationOnce(() => new Promise<API.TaskRetryResponse>((resolve) => { resolvePending = resolve; }));

        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);
        expect(await screen.findByText('Retry Guard Task')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: '管理任务 Retry Guard Task' }));
        await user.click(await screen.findByText('重试失败批次'));
        const dialog = (await screen.findByText(/成功批次不会重复扫描/)).closest('[role="dialog"]') as HTMLElement;
        fireEvent.click(within(dialog).getByRole('button', { name: /确 认/ }));
        await waitFor(() => expect(retryTaskMock).toHaveBeenCalledTimes(1));
        const conflictKey = retryTaskMock.mock.calls[0][1];
        expect(await screen.findByText(/重试请求冲突/)).toBeInTheDocument();

        fireEvent.click(within(dialog).getByRole('button', { name: /确 认/ }));
        await waitFor(() => expect(retryTaskMock).toHaveBeenCalledTimes(2));
        expect(retryTaskMock.mock.calls[1][1]).not.toBe(conflictKey);
        fireEvent.click(within(dialog).getByRole('button', { name: /确 认/ }));
        await new Promise((resolve) => setTimeout(resolve, 0));
        expect(retryTaskMock).toHaveBeenCalledTimes(2);
        resolvePending({ status: 'retried', replayed: false, retried_batches: 1, completed_skipped: 0, paused_skipped: 0, dispatch_pending: 0 });
    });

    it('keeps a newer task retry intent and lock when an older task request settles', async () => {
        listTasksMock.mockResolvedValue({
            items: [
                { ID: 'task-retry-a', Name: 'Retry Task A', Status: 'Failed', TotalTargets: 1, CompletedTargets: 0, TotalChunks: 1, CompletedChunks: 0, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z' } as API.RootTask,
                { ID: 'task-retry-b', Name: 'Retry Task B', Status: 'Failed', TotalTargets: 1, CompletedTargets: 0, TotalChunks: 1, CompletedChunks: 0, Priority: 1, CreatedAt: '2026-08-09T01:00:00Z' } as API.RootTask,
            ],
            total: 2, page: 1, page_size: 20, has_more: false,
        });
        let rejectA!: (reason?: unknown) => void;
        let resolveB!: (value: API.TaskRetryResponse) => void;
        retryTaskMock
            .mockImplementationOnce(() => new Promise<API.TaskRetryResponse>((_, reject) => { rejectA = reject; }))
            .mockImplementationOnce(() => new Promise<API.TaskRetryResponse>((resolve) => { resolveB = resolve; }));

        render(<MemoryRouter><App><TaskManagement /></App></MemoryRouter>);
        expect(await screen.findByText('Retry Task A')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: '管理任务 Retry Task A' }));
        fireEvent.click(await screen.findByText('重试失败批次'));
        const dialogA = (await screen.findByText(/任务“Retry Task A”中失败/)).closest('[role="dialog"]') as HTMLElement;
        fireEvent.click(within(dialogA).getByRole('button', { name: /确 认/ }));
        await waitFor(() => expect(retryTaskMock).toHaveBeenCalledTimes(1));

        fireEvent.click(screen.getByRole('button', { name: '管理任务 Retry Task B' }));
        const retryActions = await screen.findAllByText('重试失败批次');
        fireEvent.click(retryActions.at(-1) as HTMLElement);
        const dialogs = await screen.findAllByText(/成功批次不会重复扫描/);
        const dialogB = dialogs.at(-1)?.closest('[role="dialog"]') as HTMLElement;
        fireEvent.click(within(dialogB).getByRole('button', { name: /确 认/ }));
        await waitFor(() => expect(retryTaskMock).toHaveBeenCalledTimes(2));
        expect(retryTaskMock.mock.calls[0][0]).toBe('task-retry-a');
        expect(retryTaskMock.mock.calls[1][0]).toBe('task-retry-b');

        rejectA(new Error('Retry Task A failed'));
        await waitFor(() => expect(screen.getByText('Retry Task A failed')).toBeInTheDocument());
        fireEvent.click(within(dialogB).getByRole('button', { name: /确 认/ }));
        await new Promise((resolve) => setTimeout(resolve, 0));
        expect(retryTaskMock).toHaveBeenCalledTimes(2);
        resolveB({ status: 'retried', replayed: false, retried_batches: 1, completed_skipped: 0, paused_skipped: 0, dispatch_pending: 0 });
    });

    it('explains when task management actions require operator permission', async () => {
        canAccessRoleMock.mockReturnValue(false);
        listTasksMock.mockResolvedValue({
            items: [{
                ID: 'task-viewer',
                Name: 'Viewer Task',
                Status: 'Running',
                TotalTargets: 1,
                CompletedTargets: 0,
                TotalChunks: 1,
                CompletedChunks: 0,
                Priority: 1,
                CreatedAt: '2026-07-05T08:00:00Z',
            } as API.RootTask],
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

        expect(await screen.findByText('Viewer Task')).toBeInTheDocument();
        expect(screen.getByRole('button', { name: '更多操作（需要操作员权限）' })).toBeDisabled();
    });
});
