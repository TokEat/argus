import request from '../request';

const pagedItems = <T,>(value: API.PagedResponse<T> | T[]): T[] => Array.isArray(value) ? value : value.items || [];

export type TaskPageParams = {
    projectId?: string;
    page?: number;
    pageSize?: number;
    archived?: 'active' | 'only' | 'include';
};

const buildTaskParams = (first?: string | TaskPageParams): Record<string, string | number> => {
    const params: Record<string, string | number> = {};
    if (typeof first === 'object' && first !== null) {
        if (first.projectId) params.project_id = first.projectId;
        if (first.page) params.page = first.page;
        if (first.pageSize) params.page_size = first.pageSize;
        if (first.archived) params.archived = first.archived;
        return params;
    }
    if (first) params.project_id = first;
    return params;
};

export async function listTasks(projectId?: string): Promise<API.RootTask[]>;
export async function listTasks(params: TaskPageParams): Promise<API.PagedResponse<API.RootTask>>;
export async function listTasks(first?: string | TaskPageParams): Promise<API.PagedResponse<API.RootTask> | API.RootTask[]> {
    const result = await request.get<API.PagedResponse<API.RootTask> | API.RootTask[]>('/tasks', { params: buildTaskParams(first) });
    return typeof first === 'object' && first !== null ? result : pagedItems(result);
}

export async function validateTargets(data: API.ValidateTargetsRequest): Promise<API.ValidateTargetsResponse> {
    return request.post('/tasks/validate-targets', data);
}

export async function createTask(data: API.CreateTaskRequest, idempotencyKey?: string): Promise<API.CreateTaskResponse> {
    const result = await request.post<API.CreateTaskResponse>('/tasks', data, idempotencyKey
        ? { headers: { 'Idempotency-Key': idempotencyKey } }
        : undefined);
    return { ...result, replayed: result.replayed ?? false };
}

export async function previewScanPlan(data: API.ScanPlanPreviewRequest): Promise<API.ScanPlanPreview> {
    return request.post('/tasks/plan-preview', data);
}

export async function listCredentialDictionaries(projectId: string): Promise<API.CredentialDictionary[]> {
    const result = await request.get<{ items?: API.CredentialDictionary[] }>(`/projects/${encodeURIComponent(projectId)}/credential-dictionaries`);
    return result.items || [];
}

export async function createCredentialDictionary(projectId: string, data: { name: string; kind: 'username' | 'password'; values: string[] }): Promise<API.CredentialDictionary> {
    return request.post(`/projects/${encodeURIComponent(projectId)}/credential-dictionaries`, data);
}

export async function addCredentialDictionaryRevision(projectId: string, dictionaryId: string, values: string[]): Promise<API.CredentialDictionary> {
    return request.post(`/projects/${encodeURIComponent(projectId)}/credential-dictionaries/${encodeURIComponent(dictionaryId)}/revisions`, { values });
}

export async function deleteCredentialDictionary(projectId: string, dictionaryId: string): Promise<void> {
    await request.delete(`/projects/${encodeURIComponent(projectId)}/credential-dictionaries/${encodeURIComponent(dictionaryId)}`);
}

export async function listSubdomainDictionaries(projectId: string): Promise<API.SubdomainDictionary[]> {
    const result = await request.get<{ items?: API.SubdomainDictionary[] }>(`/projects/${encodeURIComponent(projectId)}/subdomain-dictionaries`);
    return result.items || [];
}

export async function createSubdomainDictionary(projectId: string, data: { name: string; values: string[] }): Promise<API.SubdomainDictionary> {
    return request.post(`/projects/${encodeURIComponent(projectId)}/subdomain-dictionaries`, data);
}

export async function addSubdomainDictionaryRevision(projectId: string, dictionaryId: string, values: string[]): Promise<API.SubdomainDictionary> {
    return request.post(`/projects/${encodeURIComponent(projectId)}/subdomain-dictionaries/${encodeURIComponent(dictionaryId)}/revisions`, { values });
}

export async function deleteSubdomainDictionary(projectId: string, dictionaryId: string): Promise<void> {
    await request.delete(`/projects/${encodeURIComponent(projectId)}/subdomain-dictionaries/${encodeURIComponent(dictionaryId)}`);
}

export async function listTaskCredentialFindings(taskId: string): Promise<API.CredentialFinding[]> {
    const result = await request.get<{ items?: API.CredentialFinding[] }>(`/tasks/${encodeURIComponent(taskId)}/credential-findings`);
    return result.items || [];
}

export async function revealCredentialFinding(findingId: string): Promise<API.RevealedCredentialFinding> {
    return request.post(`/credential-findings/${encodeURIComponent(findingId)}/reveal`);
}

export async function previewTaskSelector(data: API.TaskSelectorPreviewRequest): Promise<API.TaskSelectorPreview> {
    return request.post('/tasks/preview-selector', data);
}

export async function deleteTask(taskId: string): Promise<API.MessageResponse> {
    return request.delete(`/tasks/${encodeURIComponent(taskId)}`);
}

export async function purgeTask(taskId: string): Promise<{ status: string; deleted: Record<string, number> }> {
    return request.post(`/tasks/${encodeURIComponent(taskId)}/purge`, { confirm: true });
}

export async function cancelTask(taskId: string): Promise<API.MessageResponse> {
    return request.post(`/tasks/${encodeURIComponent(taskId)}/cancel`);
}

export async function stopTask(taskId: string): Promise<API.MessageResponse> {
    return request.post(`/tasks/${encodeURIComponent(taskId)}/stop`);
}

export async function pauseTask(taskId: string): Promise<API.MessageResponse> {
    return request.post(`/tasks/${encodeURIComponent(taskId)}/pause`);
}

export async function resumeTask(taskId: string): Promise<API.MessageResponse> {
    return request.post(`/tasks/${encodeURIComponent(taskId)}/resume`);
}

export async function retryTask(taskId: string, idempotencyKey?: string): Promise<API.TaskRetryResponse> {
    const result = await request.post<API.TaskRetryResponse>(`/tasks/${encodeURIComponent(taskId)}/retry`, undefined, idempotencyKey
        ? { headers: { 'Idempotency-Key': idempotencyKey } }
        : undefined);
    return { ...result, replayed: result.replayed ?? false };
}

export async function getTaskDetail(taskId: string): Promise<API.TaskDetailResponse> {
    return request.get(`/tasks/${encodeURIComponent(taskId)}`);
}

export async function previewTaskRiskValidation(
    taskId: string,
    page: number = 1,
    pageSize: number = 50,
    data?: API.RiskValidationPreviewRequest,
): Promise<API.RiskValidationPreviewResponse> {
    return request.post(`/tasks/${encodeURIComponent(taskId)}/risk-validation/preview`, data, {
        params: { page, page_size: pageSize },
    });
}

export async function executeTaskRiskValidation(
    taskId: string,
    data: API.ExecuteRiskValidationRequest,
    idempotencyKey?: string,
): Promise<API.ExecuteRiskValidationResponse> {
    const result = await request.post<API.ExecuteRiskValidationResponse>(`/tasks/${encodeURIComponent(taskId)}/risk-validation`, data, idempotencyKey
        ? { headers: { 'Idempotency-Key': idempotencyKey } }
        : undefined);
    return { ...result, replayed: result.replayed ?? false };
}

export async function getTaskConfigRevisions(taskId: string): Promise<API.TaskConfigRevisionList> {
    return request.get(`/tasks/${encodeURIComponent(taskId)}/config-revisions`);
}

export async function updateTaskConfig(taskId: string, data: API.UpdateTaskConfigRequest): Promise<API.UpdateTaskConfigResponse> {
    return request.put(`/tasks/${encodeURIComponent(taskId)}/config`, data);
}

export async function appendTargets(taskId: string, targets: string, idempotencyKey?: string): Promise<API.AppendTargetsResponse> {
    const result = await request.post<API.AppendTargetsResponse>(`/tasks/${encodeURIComponent(taskId)}/append`, { targets }, idempotencyKey
        ? { headers: { 'Idempotency-Key': idempotencyKey } }
        : undefined);
    return { ...result, replayed: result.replayed ?? false };
}

export async function listTaskBatches(taskId: string, archived: 'active' | 'only' | 'include' = 'active'): Promise<API.TaskBatchList> {
    return request.get(`/tasks/${encodeURIComponent(taskId)}/batches`, { params: { archived } });
}

const batchActionPath = (taskId: string, batchId: string, action?: string) => {
    const base = `/tasks/${encodeURIComponent(taskId)}/batches/${encodeURIComponent(batchId)}`;
    return action ? `${base}/${action}` : base;
};

export async function pauseTaskBatch(taskId: string, batchId: string): Promise<API.TaskBatchMutationResponse> {
    return request.post(batchActionPath(taskId, batchId, 'pause'));
}

export async function resumeTaskBatch(taskId: string, batchId: string): Promise<API.TaskBatchMutationResponse> {
    return request.post(batchActionPath(taskId, batchId, 'resume'));
}

export async function stopTaskBatch(taskId: string, batchId: string): Promise<API.TaskBatchMutationResponse> {
    return request.post(batchActionPath(taskId, batchId, 'stop'));
}

export async function retryTaskBatch(taskId: string, batchId: string, idempotencyKey?: string): Promise<API.TaskBatchRetryResponse> {
    const result = await request.post<API.TaskBatchMutationResponse>(batchActionPath(taskId, batchId, 'retry'), undefined, idempotencyKey
        ? { headers: { 'Idempotency-Key': idempotencyKey } }
        : undefined);
    return { ...result, replayed: (result as API.TaskBatchRetryResponse).replayed ?? false };
}

export async function archiveTaskBatch(taskId: string, batchId: string): Promise<API.TaskBatchMutationResponse> {
    return request.delete(batchActionPath(taskId, batchId));
}

export async function getQueueDepth(): Promise<{
    depth: Record<string, number>;
    pending: Record<string, number>;
    mode: string;
    ready_batches: number;
    pending_batches: number;
    ready_targets: number;
    pending_targets: number;
}> {
    return request.get('/queue/depth');
}
