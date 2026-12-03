import request, { downloadAuthorizedBlob } from '../request';

export async function listPocRules(params?: {
    all?: string;
    severity?: string;
    execution_class?: string;
    risk_level?: string;
    product?: string;
    cve?: string;
    compatibility_status?: string;
    q?: string;
}): Promise<API.PocRuleMetadata[]> {
    return request.get('/poc-rules', { params });
}

export async function listPocRulesPage(params?: {
    all?: string;
    severity?: string;
    execution_class?: string;
    risk_level?: string;
    product?: string;
    cve?: string;
    compatibility_status?: string;
    q?: string;
    lite?: string;
    page?: number;
    page_size?: number;
}): Promise<API.PagedResponse<API.PocRuleMetadata>> {
    return request.get('/poc-rules', { params: { lite: '1', ...(params || {}) } });
}

export async function exportArsenalSeedDB(): Promise<Blob> {
    return downloadAuthorizedBlob('/api/v1/arsenals/seed-db');
}

const arsenalItemPath = (type: string, filename: string, action?: string) => {
    const base = `/arsenals/${encodeURIComponent(type)}/${encodeURIComponent(filename)}`;
    return action ? `${base}/${action}` : base;
};

export async function listArsenals(type: string, all: boolean = true, lite: boolean = false): Promise<API.Arsenal[]> {
    const params: Record<string, string> = {};
    if (all) params.all = '1';
    if (lite) params.lite = '1';
    return request.get(`/arsenals/${encodeURIComponent(type)}`, { params });
}

export async function listArsenalsPage(type: string, params?: {
    all?: string;
    lite?: string;
    q?: string;
    page?: number;
    page_size?: number;
}): Promise<API.PagedResponse<API.Arsenal>> {
    return request.get(`/arsenals/${encodeURIComponent(type)}`, { params: { all: '1', lite: '1', ...(params || {}) } });
}

export async function getArsenal(type: string, filename: string): Promise<API.Arsenal> {
    return request.get(arsenalItemPath(type, filename));
}

export async function saveArsenal(type: string, filename: string, content: string): Promise<{ status: string; hash: string; state: string }> {
    return request.post(arsenalItemPath(type, filename), { content });
}

export async function approveArsenal(type: string, filename: string, guard?: { hash: string; version: number }): Promise<API.MessageResponse> {
    return request.post(arsenalItemPath(type, filename, 'approve'), guard);
}

export async function deprecateArsenal(type: string, filename: string, guard?: { hash: string; version: number }): Promise<API.MessageResponse> {
    return request.post(arsenalItemPath(type, filename, 'deprecate'), guard);
}

export async function rollbackArsenal(type: string, filename: string, guard?: { hash: string; version: number }): Promise<API.MessageResponse> {
    return request.post(arsenalItemPath(type, filename, 'rollback'), guard);
}

export async function getArsenalHistory(type: string, filename: string): Promise<{ items: API.ArsenalEvent[] }> {
    return request.get(arsenalItemPath(type, filename, 'history'));
}

export async function deleteArsenal(type: string, filename: string): Promise<API.MessageResponse> {
    return request.delete(arsenalItemPath(type, filename));
}

export async function listActiveFingerprintRules(): Promise<API.ActiveFingerprintRule[]> {
    return request.get('/active-fingerprint-rules', { params: { all: '1' } });
}

export async function inspectActiveFingerprint(fileName: string, content: string): Promise<API.ActiveFingerprintClassification> {
    return request.post('/active-fingerprint-rules/inspect', { file_name: fileName, content });
}

export async function debugBehaviorProbe(data: {
    agent_id: string;
    target_url: string;
    file_name: string;
    content: string;
    proxy?: string;
    timeout_sec?: number;
    risk_confirmed?: boolean;
}): Promise<API.BehaviorProbeDebugResponse> {
    return request.post('/mcp/tools/rule/debug', { rule_type: 'behavior_probe', ...data }, { timeout: 90000 });
}

export async function debugPoc(data: API.DebugPocRequest): Promise<{ session_id: string; status: string }> {
    return request.post('/arsenals/debug', data);
}

export async function debugFingerprint(data: API.DebugFingerprintRequest): Promise<{ session_id: string; status: string }> {
    return request.post('/arsenals/finger-debug', data);
}

export async function cancelDebugSession(sessionId: string): Promise<API.MessageResponse> {
    return request.post(`/arsenals/debug/${encodeURIComponent(sessionId)}/cancel`);
}

export async function getWorkflowDict(): Promise<API.WorkflowItem[]> {
    return request.get('/dictionaries/workflow');
}

export async function getWorkflowDictPage(params?: {
    lite?: string;
    page?: number;
    page_size?: number;
    q?: string;
    scope?: 'specific' | 'general' | 'all';
    health?: 'fp_missing' | 'poc_missing' | 'healthy' | 'all';
}): Promise<API.WorkflowSummaryPage> {
    return request.get('/dictionaries/workflow', { params: { lite: '1', ...(params || {}) } });
}

export async function addWorkflowDict(data: API.WorkflowItem): Promise<API.MessageResponse> {
    return request.post('/dictionaries/workflow', data);
}

export async function updateWorkflowDict(oldProduct: string, data: API.WorkflowItem): Promise<API.MessageResponse> {
    return request.put(`/dictionaries/workflow/${encodeURIComponent(oldProduct)}`, data);
}

export async function deleteWorkflowDict(product: string): Promise<API.MessageResponse> {
    return request.delete(`/dictionaries/workflow/${encodeURIComponent(product)}`);
}

export async function getFingerprintDict(): Promise<API.FingerprintItem[]> {
    return request.get('/dictionaries/fingerprint');
}

export async function getFingerprintDictPage(params?: {
    lite?: string;
    all?: string;
    include_rules?: string;
    page?: number;
    page_size?: number;
    q?: string;
}): Promise<API.PagedResponse<API.FingerprintSummary>> {
    return request.get('/dictionaries/fingerprint', { params: { lite: '1', ...(params || {}) } });
}

export async function addFingerprintDict(data: API.FingerprintItem): Promise<API.MessageResponse> {
    return request.post('/dictionaries/fingerprint', data);
}

export async function updateFingerprintDict(oldProduct: string, data: API.FingerprintItem): Promise<API.MessageResponse> {
    return request.put(`/dictionaries/fingerprint/${encodeURIComponent(oldProduct)}`, data);
}

export async function deleteFingerprintDict(product: string): Promise<API.MessageResponse> {
    return request.delete(`/dictionaries/fingerprint/${encodeURIComponent(product)}`);
}

export async function getDirDict(): Promise<API.DirItem[]> {
    return request.get('/dictionaries/dir');
}

export async function addDirDict(data: API.DirItem): Promise<API.MessageResponse> {
    return request.post('/dictionaries/dir', data);
}

export async function updateDirDict(oldProduct: string, data: API.DirItem): Promise<API.MessageResponse> {
    return request.put(`/dictionaries/dir/${encodeURIComponent(oldProduct)}`, data);
}

export async function deleteDirDict(product: string): Promise<API.MessageResponse> {
    return request.delete(`/dictionaries/dir/${encodeURIComponent(product)}`);
}

export async function getApiKeysConfig(): Promise<API.ApiKeyEntry[]> {
    return request.get('/config/api-keys');
}

export async function saveApiKeysConfig(data: API.ApiKeyEntry[]): Promise<API.MessageResponse> {
    return request.put('/config/api-keys', data);
}
