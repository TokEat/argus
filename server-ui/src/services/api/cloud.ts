import request, { uploadAuthorizedFormData, type RequestConfig } from '../request';

// ===========================
// Nodes & Agent Logs
// ===========================

export async function getNodes(): Promise<API.AgentNode[]> {
    return request.get('/nodes');
}

export async function deleteNode(agentId: string): Promise<API.MessageResponse> {
    return request.delete(`/nodes/${encodeURIComponent(agentId)}`);
}

export async function revokeNodeToken(agentId: string): Promise<API.MessageResponse> {
    return request.post(`/nodes/${encodeURIComponent(agentId)}/revoke-token`);
}

export async function cleanOfflineNodes(): Promise<{ status: string; count: number }> {
    return request.post('/nodes/clean');
}

export async function getAgentCommands(agentId: string): Promise<API.AgentCommands> {
    return request.get(`/agents/${encodeURIComponent(agentId)}/commands`);
}

export async function getAgentLogs(agentId: string, options?: {
    limit?: number;
    level?: string;
    q?: string;
    since?: number;
    until?: number;
}): Promise<API.AgentLog[]> {
    const params: Record<string, string | number> = { limit: options?.limit ?? 100 };
    if (options?.level) params.level = options.level;
    if (options?.q) params.q = options.q;
    if (options?.since) params.since = options.since;
    if (options?.until) params.until = options.until;
    return request.get(`/agents/${encodeURIComponent(agentId)}/logs`, { params });
}

export async function getAgentLogSummary(options?: {
    agent_id?: string;
    limit?: number;
    since?: number;
    until?: number;
}): Promise<API.AgentLogSummary> {
    const params: Record<string, string | number> = {};
    if (options?.agent_id) params.agent_id = options.agent_id;
    if (options?.limit) params.limit = options.limit;
    if (options?.since) params.since = options.since;
    if (options?.until) params.until = options.until;
    return request.get('/agent-logs/summary', { params });
}

export async function getAgentLogRetention(): Promise<API.AgentLogRetention> {
    return request.get('/agent-logs/retention');
}

export async function updateAgentLogRetention(retention_days: number): Promise<API.AgentLogRetention> {
    return request.put('/agent-logs/retention', { retention_days });
}

export async function listAgentLogAlertRules(): Promise<API.AgentLogAlertRule[]> {
    return request.get('/agent-logs/alert-rules');
}

export async function createAgentLogAlertRule(data: Partial<API.AgentLogAlertRule>): Promise<API.AgentLogAlertRule> {
    return request.post('/agent-logs/alert-rules', data);
}

export async function deleteAgentLogAlertRule(id: number): Promise<API.MessageResponse> {
    return request.delete(`/agent-logs/alert-rules/${id}`);
}

export async function listAgentLogAlerts(params?: { agent_id?: string; limit?: number }): Promise<API.AgentLogAlertEvent[]> {
    return request.get('/agent-logs/alerts', { params });
}

export async function archiveAgentLogs(day?: string): Promise<API.AgentLogArchive> {
    return request.post('/agent-logs/archive', undefined, { params: day ? { day } : {} });
}

// ===========================
// Cloud Resource API
// ===========================

const cloudAccountPath = (id: string, suffix?: string) => {
    const base = `/cloud/accounts/${encodeURIComponent(id)}`;
    return suffix ? `${base}/${suffix}` : base;
};

export async function listCloudAccounts(): Promise<API.CloudAccount[]> {
    return request.get('/cloud/accounts');
}

export async function createCloudAccount(data: API.CreateCloudAccountRequest): Promise<API.MessageResponse> {
    return request.post('/cloud/accounts', data);
}

export async function updateCloudAccount(id: string, data: Partial<API.CreateCloudAccountRequest>): Promise<API.MessageResponse> {
    return request.put(cloudAccountPath(id), data);
}

export async function getCloudAccountBindings(id: string): Promise<API.CloudAccountBindingsResponse> {
    return request.get(cloudAccountPath(id, 'bindings'));
}

export async function updateCloudAccountBindings(id: string, userIds: string[]): Promise<API.MessageResponse> {
    return request.put(cloudAccountPath(id, 'bindings'), { user_ids: userIds });
}

export async function deleteCloudAccount(id: string): Promise<API.MessageResponse> {
    return request.delete(cloudAccountPath(id), { preserveErrorData: true } as RequestConfig);
}

export async function testCloudAccount(id: string): Promise<API.MessageResponse> {
    return request.post(cloudAccountPath(id, 'test'));
}

export async function testOSSConnection(id: string): Promise<API.MessageResponse> {
    return request.post(cloudAccountPath(id, 'oss/test'));
}

export async function listCloudPolicies(): Promise<API.CloudScalingPolicy[]> {
    return request.get('/cloud/policies');
}

export async function createCloudPolicy(data: Partial<API.CloudScalingPolicy>): Promise<API.MessageResponse> {
    return request.post('/cloud/policies', data);
}

export async function updateCloudPolicy(id: string, data: Partial<API.CloudScalingPolicy>): Promise<API.MessageResponse> {
    return request.put(`/cloud/policies/${encodeURIComponent(id)}`, data);
}

export async function deleteCloudPolicy(id: string): Promise<API.MessageResponse> {
    return request.delete(`/cloud/policies/${encodeURIComponent(id)}`);
}

export async function toggleCloudPolicy(id: string): Promise<API.MessageResponse> {
    return request.post(`/cloud/policies/${encodeURIComponent(id)}/toggle`);
}

export async function listCloudInstances(): Promise<API.CloudInstance[]> {
    return request.get('/cloud/instances');
}

export async function createCloudInstance(data: API.CreateCloudInstanceRequest): Promise<API.MessageResponse> {
    return request.post('/cloud/instances', data);
}

export async function deleteCloudInstance(id: string): Promise<API.MessageResponse> {
    return request.delete(`/cloud/instances/${encodeURIComponent(id)}`);
}

export async function rebootCloudInstance(id: string): Promise<API.MessageResponse> {
    return request.post(`/cloud/instances/${encodeURIComponent(id)}/reboot`);
}

export async function cleanupCloudInstances(data: { confirm: boolean; reason?: string }): Promise<{ status: string; count: number }> {
    return request.post('/cloud/instances/cleanup', data);
}

export async function listCloudRegions(accountId: string): Promise<{ regions: API.RegionInfo[] }> {
    return request.get(cloudAccountPath(accountId, 'regions'));
}

export async function updateCloudAccountRegion(accountId: string, region: string): Promise<API.MessageResponse> {
    return request.put(cloudAccountPath(accountId), { region });
}

export async function listReleaseFiles(accountId: string): Promise<{ files: API.ReleaseFileInfo[]; release_dir: string }> {
    return request.get(cloudAccountPath(accountId, 'release-files'));
}

export async function uploadServerAgent(accountId: string, files?: string[]): Promise<API.CloudOSSUploadResponse> {
    return request.post(cloudAccountPath(accountId, 'oss/upload'), files ? { files } : undefined);
}

export async function uploadLocalAgent(
    accountId: string,
    files: File[],
    onProgress?: (percent: number) => void,
): Promise<API.CloudOSSUploadResponse> {
    const formData = new FormData();
    files.forEach((file) => formData.append('files', file));
    return uploadAuthorizedFormData<API.CloudOSSUploadResponse>(
        `/api/v1/cloud/accounts/${encodeURIComponent(accountId)}/oss/upload-local`,
        formData,
        onProgress,
        '上传失败',
    );
}

export async function listOSSFiles(accountId: string, prefix?: string): Promise<{ files: API.OSSFileInfo[]; bucket: string; prefix: string }> {
    return request.get(cloudAccountPath(accountId, 'oss/files'), { params: prefix ? { prefix } : undefined });
}

export async function deleteOSSFile(accountId: string, objectKey: string): Promise<API.MessageResponse> {
    return request.post(cloudAccountPath(accountId, 'oss/delete'), { object_key: objectKey });
}

export async function discoverCloudResources(accountId: string, params?: { region?: string }): Promise<API.CloudResourceDiscovery> {
    return request.get(cloudAccountPath(accountId, 'discover'), { params });
}

export async function listCloudRecommendations(accountId: string, spotStrategy?: string, region?: string): Promise<API.CloudRecommendationResult> {
    return request.get(cloudAccountPath(accountId, 'recommendations'), {
        params: {
            ...(spotStrategy ? { spot_strategy: spotStrategy } : {}),
            ...(region ? { region } : {}),
        },
        timeout: 120000,
    });
}

export async function autoConfigureCloudAccount(accountId: string, data: {
    region?: string;
    default_instance_type?: string;
    default_image_id?: string;
    default_security_group?: string;
    default_v_switch?: string;
}): Promise<API.MessageResponse> {
    return request.post(cloudAccountPath(accountId, 'auto-configure'), data);
}

export async function oneClickSetup(accountId: string): Promise<API.CloudOneClickSetupResult> {
    return request.post(cloudAccountPath(accountId, 'one-click-setup'), undefined, { timeout: 180000 });
}

export async function checkCloudPermissions(accountId: string): Promise<API.CloudPermissionCheckResult> {
    return request.get(cloudAccountPath(accountId, 'permissions'), { timeout: 60000 });
}

export async function queryCloudPrice(accountId: string, params?: { instance_type?: string; spot_strategy?: string; region?: string }): Promise<{
    instance_type: string;
    region: string;
    spot_strategy: string;
    instance_price: number;
    spot_price: number;
    spot_discount: number;
    total_hourly: number;
    currency: string;
    price_unit: string;
    status?: string;
    message?: string;
}> {
    return request.get(cloudAccountPath(accountId, 'price'), { params });
}

export async function listAvailableInstanceTypes(accountId: string, params?: { spot_strategy?: string; region?: string }): Promise<{
    instance_types: { id: string; cpu: number; memory_gb: number; family: string; status: string }[];
    region: string;
    default_type: string;
}> {
    return request.get(cloudAccountPath(accountId, 'instance-types'), { params, timeout: 30000 });
}

export async function getCloudDashboard(): Promise<API.CloudDashboard> {
    return request.get('/cloud/dashboard');
}

// ===========================
// Build API
// ===========================

export async function listBuildArtifacts(): Promise<API.BuildArtifact[]> {
    return request.get('/build/artifacts');
}

export async function triggerBuild(data: API.BuildRequest): Promise<API.MessageResponse> {
    return request.post('/build/client', data);
}

export async function listBuildJobs(limit: number = 20): Promise<API.BuildJob[]> {
    return request.get('/build/jobs', { params: { limit } });
}

export async function getBuildJob(id: number): Promise<API.BuildJob> {
    return request.get(`/build/jobs/${id}`);
}

export async function getBuildJobLogs(id: number): Promise<string> {
    return request.get(`/build/jobs/${id}/logs`);
}

export async function cancelBuildJob(id: number): Promise<API.MessageResponse> {
    return request.post(`/build/jobs/${id}/cancel`);
}

export async function retryBuildJob(id: number): Promise<API.MessageResponse> {
    return request.post(`/build/jobs/${id}/retry`);
}
