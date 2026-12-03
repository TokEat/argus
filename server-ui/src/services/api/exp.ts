import request from '../request';

export async function listExps(params?: { page?: number; page_size?: number; product_name?: string; search?: string }): Promise<API.ExpList> {
    return request.get('/exps', { params });
}

export async function createExp(data: API.CreateExpRequest): Promise<API.Exp> {
    return request.post('/exps', data);
}

export async function updateExp(id: string, data: Partial<API.CreateExpRequest>): Promise<API.Exp> {
    return request.patch(`/exps/${encodeURIComponent(id)}`, data);
}

export async function deprecateExp(id: string): Promise<void> {
    await request.delete(`/exps/${encodeURIComponent(id)}`);
}

export async function listExpRevisions(id: string): Promise<{ items: API.ExpRevision[] }> {
    return request.get(`/exps/${encodeURIComponent(id)}/revisions`);
}

export async function createExpRevision(id: string, data: API.CreateExpRevisionRequest): Promise<API.ExpRevision> {
    return request.post(`/exps/${encodeURIComponent(id)}/revisions`, data);
}

export async function inspectExpDraft(id: string, data: API.ExpDraftPackage): Promise<API.YakshaResult & { inspection?: API.ExpInspection }> {
    return request.post(`/exps/${encodeURIComponent(id)}/draft/inspect`, data);
}

export async function validateExpDraft(id: string, data: API.ExpDraftPackage): Promise<API.YakshaResult> {
    return request.post(`/exps/${encodeURIComponent(id)}/draft/validate`, data);
}

export async function testExpDraft(id: string, data: API.ExpDraftPackage): Promise<API.ExpDraftTestResult> {
    return request.post(`/exps/${encodeURIComponent(id)}/draft/test`, data);
}

export async function getExpSealedPackage(id: string, revision: number, includeTests = false): Promise<API.ExpSealedPackage> {
    return request.get(`/exps/${encodeURIComponent(id)}/revisions/${revision}/sealed-package`, { params: { include_tests: includeTests } });
}

export async function inspectExpRevision(id: string, revision: number): Promise<API.YakshaResult> {
    return request.post(`/exps/${encodeURIComponent(id)}/revisions/${revision}/inspect`);
}

export async function validateExpRevision(id: string, revision: number): Promise<API.YakshaResult> {
    return request.post(`/exps/${encodeURIComponent(id)}/revisions/${revision}/validate`);
}

export async function publishExpRevision(id: string, revision: number, sourceSha256: string): Promise<API.MessageResponse> {
    return request.post(`/exps/${encodeURIComponent(id)}/revisions/${revision}/publish`, { source_sha256: sourceSha256 });
}

export async function setExpActiveRevision(id: string, revision: number): Promise<{ active_revision: number }> {
    return request.post(`/exps/${encodeURIComponent(id)}/active-revision`, { revision });
}

export async function listExpAssets(): Promise<{ items: API.ExpAsset[] }> {
    return request.get('/exp-assets');
}

export async function createExpAsset(data: API.CreateExpAssetRequest): Promise<API.ExpAsset> {
    return request.post('/exp-assets', data);
}

export async function deleteExpAsset(assetId: string, version: number): Promise<void> {
    await request.delete(`/exp-assets/${encodeURIComponent(assetId)}/versions/${version}`);
}

export async function listExpTestCases(id: string, revision: number): Promise<{ items: API.ExpTestCase[] }> {
    return request.get(`/exps/${encodeURIComponent(id)}/revisions/${revision}/test-cases`);
}

export async function createExpTestCase(id: string, revision: number, data: API.ExpTestCaseInput): Promise<API.ExpTestCase> {
    return request.post(`/exps/${encodeURIComponent(id)}/revisions/${revision}/test-cases`, data);
}

export async function deleteExpTestCase(id: string, caseId: string): Promise<void> {
    await request.delete(`/exps/${encodeURIComponent(id)}/test-cases/${encodeURIComponent(caseId)}`);
}

export async function runExpRevision(id: string, revision: number, data: API.ExpRunRequest): Promise<API.YakshaResult> {
    return request.post(`/exps/${encodeURIComponent(id)}/revisions/${revision}/runs`, data);
}

export async function listExpRuns(expId?: string): Promise<API.ExpRunList> {
    return request.get('/exp-runs', { params: expId ? { exp_id: expId } : undefined });
}

export async function getExpRun(runId: string): Promise<{ run: API.ExpRun; artifact: API.YakshaResult }> {
    return request.get(`/exp-runs/${encodeURIComponent(runId)}`);
}

export async function cancelExpRun(runId: string): Promise<API.MessageResponse> {
    return request.post(`/exp-runs/${encodeURIComponent(runId)}/cancel`);
}
