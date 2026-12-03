import request, { downloadAuthorizedBlob, uploadAuthorizedFormData } from '../request';
import { notifyProjectsChanged } from '../../utils/projectSelection';

export interface ProjectDataImportCounts {
    received: number;
    inserted: number;
    updated: number;
}

export interface ProjectDataImportResult {
    project_id: string;
    mode: 'new' | 'merge';
    counts: {
        assets: ProjectDataImportCounts;
        vulnerabilities: ProjectDataImportCounts;
        fingerprint_hits: ProjectDataImportCounts;
        domains: ProjectDataImportCounts;
    };
}

export async function getDashboardStats(projectId?: string): Promise<API.DashboardStats> {
    return request.get('/stats', { params: projectId ? { project_id: projectId } : {} });
}

export async function getVulnTrends(days: number = 30, projectId?: string): Promise<API.TrendPoint[]> {
    const params: Record<string, string | number> = { days };
    if (projectId) params.project_id = projectId;
    return request.get('/stats/trends', { params });
}

export async function getSeverityDistribution(projectId?: string): Promise<API.SeverityCount[]> {
    return request.get('/stats/severity', { params: projectId ? { project_id: projectId } : {} });
}

export async function getTaskResultStats(limit: number = 20, projectId?: string): Promise<API.TaskStats[]> {
    const params: Record<string, string | number> = { limit };
    if (projectId) params.project_id = projectId;
    return request.get('/stats/task-results', { params });
}

export async function getRecentHighVulns(limit: number = 10, projectId?: string): Promise<API.Vulnerability[]> {
    const params: Record<string, string | number> = { limit };
    if (projectId) params.project_id = projectId;
    return request.get('/stats/recent-high-vulns', { params });
}

export async function listProjects(): Promise<API.Project[]> {
    return request.get('/projects');
}

export async function createProject(data: { name: string; description?: string; member_user_ids?: string[] }): Promise<API.Project> {
    const project = await request.post<API.Project>('/projects', data);
    notifyProjectsChanged(project.ID);
    return project;
}

export async function updateProject(id: string, data: { name?: string; description?: string; status?: string }): Promise<API.Project> {
    const project = await request.put<API.Project>(`/projects/${encodeURIComponent(id)}`, data);
    notifyProjectsChanged();
    return project;
}

export async function deleteProject(id: string): Promise<API.MessageResponse> {
    const response = await request.delete<API.MessageResponse>(`/projects/${encodeURIComponent(id)}`);
    notifyProjectsChanged();
    return response;
}

export async function getProjectStats(id: string): Promise<{ project_id: string; project_name: string; tasks: number; assets: number; fingerprints: number; vulns: number }> {
    return request.get(`/projects/${encodeURIComponent(id)}/stats`);
}

export async function getProjectMembers(id: string): Promise<{ project_id: string; user_ids: string[] }> {
    return request.get(`/projects/${encodeURIComponent(id)}/members`);
}

export async function updateProjectMembers(id: string, userIdsOrMembers: string[] | API.ProjectMember[]): Promise<API.MessageResponse> {
    const path = `/projects/${encodeURIComponent(id)}/members`;
    if (userIdsOrMembers.length > 0 && typeof userIdsOrMembers[0] === 'object') {
        return request.put(path, { members: userIdsOrMembers });
    }
    return request.put(path, { user_ids: userIdsOrMembers as string[] });
}

export async function exportProjectData(projectId: string): Promise<Blob> {
    return downloadAuthorizedBlob(`/api/v1/projects/${encodeURIComponent(projectId)}/export`);
}

export async function importProjectData(
    file: File,
    mode: 'new' | 'merge',
    projectId?: string,
    onProgress?: (pct: number) => void,
): Promise<ProjectDataImportResult> {
    const qs = new URLSearchParams({ mode });
    if (projectId) qs.set('project_id', projectId);
    const form = new FormData();
    form.append('mode', mode);
    if (projectId) form.append('project_id', projectId);
    form.append('file', file);
    return uploadAuthorizedFormData<ProjectDataImportResult>(
        `/api/v1/projects/import?${qs.toString()}`,
        form,
        onProgress,
        '导入失败',
    );
}
