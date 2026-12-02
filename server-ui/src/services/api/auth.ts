import request from '../request';

export async function login(data: API.LoginRequest): Promise<API.LoginResponse> {
    return request.post('/auth/login', data);
}

export async function listUsers(): Promise<API.User[]> {
    return request.get('/users');
}

export async function createUserApi(data: API.CreateUserRequest): Promise<{ status: string; id: number }> {
    return request.post('/users', data);
}

export async function updateUserApi(id: number, data: API.UpdateUserRequest): Promise<API.MessageResponse> {
    return request.put(`/users/${id}`, data);
}

export async function deleteUserApi(id: number): Promise<API.MessageResponse> {
    return request.delete(`/users/${id}`);
}

export async function listRoles(): Promise<API.RoleListResponse> {
    return request.get('/roles');
}

export async function createRoleApi(data: API.RoleRequest): Promise<API.RoleDefinition> {
    return request.post('/roles', data);
}

export async function updateRoleApi(name: string, data: API.RoleRequest): Promise<API.RoleDefinition> {
    return request.put(`/roles/${encodeURIComponent(name)}`, data);
}

export async function deleteRoleApi(name: string): Promise<API.MessageResponse> {
    return request.delete(`/roles/${encodeURIComponent(name)}`);
}

export async function getTenantQuota(tenantId: string = 'current'): Promise<API.TenantQuota> {
    return request.get(`/tenants/${encodeURIComponent(tenantId)}/quotas`);
}

export async function updateTenantQuota(tenantId: string = 'current', data: API.TenantQuotaRequest): Promise<API.TenantQuota> {
    return request.put(`/tenants/${encodeURIComponent(tenantId)}/quotas`, data);
}
