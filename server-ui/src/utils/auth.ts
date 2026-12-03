import { parseTokenClaims } from './session';

export type UserRole = 'viewer' | 'operator' | 'admin';

export const roleLevel: Record<UserRole, number> = {
    viewer: 1,
    operator: 2,
    admin: 3,
};

export const roleLabel: Record<UserRole, string> = {
    viewer: '观察者',
    operator: '操作员',
    admin: '管理员',
};

export const normalizeRole = (role?: string | null): UserRole => {
    if (role === 'admin' || role === 'operator' || role === 'viewer') return role;
    return 'viewer';
};

export const getTokenClaims = (): Record<string, unknown> => parseTokenClaims();

export const getTokenClaim = (key: string): string => {
    const value = getTokenClaims()[key];
    return typeof value === 'string' ? value : '';
};

export const getCurrentUserRole = (): UserRole => {
    const role = normalizeRole(getTokenClaim('role'));
    if (role !== 'viewer' || getTokenClaim('role') === 'viewer') return role;
    return normalizeRole(getTokenClaim('role_base'));
};

export const canAccessRole = (minRole: UserRole = 'viewer', role: string | UserRole = getCurrentUserRole()): boolean => {
    return roleLevel[normalizeRole(role)] >= roleLevel[minRole];
};
