import { useCallback, useEffect, useState } from 'react';

export const SESSION_CHANGED_EVENT = 'argus:session-changed';
export const ACTIVE_PROJECT_CHANGED_EVENT = 'argus:active-project-changed';

const TOKEN_STORAGE_KEY = 'token';
const TENANT_STORAGE_KEY = 'tenant_id';
const ACTIVE_PROJECT_STORAGE_KEY = 'active_project_id';
const USER_ID_STORAGE_KEY = 'user_id';
const USERNAME_STORAGE_KEY = 'username';

function emitWindowEvent(name: string, detail?: Record<string, unknown>): void {
    if (typeof window === 'undefined') return;
    window.dispatchEvent(new CustomEvent(name, { detail }));
}

export function getAuthToken(): string {
    return localStorage.getItem(TOKEN_STORAGE_KEY) || '';
}

export function hasAuthToken(): boolean {
    return Boolean(getAuthToken());
}

export function parseTokenClaims(token = getAuthToken()): Record<string, unknown> {
    const payload = token.split('.')[1];
    if (!payload) return {};
    try {
        const normalized = payload.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(payload.length / 4) * 4, '=');
        const json = decodeURIComponent(Array.prototype.map.call(atob(normalized), (c: string) =>
            `%${(`00${c.charCodeAt(0).toString(16)}`).slice(-2)}`
        ).join(''));
        return JSON.parse(json) as Record<string, unknown>;
    } catch {
        return {};
    }
}

function extractTokenUserId(claims: Record<string, unknown>): string {
    if (typeof claims.user_id === 'string') return claims.user_id;
    if (typeof claims.sub === 'string') return claims.sub;
    return '';
}

export function setAuthSession(token: string, tenantId?: string): void {
    const prevTenant = getTenantId('');
    const prevUser = getSessionUserIdentity().userId;
    const nextClaims = parseTokenClaims(token);
    const nextUser = extractTokenUserId(nextClaims);
    const nextTenant = tenantId || (typeof nextClaims.tenant_id === 'string' ? nextClaims.tenant_id : prevTenant);
    const identityChanged = Boolean((prevTenant && nextTenant && prevTenant !== nextTenant) || (prevUser && nextUser && prevUser !== nextUser));

    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem(USER_ID_STORAGE_KEY);
    localStorage.removeItem(USERNAME_STORAGE_KEY);
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
    if (tenantId) {
        localStorage.setItem(TENANT_STORAGE_KEY, tenantId);
    }
    if (identityChanged && localStorage.getItem(ACTIVE_PROJECT_STORAGE_KEY)) {
        localStorage.removeItem(ACTIVE_PROJECT_STORAGE_KEY);
        emitWindowEvent(ACTIVE_PROJECT_CHANGED_EVENT, { projectId: '' });
    }
    emitWindowEvent(SESSION_CHANGED_EVENT);
}

export function clearExpiredToken(): void {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem(USER_ID_STORAGE_KEY);
    localStorage.removeItem(USERNAME_STORAGE_KEY);
    if (localStorage.getItem(ACTIVE_PROJECT_STORAGE_KEY)) {
        localStorage.removeItem(ACTIVE_PROJECT_STORAGE_KEY);
        emitWindowEvent(ACTIVE_PROJECT_CHANGED_EVENT, { projectId: '' });
    }
    emitWindowEvent(SESSION_CHANGED_EVENT);
}

export function clearAuthSession(): void {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem(TENANT_STORAGE_KEY);
    localStorage.removeItem(ACTIVE_PROJECT_STORAGE_KEY);
    localStorage.removeItem(USER_ID_STORAGE_KEY);
    localStorage.removeItem(USERNAME_STORAGE_KEY);
    emitWindowEvent(SESSION_CHANGED_EVENT);
    emitWindowEvent(ACTIVE_PROJECT_CHANGED_EVENT, { projectId: '' });
}

export function getTenantId(fallback = 'default'): string {
    return localStorage.getItem(TENANT_STORAGE_KEY) || fallback;
}

export function getSessionUserIdentity(): { userId: string; username: string } {
    const storedUserId = localStorage.getItem(USER_ID_STORAGE_KEY) || '';
    const storedUsername = localStorage.getItem(USERNAME_STORAGE_KEY) || '';
    const claims = parseTokenClaims();
    const claimUserId = typeof claims.user_id === 'string'
        ? claims.user_id
        : typeof claims.sub === 'string'
            ? claims.sub
            : '';
    const claimUsername = typeof claims.username === 'string' ? claims.username : '';
    return {
        userId: storedUserId || claimUserId,
        username: storedUsername || claimUsername,
    };
}

export function getActiveProjectId(): string {
    return localStorage.getItem(ACTIVE_PROJECT_STORAGE_KEY) || '';
}

export function getOptionalActiveProjectId(): string | undefined {
    const id = getActiveProjectId();
    return id || undefined;
}

export function setActiveProjectId(projectId?: string | null): void {
    const normalized = (projectId || '').trim();
    const previous = getActiveProjectId();
    if (normalized) {
        if (previous === normalized) return;
        localStorage.setItem(ACTIVE_PROJECT_STORAGE_KEY, normalized);
    } else {
        if (!localStorage.getItem(ACTIVE_PROJECT_STORAGE_KEY)) return;
        localStorage.removeItem(ACTIVE_PROJECT_STORAGE_KEY);
    }
    emitWindowEvent(ACTIVE_PROJECT_CHANGED_EVENT, { projectId: normalized });
}

export function clearActiveProjectIfMatches(projectId: string): void {
    if (projectId && getActiveProjectId() === projectId) {
        setActiveProjectId('');
    }
}

export function useActiveProjectId(): [string, (next: string) => void] {
    const [projectId, setProjectIdState] = useState<string>(() => getActiveProjectId());

    useEffect(() => {
        const sync = () => setProjectIdState(getActiveProjectId());
        window.addEventListener(ACTIVE_PROJECT_CHANGED_EVENT, sync);
        window.addEventListener('storage', sync);
        return () => {
            window.removeEventListener(ACTIVE_PROJECT_CHANGED_EVENT, sync);
            window.removeEventListener('storage', sync);
        };
    }, []);

    const updateProjectId = useCallback((next: string) => {
        setActiveProjectId(next);
        setProjectIdState((next || '').trim());
    }, []);

    return [projectId, updateProjectId];
}
