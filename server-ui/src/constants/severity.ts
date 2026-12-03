export type CanonicalSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

export interface SeverityMeta {
    key: CanonicalSeverity;
    label: string;
    color: string;
    badgeBg: string;
    badgeText: string;
    badgeBorder: string;
    order: number;
}

export const SEVERITY_META: Record<CanonicalSeverity, SeverityMeta> = {
    critical: {
        key: 'critical',
        label: '严重',
        color: '#ef4444',
        badgeBg: '#fef2f2',
        badgeText: '#dc2626',
        badgeBorder: '#fecaca',
        order: 1,
    },
    high: {
        key: 'high',
        label: '高危',
        color: '#f97316',
        badgeBg: '#fff7ed',
        badgeText: '#ea580c',
        badgeBorder: '#fed7aa',
        order: 2,
    },
    medium: {
        key: 'medium',
        label: '中危',
        color: '#f59e0b',
        badgeBg: '#fffbeb',
        badgeText: '#d97706',
        badgeBorder: '#fde68a',
        order: 3,
    },
    low: {
        key: 'low',
        label: '低危',
        color: '#10b981',
        badgeBg: '#ecfdf5',
        badgeText: '#059669',
        badgeBorder: '#a7f3d0',
        order: 4,
    },
    info: {
        key: 'info',
        label: '信息',
        color: '#64748b',
        badgeBg: '#f0f9ff',
        badgeText: '#0284c7',
        badgeBorder: '#bae6fd',
        order: 5,
    },
    unknown: {
        key: 'unknown',
        label: '未知',
        color: '#94a3b8',
        badgeBg: '#f8fafc',
        badgeText: '#64748b',
        badgeBorder: '#e2e8f0',
        order: 6,
    },
};

export function normalizeSeverity(value?: string): CanonicalSeverity {
    const normalized = (value || '').trim().toLowerCase();
    if (
        normalized === 'critical' ||
        normalized === 'high' ||
        normalized === 'medium' ||
        normalized === 'low' ||
        normalized === 'info'
    ) {
        return normalized;
    }
    return 'unknown';
}

export function getSeverityMeta(value?: string): SeverityMeta {
    return SEVERITY_META[normalizeSeverity(value)];
}

export function getSeverityLabel(value?: string): string {
    const key = normalizeSeverity(value);
    if (key === 'unknown' && value && value.trim().toLowerCase() !== 'unknown') {
        return value;
    }
    return SEVERITY_META[key].label;
}

export const SEVERITY_TITLE_MAP: Record<CanonicalSeverity, string> = {
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    low: 'Low',
    info: 'Info',
    unknown: 'Unknown',
};

export const SEVERITY_TITLE_OPTIONS: string[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];

export function getSeverityTitle(value?: string): string {
    return SEVERITY_TITLE_MAP[normalizeSeverity(value)];
}

export function getSeverityColor(value?: string): string {
    return SEVERITY_META[normalizeSeverity(value)].color;
}

export function getSeverityOrder(value?: string): number {
    return SEVERITY_META[normalizeSeverity(value)].order;
}
