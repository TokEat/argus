import { exportAssets, exportFingerprints, exportVulns } from '../../services/api';
import { getOptionalActiveProjectId } from '../../utils/session';
import type { AssetKind, FingerprintSource, ResultTabKey } from '../../utils/taskResultTabs';

export type VulnFilterField = 'plugin' | 'severity' | 'status' | 'aiStatus' | 'host' | 'port' | 'search';

export const VULN_SORT_FIELD_MAP: Record<string, string> = {
    Severity: 'severity',
    Plugin: 'plugin',
    Target: 'target',
    AIStatus: 'ai_status',
    Status: 'status',
    MatchedAt: 'matched_at',
    CreatedAt: 'created_at',
    UpdatedAt: 'updated_at',
};

export const PROTOCOL_COLORS: Record<string, string> = {
    Web: 'green',
    Nmap: 'purple',
    PortScan: 'blue',
    Protocol: 'geekblue',
    Domain: 'cyan',
    'Domain-Bind': 'cyan',
    IPAlive: 'default',
};

export const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function extractCredentialFindingId(payload?: string): string | null {
    if (!payload) return null;
    try {
        const parsed = JSON.parse(payload) as { go_poc?: { credential_finding_id?: unknown } };
        const id = parsed?.go_poc?.credential_finding_id;
        return typeof id === 'string' && id ? id : null;
    } catch {
        return null;
    }
}

export function parseReferences(ref?: string): string[] {
    if (!ref) return [];
    try {
        const parsed = JSON.parse(ref);
        return Array.isArray(parsed) ? parsed : [ref];
    } catch {
        return ref ? [ref] : [];
    }
}

export function extractHostFromTarget(target: string): string {
    if (!target) return '-';
    try {
        if (target.includes('://')) {
            const url = new URL(target);
            return url.hostname;
        }
    } catch {
        // Ignore malformed URLs and fall back to host:port splitting.
    }
    const parts = target.split(':');
    return parts[0] || target;
}

export function extractPortFromTarget(target: string, port: number): number {
    if (port > 0) return port;
    if (!target) return 0;
    try {
        if (target.includes('://')) {
            const url = new URL(target);
            if (url.port) return parseInt(url.port, 10);
            if (url.protocol === 'https:') return 443;
            if (url.protocol === 'http:') return 80;
        }
    } catch {
        // Ignore malformed URLs and fall back to host:port splitting.
    }
    const parts = target.split(':');
    if (parts.length >= 2) {
        const parsedPort = parseInt(parts[parts.length - 1], 10);
        if (!Number.isNaN(parsedPort) && parsedPort > 0 && parsedPort <= 65535) return parsedPort;
    }
    return 0;
}

export function buildHostResolutionMaps(assetResolutions: API.AssetResolution[]) {
    const ipToDomains = new Map<string, string[]>();
    const domainToIPs = new Map<string, string[]>();
    assetResolutions.forEach((row) => {
        const domain = row.domain?.trim();
        const ips = (row.ips || []).map((ip) => ip.trim()).filter(Boolean);
        if (!domain || ips.length === 0) return;
        domainToIPs.set(domain, ips);
        ips.forEach((ip) => {
            const domains = ipToDomains.get(ip) || [];
            if (!domains.includes(domain)) domains.push(domain);
            ipToDomains.set(ip, domains);
        });
    });
    return { ipToDomains, domainToIPs };
}

export function parseAssetResolution(
    asset: API.Asset,
    domainToIPs: Map<string, string[]>,
): { domain: string; ips: string[] } {
    let domain = '';
    let ips: string[] = [];
    if (asset.Tags) {
        try {
            const payload = JSON.parse(asset.Tags) as { domain?: unknown; ips?: unknown };
            if (typeof payload.domain === 'string') domain = payload.domain.trim();
            if (Array.isArray(payload.ips)) {
                ips = payload.ips
                    .filter((item): item is string => typeof item === 'string' && item.trim() !== '')
                    .map((item) => item.trim());
            }
        } catch {
            // Ignore malformed tags JSON.
        }
    }
    if (!domain) domain = asset.Target || '';
    if (ips.length === 0) ips = domainToIPs.get(domain) || [];
    return { domain, ips };
}

export function isJsonString(value: string): boolean {
    if (!value) return false;
    return (value.startsWith('{') && value.endsWith('}')) || (value.startsWith('[') && value.endsWith(']'));
}

export async function downloadTaskResultsCSV(options: {
    taskId?: string;
    activeTab: ResultTabKey;
    assetKind: AssetKind;
    fingerprintSearch: string;
    fingerprintSource: '' | FingerprintSource;
}) {
    const { taskId, activeTab, assetKind, fingerprintSearch, fingerprintSource } = options;
    const projectId = getOptionalActiveProjectId();
    let blob: Blob;
    let filename: string;
    if (activeTab === 'assets') {
        blob = await exportAssets(projectId, taskId, assetKind);
        filename = `assets-${assetKind}-${taskId || 'all'}.csv`;
    } else if (activeTab === 'fingerprints') {
        blob = await exportFingerprints(projectId, taskId, fingerprintSearch, fingerprintSource);
        filename = `fingerprints-${taskId || 'all'}.csv`;
    } else {
        blob = await exportVulns(projectId, taskId);
        filename = `vulns-${taskId || 'all'}.csv`;
    }
    const url = window.URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    window.URL.revokeObjectURL(url);
}
