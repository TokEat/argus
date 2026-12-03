import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { App } from 'antd';
import {
    getAssetFacets,
    getAssetLineage,
    getAssets,
    getFingerprintGroups,
    getVulnFacets,
    getVulns,
    listCrawlSiteCandidates,
    listSensitiveFindings,
    revealCredentialFinding,
} from '../../services/api';
import { getCurrentUserRole } from '../../utils/auth';
import { getOptionalActiveProjectId } from '../../utils/session';
import {
    DEFAULT_RESULT_PAGE_SIZE,
    assetMatchesKind,
    emptyAssetKindCounts,
    firstNonEmptyAssetKind,
    firstNonEmptyResultTab,
    initialResultPageState,
    type AssetKind,
    type FingerprintSource,
    type ResultPageState,
    type ResultTabKey,
} from '../../utils/taskResultTabs';
import { showRevealedCredentialModal } from './TaskResultsDrawers';
import {
    buildHostResolutionMaps,
    downloadTaskResultsCSV,
    extractHostFromTarget,
    type VulnFilterField,
} from './taskResultsHelpers';

export function useTaskResultsController(taskId?: string) {
    const { modal, message } = App.useApp();
    const [loading, setLoading] = useState(true);
    const [tabLoading, setTabLoading] = useState<Record<ResultTabKey, boolean>>({
        vulns: false,
        assets: false,
        fingerprints: false,
        content: false,
    });
    const [vulns, setVulns] = useState<API.Vulnerability[]>([]);
    const [assets, setAssets] = useState<API.Asset[]>([]);
    const [fingerprints, setFingerprints] = useState<API.FingerprintGroup[]>([]);
    const [vulnSort, setVulnSort] = useState<{ field?: string; order?: 'asc' | 'desc' }>({});
    const [vulnPagination, setVulnPagination] = useState<ResultPageState>(initialResultPageState);
    const [assetPagination, setAssetPagination] = useState<ResultPageState>(initialResultPageState);
    const [fingerprintPagination, setFingerprintPagination] = useState<ResultPageState>(initialResultPageState);
    const [contentFindingsTotal, setContentFindingsTotal] = useState(0);
    const [fingerprintSearch, setFingerprintSearch] = useState('');
    const [fingerprintSource, setFingerprintSource] = useState<'' | FingerprintSource>('');
    const [assetKind, setAssetKind] = useState<AssetKind>('web');
    const [assetKindCounts, setAssetKindCounts] = useState<Record<AssetKind, number>>(emptyAssetKindCounts);
    const [assetTotal, setAssetTotal] = useState(0);
    const [assetResolutions, setAssetResolutions] = useState<API.AssetResolution[]>([]);
    const [activeTab, setActiveTab] = useState<ResultTabKey>('vulns');
    const [selectedVuln, setSelectedVuln] = useState<API.Vulnerability | null>(null);
    const [drawerOpen, setDrawerOpen] = useState(false);
    const [lineageDrawerOpen, setLineageDrawerOpen] = useState(false);
    const [lineageNodes, setLineageNodes] = useState<API.AssetLineageNode[]>([]);
    const [lineageLoading, setLineageLoading] = useState(false);
    const [lineageTitle, setLineageTitle] = useState('');

    const isAdmin = getCurrentUserRole() === 'admin';
    const revealCredential = useCallback(
        async (findingId: string) => {
            try {
                const secret = await revealCredentialFinding(findingId);
                showRevealedCredentialModal(modal, secret);
            } catch (error) {
                message.error(typeof error === 'string' ? error : '凭据揭示失败');
            }
        },
        [modal, message],
    );

    const [vulnSearch, setVulnSearch] = useState('');
    const [assetSearch, setAssetSearch] = useState('');
    const vulnSearchRef = useRef('');
    const assetSearchRef = useRef('');
    const vulnSortRef = useRef<{ field?: string; order?: 'asc' | 'desc' }>({});
    const vulnSeverityFilterRef = useRef<string[]>([]);
    const [vulnSeverityFilter, setVulnSeverityFilter] = useState<string[]>([]);
    const vulnSeverityViewRef = useRef<'vulns' | 'info'>('vulns');
    const [vulnPluginFilter, setVulnPluginFilter] = useState<string[]>([]);
    const [vulnStatusFilter, setVulnStatusFilter] = useState<string[]>([]);
    const [vulnAIStatusFilter, setVulnAIStatusFilter] = useState<string[]>([]);
    const vulnPluginFilterRef = useRef<string[]>([]);
    const vulnStatusFilterRef = useRef<string[]>([]);
    const vulnAIStatusFilterRef = useRef<string[]>([]);
    const [vulnHostFilter, setVulnHostFilter] = useState<string[]>([]);
    const [vulnPortFilter, setVulnPortFilter] = useState<string[]>([]);
    const [vulnFilterField, setVulnFilterField] = useState<VulnFilterField>('plugin');
    const vulnHostFilterRef = useRef<string[]>([]);
    const vulnPortFilterRef = useRef<string[]>([]);
    const [vulnFacets, setVulnFacets] = useState<API.VulnFacets>({ plugins: [], statuses: [], ai_statuses: [], hosts: [], ports: [] });
    const [fingerprintStats, setFingerprintStats] = useState<API.FingerprintGroupStats | null>(null);
    const [assetServiceFilter, setAssetServiceFilter] = useState<string[]>([]);
    const [assetFingerprintFilter, setAssetFingerprintFilter] = useState<string[]>([]);
    const [assetTitleFilter, setAssetTitleFilter] = useState<string[]>([]);
    const assetServiceFilterRef = useRef<string[]>([]);
    const assetFingerprintFilterRef = useRef<string[]>([]);
    const assetTitleFilterRef = useRef<string[]>([]);
    const [assetFacets, setAssetFacets] = useState<API.AssetFacets>({ services: [], fingerprints: [] });

    const setTabBusy = useCallback((key: ResultTabKey, value: boolean) => {
        setTabLoading((cur) => ({ ...cur, [key]: value }));
    }, []);

    const fetchVulnsPage = useCallback(
        async (page: number, pageSize: number, sortField?: string, sortOrder?: 'asc' | 'desc') => {
            setTabBusy('vulns', true);
            try {
                const projectId = getOptionalActiveProjectId();
                const sort = sortField ?? vulnSortRef.current.field;
                const order = sortOrder ?? vulnSortRef.current.order;
                const severity = vulnSeverityFilterRef.current.length > 0
                    ? vulnSeverityFilterRef.current.join(',')
                    : (vulnSeverityViewRef.current === 'info' ? 'info' : '!info');
                const res = await getVulns({
                    taskId,
                    projectId,
                    page,
                    pageSize,
                    sort,
                    order,
                    search: vulnSearchRef.current || undefined,
                    severity,
                    plugin: vulnPluginFilterRef.current.join(',') || undefined,
                    status: vulnStatusFilterRef.current.join(',') || undefined,
                    aiStatus: vulnAIStatusFilterRef.current.join(',') || undefined,
                    host: vulnHostFilterRef.current.join(',') || undefined,
                    port: vulnPortFilterRef.current.join(',') || undefined,
                });
                setVulns(res.items || []);
                setVulnPagination({
                    current: res.page || page,
                    pageSize: res.page_size || pageSize,
                    total: res.total || 0,
                });
                return res.total || 0;
            } catch (error) {
                console.error('Failed to fetch vulnerabilities:', error);
                setVulns([]);
                return 0;
            } finally {
                setTabBusy('vulns', false);
            }
        },
        [setTabBusy, taskId],
    );

    const fetchVulnFacets = useCallback(async () => {
        if (!taskId) return;
        try {
            const projectId = getOptionalActiveProjectId();
            const severity = vulnSeverityViewRef.current === 'info' ? 'info' : '!info';
            const facets = await getVulnFacets(taskId, {
                projectId,
                severity,
                search: vulnSearchRef.current || undefined,
                host: vulnHostFilterRef.current.join(',') || undefined,
                port: vulnPortFilterRef.current.join(',') || undefined,
            });
            setVulnFacets(facets);
        } catch (error) {
            console.error('Failed to fetch vuln facets:', error);
        }
    }, [taskId]);

    const fetchAssetFacets = useCallback(
        async (kind: AssetKind) => {
            if (!taskId) return;
            try {
                const projectId = getOptionalActiveProjectId();
                const facets = await getAssetFacets(taskId, {
                    projectId,
                    kind,
                    search: assetSearchRef.current || undefined,
                });
                setAssetFacets(facets);
            } catch (error) {
                console.error('Failed to fetch asset facets:', error);
            }
        },
        [taskId],
    );

    const applyAssetStats = useCallback(
        (stats: API.AssetKindStats | undefined, fallbackTotal: number, kind: AssetKind) => {
            const counts = emptyAssetKindCounts();
            if (stats) {
                counts.web = stats.web || 0;
                counts.host_port = stats.host_port || 0;
                counts.domain = stats.domain || 0;
                counts.resolution = stats.resolution || 0;
                counts.other = stats.other || 0;
                setAssetTotal(stats.total || fallbackTotal);
                setAssetResolutions(stats.resolutions || []);
            } else {
                counts[kind] = fallbackTotal;
                setAssetTotal(fallbackTotal);
                setAssetResolutions([]);
            }
            setAssetKindCounts(counts);
            return counts;
        },
        [],
    );

    const fetchAssetsPage = useCallback(
        async (page: number, pageSize: number, kind: AssetKind) => {
            setTabBusy('assets', true);
            try {
                const projectId = getOptionalActiveProjectId();
                const res = await getAssets({
                    taskId,
                    projectId,
                    page,
                    pageSize,
                    kind,
                    search: assetSearchRef.current || undefined,
                    service: assetServiceFilterRef.current.join(',') || undefined,
                    title: assetTitleFilterRef.current.join(',') || undefined,
                    fingerprint: assetFingerprintFilterRef.current.join(',') || undefined,
                });
                const items = (res.items || []).filter((asset) => assetMatchesKind(asset.Protocol, kind));
                setAssets(items);
                setAssetPagination({
                    current: res.page || page,
                    pageSize: res.page_size || pageSize,
                    total: res.stats ? (res.total || 0) : items.length,
                });
                const counts = applyAssetStats(res.stats, res.stats?.total ?? res.total ?? items.length, kind);
                return { kindTotal: res.total || items.length, allTotal: res.stats?.total ?? res.total ?? items.length, counts };
            } catch (error) {
                console.error('Failed to fetch assets:', error);
                setAssets([]);
                applyAssetStats(undefined, 0, kind);
                return { kindTotal: 0, allTotal: 0, counts: emptyAssetKindCounts() };
            } finally {
                setTabBusy('assets', false);
            }
        },
        [applyAssetStats, setTabBusy, taskId],
    );

    const fetchFingerprintsPage = useCallback(
        async (page: number, pageSize: number, search = '', source: '' | FingerprintSource = '') => {
            setTabBusy('fingerprints', true);
            try {
                const projectId = getOptionalActiveProjectId();
                const res = await getFingerprintGroups({
                    taskId,
                    projectId,
                    page,
                    pageSize,
                    search: search.trim() || undefined,
                    source: source || undefined,
                });
                setFingerprints(res.items || []);
                setFingerprintStats(res.stats ?? null);
                setFingerprintPagination({
                    current: res.page || page,
                    pageSize: res.page_size || pageSize,
                    total: res.total || 0,
                });
                return res.total || 0;
            } catch (error) {
                console.error('Failed to fetch fingerprints:', error);
                setFingerprints([]);
                setFingerprintStats(null);
                return 0;
            } finally {
                setTabBusy('fingerprints', false);
            }
        },
        [setTabBusy, taskId],
    );

    const fetchContentTotals = useCallback(async (): Promise<number> => {
        try {
            const projectId = getOptionalActiveProjectId();
            const [crawl, sensitive] = await Promise.all([
                listCrawlSiteCandidates({ taskId, projectId, page: 1, pageSize: 1 }),
                listSensitiveFindings({ taskId, projectId, page: 1, pageSize: 1 }),
            ]);
            return (crawl?.total || 0) + (sensitive?.total || 0);
        } catch (error) {
            console.error('Failed to fetch content analysis totals:', error);
            return 0;
        }
    }, [taskId]);

    const fetchFirstPages = useCallback(async () => {
        setLoading(true);
        try {
            const [vulnerabilityTotal, assetPage, fingerprintTotal, contentTotal] = await Promise.all([
                fetchVulnsPage(1, DEFAULT_RESULT_PAGE_SIZE),
                fetchAssetsPage(1, DEFAULT_RESULT_PAGE_SIZE, 'web'),
                fetchFingerprintsPage(1, DEFAULT_RESULT_PAGE_SIZE),
                fetchContentTotals(),
                fetchVulnFacets(),
            ]);
            setContentFindingsTotal(contentTotal);
            const nextKind = firstNonEmptyAssetKind(assetPage.counts);
            let allAssets = assetPage.allTotal;
            if (nextKind !== 'web') {
                const selected = await fetchAssetsPage(1, DEFAULT_RESULT_PAGE_SIZE, nextKind);
                allAssets = selected.allTotal;
            }
            setAssetKind(nextKind);
            void fetchAssetFacets(nextKind);
            setActiveTab(firstNonEmptyResultTab(vulnerabilityTotal, allAssets, fingerprintTotal, contentTotal));
        } finally {
            setLoading(false);
        }
    }, [fetchAssetFacets, fetchAssetsPage, fetchContentTotals, fetchFingerprintsPage, fetchVulnFacets, fetchVulnsPage]);

    const fetchCurrentPages = useCallback(async () => {
        setLoading(true);
        try {
            const [, , , contentTotal] = await Promise.all([
                fetchVulnsPage(vulnPagination.current, vulnPagination.pageSize),
                fetchAssetsPage(assetPagination.current, assetPagination.pageSize, assetKind),
                fetchFingerprintsPage(fingerprintPagination.current, fingerprintPagination.pageSize, fingerprintSearch, fingerprintSource),
                fetchContentTotals(),
            ]);
            setContentFindingsTotal(contentTotal);
        } finally {
            setLoading(false);
        }
    }, [
        assetKind,
        assetPagination,
        fetchAssetsPage,
        fetchContentTotals,
        fetchFingerprintsPage,
        fetchVulnsPage,
        fingerprintPagination,
        fingerprintSearch,
        fingerprintSource,
        vulnPagination,
    ]);

    useEffect(() => {
        vulnSearchRef.current = '';
        setVulnSearch('');
        assetSearchRef.current = '';
        setAssetSearch('');
        assetServiceFilterRef.current = [];
        setAssetServiceFilter([]);
        assetFingerprintFilterRef.current = [];
        setAssetFingerprintFilter([]);
        assetTitleFilterRef.current = [];
        setAssetTitleFilter([]);
        setAssetFacets({ services: [], fingerprints: [] });
        vulnSortRef.current = {};
        setVulnSort({});
        vulnSeverityViewRef.current = 'vulns';
        vulnSeverityFilterRef.current = [];
        setVulnSeverityFilter([]);
        vulnPluginFilterRef.current = [];
        setVulnPluginFilter([]);
        vulnStatusFilterRef.current = [];
        setVulnStatusFilter([]);
        vulnAIStatusFilterRef.current = [];
        setVulnAIStatusFilter([]);
        vulnHostFilterRef.current = [];
        setVulnHostFilter([]);
        vulnPortFilterRef.current = [];
        setVulnPortFilter([]);
        setVulnFacets({ plugins: [], statuses: [], ai_statuses: [], hosts: [], ports: [] });
        setFingerprintSearch('');
        setFingerprintSource('');
        setFingerprintStats(null);
        setDrawerOpen(false);
    }, [taskId]);

    useEffect(() => {
        void fetchFirstPages();
    }, [fetchFirstPages]);

    const { ipToDomains, domainToIPs } = useMemo(
        () => buildHostResolutionMaps(assetResolutions),
        [assetResolutions],
    );

    const handleExport = async () => {
        try {
            await downloadTaskResultsCSV({
                taskId,
                activeTab,
                assetKind,
                fingerprintSearch,
                fingerprintSource,
            });
        } catch {
            console.error('Export failed');
        }
    };

    const handleViewAssets = (target: string) => {
        const host = extractHostFromTarget(target);
        assetSearchRef.current = host;
        setAssetSearch(host);
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        setActiveTab('assets');
        void fetchAssetsPage(1, assetPagination.pageSize, assetKind);
    };

    const handleViewVulns = (target: string) => {
        const host = extractHostFromTarget(target);
        vulnSearchRef.current = host;
        setVulnSearch(host);
        setVulnPagination((prev) => ({ ...prev, current: 1 }));
        setActiveTab('vulns');
        void fetchVulnsPage(1, vulnPagination.pageSize);
        void fetchVulnFacets();
    };

    const submitAssetSearch = (rawValue: string) => {
        const nextSearch = rawValue.trim();
        assetSearchRef.current = nextSearch;
        setAssetSearch(nextSearch);
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        void fetchAssetsPage(1, assetPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, assetKind);
        void fetchAssetFacets(assetKind);
    };

    const clearAssetFilter = () => {
        assetSearchRef.current = '';
        setAssetSearch('');
        assetServiceFilterRef.current = [];
        setAssetServiceFilter([]);
        assetFingerprintFilterRef.current = [];
        setAssetFingerprintFilter([]);
        assetTitleFilterRef.current = [];
        setAssetTitleFilter([]);
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        void fetchAssetsPage(1, assetPagination.pageSize, assetKind);
        void fetchAssetFacets(assetKind);
    };

    const submitVulnSearch = (rawValue: string) => {
        const next = rawValue.trim();
        vulnSearchRef.current = next;
        setVulnSearch(next);
        setVulnPagination((prev) => ({ ...prev, current: 1 }));
        void fetchVulnsPage(1, vulnPagination.pageSize);
        void fetchVulnFacets();
    };

    const clearVulnFilter = () => {
        vulnSearchRef.current = '';
        setVulnSearch('');
        setVulnPagination((prev) => ({ ...prev, current: 1 }));
        void fetchVulnsPage(1, vulnPagination.pageSize);
        void fetchVulnFacets();
    };

    const clearVulnDimensions = () => {
        vulnSearchRef.current = '';
        setVulnSearch('');
        for (const [ref, setter] of [
            [vulnPluginFilterRef, setVulnPluginFilter],
            [vulnSeverityFilterRef, setVulnSeverityFilter],
            [vulnStatusFilterRef, setVulnStatusFilter],
            [vulnAIStatusFilterRef, setVulnAIStatusFilter],
            [vulnHostFilterRef, setVulnHostFilter],
            [vulnPortFilterRef, setVulnPortFilter],
        ] as const) {
            ref.current = [];
            setter([]);
        }
    };

    const refreshVulnFilter = () => {
        setVulnPagination((prev) => ({ ...prev, current: 1 }));
        void fetchVulnsPage(1, vulnPagination.pageSize);
        void fetchVulnFacets();
    };

    const handleVulnFieldChange = (value: VulnFilterField) => {
        if (value === vulnFilterField) return;
        clearVulnDimensions();
        setVulnFilterField(value);
        refreshVulnFilter();
    };

    const handleVulnFilterChange = (kind: Exclude<VulnFilterField, 'search'>, values: string[]) => {
        if (kind === 'severity') {
            vulnSeverityFilterRef.current = values;
            setVulnSeverityFilter(values);
        } else if (kind === 'plugin') {
            vulnPluginFilterRef.current = values;
            setVulnPluginFilter(values);
        } else if (kind === 'status') {
            vulnStatusFilterRef.current = values;
            setVulnStatusFilter(values);
        } else if (kind === 'host') {
            vulnHostFilterRef.current = values;
            setVulnHostFilter(values);
        } else if (kind === 'port') {
            vulnPortFilterRef.current = values;
            setVulnPortFilter(values);
        } else {
            vulnAIStatusFilterRef.current = values;
            setVulnAIStatusFilter(values);
        }
        setVulnPagination((prev) => ({ ...prev, current: 1 }));
        void fetchVulnsPage(1, vulnPagination.pageSize);
    };

    const handleVulnValuesSelect = (values: string[]) => {
        if (vulnFilterField === 'search') return;
        if (vulnFilterField === 'severity' && values.includes('info')) {
            clearVulnDimensions();
            vulnSeverityViewRef.current = 'info';
            refreshVulnFilter();
            return;
        }
        vulnSeverityViewRef.current = 'vulns';
        handleVulnFilterChange(vulnFilterField, values);
    };

    const resetAllVulnFilters = () => {
        clearVulnDimensions();
        vulnSeverityViewRef.current = 'vulns';
        refreshVulnFilter();
    };

    const excludeVulnPlugin = (plugin: string) => {
        if (!plugin || vulnPluginFilterRef.current.includes(`!${plugin}`)) return;
        const next = [...vulnPluginFilterRef.current, `!${plugin}`];
        vulnPluginFilterRef.current = next;
        setVulnPluginFilter(next);
        setVulnPagination((prev) => ({ ...prev, current: 1 }));
        void fetchVulnsPage(1, vulnPagination.pageSize);
    };

    const handleVulnSortAndPageChange = (page: number, pageSize: number, sortField?: string, sortOrder?: 'asc' | 'desc') => {
        const nextSort = { field: sortField, order: sortOrder };
        setVulnSort(nextSort);
        vulnSortRef.current = nextSort;
        void fetchVulnsPage(page, pageSize, sortField, sortOrder);
    };

    const handleAssetFilterChange = (dimension: 'service' | 'fingerprint', values: string[]) => {
        if (dimension === 'service') {
            assetServiceFilterRef.current = values;
            setAssetServiceFilter(values);
        } else {
            const excludes = assetFingerprintFilterRef.current.filter((v) => v.startsWith('!'));
            const next = [...excludes, ...values];
            assetFingerprintFilterRef.current = next;
            setAssetFingerprintFilter(next);
        }
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        void fetchAssetsPage(1, assetPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, assetKind);
    };

    const addAssetExclude = (dimension: 'title' | 'fingerprint', rawValue: string) => {
        const value = rawValue.trim();
        if (!value) return;
        const excluded = `!${value}`;
        const ref = dimension === 'title' ? assetTitleFilterRef : assetFingerprintFilterRef;
        const set = dimension === 'title' ? setAssetTitleFilter : setAssetFingerprintFilter;
        if (ref.current.includes(excluded)) return;
        const next = [...ref.current, excluded];
        ref.current = next;
        set(next);
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        void fetchAssetsPage(1, assetPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, assetKind);
    };

    const removeAssetFilterValue = (dimension: 'service' | 'title' | 'fingerprint', value: string) => {
        if (dimension === 'service') {
            const next = assetServiceFilterRef.current.filter((v) => v !== value);
            assetServiceFilterRef.current = next;
            setAssetServiceFilter(next);
        } else if (dimension === 'title') {
            const next = assetTitleFilterRef.current.filter((v) => v !== value);
            assetTitleFilterRef.current = next;
            setAssetTitleFilter(next);
        } else {
            const next = assetFingerprintFilterRef.current.filter((v) => v !== value);
            assetFingerprintFilterRef.current = next;
            setAssetFingerprintFilter(next);
        }
        setAssetPagination((prev) => ({ ...prev, current: 1 }));
        void fetchAssetsPage(1, assetPagination.pageSize || DEFAULT_RESULT_PAGE_SIZE, assetKind);
    };

    const openAssetLineage = async (asset: API.Asset) => {
        const projectId = getOptionalActiveProjectId();
        if (!projectId) return;
        setLineageTitle(asset.Target);
        setLineageNodes([]);
        setLineageDrawerOpen(true);
        setLineageLoading(true);
        try {
            const res = await getAssetLineage(projectId, asset.ID);
            setLineageNodes(res.nodes || []);
        } catch {
            setLineageNodes([]);
        } finally {
            setLineageLoading(false);
        }
    };

    return {
        loading,
        tabLoading,
        vulns,
        assets,
        fingerprints,
        vulnSort,
        vulnPagination,
        assetPagination,
        fingerprintPagination,
        contentFindingsTotal,
        fingerprintSearch,
        fingerprintSource,
        fingerprintStats,
        assetKind,
        assetKindCounts,
        assetTotal,
        activeTab,
        selectedVuln,
        drawerOpen,
        lineageDrawerOpen,
        lineageNodes,
        lineageLoading,
        lineageTitle,
        isAdmin,
        vulnSearch,
        assetSearch,
        vulnFilterField,
        vulnPluginFilter,
        vulnSeverityFilter,
        vulnStatusFilter,
        vulnAIStatusFilter,
        vulnHostFilter,
        vulnPortFilter,
        vulnFacets,
        assetServiceFilter,
        assetFingerprintFilter,
        assetTitleFilter,
        assetFacets,
        ipToDomains,
        domainToIPs,
        setActiveTab,
        setSelectedVuln,
        setDrawerOpen,
        setLineageDrawerOpen,
        setVulnSearch,
        setAssetSearch,
        setFingerprintSearch,
        setFingerprintSource,
        setAssetKind,
        fetchVulnsPage,
        fetchAssetsPage,
        fetchAssetFacets,
        fetchFingerprintsPage,
        fetchCurrentPages,
        revealCredential,
        handleExport,
        handleViewAssets,
        handleViewVulns,
        submitAssetSearch,
        clearAssetFilter,
        submitVulnSearch,
        clearVulnFilter,
        handleVulnFieldChange,
        handleVulnValuesSelect,
        resetAllVulnFilters,
        excludeVulnPlugin,
        handleVulnSortAndPageChange,
        handleAssetFilterChange,
        addAssetExclude,
        removeAssetFilterValue,
        openAssetLineage,
    };
}
