import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from 'antd';
import AssetDiscovery from './AssetDiscovery';

const apiMocks = vi.hoisted(() => ({
    listProjects: vi.fn(),
    listTasks: vi.fn(),
    listProjectAssetDiscoveryQueries: vi.fn(),
    getProjectAssetDiscoveryQuery: vi.fn(),
    queryProjectAssetDiscovery: vi.fn(),
    exportProjectAssetDiscoveryQuery: vi.fn(),
    listProjectAssetDiscoveryNotebookItems: vi.fn(),
    listAccessibleAssetDiscoveryNotebookItems: vi.fn(),
    updateProjectAssetDiscoveryNotebookItem: vi.fn(),
    setProjectAssetDiscoveryNotebookItemRemoved: vi.fn(),
    archiveProjectAssetDiscoveryNotebookItems: vi.fn(),
    previewProjectAssetDiscoveryNotebookDistribution: vi.fn(),
    materializeProjectAssetDiscoveryNotebookDistribution: vi.fn(),
}));

vi.mock('../services/api', () => apiMocks);
vi.mock('../features/assetDiscovery/api', () => ({
    listProjectAssetDiscoveryQueries: apiMocks.listProjectAssetDiscoveryQueries,
    getProjectAssetDiscoveryQuery: apiMocks.getProjectAssetDiscoveryQuery,
    queryProjectAssetDiscovery: apiMocks.queryProjectAssetDiscovery,
    exportProjectAssetDiscoveryQuery: apiMocks.exportProjectAssetDiscoveryQuery,
    listProjectAssetDiscoveryNotebookItems: apiMocks.listProjectAssetDiscoveryNotebookItems,
    listAccessibleAssetDiscoveryNotebookItems: apiMocks.listAccessibleAssetDiscoveryNotebookItems,
    updateProjectAssetDiscoveryNotebookItem: apiMocks.updateProjectAssetDiscoveryNotebookItem,
    setProjectAssetDiscoveryNotebookItemRemoved: apiMocks.setProjectAssetDiscoveryNotebookItemRemoved,
    archiveProjectAssetDiscoveryNotebookItems: apiMocks.archiveProjectAssetDiscoveryNotebookItems,
    previewProjectAssetDiscoveryNotebookDistribution: apiMocks.previewProjectAssetDiscoveryNotebookDistribution,
    materializeProjectAssetDiscoveryNotebookDistribution: apiMocks.materializeProjectAssetDiscoveryNotebookDistribution,
}));

const project: API.Project = {
    ID: 'project-1',
    TenantID: 'default',
    Name: '互联网暴露面',
    Description: '',
    Status: 'active',
    CreatedAt: '2026-08-10T00:00:00Z',
};

const secondProject: API.Project = {
    ...project,
    ID: 'project-2',
    Name: '内网资产盘点',
};

const summary: API.AssetDiscoveryQuerySummary = {
    id: 11,
    audit_id: 21,
    provider: 'fofa',
    expression: 'domain="history.example.invalid"',
    config_version: 7,
    requested_limit: 100,
    provider_total: 9,
    returned_count: 1,
    skipped_rows: 0,
    truncated: false,
    created_by: '9',
    created_at: '2026-08-10T00:05:00Z',
};

const historyResponse: API.AssetDiscoveryQueryHistory = {
    schema_version: 'argus.asset-discovery-query-history/v1',
    project_id: project.ID,
    items: [summary],
    total: 1,
    page: 1,
    page_size: 20,
    has_more: false,
    generated_at: '2026-08-10T00:06:00Z',
};

const notebookResponse: API.AssetDiscoveryNotebookList = {
    schema_version: 'argus.asset-discovery-notebook/v1',
    project_id: project.ID,
    items: [{
        id: 301,
        target: 'https://notebook.example.invalid:443',
        source_count: 1,
        first_archived_at: '2026-08-10T00:00:00Z',
        last_archived_at: '2026-08-10T00:00:00Z',
        created_by: '9',
        tags: ['重点'],
        note: '待复核',
    }],
    total: 1,
    page: 1,
    page_size: 20,
    has_more: false,
    generated_at: '2026-08-10T00:06:00Z',
};

const detailResponse: API.AssetDiscoveryQueryDetail = {
    schema_version: 'argus.asset-discovery-query-history/v1',
    project_id: project.ID,
    query: summary,
    assets: [{
        id: 101,
        position: 0,
        target: 'https://history.example.invalid:443',
        domain: 'history.example.invalid',
        port: 443,
        protocol: 'https',
        source: 'fofa',
        observed_at: '2026-08-10T00:05:00Z',
    }],
    total: 1,
    page: 1,
    page_size: 100,
    has_more: false,
    generated_at: '2026-08-10T00:06:00Z',
};

const previewResponse: API.AssetDiscoveryQueryPreview = {
    schema_version: 'argus.asset-discovery-query-preview/v1',
    project_id: project.ID,
    audit_id: 22,
    snapshot_id: 77,
    provider: 'fofa',
    provider_total: 1,
    returned_count: 1,
    page: 1,
    page_size: 100,
    has_more: false,
    skipped_rows: 0,
    truncated: false,
    assets: [{
        target: 'https://new.example.invalid:443',
        domain: 'new.example.invalid',
        port: 443,
        protocol: 'https',
        source: 'fofa',
    }],
};

const setRole = (role: 'viewer' | 'operator' | 'admin') => {
    const payload = btoa(JSON.stringify({ role, tenant_id: 'default', user_id: '9' }));
    localStorage.setItem('token', `header.${payload}.signature`);
};

const renderPage = () => render(<App><AssetDiscovery /></App>);

describe('AssetDiscovery queries, syntax, and exports', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        localStorage.clear();
        localStorage.setItem('active_project_id', project.ID);
        apiMocks.listProjects.mockResolvedValue([project]);
        apiMocks.listTasks.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 100, has_more: false });
        apiMocks.listProjectAssetDiscoveryQueries.mockResolvedValue(historyResponse);
        apiMocks.getProjectAssetDiscoveryQuery.mockResolvedValue(detailResponse);
        apiMocks.queryProjectAssetDiscovery.mockResolvedValue(previewResponse);
        apiMocks.exportProjectAssetDiscoveryQuery.mockResolvedValue(new Blob(['csv'], { type: 'text/csv' }));
        apiMocks.listProjectAssetDiscoveryNotebookItems.mockResolvedValue(notebookResponse);
        apiMocks.listAccessibleAssetDiscoveryNotebookItems.mockResolvedValue({ ...notebookResponse, project_id: '' });
    });

    it('lets operators run a minimal provider query and shows the immediate result', async () => {
        setRole('operator');
        const user = userEvent.setup();
        renderPage();

        const expressionInput = await screen.findByLabelText('查询表达式');
        await user.type(expressionInput, 'domain="new.example.invalid"');
        await user.click(screen.getByRole('button', { name: /开始测绘/ }));

        await waitFor(() => {
            expect(apiMocks.queryProjectAssetDiscovery).toHaveBeenCalledWith(
                project.ID,
                'fofa',
                'domain="new.example.invalid"',
                { page: 1 },
            );
        });
        expect(await screen.findByText('https://new.example.invalid:443')).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: '归档到笔记本' })).not.toBeInTheDocument();
        await waitFor(() => expect(apiMocks.listProjectAssetDiscoveryQueries.mock.calls.length).toBeGreaterThanOrEqual(2));
    });

    it('pages through the fresh query result instead of capping at 100 assets', async () => {
        setRole('operator');
        const user = userEvent.setup();
        const pageTwo: API.AssetDiscoveryQueryPreview = {
            ...previewResponse,
            provider_total: 150,
            returned_count: 2,
            page: 2,
            has_more: false,
            assets: [{
                target: 'https://second.example.invalid:443',
                domain: 'second.example.invalid',
                port: 443,
                protocol: 'https',
                source: 'fofa',
            }],
        };
        apiMocks.queryProjectAssetDiscovery
            .mockResolvedValueOnce({ ...previewResponse, provider_total: 150, has_more: true })
            .mockResolvedValueOnce(pageTwo);
        renderPage();

        const expressionInput = await screen.findByLabelText('查询表达式');
        await user.type(expressionInput, 'domain="new.example.invalid"');
        await user.click(screen.getByRole('button', { name: /开始测绘/ }));
        expect(await screen.findByText('https://new.example.invalid:443')).toBeInTheDocument();

        await user.click(screen.getByRole('listitem', { name: '2' }));
        await waitFor(() => {
            expect(apiMocks.queryProjectAssetDiscovery).toHaveBeenCalledWith(
                project.ID,
                'fofa',
                '',
                { page: 2, limit: 100, snapshotId: 77 },
            );
        });
        expect(await screen.findByText('https://second.example.invalid:443')).toBeInTheDocument();
    });

    it('discards a pending query when the user switches projects', async () => {
        setRole('operator');
        const user = userEvent.setup();
        let resolveQuery: (value: API.AssetDiscoveryQueryPreview) => void = () => undefined;
        apiMocks.listProjects.mockResolvedValue([project, secondProject]);
        apiMocks.listProjectAssetDiscoveryQueries.mockImplementation(async (requestedProjectId: string) => ({
            ...historyResponse,
            project_id: requestedProjectId,
            items: requestedProjectId === project.ID ? [summary] : [],
            total: requestedProjectId === project.ID ? 1 : 0,
        }));
        apiMocks.queryProjectAssetDiscovery.mockImplementation(() => new Promise((resolve) => {
            resolveQuery = resolve;
        }));
        renderPage();

        const expressionInput = await screen.findByLabelText('查询表达式');
        await user.type(expressionInput, 'domain="new.example.invalid"');
        await user.click(screen.getByRole('button', { name: /开始测绘/ }));
        await waitFor(() => expect(apiMocks.queryProjectAssetDiscovery).toHaveBeenCalled());

        fireEvent.mouseDown(screen.getByRole('combobox', { name: '当前项目' }));
        await user.click(await screen.findByText(secondProject.Name));
        await waitFor(() => {
            expect(apiMocks.listProjectAssetDiscoveryQueries).toHaveBeenCalledWith(secondProject.ID, {
                page: 1,
                pageSize: 20,
                provider: undefined,
            });
        });
        const originalProjectHistoryCalls = apiMocks.listProjectAssetDiscoveryQueries.mock.calls
            .filter(([requestedProjectId]) => requestedProjectId === project.ID).length;

        await act(async () => resolveQuery(previewResponse));

        expect(screen.queryByText('https://new.example.invalid:443')).not.toBeInTheDocument();
        expect(apiMocks.listProjectAssetDiscoveryQueries.mock.calls
            .filter(([requestedProjectId]) => requestedProjectId === project.ID)).toHaveLength(originalProjectHistoryCalls);
    });

    it('shows provider-specific official syntax guidance and safe examples', async () => {
        setRole('operator');
        const user = userEvent.setup();
        renderPage();

        const syntaxGuide = await screen.findByLabelText('FOFA 语法速查');
        expect(syntaxGuide).toHaveTextContent('field="value"');
        expect(screen.getByRole('link', { name: /官方帮助/ })).toHaveAttribute('href', 'https://fofa.info/api');

        await user.click(screen.getByRole('button', { name: 'domain="example.invalid"' }));
        expect(screen.getByLabelText('查询表达式')).toHaveValue('domain="example.invalid"');
    });

    it('completes a field prefix with the keyboard without submitting a query', async () => {
        setRole('operator');
        const user = userEvent.setup();
        renderPage();

        const expressionInput = await screen.findByLabelText('查询表达式');
        await user.type(expressionInput, 'dom');
        expect(await screen.findByRole('option', { name: /domain/ })).toBeInTheDocument();
        await user.keyboard('{ArrowDown}{Enter}');

        expect(expressionInput).toHaveValue('domain=');
        expect(apiMocks.queryProjectAssetDiscovery).not.toHaveBeenCalled();
    });

    it('switches the syntax catalog with the selected provider', async () => {
        setRole('operator');
        const user = userEvent.setup();
        renderPage();

        await screen.findByLabelText('FOFA 语法速查');
        const providerSelect = screen.getAllByLabelText('测绘来源')[0];
        fireEvent.mouseDown(providerSelect.querySelector('[role="combobox"]') as HTMLElement);
        await user.click(await screen.findByText('Quake'));

        const syntaxGuide = await screen.findByLabelText('Quake 语法速查');
        expect(syntaxGuide).toHaveTextContent('field:"value"');
        expect(screen.getByRole('link', { name: /官方帮助/ })).toHaveAttribute('href', 'https://quake.360.net/quake/#/help');
        expect(screen.getByRole('button', { name: 'service.http.title' })).toBeInTheDocument();
    });

    it('loads one bounded history detail page on demand', async () => {
        setRole('viewer');
        const user = userEvent.setup();
        renderPage();

        await screen.findByText('domain="history.example.invalid"');
        await user.click(screen.getByRole('button', { name: /查看/ }));

        await waitFor(() => {
            expect(apiMocks.getProjectAssetDiscoveryQuery).toHaveBeenCalledWith(project.ID, summary.id, {
                page: 1,
                pageSize: 100,
            });
        });
        expect(await screen.findByText('https://history.example.invalid:443')).toBeInTheDocument();
    });

    it('downloads one persisted history snapshot with a fixed local filename', async () => {
        setRole('viewer');
        const user = userEvent.setup();
        const createObjectURL = vi.fn(() => 'blob:asset-discovery');
        const revokeObjectURL = vi.fn();
        Object.defineProperty(window.URL, 'createObjectURL', { configurable: true, value: createObjectURL });
        Object.defineProperty(window.URL, 'revokeObjectURL', { configurable: true, value: revokeObjectURL });
        const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
            expect(this.download).toBe(`argus-asset-discovery-${summary.id}.csv`);
            expect(this.href).toBe('blob:asset-discovery');
        });
        renderPage();

        await screen.findByText('domain="history.example.invalid"');
        await user.click(screen.getByRole('button', { name: /导出/ }));

        await waitFor(() => {
            expect(apiMocks.exportProjectAssetDiscoveryQuery).toHaveBeenCalledWith(project.ID, summary.id);
        });
        expect(createObjectURL).toHaveBeenCalledTimes(1);
        expect(click).toHaveBeenCalledTimes(1);
        expect(revokeObjectURL).toHaveBeenCalledWith('blob:asset-discovery');
        click.mockRestore();
    });

    it('discards a pending export when the user switches projects', async () => {
        setRole('viewer');
        const user = userEvent.setup();
        let resolveExport: (value: Blob) => void = () => undefined;
        const createObjectURL = vi.fn(() => 'blob:stale-export');
        Object.defineProperty(window.URL, 'createObjectURL', { configurable: true, value: createObjectURL });
        apiMocks.listProjects.mockResolvedValue([project, secondProject]);
        apiMocks.listProjectAssetDiscoveryQueries.mockImplementation(async (requestedProjectId: string) => ({
            ...historyResponse,
            project_id: requestedProjectId,
            items: requestedProjectId === project.ID ? [summary] : [],
            total: requestedProjectId === project.ID ? 1 : 0,
        }));
        apiMocks.exportProjectAssetDiscoveryQuery.mockImplementation(() => new Promise((resolve) => {
            resolveExport = resolve;
        }));
        renderPage();

        await screen.findByText('domain="history.example.invalid"');
        await user.click(screen.getByRole('button', { name: /导出/ }));
        await waitFor(() => expect(apiMocks.exportProjectAssetDiscoveryQuery).toHaveBeenCalledWith(project.ID, summary.id));
        fireEvent.mouseDown(screen.getByRole('combobox', { name: '当前项目' }));
        await user.click(await screen.findByText(secondProject.Name));

        await act(async () => resolveExport(new Blob(['stale'], { type: 'text/csv' })));

        expect(createObjectURL).not.toHaveBeenCalled();
    });

    it('keeps archived project history readable while disabling new queries and hides distribution controls from viewers', async () => {
        setRole('operator');
        apiMocks.listProjects.mockResolvedValue([{ ...project, Status: 'archived' }]);
        const view = renderPage();

        expect(await screen.findByText('项目已归档')).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /开始测绘/ })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: '预览分发' })).not.toBeInTheDocument();
        view.unmount();

        apiMocks.listProjects.mockResolvedValue([project]);
        setRole('viewer');
        renderPage();
        await screen.findByText('https://notebook.example.invalid:443');
        expect(screen.queryByRole('button', { name: '预览分发' })).not.toBeInTheDocument();
        expect(screen.queryByLabelText('追加到现有任务')).not.toBeInTheDocument();
    });
});
