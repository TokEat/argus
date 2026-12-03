import React, { useMemo } from 'react';
import { Button, Descriptions, Drawer, Space, Table, Tag, Tooltip, Typography } from 'antd';
import { CopyOutlined, DownloadOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import dayjs from 'dayjs';

const { Text } = Typography;

export const ASSET_DISCOVERY_PROVIDER_COLOR: Record<string, string> = {
    fofa: 'blue',
    hunter: 'cyan',
    quake: 'purple',
};

const monoFont = "'JetBrains Mono', 'Fira Code', 'SFMono-Regular', Consolas, monospace";

const statusCodeMeta = (code?: number) => {
    if (!code) return { text: '-', color: '#94a3b8' };
    if (code < 300) return { text: String(code), color: '#10b981' };
    if (code < 400) return { text: String(code), color: '#0ea5e9' };
    if (code < 500) return { text: String(code), color: '#f59e0b' };
    return { text: String(code), color: '#ef4444' };
};

const assetTargetText = (record: API.AssetDiscoveryQueryAsset): string => {
    const host = record.domain || record.target;
    if (!host) return '-';
    const protocol = record.protocol ? `${record.protocol}://` : '';
    return `${protocol}${host}:${record.port}`;
};

const csvEscape = (value: unknown): string => {
    const text = value === undefined || value === null ? '' : String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
};

export const assetCSVText = (records: API.AssetDiscoveryQueryAsset[]): string => {
    const header = ['目标', '协议', '域名', 'IP 地址', '端口', '状态码', '站点标题', '供应商', 'ICP', '国家', '城市', '来源', '观察时间'];
    const lines = records.map((asset) => [
        asset.target,
        asset.protocol,
        asset.domain,
        asset.ip,
        asset.port,
        asset.status_code,
        asset.title,
        asset.company,
        asset.icp,
        asset.country,
        asset.city,
        asset.source,
        asset.observed_at,
    ].map(csvEscape).join(','));
    return [header.map(csvEscape).join(','), ...lines].join('\n');
};

export interface AssetDiscoveryDetailDrawerProps {
    open: boolean;
    onClose: () => void;
    detailLoading: boolean;
    preview: API.AssetDiscoveryQueryPreview | null;
    detail: API.AssetDiscoveryQueryDetail | null;
    selectedQuery: API.AssetDiscoveryQuerySummary | null;
    exportingQueryId: number | null;
    canArchiveAssets: boolean;
    selectedAssetIds: number[];
    onSelectAssetIds: (ids: number[]) => void;
    archiving: boolean;
    onArchiveAssets: () => void;
    onExportVisibleAssets: () => void;
    onExportQuery: (query: API.AssetDiscoveryQuerySummary) => void;
    onCopyTarget: (target: string) => void;
    detailPage: number;
    detailPageSize: number;
    onLoadPreviewPage: (page: number, pageSize: number) => void;
    onLoadDetailPage: (page: number, pageSize: number) => void;
}

const AssetDiscoveryDetailDrawer: React.FC<AssetDiscoveryDetailDrawerProps> = ({
    open,
    onClose,
    detailLoading,
    preview,
    detail,
    selectedQuery,
    exportingQueryId,
    canArchiveAssets,
    selectedAssetIds,
    onSelectAssetIds,
    archiving,
    onArchiveAssets,
    onExportVisibleAssets,
    onExportQuery,
    onCopyTarget,
    detailPage,
    detailPageSize,
    onLoadPreviewPage,
    onLoadDetailPage,
}) => {
    const visibleAssets = preview?.assets || detail?.assets || [];
    const previewPageSize = preview?.page_size || 100;
    const previewPageSizeOptions = preview?.provider === 'hunter' ? [100] : [100, 200, 500];
    const previewTotal = preview
        ? preview.has_more === false
            ? preview.returned_count ?? preview.assets.length
            : preview.provider_total || preview.assets.length
        : 0;

    const assetColumns = useMemo<ColumnsType<API.AssetDiscoveryQueryAsset>>(() => [
        { title: '#', dataIndex: 'position', width: 44, align: 'center', render: (value: number | undefined) => (value === undefined ? '-' : value + 1) },
        {
            title: '目标',
            key: 'target',
            width: 230,
            render: (_, record) => (
                <Text
                    style={{ fontFamily: monoFont, fontSize: 12, fontWeight: 600, color: '#1e293b', display: 'block' }}
                    ellipsis={{ tooltip: assetTargetText(record) }}
                >
                    {assetTargetText(record)}
                </Text>
            ),
        },
        {
            title: 'IP 地址',
            dataIndex: 'ip',
            width: 128,
            render: (value?: string) => (value
                ? <Text style={{ fontFamily: monoFont, fontSize: 12, color: '#475569' }}>{value}</Text>
                : <Text type="secondary" style={{ fontSize: 12 }}>-</Text>),
        },
        {
            title: '端口',
            dataIndex: 'port',
            width: 58,
            align: 'center',
            render: (value: number) => <Text style={{ fontFamily: monoFont, fontSize: 12 }}>{value}</Text>,
        },
        {
            title: '站点标题',
            dataIndex: 'title',
            width: 240,
            render: (value?: string) => (value
                ? <Text ellipsis={{ tooltip: value }} style={{ fontSize: 12, color: '#334155', display: 'block' }}>{value}</Text>
                : <Text type="secondary" style={{ fontSize: 12 }}>-</Text>),
        },
        {
            title: '状态码',
            dataIndex: 'status_code',
            width: 64,
            align: 'center',
            render: (value?: number) => (
                <Text style={{ fontSize: 12, fontFamily: monoFont, color: statusCodeMeta(value).color, fontWeight: 600 }}>
                    {statusCodeMeta(value).text}
                </Text>
            ),
        },
        {
            title: '供应商',
            key: 'vendor',
            width: 180,
            render: (_, record) => (
                <Space size={4}>
                    {record.company
                        ? <Text ellipsis={{ tooltip: record.company }} style={{ fontSize: 12, color: '#334155', maxWidth: 96, display: 'block' }}>{record.company}</Text>
                        : <Text type="secondary" style={{ fontSize: 12 }}>-</Text>}
                    <Tag color={ASSET_DISCOVERY_PROVIDER_COLOR[record.source] || 'default'} style={{ fontSize: 11, marginInlineEnd: 0 }}>
                        {record.source.toUpperCase()}
                    </Tag>
                </Space>
            ),
        },
        {
            title: '操作',
            key: 'action',
            width: 88,
            render: (_, record) => (
                <Tooltip title="复制完整目标">
                    <Button type="link" size="small" style={{ padding: 0, fontSize: 12 }} icon={<CopyOutlined />} onClick={() => onCopyTarget(record.target)}>
                        复制
                    </Button>
                </Tooltip>
            ),
        },
    ], [onCopyTarget]);

    return (
        <>
            <Drawer
                title={preview ? '本次测绘结果' : '历史测绘明细'}
                width="min(1100px, 94vw)"
                open={open}
                onClose={onClose}
                destroyOnHidden
                extra={(
                    <Space>
                        <Button size="small" icon={<DownloadOutlined />} disabled={visibleAssets.length === 0} onClick={onExportVisibleAssets}>
                            导出结果
                        </Button>
                        {!preview && selectedQuery && (
                            <Button
                                size="small"
                                icon={<DownloadOutlined />}
                                loading={exportingQueryId === selectedQuery.id}
                                onClick={() => onExportQuery(selectedQuery)}
                            >
                                导出快照
                            </Button>
                        )}
                    </Space>
                )}
            >
                {detailLoading ? (
                    <Table loading columns={assetColumns} dataSource={[]} pagination={false} />
                ) : (
                    <>
                        <Descriptions size="small" bordered column={{ xs: 1, sm: 2, md: 3 }} style={{ marginBottom: 16 }}>
                            <Descriptions.Item label="来源">{(preview?.provider || selectedQuery?.provider || '-').toUpperCase()}</Descriptions.Item>
                            <Descriptions.Item label="返回资产">{preview?.returned_count ?? preview?.assets.length ?? selectedQuery?.returned_count ?? 0}</Descriptions.Item>
                            <Descriptions.Item label="Provider 总量">{preview?.provider_total ?? selectedQuery?.provider_total ?? 0}</Descriptions.Item>
                            {!preview && <Descriptions.Item label="查询时间">{selectedQuery ? dayjs(selectedQuery.created_at).format('YYYY-MM-DD HH:mm:ss') : '-'}</Descriptions.Item>}
                            {!preview && <Descriptions.Item label="查询表达式" span={2}><Text code>{selectedQuery?.expression || '-'}</Text></Descriptions.Item>}
                        </Descriptions>
                        <Table
                            rowKey={(record) => (record as API.AssetDiscoveryQueryHistoryAsset).id ?? `${record.position ?? 'preview'}:${record.target}`}
                            columns={assetColumns}
                            dataSource={visibleAssets}
                            size="small"
                            className="argus-adt-table"
                            tableLayout="fixed"
                            rowSelection={canArchiveAssets ? {
                                selectedRowKeys: selectedAssetIds,
                                onChange: (keys) => onSelectAssetIds(keys.map(Number)),
                                getCheckboxProps: (record) => {
                                    const id = (record as API.AssetDiscoveryQueryHistoryAsset).id;
                                    return { disabled: id === undefined || (selectedAssetIds.length >= 100 && !selectedAssetIds.includes(id)) };
                                },
                            } : undefined}
                            expandable={{
                                rowExpandable: (record) => Boolean(record.icp || record.country || record.city || record.company || record.observed_at),
                                expandedRowRender: (record: API.AssetDiscoveryQueryAsset) => (
                                    <Descriptions size="small" column={{ xs: 1, sm: 2, md: 4 }} style={{ maxWidth: 900, margin: '4px 0' }}>
                                        <Descriptions.Item label="域名">{record.domain || '-'}</Descriptions.Item>
                                        <Descriptions.Item label="ICP">{record.icp || '-'}</Descriptions.Item>
                                        <Descriptions.Item label="国家">{record.country || '-'}</Descriptions.Item>
                                        <Descriptions.Item label="城市">{record.city || '-'}</Descriptions.Item>
                                        <Descriptions.Item label="公司">{record.company || '-'}</Descriptions.Item>
                                        <Descriptions.Item label="来源">{record.source.toUpperCase()}</Descriptions.Item>
                                        <Descriptions.Item label="观察时间">{record.observed_at || '-'}</Descriptions.Item>
                                    </Descriptions>
                                ),
                            }}
                            scroll={{ x: 1050 }}
                            pagination={preview ? {
                                current: preview.page || 1,
                                pageSize: previewPageSize,
                                total: previewTotal,
                                showSizeChanger: previewPageSizeOptions.length > 1,
                                pageSizeOptions: previewPageSizeOptions,
                                showTotal: (total) => `共 ${total} 条结果`,
                                onChange: onLoadPreviewPage,
                            } : {
                                current: detailPage,
                                pageSize: detailPageSize,
                                total: detail?.total || selectedQuery?.returned_count || 0,
                                showSizeChanger: true,
                                pageSizeOptions: [100, 200, 500],
                                onChange: onLoadDetailPage,
                            }}
                            locale={{ emptyText: '本次查询没有返回规范资产' }}
                        />
                        {canArchiveAssets && (
                            <div style={{ display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: 12, marginTop: 16 }}>
                                <Text type="secondary">已选 {selectedAssetIds.length}/100</Text>
                                <Button type="primary" disabled={selectedAssetIds.length === 0} loading={archiving} onClick={onArchiveAssets}>
                                    归档到笔记本
                                </Button>
                            </div>
                        )}
                    </>
                )}
            </Drawer>
            <style>{`
                .argus-adt-table .ant-table-tbody > tr > td {
                    padding: 3px 8px !important;
                }
                .argus-adt-table .ant-table-thead > tr > th {
                    padding: 6px 8px !important;
                }
                .argus-adt-table .ant-table-row-expand-icon {
                    margin-inline-end: 6px;
                }
            `}</style>
        </>
    );
};

export default AssetDiscoveryDetailDrawer;
