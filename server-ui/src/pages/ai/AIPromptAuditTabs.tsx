import React from 'react';
import { Alert, Button, Collapse, Descriptions, Drawer, Form, Input, Select, Space, Table, Tag, Typography } from 'antd';
import type { FormInstance } from 'antd';
import { ProCard } from '@ant-design/pro-components';
import { EyeOutlined, ReloadOutlined } from '@ant-design/icons';
import { formatAITime } from './AISentinelTab';

const { Paragraph, Text } = Typography;

const statusColor = (status?: string) => {
    if (status === 'success') return 'green';
    if (status === 'error') return 'red';
    return 'default';
};

export const AIPromptRegistryTab: React.FC<{
    promptRegistry: API.CopilotPromptRegistry | null;
    promptProfiles: API.CopilotPromptProfile[];
    promptLoading: boolean;
    onRefresh: () => void;
    onSelectPrompt: (profile: API.CopilotPromptProfile) => void;
}> = ({ promptRegistry, promptProfiles, promptLoading, onRefresh, onSelectPrompt }) => (
    <ProCard className="glass-card" style={{ background: 'transparent', border: 'none', padding: 0 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, marginBottom: 16, flexWrap: 'wrap' }}>
            <Space>
                <Tag color="blue">Registry v{promptRegistry?.version || '-'}</Tag>
                {promptRegistry?.source && <Text type="secondary">{promptRegistry.source}</Text>}
            </Space>
            <Button icon={<ReloadOutlined />} onClick={onRefresh} loading={promptLoading}>刷新</Button>
        </div>

        <Collapse
            style={{ marginBottom: 16 }}
            items={[
                {
                    key: 'base',
                    label: 'Base Prompt',
                    children: (
                        <Paragraph style={{ whiteSpace: 'pre-wrap', marginBottom: 0 }}>
                            {promptRegistry?.base_prompt || '暂无数据'}
                        </Paragraph>
                    ),
                },
            ]}
        />

        <Table
            rowKey="module"
            loading={promptLoading}
            dataSource={promptProfiles}
            pagination={false}
            columns={[
                {
                    title: '模块',
                    dataIndex: 'module',
                    width: 180,
                    render: (value: string, row: API.CopilotPromptProfile) => (
                        <Space direction="vertical" size={2}>
                            <Text strong>{value}</Text>
                            <Text type="secondary" style={{ fontSize: 12 }}>{row.label}</Text>
                        </Space>
                    ),
                },
                {
                    title: '工具白名单',
                    dataIndex: 'tools',
                    render: (tools: string[]) => (
                        <Space wrap>{(tools || []).map((tool) => <Tag key={tool}>{tool}</Tag>)}</Space>
                    ),
                },
                {
                    title: 'Aliases',
                    dataIndex: 'aliases',
                    width: 180,
                    render: (aliases?: string[]) => aliases?.length ? (
                        <Space wrap>{aliases.map((alias) => <Tag key={alias} color="geekblue">{alias}</Tag>)}</Space>
                    ) : <Text type="secondary">-</Text>,
                },
                {
                    title: '轮次',
                    dataIndex: 'max_turns',
                    width: 90,
                    render: (value: number) => <Tag color="purple">{value}</Tag>,
                },
                {
                    title: '操作',
                    width: 110,
                    render: (_: unknown, row: API.CopilotPromptProfile) => (
                        <Button size="small" icon={<EyeOutlined />} onClick={() => onSelectPrompt(row)}>详情</Button>
                    ),
                },
            ]}
        />

        {promptRegistry?.actions?.length ? (
            <div style={{ marginTop: 24 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, marginBottom: 12, flexWrap: 'wrap' }}>
                    <Space>
                        <Text strong>待确认动作白名单</Text>
                        <Tag color="green">{promptRegistry.actions.length} 个动作</Tag>
                    </Space>
                    <Text type="secondary">所有动作都需要用户确认、RBAC 校验和审计记录。</Text>
                </div>
                <Table
                    rowKey="action_type"
                    size="small"
                    pagination={false}
                    dataSource={promptRegistry.actions}
                    columns={[
                        { title: '动作', dataIndex: 'action_type', width: 220, render: (value: string) => <Text code>{value}</Text> },
                        {
                            title: '风险',
                            dataIndex: 'risk_level',
                            width: 90,
                            render: (value: string) => <Tag color={value === 'medium' ? 'orange' : value === 'high' ? 'red' : 'green'}>{value || '-'}</Tag>,
                        },
                        { title: '权限', dataIndex: 'required_role', width: 100, render: (value: string) => <Tag>{value || '-'}</Tag> },
                        {
                            title: '参数',
                            dataIndex: 'params',
                            render: (params: string[]) => <Space wrap>{(params || []).map((param) => <Tag key={param}>{param}</Tag>)}</Space>,
                        },
                        { title: '语义', dataIndex: 'description', render: (value: string) => value || '-' },
                    ]}
                />
            </div>
        ) : null}
    </ProCard>
);

export const AIAuditTab: React.FC<{
    auditForm: FormInstance<{ module?: string; tool_name?: string; status?: string }>;
    auditLoading: boolean;
    auditItems: API.AIToolInvocation[];
    auditTotal: number;
    auditPage: number;
    auditPageSize: number;
    auditFilters: { module?: string; tool_name?: string; status?: string };
    onFetchAudit: (page: number, pageSize: number, filters: { module?: string; tool_name?: string; status?: string }) => void;
    onSelectAudit: (item: API.AIToolInvocation) => void;
}> = ({
    auditForm,
    auditLoading,
    auditItems,
    auditTotal,
    auditPage,
    auditPageSize,
    auditFilters,
    onFetchAudit,
    onSelectAudit,
}) => (
    <ProCard className="glass-card" style={{ background: 'transparent', border: 'none', padding: 0 }}>
        <Form
            form={auditForm}
            layout="inline"
            onFinish={(values) => onFetchAudit(1, auditPageSize, values)}
            style={{ marginBottom: 16, rowGap: 8 }}
        >
            <Form.Item name="module" label="模块">
                <Input allowClear placeholder="如 poc_inline" style={{ width: 170 }} />
            </Form.Item>
            <Form.Item name="tool_name" label="工具/动作">
                <Input allowClear placeholder="如 node_capacity" style={{ width: 210 }} />
            </Form.Item>
            <Form.Item name="status" label="状态">
                <Select
                    allowClear
                    placeholder="全部"
                    style={{ width: 130 }}
                    options={[
                        { value: 'success', label: 'success' },
                        { value: 'error', label: 'error' },
                    ]}
                />
            </Form.Item>
            <Form.Item>
                <Space>
                    <Button type="primary" htmlType="submit">筛选</Button>
                    <Button
                        onClick={() => {
                            auditForm.resetFields();
                            onFetchAudit(1, auditPageSize, {});
                        }}
                    >
                        重置
                    </Button>
                    <Button icon={<ReloadOutlined />} onClick={() => onFetchAudit(auditPage, auditPageSize, auditFilters)} loading={auditLoading}>
                        刷新
                    </Button>
                </Space>
            </Form.Item>
        </Form>

        <Table
            rowKey="id"
            loading={auditLoading}
            dataSource={auditItems}
            pagination={{
                current: auditPage,
                pageSize: auditPageSize,
                total: auditTotal,
                showSizeChanger: true,
                pageSizeOptions: [20, 50, 100, 200],
                showTotal: (total) => `共 ${total} 条`,
                onChange: (page, pageSize) => onFetchAudit(page, pageSize, auditFilters),
            }}
            columns={[
                { title: '时间', dataIndex: 'created_at', width: 180, render: formatAITime },
                { title: '模块', dataIndex: 'module', width: 150, render: (value: string) => value || '-' },
                { title: '工具/动作', dataIndex: 'tool_name', render: (value: string) => <Text code>{value}</Text> },
                { title: '状态', dataIndex: 'status', width: 100, render: (value: string) => <Tag color={statusColor(value)}>{value || '-'}</Tag> },
                { title: '耗时', dataIndex: 'duration_ms', width: 100, render: (value: number) => `${value || 0}ms` },
                {
                    title: '操作',
                    width: 110,
                    render: (_: unknown, row: API.AIToolInvocation) => (
                        <Button size="small" icon={<EyeOutlined />} onClick={() => onSelectAudit(row)}>详情</Button>
                    ),
                },
            ]}
        />
    </ProCard>
);

export const AIConfigDetailDrawers: React.FC<{
    selectedPrompt: API.CopilotPromptProfile | null;
    onClosePrompt: () => void;
    selectedAudit: API.AIToolInvocation | null;
    onCloseAudit: () => void;
}> = ({ selectedPrompt, onClosePrompt, selectedAudit, onCloseAudit }) => (
    <>
        <Drawer
            title={selectedPrompt?.label || selectedPrompt?.module || 'Prompt 详情'}
            width={760}
            open={!!selectedPrompt}
            onClose={onClosePrompt}
        >
            {selectedPrompt && (
                <Space direction="vertical" size={16} style={{ width: '100%' }}>
                    <Descriptions column={1} bordered size="small" items={[
                        { key: 'module', label: '模块', children: selectedPrompt.module },
                        { key: 'description', label: '描述', children: selectedPrompt.description || '-' },
                        { key: 'max_turns', label: '最大轮次', children: selectedPrompt.max_turns },
                        { key: 'aliases', label: 'Aliases', children: selectedPrompt.aliases?.length ? selectedPrompt.aliases.join(', ') : '-' },
                        { key: 'tools', label: '工具白名单', children: selectedPrompt.tools?.join(', ') || '-' },
                    ]} />
                    <div>
                        <Text strong>模块 Prompt</Text>
                        <Paragraph style={{ whiteSpace: 'pre-wrap', marginTop: 8 }}>{selectedPrompt.prompt || '-'}</Paragraph>
                    </div>
                    <div>
                        <Text strong>最终 System Prompt</Text>
                        <Paragraph style={{ whiteSpace: 'pre-wrap', marginTop: 8 }}>{selectedPrompt.system_prompt}</Paragraph>
                    </div>
                </Space>
            )}
        </Drawer>

        <Drawer
            title="审计详情"
            width={720}
            open={!!selectedAudit}
            onClose={onCloseAudit}
        >
            {selectedAudit && (
                <Space direction="vertical" size={16} style={{ width: '100%' }}>
                    <Descriptions column={1} bordered size="small" items={[
                        { key: 'id', label: 'ID', children: selectedAudit.id },
                        { key: 'created_at', label: '时间', children: formatAITime(selectedAudit.created_at) },
                        { key: 'user_id', label: '用户', children: selectedAudit.user_id || '-' },
                        { key: 'module', label: '模块', children: selectedAudit.module || '-' },
                        { key: 'tool_name', label: '工具/动作', children: selectedAudit.tool_name || '-' },
                        { key: 'status', label: '状态', children: <Tag color={statusColor(selectedAudit.status)}>{selectedAudit.status}</Tag> },
                        { key: 'duration', label: '耗时', children: `${selectedAudit.duration_ms || 0}ms` },
                        { key: 'agent', label: 'Agent', children: selectedAudit.agent_id || '-' },
                        { key: 'target', label: 'Target URL', children: selectedAudit.target_url || '-' },
                    ]} />
                    <div>
                        <Text strong>参数摘要</Text>
                        <Paragraph style={{ whiteSpace: 'pre-wrap', marginTop: 8 }}>{selectedAudit.args_summary || '-'}</Paragraph>
                    </div>
                    {selectedAudit.error_summary && (
                        <Alert type="error" showIcon message="错误摘要" description={selectedAudit.error_summary} />
                    )}
                </Space>
            )}
        </Drawer>
    </>
);
