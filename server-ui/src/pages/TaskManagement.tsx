import React from 'react';
import { useNavigate } from 'react-router-dom';
import {
    Button,
    Dropdown,
    Empty,
    Progress,
    Space,
    Spin,
    Switch,
    Table,
    Tag,
    Tooltip,
    Typography,
    type MenuProps,
} from 'antd';
import { ProCard } from '@ant-design/pro-components';
import {
    DeleteOutlined,
    EyeOutlined,
    InboxOutlined,
    InfoCircleOutlined,
    MoreOutlined,
    PauseCircleOutlined,
    PlayCircleOutlined,
    PlusOutlined,
    ReloadOutlined,
    RocketOutlined,
    StopOutlined,
    UnorderedListOutlined,
} from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import {
    isTaskCancellable,
    isTaskFailedLike,
    isTaskFinished,
    isTaskPausable,
    isTaskResumable,
    isTaskRetryable,
    normalizeTaskStatus,
} from '../utils/taskStatus';
import { useAutoContext } from '../contexts/GlobalAIContext';
import NetworkCanvas from '../components/NetworkCanvas';
import ScanTaskCreateModal from '../components/tasks/ScanTaskCreateModal';
import TaskConfigUpdateModal from '../components/tasks/TaskConfigUpdateModal';
import TaskBatchDrawer from './taskManagement/TaskBatchDrawer';
import TaskDetailDrawer from './taskManagement/TaskDetailDrawer';
import { TaskAppendTargetsModal, TaskPurgeModal } from './taskManagement/TaskManagementModals';
import { renderTaskStatusTag } from './taskManagement/shared';
import { useTaskManagementController } from './taskManagement/useTaskManagementController';

const { Title, Text } = Typography;

const TaskManagement: React.FC = () => {
    const navigate = useNavigate();
    const {
        loading,
        tasks,
        createOpen,
        creating,
        form,
        globalProjectId,
        projects,
        taskPagination,
        showArchived,
        detailOpen,
        batchOpen,
        detailLoading,
        taskDetail,
        configRevisions,
        configEditOpen,
        appendOpen,
        appendValue,
        appendSaving,
        purgeTarget,
        purgeConfirmText,
        purgeSubmitting,
        scanPlan,
        canManageTasks,
        setScanPlan,
        setConfigEditOpen,
        setPurgeTarget,
        setPurgeConfirmText,
        fetchTasks,
        cancelCreate,
        invalidateCreateDraft,
        handleCreate,
        openCreateTask,
        handleArchivedViewChange,
        handlePurge,
        handleTaskAction,
        handleShowDetail,
        handleShowBatches,
        closeDetailDrawer,
        closeBatchDrawer,
        openConfigEditor,
        openAppendTargets,
        closeAppendTargets,
        handleAppendValueChange,
        handleAppendTargets,
        handleBatchAction,
        handleConfigSaved,
    } = useTaskManagementController();

    useAutoContext({
        task_stats: {
            total: taskPagination.total,
            running: tasks.filter((t) => t.Status === 'RUNNING').length,
            failed: tasks.filter((t) => t.Status === 'FAILED' || t.Status === 'ERROR').length,
        },
        recent_tasks: tasks.slice(0, 8).map((t) => ({
            id: t.ID,
            name: t.Name,
            status: t.Status,
            total_targets: t.TotalTargets,
            completed_targets: t.CompletedTargets,
            created_at: t.CreatedAt,
        })),
        viewing_task_detail: detailOpen || batchOpen ? taskDetail : null,
    });

    const taskActionItems = (record: API.RootTask): MenuProps['items'] => {
        const items: MenuProps['items'] = [];
        if (isTaskPausable(record.Status)) {
            items.push({ key: 'pause', icon: <PauseCircleOutlined />, label: '暂停' });
        }
        if (isTaskResumable(record.Status)) {
            items.push({ key: 'resume', icon: <PlayCircleOutlined />, label: '恢复' });
        }
        if (isTaskCancellable(record.Status)) {
            items.push({ key: 'cancel', icon: <StopOutlined />, label: '立即停止', danger: true });
        }
        if (isTaskRetryable(record.Status)) {
            items.push({ key: 'retry', icon: <ReloadOutlined />, label: '重试失败批次' });
        }
        const normalized = normalizeTaskStatus(record.Status);
        const canArchive = isTaskFinished(normalized) || isTaskFailedLike(normalized) || normalized === 'STOPPED';
        if (canArchive) {
            if (items.length > 0) {
                items.push({ type: 'divider' });
            }
            items.push({ key: 'archive', icon: <InboxOutlined />, label: '归档' });
            items.push({ key: 'purge', icon: <DeleteOutlined />, label: '彻底删除', danger: true });
        }
        return items;
    };

    const columns: ColumnsType<API.RootTask> = [
        {
            title: '任务名称',
            dataIndex: 'Name',
            key: 'name',
            ellipsis: true,
            render: (name: string, record) => (
                <Space direction="vertical" size={0}>
                    <Text strong style={{ fontSize: 13 }}>{name}</Text>
                    <Text style={{ fontSize: 11, color: '#94a3b8', fontFamily: 'monospace' }}>
                        {record.ID}
                    </Text>
                </Space>
            ),
        },
        {
            title: '状态',
            dataIndex: 'Status',
            key: 'status',
            width: 100,
            render: (status: string, record) => (
                <Space size={4} wrap>
                    {renderTaskStatusTag(status)}
                    {record.ArchivedAt && <Tag>已归档</Tag>}
                </Space>
            ),
            filters: [
                { text: '等待中', value: 'Queued' },
                { text: '运行中', value: 'Running' },
                { text: '部分完成', value: 'PartialDone' },
                { text: '已完成', value: 'FINISHED' },
                { text: '失败', value: 'Failed' },
                { text: '超时', value: 'Timeout' },
                { text: '取消中', value: 'CancelPending' },
                { text: '已取消', value: 'Cancelled' },
            ],
            onFilter: (value, record) => normalizeTaskStatus(record.Status) === normalizeTaskStatus(String(value)),
        },
        {
            title: '进度',
            key: 'progress',
            width: 180,
            render: (_, record) => {
                const hasTargetProgress = record.TotalTargets > 0;
                const total = hasTargetProgress ? record.TotalTargets : record.TotalChunks;
                const completed = hasTargetProgress ? record.CompletedTargets : record.CompletedChunks;
                if (total === 0) return <Text type="secondary">-</Text>;
                const pct = Math.round((completed / total) * 100);
                const normalized = normalizeTaskStatus(record.Status);
                const liveActivity = normalized === 'RUNNING' && (record.ProgressDone ?? 0) > 0;
                const progressStatus = isTaskFinished(normalized)
                    ? 'success'
                    : isTaskFailedLike(normalized)
                      ? 'exception'
                      : normalized === 'STOPPED'
                        ? 'normal'
                        : 'active';
                const strokeColor = isTaskFinished(normalized)
                    ? '#10b981'
                    : isTaskFailedLike(normalized)
                      ? '#ef4444'
                      : normalized === 'STOPPED'
                        ? '#94a3b8'
                        : '#0ea5e9';
                return (
                    <Space direction="vertical" size={0} style={{ width: '100%' }}>
                        <Progress
                            percent={pct}
                            size="small"
                            status={progressStatus}
                            strokeColor={strokeColor}
                            style={{ marginBottom: 0 }}
                        />
                        <Text style={{ fontSize: 11, color: '#94a3b8' }}>
                            {hasTargetProgress
                                ? `${record.CompletedTargets}/${record.TotalTargets} 目标 · ${record.CompletedChunks}/${record.TotalChunks} 批次`
                                : `${record.CompletedChunks}/${record.TotalChunks} 分片`}
                        </Text>
                        {liveActivity && (
                            <Text style={{ fontSize: 11, color: '#0ea5e9' }}>
                                扫描中 · 已发现 {record.ProgressDone} 个结果
                            </Text>
                        )}
                    </Space>
                );
            },
        },
        {
            title: '优先级',
            dataIndex: 'Priority',
            key: 'priority',
            width: 100,
            render: (value: number) => {
                const map: Record<number, string> = {
                    0: 'P0 / 紧急',
                    1: 'P1 / 普通',
                    2: 'P2 / 低',
                };
                return <Text style={{ fontSize: 12 }}>{map[value] || String(value)}</Text>;
            },
        },
        {
            title: '创建时间',
            dataIndex: 'CreatedAt',
            key: 'created_at',
            width: 170,
            render: (value: string) => <Text style={{ fontSize: 12, color: '#64748b' }}>{value}</Text>,
        },
        {
            title: '操作',
            key: 'actions',
            width: 280,
            fixed: 'right',
            render: (_, record) => (
                <Space size={4}>
                    <Button type="link" size="small" icon={<InfoCircleOutlined />} onClick={() => void handleShowDetail(record.ID)}>
                        详情
                    </Button>
                    <Button type="link" size="small" icon={<UnorderedListOutlined />} onClick={() => void handleShowBatches(record.ID)}>
                        批次
                    </Button>
                    <Button type="link" size="small" icon={<EyeOutlined />} onClick={() => navigate(`/tasks/${record.ID}/results`)}>
                        结果
                    </Button>
                    {record.ArchivedAt ? (
                        <Tag icon={<InboxOutlined />}>已归档</Tag>
                    ) : canManageTasks ? (
                        <Dropdown
                            trigger={['click']}
                            placement="bottomRight"
                            menu={{
                                items: taskActionItems(record),
                                onClick: ({ key, domEvent }) => {
                                    domEvent.stopPropagation();
                                    handleTaskAction(record, key);
                                },
                            }}
                        >
                            <Button type="text" size="small" icon={<MoreOutlined />} aria-label={`管理任务 ${record.Name}`}>
                                更多
                            </Button>
                        </Dropdown>
                    ) : (
                        <Tooltip title="需要操作员权限">
                            <span>
                                <Button
                                    type="text"
                                    size="small"
                                    icon={<MoreOutlined />}
                                    disabled
                                    aria-label="更多操作（需要操作员权限）"
                                >
                                    更多
                                </Button>
                            </span>
                        </Tooltip>
                    )}
                </Space>
            ),
        },
    ];

    return (
        <div style={{ position: 'relative', overflow: 'hidden' }}>
            <NetworkCanvas color="#10b981" count={30} speed={0.15} linkDist={100} />
            <div style={{ position: 'relative', zIndex: 1, display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
                <Title level={4} style={{ margin: 0, color: '#1e293b', fontWeight: 600 }}>
                    <RocketOutlined style={{ marginRight: 8, color: '#10b981' }} />
                    任务管理
                </Title>
                <Space>
                    <Space size={6}>
                        <Text type="secondary">查看归档</Text>
                        <Switch
                            size="small"
                            checked={showArchived}
                            onChange={handleArchivedViewChange}
                            aria-label="查看归档任务"
                        />
                    </Space>
                    <Button icon={<ReloadOutlined />} onClick={() => void fetchTasks()} loading={loading}>
                        刷新
                    </Button>
                    {canManageTasks && (
                        <Button type="primary" icon={<PlusOutlined />} onClick={openCreateTask}>
                            创建任务
                        </Button>
                    )}
                </Space>
            </div>

            <ProCard className="glass-card" style={{ background: 'transparent', border: 'none', position: 'relative', zIndex: 1 }}>
                {loading && tasks.length === 0 ? (
                    <div style={{ display: 'flex', justifyContent: 'center', padding: '60px 0' }}>
                        <Spin size="large" />
                    </div>
                ) : tasks.length === 0 ? (
                    <Empty
                        image={Empty.PRESENTED_IMAGE_SIMPLE}
                        description={showArchived ? '暂无归档任务' : '暂无扫描任务'}
                        style={{ padding: '60px 0' }}
                    >
                        {canManageTasks && !showArchived && (
                            <Button type="primary" icon={<PlusOutlined />} onClick={openCreateTask}>
                                创建第一个任务
                            </Button>
                        )}
                    </Empty>
                ) : (
                    <Table
                        columns={columns}
                        dataSource={tasks}
                        rowKey="ID"
                        pagination={{
                            current: taskPagination.current,
                            pageSize: taskPagination.pageSize,
                            total: taskPagination.total,
                            showSizeChanger: true,
                            pageSizeOptions: [10, 20, 50, 100],
                            showTotal: (total) => `共 ${total} 个任务`,
                        }}
                        onChange={(pagination) => {
                            void fetchTasks(pagination.current || 1, pagination.pageSize || taskPagination.pageSize);
                        }}
                        scroll={{ x: 1000 }}
                        size="middle"
                    />
                )}
            </ProCard>

            {canManageTasks && (
                <ScanTaskCreateModal
                    open={createOpen}
                    creating={creating}
                    form={form}
                    projects={projects}
                    activeProjectId={globalProjectId}
                    plan={scanPlan}
                    onPlanChange={setScanPlan}
                    onCancel={cancelCreate}
                    onCreate={handleCreate}
                    onDraftChange={invalidateCreateDraft}
                />
            )}

            <TaskDetailDrawer
                open={detailOpen}
                loading={detailLoading}
                detail={taskDetail}
                configRevisions={configRevisions}
                canManageTasks={canManageTasks}
                onClose={closeDetailDrawer}
                onUpdateConfig={openConfigEditor}
            />

            <TaskBatchDrawer
                open={batchOpen}
                loading={detailLoading}
                detail={taskDetail}
                canManageTasks={canManageTasks}
                onClose={closeBatchDrawer}
                onAppend={openAppendTargets}
                onBatchAction={handleBatchAction}
                onBulkRetryFailed={() => {
                    if (!taskDetail) return;
                    const record = tasks.find((item) => item.ID === taskDetail.task.id);
                    handleTaskAction(
                        record || ({
                            ID: taskDetail.task.id,
                            Name: taskDetail.task.name,
                            Status: taskDetail.task.status,
                        } as API.RootTask),
                        'retry',
                    );
                }}
            />

            <TaskPurgeModal
                target={purgeTarget}
                confirmText={purgeConfirmText}
                submitting={purgeSubmitting}
                onConfirmTextChange={setPurgeConfirmText}
                onCancel={() => {
                    if (!purgeSubmitting) setPurgeTarget(null);
                }}
                onConfirm={() => void handlePurge()}
            />

            <TaskAppendTargetsModal
                open={appendOpen}
                saving={appendSaving}
                currentConfigVersion={taskDetail?.task.current_config_version || 1}
                value={appendValue}
                onValueChange={handleAppendValueChange}
                onCancel={closeAppendTargets}
                onSubmit={() => void handleAppendTargets()}
            />

            <TaskConfigUpdateModal
                open={configEditOpen}
                taskId={taskDetail?.task.id || ''}
                detail={taskDetail}
                revisions={configRevisions}
                projects={projects}
                projectId={
                    taskDetail?.task.project_id
                    || tasks.find((item) => item.ID === taskDetail?.task.id)?.ProjectID
                    || globalProjectId
                }
                onClose={() => setConfigEditOpen(false)}
                onSaved={handleConfigSaved}
            />
        </div>
    );
};

export default TaskManagement;
