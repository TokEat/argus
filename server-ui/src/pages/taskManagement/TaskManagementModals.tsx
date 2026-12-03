import React from 'react';
import { Alert, Input, Modal, Typography } from 'antd';

const { TextArea } = Input;

export interface TaskPurgeModalProps {
    target: API.RootTask | null;
    confirmText: string;
    submitting: boolean;
    onConfirmTextChange: (value: string) => void;
    onCancel: () => void;
    onConfirm: () => void;
}

export const TaskPurgeModal: React.FC<TaskPurgeModalProps> = ({
    target,
    confirmText,
    submitting,
    onConfirmTextChange,
    onCancel,
    onConfirm,
}) => (
    <Modal
        title={<span style={{ color: '#cf1322' }}>彻底删除任务（不可恢复）</span>}
        open={!!target}
        onCancel={onCancel}
        onOk={onConfirm}
        confirmLoading={submitting}
        okText="永久删除"
        cancelText="取消"
        okButtonProps={{
            danger: true,
            disabled: confirmText !== target?.ID,
        }}
        cancelButtonProps={{ disabled: submitting }}
        closable={!submitting}
        keyboard={!submitting}
        maskClosable={!submitting}
        destroyOnHidden
    >
        <Alert
            type="error"
            showIcon
            message={`将物理删除任务“${target?.Name}”及其全部关联数据`}
            description={
                <>
                    包括扫描资产、漏洞、指纹、敏感信息、覆盖记录、凭据、子任务、批次与操作审计，
                    删除后<strong>不可恢复</strong>。共享资产清单中“最后归属”为本任务的行也会被一并清除。
                </>
            }
        />
        <div style={{ marginTop: 16 }}>
            <Typography.Text type="secondary">
                请输入任务 ID <Typography.Text code>{target?.ID}</Typography.Text> 以确认操作：
            </Typography.Text>
            <Input
                style={{ marginTop: 8 }}
                placeholder={target?.ID}
                value={confirmText}
                onChange={(event) => onConfirmTextChange(event.target.value)}
                disabled={submitting}
            />
        </div>
    </Modal>
);

export interface TaskAppendTargetsModalProps {
    open: boolean;
    saving: boolean;
    currentConfigVersion: number;
    value: string;
    onValueChange: (value: string) => void;
    onCancel: () => void;
    onSubmit: () => void;
}

export const TaskAppendTargetsModal: React.FC<TaskAppendTargetsModalProps> = ({
    open,
    saving,
    currentConfigVersion,
    value,
    onValueChange,
    onCancel,
    onSubmit,
}) => (
    <Modal
        title="增加扫描批次"
        open={open}
        onCancel={onCancel}
        onOk={onSubmit}
        confirmLoading={saving}
        cancelButtonProps={{ disabled: saving }}
        closable={!saving}
        keyboard={!saving}
        maskClosable={!saving}
        okText="增加批次"
        width={680}
        destroyOnHidden
    >
        <Alert
            type="info"
            showIcon
            message={`新批次使用当前任务配置 v${currentConfigVersion || 1}`}
            description="目标会先规范化并与本任务已有批次去重；新增目标会自动扩展当前项目的 SeedTargets 和授权 Scope。"
            style={{ marginBottom: 16 }}
        />
        <TextArea
            aria-label="新增批次目标"
            rows={8}
            value={value}
            disabled={saving}
            onChange={(event) => onValueChange(event.target.value)}
            placeholder={'每行一个目标，例如：\n192.168.1.10\nhttps://example.com\nexample.com'}
        />
    </Modal>
);
