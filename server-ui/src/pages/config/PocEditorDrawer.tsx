import React from 'react';
import { Alert, Button, Drawer, Input, Space, Tag, Typography } from 'antd';
import { BugOutlined, LinkOutlined, RobotOutlined, WarningOutlined } from '@ant-design/icons';
import Editor from '@monaco-editor/react';
import type { PageContext } from '../../contexts/GlobalAIContext';
import PocDebugPanel from './PocDebugPanel';

const { Text } = Typography;

export interface PocEditorDrawerProps {
    open: boolean;
    copilotDrawerVisible: boolean;
    isNew: boolean;
    currentArsenal: API.Arsenal | null;
    editorContent: string;
    onEditorContentChange: (value: string) => void;
    newFileName: string;
    onNewFileNameChange: (value: string) => void;
    duplicateOf: API.PocRuleMetadata | null;
    duplicateUsageCount: number;
    currentPocFileName: string;
    currentPocUsage: string[];
    debugVisible: boolean;
    onToggleDebug: () => void;
    onOpenWorkflowLink: () => void;
    onOpenAI: (context: PageContext) => void;
    onDiagnose: (contextData: unknown) => void;
    onClose: () => void;
    onSave: () => void;
}

const PocEditorDrawer: React.FC<PocEditorDrawerProps> = ({
    open,
    copilotDrawerVisible,
    isNew,
    currentArsenal,
    editorContent,
    onEditorContentChange,
    newFileName,
    onNewFileNameChange,
    duplicateOf,
    duplicateUsageCount,
    currentPocFileName,
    currentPocUsage,
    debugVisible,
    onToggleDebug,
    onOpenWorkflowLink,
    onOpenAI,
    onDiagnose,
    onClose,
    onSave,
}) => {
    const effectiveFileName = isNew ? newFileName.trim() : currentArsenal?.FileName || '';

    return (
        <Drawer
            title={isNew ? '新建 POC' : `编辑 POC — ${currentArsenal?.FileName}`}
            open={open}
            onClose={onClose}
            width={debugVisible ? 1400 : 900}
            style={{ transform: copilotDrawerVisible ? 'translateX(-400px)' : 'none', transition: 'transform 0.3s' }}
            mask={!copilotDrawerVisible}
            maskClosable={false}
            destroyOnClose
            footer={
                <div style={{ textAlign: 'right' }}>
                    <Space>
                        <Button icon={<BugOutlined />} onClick={onToggleDebug}>
                            {debugVisible ? '收起调试' : '调试'}
                        </Button>
                        <Button
                            onClick={() => open && onOpenAI({
                                module: 'poc_list',
                                action: 'review',
                                file_name: effectiveFileName,
                                suggested_prompt: '请审查当前 POC，指出误报风险、结构问题和可改进点；如果需要修改，请输出完整更新后的 YAML。',
                            })}
                        >
                            AI 分析
                        </Button>
                        <Button onClick={onClose}>取消</Button>
                        <Button type="primary" onClick={onSave}>保存（草稿）</Button>
                    </Space>
                </div>
            }
        >
            <div style={{ display: 'flex', gap: 16, height: 'calc(100vh - 200px)', minHeight: 600 }}>
                <div style={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: 12 }}>
                        <div style={{ flex: 1 }}>
                            {isNew && <Text strong style={{ display: 'block', marginBottom: 8 }}>文件名 *</Text>}
                            {!isNew && <Text strong style={{ display: 'block', marginBottom: 8, color: '#64748b' }}>POC 代码编辑</Text>}
                        </div>
                        <Button
                            type="dashed"
                            icon={<RobotOutlined />}
                            onClick={() => onOpenAI({
                                module: 'poc_list',
                                action: 'generate',
                                file_name: effectiveFileName,
                                suggested_prompt: '请基于当前编辑器内容生成或优化这个 POC，输出完整可应用的 YAML。',
                            })}
                        >
                            AI 辅助生成
                        </Button>
                    </div>
                    {isNew && (
                        <div style={{ marginBottom: 16 }}>
                            <Input
                                value={newFileName}
                                onChange={(e) => onNewFileNameChange(e.target.value)}
                                placeholder="例: CVE-2024-XXXX.yaml"
                                status={duplicateOf ? 'warning' : undefined}
                                suffix={duplicateOf ? <WarningOutlined style={{ color: '#faad14' }} /> : undefined}
                            />
                            {duplicateOf && (
                                <div style={{ marginTop: 6, fontSize: 12, color: '#d97706' }}>
                                    <WarningOutlined /> 已存在 <Text code>{duplicateOf.source_file}</Text>（{duplicateOf.state}），保存将覆盖并重置为草稿
                                    {duplicateUsageCount > 0 && (
                                        <span style={{ color: '#ef4444' }}>
                                            ，且会让 {duplicateUsageCount} 个 Workflow 引用立即失效
                                        </span>
                                    )}
                                </div>
                            )}
                        </div>
                    )}
                    {!isNew && currentPocFileName && (
                        <div style={{ marginBottom: 12 }}>
                            {currentPocUsage.length === 0 ? (
                                <Alert
                                    type="warning"
                                    showIcon
                                    message="该 POC 不在 Workflow 中"
                                    description="扫描不会主动触发该 POC。请关联到匹配的 Workflow product 后再发布或审核扫描规则。"
                                    action={
                                        <Button size="small" type="primary" icon={<LinkOutlined />} onClick={onOpenWorkflowLink}>
                                            关联到 Workflow
                                        </Button>
                                    }
                                />
                            ) : (
                                <Alert
                                    type="info"
                                    showIcon
                                    message="该 POC 已关联 Workflow"
                                    description={
                                        <Space size={4} wrap>
                                            {currentPocUsage.slice(0, 8).map((product) => (
                                                <Tag key={product} icon={<LinkOutlined />} color="blue">{product}</Tag>
                                            ))}
                                            {currentPocUsage.length > 8 && <Tag>+{currentPocUsage.length - 8}</Tag>}
                                        </Space>
                                    }
                                />
                            )}
                        </div>
                    )}
                    <div style={{ flex: 1, border: '1px solid #e2e8f0', borderRadius: 8, overflow: 'hidden' }}>
                        <Editor
                            height="100%"
                            language="yaml"
                            theme="vs-dark"
                            value={editorContent}
                            onChange={(val) => onEditorContentChange(val || '')}
                            options={{ minimap: { enabled: false }, fontSize: 13 }}
                        />
                    </div>
                </div>
                <div style={{ width: 550, flexShrink: 0, display: debugVisible ? 'flex' : 'none', flexDirection: 'column', overflowY: 'auto' }}>
                    <PocDebugPanel visible={debugVisible} pocContent={editorContent} onDiagnose={onDiagnose} />
                </div>
            </div>
        </Drawer>
    );
};

export default PocEditorDrawer;
