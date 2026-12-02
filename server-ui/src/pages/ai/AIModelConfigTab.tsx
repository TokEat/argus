import React from 'react';
import { Alert, AutoComplete, Button, Form, Input, InputNumber, Space, Spin, Switch, Tag, Typography } from 'antd';
import type { FormInstance } from 'antd';
import { ProCard } from '@ant-design/pro-components';
import {
    CloudSyncOutlined,
    FileTextOutlined,
    ReloadOutlined,
    SafetyCertificateOutlined,
    SaveOutlined,
    ThunderboltOutlined,
} from '@ant-design/icons';

const { Text } = Typography;

const baseURLHints = [
    { label: 'OpenAI', value: 'https://api.openai.com/v1' },
    { label: 'DeepSeek', value: 'https://api.deepseek.com' },
    { label: '阿里通义千问', value: 'https://dashscope.aliyuncs.com/compatible-mode/v1' },
    { label: '月之暗面 Kimi', value: 'https://api.moonshot.cn/v1' },
    { label: '智谱 GLM', value: 'https://open.bigmodel.cn/api/paas/v4' },
    { label: 'Ollama 本地', value: 'http://localhost:11434/v1' },
];

export interface AIModelConfigTabProps {
    form: FormInstance<API.AIConfig>;
    hasKey: boolean;
    maskedKey: string;
    loading: boolean;
    saving: boolean;
    testing: boolean;
    models: API.AIModelInfo[];
    modelsLoading: boolean;
    modelsError: string;
    testResult: { success: boolean; response?: string; error?: string; elapsed_ms: number; base_url: string; model: string } | null;
    triageConfig: API.AITriageConfig | null;
    triageSaving: boolean;
    onTriageConfigChange: (next: API.AITriageConfig) => void;
    onSaveTriagePatch: (patch: Partial<API.AITriageConfig>) => void;
    contentConfig: API.ContentAnalysisConfig | null;
    contentSaving: boolean;
    onSaveContentPatch: (patch: Partial<API.ContentAnalysisConfig>) => void;
    onRefresh: () => void;
    onTest: () => void;
    onSave: () => void;
    onFetchModels: () => void;
}

export const AIModelConfigTab: React.FC<AIModelConfigTabProps> = ({
    form,
    hasKey,
    maskedKey,
    loading,
    saving,
    testing,
    models,
    modelsLoading,
    modelsError,
    testResult,
    triageConfig,
    triageSaving,
    onTriageConfigChange,
    onSaveTriagePatch,
    contentConfig,
    contentSaving,
    onSaveContentPatch,
    onRefresh,
    onTest,
    onSave,
    onFetchModels,
}) => {
    const modelOptions = models.map((m) => ({
        value: m.id,
        label: (
            <span>
                {m.id}
                {m.owned_by && <Text type="secondary" style={{ fontSize: 11, marginLeft: 8 }}>({m.owned_by})</Text>}
            </span>
        ),
    }));

    return (
        <ProCard className="glass-card" style={{ background: 'transparent', border: 'none', padding: 0 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, marginBottom: 16, flexWrap: 'wrap' }}>
                <Space>
                    <Tag color={hasKey ? 'green' : 'default'}>{hasKey ? '已配置 Key' : '未配置 Key'}</Tag>
                    <Text type="secondary">模型配置仅管理员可操作</Text>
                </Space>
                <Space>
                    <Button icon={<ReloadOutlined />} onClick={onRefresh} loading={loading}>刷新</Button>
                    <Button icon={<ThunderboltOutlined />} onClick={onTest} loading={testing}>测试连接</Button>
                    <Button type="primary" icon={<SaveOutlined />} onClick={onSave} loading={saving}>保存</Button>
                </Space>
            </div>

            <Form form={form} layout="vertical" style={{ maxWidth: 760 }}>
                <Form.Item label="Base URL" name="base_url" rules={[{ required: true, message: '请输入 Base URL' }]}>
                    <AutoComplete
                        options={baseURLHints.map((h) => ({
                            value: h.value,
                            label: <span>{h.label} <Text type="secondary" style={{ fontSize: 11 }}>{h.value}</Text></span>,
                        }))}
                        placeholder="https://api.openai.com/v1"
                        filterOption={(input, option) => (option?.value as string)?.toLowerCase().includes(input.toLowerCase())}
                    />
                </Form.Item>
                <Form.Item label="API Key" name="api_key" extra={maskedKey ? `当前：${maskedKey}` : undefined}>
                    <Input.Password placeholder={hasKey ? '留空则保留当前 Key' : '输入 API Key'} autoComplete="new-password" />
                </Form.Item>
                <Form.Item
                    label={
                        <Space>
                            <span>模型</span>
                            <Button
                                type="link"
                                size="small"
                                icon={<CloudSyncOutlined />}
                                loading={modelsLoading}
                                onClick={onFetchModels}
                                style={{ padding: 0, height: 'auto' }}
                            >
                                获取模型列表
                            </Button>
                            {modelsLoading && <Spin size="small" />}
                        </Space>
                    }
                    name="model"
                    rules={[{ required: true, message: '请选择或输入模型名' }]}
                    extra={
                        modelsError
                            ? <Text type="danger" style={{ fontSize: 12 }}>{modelsError}，可手动输入模型名</Text>
                            : models.length > 0
                                ? <Text type="secondary" style={{ fontSize: 12 }}>已加载 {models.length} 个可用模型</Text>
                                : <Text type="secondary" style={{ fontSize: 12 }}>点击「获取模型列表」从 API 加载，或直接手动输入</Text>
                    }
                >
                    <AutoComplete
                        options={modelOptions}
                        placeholder={modelsLoading ? '加载中...' : '选择或输入模型名'}
                        filterOption={(input, option) => (option?.value as string)?.toLowerCase().includes(input.toLowerCase())}
                    />
                </Form.Item>
            </Form>

            {testResult && (
                <div style={{ marginTop: 16 }}>
                    <Alert
                        type={testResult.success ? 'success' : 'error'}
                        showIcon
                        message={testResult.success ? '连接测试成功' : '连接测试失败'}
                        description={
                            <div style={{ marginTop: 8 }}>
                                <p><strong>Base URL：</strong>{testResult.base_url}</p>
                                <p><strong>模型：</strong>{testResult.model}</p>
                                <p><strong>耗时：</strong>{testResult.elapsed_ms}ms</p>
                                {testResult.success && testResult.response && (
                                    <p><strong>模型响应：</strong><Text code>{testResult.response}</Text></p>
                                )}
                                {testResult.error && (
                                    <p><strong>错误信息：</strong><Text type="danger">{testResult.error}</Text></p>
                                )}
                            </div>
                        }
                    />
                </div>
            )}

            <div style={{ marginTop: 24, borderTop: '1px solid #eef2f7', paddingTop: 16 }}>
                <div style={{ marginBottom: 12 }}>
                    <Text strong><SafetyCertificateOutlined /> 误报研判开关</Text>
                    <div style={{ marginTop: 4 }}>
                        <Text type="secondary" style={{ fontSize: 12 }}>
                            漏洞落库后由后台 worker 异步调用模型复核误报，结果写入 ai_status / 置信度 / 理由，人工可覆写。
                        </Text>
                    </div>
                </div>
                {triageConfig ? (
                    <Space direction="vertical" size={12} style={{ width: '100%', maxWidth: 520 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <Space direction="vertical" size={0}>
                                <Text>启用 AI 误报研判</Text>
                                <Text type="secondary" style={{ fontSize: 12 }}>关闭后后台 worker 停止自动研判</Text>
                            </Space>
                            <Switch checked={triageConfig.enabled} loading={triageSaving} onChange={(v) => onSaveTriagePatch({ enabled: v })} />
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <Space direction="vertical" size={0}>
                                <Text>高置信误报自动抑制</Text>
                                <Text type="secondary" style={{ fontSize: 12 }}>研判为疑似误报且置信度 ≥ 阈值时，自动将漏洞置为 false_positive</Text>
                            </Space>
                            <Switch checked={triageConfig.auto_suppress} loading={triageSaving} onChange={(v) => onSaveTriagePatch({ auto_suppress: v })} />
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <Space direction="vertical" size={0}>
                                <Text>抑制置信度阈值</Text>
                                <Text type="secondary" style={{ fontSize: 12 }}>范围 (0, 1]，默认 0.85</Text>
                            </Space>
                            <InputNumber
                                min={0.01}
                                max={1}
                                step={0.05}
                                value={triageConfig.confidence_threshold}
                                disabled={triageSaving}
                                onChange={(v) => {
                                    if (v != null) onTriageConfigChange({ ...triageConfig, confidence_threshold: v });
                                }}
                                onBlur={() => {
                                    if (triageConfig.confidence_threshold > 0 && triageConfig.confidence_threshold <= 1) {
                                        onSaveTriagePatch({ confidence_threshold: triageConfig.confidence_threshold });
                                    }
                                }}
                            />
                        </div>
                    </Space>
                ) : (
                    <Spin size="small" />
                )}
            </div>

            <div style={{ marginTop: 24, borderTop: '1px solid #eef2f7', paddingTop: 16 }}>
                <div style={{ marginBottom: 12 }}>
                    <Text strong><FileTextOutlined /> AI 内容分析（爬取 / 敏感信息）</Text>
                    <div style={{ marginTop: 4 }}>
                        <Text type="secondary" style={{ fontSize: 12 }}>
                            主动爬取发现的"同主机不同站点"关联资产候选、页面/JS 敏感信息候选，由后台 worker 异步调用模型做价值研判 / 判重 / 结构化提取。
                            需任务开启对应能力及 AI 子开关；全局关闭后 worker 停止研判。
                        </Text>
                    </div>
                </div>
                {contentConfig ? (
                    <Space direction="vertical" size={12} style={{ width: '100%', maxWidth: 520 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <Space direction="vertical" size={0}>
                                <Text>启用 AI 内容分析</Text>
                                <Text type="secondary" style={{ fontSize: 12 }}>关闭后关联资产研判与敏感信息提取全部停止</Text>
                            </Space>
                            <Switch checked={contentConfig.enabled} loading={contentSaving} onChange={(v) => onSaveContentPatch({ enabled: v })} />
                        </div>
                    </Space>
                ) : (
                    <Spin size="small" />
                )}
            </div>
        </ProCard>
    );
};
