import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, App, Button, Card, Checkbox, Form, Input, InputNumber, Radio, Select, Space, Tag } from 'antd';
import {
    ApartmentOutlined,
    CloseCircleOutlined,
    CodeOutlined,
    ExperimentOutlined,
    PlayCircleOutlined,
    ReloadOutlined,
    ScanOutlined,
} from '@ant-design/icons';
import Editor from '@monaco-editor/react';
import { cancelDebugSession, connectWebSocket, debugFingerprint, getNodes } from '../../services/api';
import ArsenalRuleDebugResults from './ArsenalRuleDebugResults';

const GENERAL_POC_PREFIX = 'General-Poc-';
const SAFE_POC_ID_PATTERN = /^[A-Za-z0-9_.-]+$/;

interface ArsenalRuleDebugPanelProps {
    fingerprints: API.FingerprintItem[];
    workflows: API.WorkflowItem[];
    dirs?: API.DirItem[];
    pocFiles?: Set<string>;
    focusProduct?: string;
    title?: string;
    debugMode?: 'workflow' | 'finger';
}

interface DebugFormValues {
    agent_id: string;
    target_url: string;
    proxy?: string;
    timeout_sec?: number;
    include_dir?: boolean;
    include_poc?: boolean;
    custom_product?: string;
    custom_rule?: string;
    custom_wf_types?: string[];
    custom_wf_pocs?: string;
}

const customRuleBoxStyle: React.CSSProperties = {
    padding: '10px 14px',
    marginBottom: 12,
    background: '#f8fafc',
    borderRadius: 8,
    border: '1px solid #e2e8f0',
};

const customRuleLabelStyle: React.CSSProperties = {
    fontSize: 13,
    fontWeight: 600,
    color: '#334155',
    marginBottom: 10,
    display: 'flex',
    alignItems: 'center',
    gap: 6,
};

const normalizeCustomRules = (value?: string) =>
    String(value || '')
        .split(/\r?\n/)
        .map((rule) => rule.trim())
        .filter(Boolean);

const supportsFingerprintDebug = (version?: string): boolean => {
    const normalized = (version || '').trim().toLowerCase().replace(/^v/, '');
    const [majorRaw, minorRaw] = normalized.split('.');
    const major = Number.parseInt(majorRaw, 10);
    const minor = Number.parseInt(minorRaw, 10);
    return Number.isFinite(major) && Number.isFinite(minor) && (major > 2 || (major === 2 && minor >= 3));
};

const stripYamlExt = (name: string) => name.replace(/\.(ya?ml)$/i, '');

const DEFAULT_CUSTOM_POC = `id: custom-poc

info:
  name: Custom POC
  author: argus
  severity: medium
  description: ""
  tags: ""

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "keyword"
`;

const pocExists = (pocFiles: Set<string> | undefined, poc: string) => {
    if (!pocFiles) return true;
    return pocFiles.has(poc) || pocFiles.has(stripYamlExt(poc));
};

const ArsenalRuleDebugPanel: React.FC<ArsenalRuleDebugPanelProps> = ({
    fingerprints,
    workflows,
    dirs = [],
    pocFiles,
    focusProduct,
    title = 'Workflow 规则调试',
    debugMode = 'workflow',
}) => {
    const { message } = App.useApp();
    const [form] = Form.useForm<DebugFormValues>();
    const selectedProduct = Form.useWatch('custom_product', form);
    const [nodes, setNodes] = useState<API.AgentNode[]>([]);
    const [loadingNodes, setLoadingNodes] = useState(false);
    const [running, setRunning] = useState(false);
    const [sessionId, setSessionId] = useState('');
    const [logs, setLogs] = useState<API.DebugEvent[]>([]);
    const [results, setResults] = useState<API.DebugEvent[]>([]);
    const [complete, setComplete] = useState<API.DebugEvent | null>(null);
    const [pocMode, setPocMode] = useState<'select' | 'custom'>('select');
    const [customPocContent, setCustomPocContent] = useState('');
    const [productCustomRules, setProductCustomRules] = useState<{ text: string; rules: string[] } | null>(null);

    const extractPocId = useCallback((yaml: string): string => {
        const m = yaml.match(/^id:\s*(.+)$/m);
        return m ? m[1].trim().replace(/^["']|["']$/g, '') : '';
    }, []);

    const validateCustomPocMount = (values: DebugFormValues): string | null => {
        const pocID = String(values.custom_wf_pocs || '').trim();
        if (!String(values.custom_product || '').trim()) {
            return '自定义 POC 需要填写产品名，用于挂载 Workflow';
        }
        if (!values.custom_wf_types || values.custom_wf_types.length === 0) {
            return '自定义 POC 需要选择至少一个触发阶段';
        }
        if (!values.include_poc) {
            return '自定义 POC 需要勾选执行 Workflow 关联 POC';
        }
        if (!pocID) {
            return '自定义 POC 需要 YAML 中包含有效 id';
        }
        if (!SAFE_POC_ID_PATTERN.test(pocID)) {
            return 'POC ID 只能包含字母、数字、下划线、点和短横线';
        }
        return null;
    };

    const onlineDebugNodes = useMemo(
        () => nodes.filter((n) => n.Status === 'Alive' && supportsFingerprintDebug(n.Version)),
        [nodes],
    );
    const isFingerOnly = debugMode === 'finger';

    const fingerprintProductOptions = useMemo(
        () => Array.from(new Set(fingerprints.map((fp) => fp.product).filter(Boolean)))
            .map((product) => ({ label: product, value: product })),
        [fingerprints],
    );

    const selectedProductRules = useMemo(
        () => fingerprints.find((fp) => fp.product === selectedProduct)?.rules || [],
        [fingerprints, selectedProduct],
    );

    const fetchNodes = useCallback(async () => {
        setLoadingNodes(true);
        try {
            const res = await getNodes();
            setNodes(res || []);
            const first = (res || []).find((n) => n.Status === 'Alive' && supportsFingerprintDebug(n.Version));
            if (first && !form.getFieldValue('agent_id')) {
                form.setFieldValue('agent_id', first.AgentID);
            }
        } catch {
            message.error('加载 Agent 节点失败');
        } finally {
            setLoadingNodes(false);
        }
    }, [form, message]);

    const wsRef = useRef<{ close: () => void } | null>(null);
    const activeSessionRef = useRef('');
    const pendingDebugEventsRef = useRef<Map<string, API.DebugEvent[]>>(new Map());

    const appendDebugEvent = useCallback((event: API.DebugEvent) => {
        if (event.type === 'debug_log') {
            setLogs((prev) => [...prev, event]);
        } else if (event.type === 'debug_result') {
            setResults((prev) => [...prev, event]);
        } else if (event.type === 'debug_complete') {
            setComplete(event);
            setRunning(false);
        }
    }, []);

    const bufferDebugEvent = useCallback((event: API.DebugEvent) => {
        const pending = pendingDebugEventsRef.current.get(event.session_id) || [];
        pending.push(event);
        if (pending.length > 100) {
            pending.shift();
        }
        pendingDebugEventsRef.current.set(event.session_id, pending);

        if (pendingDebugEventsRef.current.size > 20) {
            const oldest = pendingDebugEventsRef.current.keys().next().value;
            if (oldest) {
                pendingDebugEventsRef.current.delete(oldest);
            }
        }
    }, []);

    useEffect(() => {
        void fetchNodes();
        if (wsRef.current) return;
        const ws = connectWebSocket((data) => {
            const event = data as API.DebugEvent;
            if (!event || !event.type || !event.session_id) return;
            const active = activeSessionRef.current;
            if (active === event.session_id) {
                appendDebugEvent(event);
                return;
            }
            bufferDebugEvent(event);
        });
        wsRef.current = ws;
        return () => {
            ws.close();
            wsRef.current = null;
        };
    }, [appendDebugEvent, bufferDebugEvent, fetchNodes]);

    // 指纹命中的产品名（去掉 [custom] 前缀）
    const products = useMemo(() => {
        const found = results.flatMap((item) => (item.extracted || []).map((e) => e.replace(/^\[custom]/, '')));
        if (focusProduct) found.push(focusProduct);
        return Array.from(new Set(found.filter(Boolean)));
    }, [results, focusProduct]);

    const workflowHits = useMemo(
        () => workflows.filter((wf) => products.includes(wf.product)),
        [workflows, products],
    );

    const generalHits = useMemo(
        () => workflows.filter((wf) => wf.product.startsWith(GENERAL_POC_PREFIX)),
        [workflows],
    );

    const dirHits = useMemo(
        () => dirs.filter((dir) => products.includes(dir.product)),
        [dirs, products],
    );

    const missingPocs = useMemo(
        () => Array.from(new Set([...workflowHits, ...generalHits]
            .flatMap((wf) => wf.pocs || [])
            .filter((poc) => !pocExists(pocFiles, poc)))),
        [workflowHits, generalHits, pocFiles],
    );

    const vulnResults = useMemo(
        () => results.filter((r) => r.template_id && (r.template_id.startsWith('Nuclei') || r.template_id.startsWith('GoPoc'))),
        [results],
    );

    const fingerResults = useMemo(
        () => results.filter((r) => !r.template_id || (!r.template_id.startsWith('Nuclei') && !r.template_id.startsWith('GoPoc'))),
        [results],
    );

    const resetOutput = () => {
        setLogs([]);
        setResults([]);
        setComplete(null);
        pendingDebugEventsRef.current.clear();
    };

    const startDebug = async () => {
        let values: DebugFormValues;
        try {
            values = await form.validateFields();
        } catch {
            return;
        }
        const customRules = normalizeCustomRules(values.custom_rule);
        const customRule = customRules.join('\n');
        if (customRules.length === 0) {
            message.error('请填写一条指纹规则');
            return;
        }
        if (!isFingerOnly && !String(values.custom_product || '').trim()) {
            message.error('Workflow 规则调试需要先指定一个指纹 Product');
            return;
        }
        if (pocMode === 'custom' && !customPocContent.trim()) {
            message.error('自定义 POC 内容不能为空');
            return;
        }
        if (pocMode === 'custom') {
            const mountError = validateCustomPocMount(values);
            if (mountError) {
                message.error(mountError);
                return;
            }
        }
        resetOutput();
        setRunning(true);
        try {
            const payload: API.DebugFingerprintRequest = {
                agent_id: values.agent_id,
                target_url: values.target_url,
                proxy: values.proxy || undefined,
                timeout_sec: values.timeout_sec || 60,
                include_dir: isFingerOnly ? false : values.include_dir || false,
                include_poc: isFingerOnly ? false : values.include_poc || false,
            };
            payload.custom_only = true;
            payload.custom_rule = customRule;
            if (productCustomRules && String(values.custom_rule || '') === productCustomRules.text) {
                payload.custom_rules = productCustomRules.rules;
            }
            if (values.custom_product) {
                payload.custom_product = values.custom_product;
            }
            if (!isFingerOnly && values.custom_product && values.custom_wf_pocs) {
                payload.custom_wf_product = values.custom_product;
                payload.custom_wf_types = values.custom_wf_types?.join(',') || undefined;
                payload.custom_wf_pocs = values.custom_wf_pocs;
            }
            if (!isFingerOnly && pocMode === 'custom' && customPocContent.trim()) {
                payload.custom_poc_content = customPocContent.trim();
            }
            const res = await debugFingerprint(payload);
            activeSessionRef.current = res.session_id;
            setSessionId(res.session_id);
            setLogs([{
                type: 'debug_log',
                session_id: res.session_id,
                timestamp: Date.now(),
                level: 'INFO',
                message: isFingerOnly ? 'finger debug session started' : 'workflow debug session started',
            }]);
            const pending = pendingDebugEventsRef.current.get(res.session_id) || [];
            pendingDebugEventsRef.current.delete(res.session_id);
            pending.forEach(appendDebugEvent);
        } catch (err) {
            setRunning(false);
            message.error(typeof err === 'string' ? err : '启动调试失败');
        }
    };

    const cancelDebug = async () => {
        if (!sessionId) return;
        try {
            await cancelDebugSession(sessionId);
            setLogs((prev) => [...prev, {
                type: 'debug_log',
                session_id: sessionId,
                timestamp: Date.now(),
                level: 'WARN',
                message: 'cancel requested',
            }]);
        } catch (err) {
            message.error(typeof err === 'string' ? err : '取消调试失败');
        }
    };

    return (
        <Card
            size="small"
            title={<Space><ExperimentOutlined />{title}</Space>}
            extra={<Button size="small" icon={<ReloadOutlined />} onClick={fetchNodes} loading={loadingNodes}>刷新节点</Button>}
            style={{ height: '100%' }}
            styles={{ body: { maxHeight: 'calc(100vh - 196px)', overflow: 'auto' } }}
        >
            <Form
                form={form}
                layout="vertical"
                initialValues={{ target_url: 'https://example.com/', timeout_sec: 60, include_dir: false, include_poc: false }}
            >
                {/* ── 基础配置 ── */}
                <Form.Item name="agent_id" label="执行 Agent" rules={[{ required: true, message: '请选择 Agent' }]}>
                    <Select
                        placeholder="选择在线 Agent"
                        loading={loadingNodes}
                        options={onlineDebugNodes.map((n) => ({
                            value: n.AgentID,
                            label: `${n.AgentID} (${n.Version})`,
                        }))}
                    />
                </Form.Item>
                <Form.Item name="target_url" label="目标 URL" rules={[{ required: true, message: '请输入目标 URL' }]}>
                    <Input placeholder="https://example.com/" />
                </Form.Item>
                <Space.Compact style={{ width: '100%' }}>
                    <Form.Item name="proxy" label="代理" style={{ width: '70%' }}>
                        <Input placeholder="socks5://127.0.0.1:1080" />
                    </Form.Item>
                    <Form.Item name="timeout_sec" label="超时" style={{ width: '30%' }}>
                        <InputNumber min={1} max={300} style={{ width: '100%' }} />
                    </Form.Item>
                </Space.Compact>

                {isFingerOnly ? (
                    <div style={customRuleBoxStyle}>
                        <div style={customRuleLabelStyle}>
                            <ScanOutlined />单指纹规则
                        </div>
                        <Form.Item
                            name="custom_rule"
                            label="指纹规则"
                            rules={[{ required: true, message: '请输入一条指纹规则' }]}
                            tooltip="仅执行这一条表达式，不会加载全量指纹库"
                        >
                            <Input.TextArea
                                data-testid="finger-debug-rule"
                                placeholder={selectedProductRules[0] || '如 body="nacos" && title="Nacos"'}
                                autoSize={{ minRows: 4, maxRows: 10 }}
                                style={{ fontFamily: 'monospace', fontSize: 13 }}
                            />
                        </Form.Item>
                        <Form.Item
                            name="custom_product"
                            label="Product（可选）"
                            style={{ marginBottom: 8 }}
                            tooltip="仅用于结果标记；不填也会执行规则调试"
                        >
                            <Select
                                data-testid="finger-debug-product"
                                allowClear
                                showSearch
                                placeholder="可选择已有 Product 自动带出规则"
                                options={fingerprintProductOptions}
                                onChange={(product) => {
                                    if (!product) {
                                        setProductCustomRules(null);
                                        return;
                                    }
                                    const rules = fingerprints.find((fp) => fp.product === product)?.rules || [];
                                    if (rules.length > 0) {
                                        const text = rules.join('\n');
                                        form.setFieldValue('custom_rule', text);
                                        setProductCustomRules({ text, rules: normalizeCustomRules(text) });
                                    } else {
                                        setProductCustomRules(null);
                                    }
                                }}
                            />
                        </Form.Item>
                    </div>
                ) : (
                    <div style={customRuleBoxStyle}>
                        <div style={customRuleLabelStyle}>
                            <ApartmentOutlined />指定 Finger / Workflow 规则
                        </div>

                        <Form.Item
                            name="custom_product"
                            label="指定指纹 Product"
                            rules={[{ required: true, message: '请输入指纹 Product' }]}
                            style={{ marginBottom: 8 }}
                            tooltip="只执行该 Product 的这一条指纹，命中后再关联同名 Workflow 和 POC"
                        >
                            <Input data-testid="workflow-fingerprint-product" placeholder="如 Nacos、SpringBoot" />
                        </Form.Item>

                        <Form.Item
                            name="custom_rule"
                            label="指定指纹规则"
                            rules={[{ required: true, message: '请输入一条指纹规则' }]}
                            style={{ marginBottom: 8 }}
                            tooltip="仅执行这一条表达式，不会加载全量指纹库"
                        >
                            <Input.TextArea
                                data-testid="workflow-fingerprint-rule"
                                placeholder='如 body="nacos" && title="Nacos"'
                                autoSize={{ minRows: 4, maxRows: 10 }}
                                style={{ fontFamily: 'monospace', fontSize: 13 }}
                            />
                        </Form.Item>

                        <Form.Item name="custom_wf_types" label="② 触发阶段" style={{ marginBottom: 8 }}
                            tooltip="指纹命中后，在哪些 Pipeline 阶段触发 POC 执行"
                        >
                            <Checkbox.Group
                                options={[
                                    { label: 'Root', value: 'root' },
                                    { label: 'Base', value: 'base' },
                                    { label: 'Dir', value: 'dir' },
                                    { label: 'Dir-Fallback', value: 'dir-fallback' },
                                ]}
                            />
                        </Form.Item>

                        <div style={{ marginBottom: 8 }}>
                            <div style={{ ...customRuleLabelStyle, marginBottom: 6 }}>
                                <CodeOutlined />③ 关联 POC
                            </div>
                            <Radio.Group
                                size="small"
                                optionType="button"
                                value={pocMode}
                                onChange={(e) => {
                                    const mode = e.target.value;
                                    setPocMode(mode);
                                    if (mode === 'custom' && !customPocContent) {
                                        const tpl = DEFAULT_CUSTOM_POC;
                                        setCustomPocContent(tpl);
                                        form.setFieldValue('custom_wf_pocs', extractPocId(tpl));
                                    }
                                }}
                                style={{ marginBottom: 8 }}
                            >
                                <Radio.Button value="select">选择已有</Radio.Button>
                                <Radio.Button value="custom">自定义编辑</Radio.Button>
                            </Radio.Group>

                            {pocMode === 'select' ? (
                                <Form.Item name="custom_wf_pocs" noStyle
                                    tooltip="指纹命中后要执行的 POC 模板名，多个用逗号分隔"
                                >
                                    <Input placeholder="如 nacos-auth-bypass,nacos-default-login" style={{ fontFamily: 'monospace' }} />
                                </Form.Item>
                            ) : (
                                <div>
                                    <Form.Item name="custom_wf_pocs" noStyle>
                                        <Input type="hidden" />
                                    </Form.Item>
                                    <div style={{ fontSize: 12, color: '#64748b', marginBottom: 4 }}>
                                        POC ID 自动同步：<Tag>{form.getFieldValue('custom_wf_pocs') || '-'}</Tag>
                                    </div>
                                    <div style={{ border: '1px solid #e2e8f0', borderRadius: 6, overflow: 'hidden' }}>
                                        <Editor
                                            height="260px"
                                            language="yaml"
                                            theme="vs-dark"
                                            value={customPocContent}
                                            onChange={(v) => {
                                                const content = v || '';
                                                setCustomPocContent(content);
                                                const id = extractPocId(content);
                                                if (id) {
                                                    form.setFieldValue('custom_wf_pocs', id);
                                                } else {
                                                    form.setFieldValue('custom_wf_pocs', '');
                                                }
                                            }}
                                            options={{ minimap: { enabled: false }, fontSize: 13, scrollBeyondLastLine: false }}
                                        />
                                    </div>
                                </div>
                            )}
                        </div>
                    </div>
                )}

                {/* ── 调试选项 ── */}
                {!isFingerOnly && (
                    <>
                        <Form.Item name="include_dir" valuePropName="checked" style={{ marginBottom: 4 }}>
                            <Checkbox>同时运行 Dir 主动指纹探测</Checkbox>
                        </Form.Item>
                        <Form.Item name="include_poc" valuePropName="checked">
                            <Checkbox>执行 Workflow 关联 POC（漏洞检测）</Checkbox>
                        </Form.Item>
                    </>
                )}

                <Space wrap>
                    <Button type="primary" icon={<PlayCircleOutlined />} onClick={startDebug} loading={running}>
                        开始调试
                    </Button>
                    <Button danger icon={<CloseCircleOutlined />} onClick={cancelDebug} disabled={!running || !sessionId}>
                        取消
                    </Button>
                </Space>
            </Form>

            {onlineDebugNodes.length === 0 && (
                <Alert
                    style={{ marginTop: 12 }}
                    type="warning"
                    showIcon
                    message="没有可用的调试 Agent"
                    description="需要在线且版本不低于 v2.3.0 的 Agent。"
                />
            )}

            <ArsenalRuleDebugResults
                isFingerOnly={isFingerOnly}
                products={products}
                workflowHits={workflowHits}
                generalHits={generalHits}
                dirHits={dirHits}
                dirsCount={dirs.length}
                missingPocs={missingPocs}
                logs={logs}
                fingerResults={fingerResults}
                vulnResults={vulnResults}
                complete={complete}
                pocExistsCheck={(poc) => pocExists(pocFiles, poc)}
            />

            <div style={{ marginTop: 12, fontSize: 12, color: '#94a3b8' }}>
                指纹规则共 {fingerprints.length} 个 product。自定义规则命中将以 <span style={{ color: '#d97706' }}>✦ 金色</span> 标记显示。
            </div>
        </Card>
    );
};

export default ArsenalRuleDebugPanel;
