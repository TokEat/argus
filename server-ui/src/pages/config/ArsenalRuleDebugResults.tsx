import React from 'react';
import { Alert, Empty, Space, Statistic, Tag, Tooltip, Typography } from 'antd';
import {
    ApartmentOutlined,
    BugOutlined,
    CheckCircleOutlined,
    FileSearchOutlined,
    ScanOutlined,
    ThunderboltOutlined,
    WarningOutlined,
} from '@ant-design/icons';
import { getSeverityMeta } from '../../constants/severity';

const { Text } = Typography;
const GENERAL_POC_PREFIX = 'General-Poc-';

const sectionStyle: React.CSSProperties = {
    border: '1px solid #e2e8f0',
    borderRadius: 8,
    padding: 12,
    background: '#fff',
};

const sectionTitleStyle: React.CSSProperties = {
    fontWeight: 600,
    marginBottom: 10,
    display: 'flex',
    alignItems: 'center',
    gap: 6,
};

export interface ArsenalRuleDebugResultsProps {
    isFingerOnly: boolean;
    products: string[];
    workflowHits: API.WorkflowItem[];
    generalHits: API.WorkflowItem[];
    dirHits: API.DirItem[];
    dirsCount: number;
    missingPocs: string[];
    logs: API.DebugEvent[];
    fingerResults: API.DebugEvent[];
    vulnResults: API.DebugEvent[];
    complete: API.DebugEvent | null;
    pocExistsCheck: (poc: string) => boolean;
}

const ArsenalRuleDebugResults: React.FC<ArsenalRuleDebugResultsProps> = ({
    isFingerOnly,
    products,
    workflowHits,
    generalHits,
    dirHits,
    dirsCount,
    missingPocs,
    logs,
    fingerResults,
    vulnResults,
    complete,
    pocExistsCheck,
}) => {
    return (
        <>
            <div style={{ marginTop: 14 }}>
                <Space wrap style={{ width: '100%', justifyContent: 'space-between' }}>
                    <Statistic title="命中指纹" value={products.length} prefix={<ScanOutlined />} />
                    {!isFingerOnly && (
                        <>
                            <Statistic title="Workflow" value={workflowHits.length + generalHits.length} prefix={<ApartmentOutlined />} />
                            <Statistic
                                title="漏洞命中"
                                value={vulnResults.length}
                                valueStyle={{ color: vulnResults.length ? '#ef4444' : undefined }}
                                prefix={<ThunderboltOutlined />}
                            />
                            <Statistic
                                title="POC 缺失"
                                value={missingPocs.length}
                                valueStyle={{ color: missingPocs.length ? '#ef4444' : '#10b981' }}
                                prefix={<BugOutlined />}
                            />
                        </>
                    )}
                </Space>
            </div>

            <Space direction="vertical" size={12} style={{ width: '100%', marginTop: 14 }}>
                <div style={sectionStyle}>
                    <div style={sectionTitleStyle}><ScanOutlined />指纹识别</div>
                    {logs.length === 0 && fingerResults.length === 0 && !complete ? (
                        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="等待 Agent 实测结果" />
                    ) : (
                        <Space direction="vertical" size={8} style={{ width: '100%' }}>
                            {logs.slice(-8).map((log, idx) => (
                                <div key={`${log.timestamp}-${idx}`} style={{ fontSize: 12, color: '#64748b' }}>
                                    <Tag color={log.level === 'ERROR' ? 'red' : log.level === 'WARN' ? 'gold' : log.level === 'DEBUG' ? 'default' : 'blue'}>
                                        {log.level || 'INFO'}
                                    </Tag>
                                    {new Date(log.timestamp).toLocaleTimeString()} {log.message}
                                </div>
                            ))}
                            {fingerResults.map((item, idx) => (
                                <div key={`fp-${item.matched_at}-${idx}`}>
                                    <Space wrap>
                                        <Tag color="green" icon={<CheckCircleOutlined />}>{item.template_id || 'Finger'}</Tag>
                                        <Text copyable style={{ maxWidth: 260 }}>{item.matched_at}</Text>
                                    </Space>
                                    <div style={{ marginTop: 6 }}>
                                        <Space wrap>
                                            {(item.extracted || []).map((fp) => (
                                                <Tag key={fp} color={fp.startsWith('[custom]') ? 'gold' : 'cyan'}>
                                                    {fp.startsWith('[custom]') ? `✦ ${fp.slice(8)}` : fp}
                                                </Tag>
                                            ))}
                                        </Space>
                                    </div>
                                    {item.message && <Text type="secondary" style={{ fontSize: 12 }}>{item.message}</Text>}
                                </div>
                            ))}
                        </Space>
                    )}
                </div>

                {!isFingerOnly && vulnResults.length > 0 && (
                    <div style={{ ...sectionStyle, borderColor: '#fecaca', background: '#fffbfb' }}>
                        <div style={sectionTitleStyle}><ThunderboltOutlined style={{ color: '#ef4444' }} />漏洞检测</div>
                        <Space direction="vertical" size={8} style={{ width: '100%' }}>
                            {vulnResults.map((item, idx) => {
                                const sevMeta = getSeverityMeta(item.severity || 'info');
                                return (
                                    <div key={`vuln-${item.matched_at}-${idx}`} style={{ padding: '6px 8px', background: '#fef2f2', borderRadius: 6, border: '1px solid #fecaca' }}>
                                        <Space wrap>
                                            <Tag color={sevMeta.badgeText}>
                                                {(item.severity || 'info').toUpperCase()}
                                            </Tag>
                                            <Tag color="volcano" icon={<ThunderboltOutlined />}>{item.template_id}</Tag>
                                            <Text copyable style={{ maxWidth: 300 }}>{item.matched_at}</Text>
                                        </Space>
                                        {item.extracted && item.extracted.length > 0 && (
                                            <div style={{ marginTop: 4 }}>
                                                <Space wrap>
                                                    {item.extracted.map((e) => <Tag key={e} color="purple">{e}</Tag>)}
                                                </Space>
                                            </div>
                                        )}
                                    </div>
                                );
                            })}
                        </Space>
                    </div>
                )}

                {!isFingerOnly && (
                    <div style={sectionStyle}>
                        <div style={sectionTitleStyle}><ApartmentOutlined />Workflow / POC 联动</div>
                        {workflowHits.length === 0 && generalHits.length === 0 ? (
                            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无可触发 Workflow" />
                        ) : (
                            <Space direction="vertical" style={{ width: '100%' }}>
                                {[...workflowHits, ...generalHits].map((wf) => (
                                    <div key={wf.product}>
                                        <Space wrap>
                                            <Tag color={wf.product.startsWith(GENERAL_POC_PREFIX) ? 'orange' : 'blue'}>
                                                {wf.product.startsWith(GENERAL_POC_PREFIX) ? wf.product.replace(GENERAL_POC_PREFIX, '') : wf.product}
                                            </Tag>
                                            {(wf.type || []).map((t) => <Tag key={t}>{t}</Tag>)}
                                        </Space>
                                        <div style={{ marginTop: 6 }}>
                                            <Space wrap>
                                                {(wf.pocs || []).map((poc) => {
                                                    const missing = !pocExistsCheck(poc);
                                                    return (
                                                        <Tooltip key={poc} title={missing ? '弹药库中未找到该 POC' : 'POC 已存在'}>
                                                            <Tag color={missing ? 'red' : 'purple'} icon={missing ? <WarningOutlined /> : <BugOutlined />}>{poc}</Tag>
                                                        </Tooltip>
                                                    );
                                                })}
                                            </Space>
                                        </div>
                                    </div>
                                ))}
                            </Space>
                        )}
                    </div>
                )}

                {!isFingerOnly && dirsCount > 0 && (
                    <div style={sectionStyle}>
                        <div style={sectionTitleStyle}><FileSearchOutlined />Dir 联动</div>
                        {dirHits.length === 0 ? (
                            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无命中指纹对应的 Dir 规则" />
                        ) : (
                            <Space direction="vertical" style={{ width: '100%' }}>
                                {dirHits.map((dir) => (
                                    <div key={dir.product}>
                                        <Tag color="cyan">{dir.product}</Tag>
                                        <div style={{ marginTop: 6 }}>
                                            <Space wrap>{(dir.paths || []).map((path) => <Tag key={path}>{path}</Tag>)}</Space>
                                        </div>
                                    </div>
                                ))}
                            </Space>
                        )}
                    </div>
                )}

                {complete && (
                    <Alert
                        type={complete.error ? 'error' : (vulnResults.length ? 'warning' : products.length ? 'success' : 'info')}
                        showIcon
                        message={complete.error ? complete.error : vulnResults.length ? `调试完成，发现 ${vulnResults.length} 个漏洞` : products.length ? '调试完成，指纹命中' : '调试完成，未命中指纹'}
                        description={complete.duration_ms ? `耗时 ${complete.duration_ms}ms` : undefined}
                    />
                )}
            </Space>
        </>
    );
};

export default ArsenalRuleDebugResults;
