import React, { useState, useEffect, useRef } from 'react';
import { Drawer, Input, Button, Spin, Tag, Typography, App } from 'antd';
import { DeleteOutlined, RadarChartOutlined, RobotOutlined, SecurityScanOutlined, SendOutlined, StopOutlined } from '@ant-design/icons';
import type { AIEditableTarget, CopilotRequestContext, PageContext } from '../contexts/GlobalAIContext';
import { confirmCopilotAction, streamCopilotChat } from '../services/api';
import {
    extractExpEdit,
    extractPocEdit,
    findLastToolMessageIndex,
    MarkdownMessage,
    stripPendingActionBlocks,
    type ChatMessage,
    type ProposedEdit,
} from './copilot/CopilotMarkdown';
import './GlobalAIChatDrawer.css';

const { Text } = Typography;

interface GlobalAIChatDrawerProps {
    visible: boolean;
    onClose: () => void;
    pageContext: PageContext;
    copilotContext?: CopilotRequestContext;
    editableTarget?: AIEditableTarget;
}

const riskColor = (risk?: string) => {
    if (risk === 'high') return 'red';
    if (risk === 'medium') return 'orange';
    return 'green';
};

const GlobalAIChatDrawer: React.FC<GlobalAIChatDrawerProps> = ({ visible, onClose, pageContext, copilotContext, editableTarget }) => {
    const [messages, setMessages] = useState<ChatMessage[]>([]);
    const [inputValue, setInputValue] = useState('');
    const [loading, setLoading] = useState(false);
    const [streamingContent, setStreamingContent] = useState('');
    const [expandedTools, setExpandedTools] = useState<Record<string, boolean>>({});
    const [appliedEdits, setAppliedEdits] = useState<Record<string, boolean>>({});
    const [appliedEditContents, setAppliedEditContents] = useState<Record<string, string>>({});
    const [savingDraft, setSavingDraft] = useState(false);
    const [executingActionKey, setExecutingActionKey] = useState<string>('');
    const [completedActions, setCompletedActions] = useState<Record<string, string>>({});
    const messagesEndRef = useRef<HTMLDivElement>(null);
    const abortRef = useRef<AbortController | null>(null);
    const lastSuggestedPromptRef = useRef<string>('');
    const { message: msg, modal } = App.useApp();

    useEffect(() => {
        messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }, [messages, streamingContent]);

    useEffect(() => {
        if (!visible || loading) return;
        const suggested = typeof pageContext?.suggested_prompt === 'string' ? pageContext.suggested_prompt.trim() : '';
        const promptNonce = pageContext?.suggested_prompt_nonce;
        const suggestedKey = `${String(promptNonce || '')}:${suggested}`;
        const forceReplace = pageContext?.suggested_prompt_replace === true;
        if (!suggested || (!forceReplace && suggestedKey === lastSuggestedPromptRef.current)) return;
        lastSuggestedPromptRef.current = suggestedKey;
        setInputValue((prev) => (forceReplace || !prev.trim() ? suggested : prev));
    }, [visible, loading, pageContext?.suggested_prompt, pageContext?.suggested_prompt_nonce, pageContext?.suggested_prompt_replace]);

    const stopStreaming = () => {
        abortRef.current?.abort();
        abortRef.current = null;
        setLoading(false);
    };

    const handleClose = () => {
        stopStreaming();
        onClose();
    };

    const resetConversation = () => {
        stopStreaming();
        setMessages([]);
        setStreamingContent('');
        setExpandedTools({});
        setAppliedEdits({});
        setAppliedEditContents({});
        setExecutingActionKey('');
        setCompletedActions({});
        setInputValue('');
    };

    const toggleToolTrace = (id: string) => {
        setExpandedTools((prev) => ({ ...prev, [id]: !prev[id] }));
    };

    const handleSend = async () => {
        if (!inputValue.trim() || loading) return;

        const newUserMessage: ChatMessage = { role: 'user', content: inputValue };
        const updatedMessages = [...messages, newUserMessage];
        setMessages(updatedMessages);
        setInputValue('');
        setLoading(true);
        setStreamingContent('');

        let assistantContent = '';
        const pendingActions: API.CopilotPendingAction[] = [];
        const controller = new AbortController();
        abortRef.current = controller;
        let failed = false;

        const opened = await streamCopilotChat(
            {
                messages: updatedMessages
                    .filter((item): item is ChatMessage & { role: 'user' | 'assistant' | 'system' } => item.role !== 'tool')
                    .map(({ role, content }) => ({ role, content })),
                page_context: copilotContext || pageContext,
            },
            {
                onOpenError: () => {
                    failed = true;
                    msg.error('连接 AI 服务失败');
                },
                onToken: (content) => {
                    assistantContent += content;
                    setStreamingContent((prev) => prev + content);
                },
                onToolStart: (data) => {
                    const id = data.id || `${Date.now()}-${data.name || 'tool'}`;
                    setMessages((prev) => [
                        ...prev,
                        {
                            role: 'tool',
                            content: '',
                            toolTrace: {
                                id,
                                name: data.name || 'unknown',
                                args: data.args || '',
                                status: 'running',
                            },
                        },
                    ]);
                },
                onToolEnd: (data) => {
                    const id = data.id || '';
                    setMessages((prev) => {
                        const index = id ? prev.findIndex((item) => item.toolTrace?.id === id) : findLastToolMessageIndex(prev);
                        if (index < 0) return prev;
                        return prev.map((item, itemIndex) => itemIndex === index ? {
                            ...item,
                            toolTrace: item.toolTrace ? {
                                ...item.toolTrace,
                                status: data.status === 'error' ? 'error' : 'done',
                                result: data.result || '工具调用完毕',
                                durationMs: data.duration_ms,
                            } : item.toolTrace,
                        } : item);
                    });
                },
                onServerError: (message) => {
                    failed = true;
                    msg.error(`AI 错误: ${message}`);
                },
                onPendingAction: (action) => {
                    pendingActions.push(action);
                },
                onNetworkError: () => {
                    failed = true;
                    msg.error('通信中断，请重试');
                },
            },
            controller.signal,
        );

        abortRef.current = null;
        setLoading(false);
        if (opened && !failed && assistantContent.trim()) {
            const displayContent = stripPendingActionBlocks(assistantContent);
            const proposedEdit = extractPocEdit(assistantContent, editableTarget) || extractExpEdit(assistantContent, editableTarget);
            setMessages((prev) => [...prev, {
                role: 'assistant',
                content: displayContent || (pendingActions.length > 0 ? '我准备好了一个待确认动作。' : assistantContent),
                proposedEdit,
                pendingActions,
            }]);
        }
        setStreamingContent('');
    };

    const applyProposedEdit = (editKey: string, edit: ProposedEdit) => {
        if (!editableTarget || editableTarget.type !== edit.type) {
            msg.warning('当前没有可应用的编辑器');
            return;
        }
        const validation = editableTarget.canApplyContent?.(edit.content);
        if (validation && !validation.ok) {
            msg.warning(validation.reason || '当前编辑器不允许应用该内容');
            return;
        }
        editableTarget.applyContent(edit.content);
        setAppliedEdits((prev) => ({ ...prev, [editKey]: true }));
        setAppliedEditContents((prev) => ({ ...prev, [editKey]: edit.content }));
        msg.success(`已应用到 ${editableTarget.label}`);
    };

    const saveEditableDraft = async (editKey: string) => {
        if (!editableTarget?.saveDraft) {
            msg.warning('当前编辑器不支持从 Copilot 保存');
            return;
        }
        setSavingDraft(true);
        try {
            await editableTarget.saveDraft(appliedEditContents[editKey]);
            msg.success(`已保存 ${editableTarget.label} 草稿`);
        } catch (error: unknown) {
            msg.error(typeof error === 'string' ? error : '保存草稿失败');
        } finally {
            setSavingDraft(false);
        }
    };

    const executePendingAction = (actionKey: string, action: API.CopilotPendingAction) => {
        if (completedActions[actionKey]) return;
        modal.confirm({
            title: action.title || '确认执行 Copilot 动作',
            width: 620,
            content: (
                <div className="ai-action-confirm">
                    <p>{action.summary || '该动作需要你确认后才会执行。'}</p>
                    {action.preview && <pre>{action.preview}</pre>}
                    <div className="ai-action-confirm-meta">
                        <Tag color={riskColor(action.risk_level)}>风险：{action.risk_level || 'low'}</Tag>
                        <Tag>权限：{action.required_role || 'operator'}</Tag>
                    </div>
                </div>
            ),
            okText: action.confirm_label || '确认执行',
            cancelText: '取消',
            onOk: async () => {
                setExecutingActionKey(actionKey);
                try {
                    const result = await confirmCopilotAction(action, copilotContext || pageContext);
                    setCompletedActions((prev) => ({ ...prev, [actionKey]: result.message || '已执行' }));
                    msg.success(result.message || '动作已执行');
                } catch (error: unknown) {
                    msg.error(typeof error === 'string' ? error : '动作执行失败');
                    throw error;
                } finally {
                    setExecutingActionKey('');
                }
            },
        });
    };

    return (
        <Drawer
            zIndex={9999}
            rootClassName="ai-copilot-drawer"
            title={
                <div className="ai-copilot-title">
                    <div className="ai-copilot-title-core">
                        <SecurityScanOutlined style={{ color: '#fff', fontSize: 19, zIndex: 1 }} />
                    </div>
                    <div className="ai-copilot-title-text">
                        <span className="ai-copilot-title-name">Argus Copilot</span>
                        <span className="ai-copilot-title-sub">Context aware security assistant</span>
                    </div>
                    {pageContext?.module && <Tag className="ai-copilot-module-tag">{pageContext.module}</Tag>}
                </div>
            }
            placement="right"
            width={520}
            mask={false}
            onClose={handleClose}
            open={visible}
            extra={
                <Button
                    className="ai-reset-button"
                    type="text"
                    icon={<DeleteOutlined />}
                    onClick={resetConversation}
                    disabled={messages.length === 0 && !streamingContent}
                />
            }
            styles={{
                body: { display: 'flex', flexDirection: 'column', padding: 0 },
                header: { borderBottom: '1px solid rgba(226,232,240,0.72)', background: 'rgba(255,255,255,0.72)', backdropFilter: 'blur(18px)' },
            }}
            style={{ margin: '18px', height: 'calc(100% - 36px)' }}
        >
            <div className="ai-copilot-body">
                {messages.length === 0 && (
                    <div className="ai-copilot-empty">
                        <div className="ai-copilot-empty-inner">
                            <div className="ai-copilot-orb">
                                <RadarChartOutlined style={{ color: '#fff', fontSize: 42, zIndex: 1 }} />
                            </div>
                            <h3>全局安全助手</h3>
                            <p>我会结合当前页面上下文，帮助你分析资产、排查任务、解释漏洞证据或编写智能 POC。</p>
                            <div className="ai-copilot-suggestions">
                                <span className="ai-copilot-suggestion">分析当前页面</span>
                                <span className="ai-copilot-suggestion">解释风险</span>
                                <span className="ai-copilot-suggestion">优化 POC</span>
                            </div>
                        </div>
                    </div>
                )}

                <div className="ai-message-list">
                    {messages.map((item, index) => {
                        if (item.role === 'tool' && item.toolTrace) {
                            const tool = item.toolTrace;
                            const expanded = !!expandedTools[tool.id];
                            const statusText = tool.status === 'running' ? '运行中' : tool.status === 'error' ? '失败' : '已完成';
                            return (
                                <div key={index} className="ai-tool-row">
                                    <button className={`ai-tool-card ${tool.status}`} onClick={() => toggleToolTrace(tool.id)}>
                                        <span className="ai-tool-icon">
                                            {tool.status === 'running' ? <Spin size="small" /> : <RobotOutlined />}
                                        </span>
                                        <span className="ai-tool-main">
                                            <span className="ai-tool-name">{tool.name}</span>
                                            <span className="ai-tool-meta">
                                                {statusText}{typeof tool.durationMs === 'number' ? ` · ${tool.durationMs}ms` : ''}
                                            </span>
                                        </span>
                                        <span className="ai-tool-toggle">{expanded ? '收起' : '详情'}</span>
                                    </button>
                                    {expanded && (
                                        <div className="ai-tool-detail">
                                            {tool.args && (
                                                <>
                                                    <Text className="ai-tool-detail-label">Args</Text>
                                                    <pre>{tool.args}</pre>
                                                </>
                                            )}
                                            {tool.result && (
                                                <>
                                                    <Text className="ai-tool-detail-label">Result</Text>
                                                    <pre>{tool.result}</pre>
                                                </>
                                            )}
                                        </div>
                                    )}
                                </div>
                            );
                        }
                        const editKey = `${index}-${item.proposedEdit?.type || 'none'}`;
                        const editApplied = !!appliedEdits[editKey];
                        return (
                            <div key={index} className={`ai-message-row ${item.role}`}>
                                <div className={`ai-message-bubble ${item.role}`}>
                                    {item.role === 'assistant' ? <MarkdownMessage content={item.content} /> : item.content}
                                    {item.role === 'assistant' && item.proposedEdit && editableTarget?.type === item.proposedEdit.type && (
                                        <div className="ai-edit-action">
                                            <Button
                                                size="small"
                                                type="primary"
                                                icon={<RobotOutlined />}
                                                disabled={editApplied}
                                                onClick={() => applyProposedEdit(editKey, item.proposedEdit!)}
                                            >
                                                {editApplied ? '已应用' : `应用到 ${editableTarget.label}`}
                                            </Button>
                                            {editApplied && editableTarget.saveDraft && (
                                                <Button size="small" onClick={() => void saveEditableDraft(editKey)} loading={savingDraft}>
                                                    保存草稿
                                                </Button>
                                            )}
                                            <Text className="ai-edit-action-note">
                                                {editApplied ? '已写入当前编辑器；保存草稿仍由你确认触发。' : '仅写入当前编辑器，保存仍需手动确认。'}
                                            </Text>
                                        </div>
                                    )}
                                    {item.role === 'assistant' && item.pendingActions && item.pendingActions.length > 0 && (
                                        <div className="ai-pending-actions">
                                            {item.pendingActions.map((action, actionIndex) => {
                                                const actionKey = `${index}-${action.action_type}-${actionIndex}`;
                                                const doneMessage = completedActions[actionKey];
                                                return (
                                                    <div className="ai-pending-action-card" key={actionKey}>
                                                        <div className="ai-pending-action-head">
                                                            <span className="ai-pending-action-title">{action.title || action.action_type}</span>
                                                            <Tag color={riskColor(action.risk_level)}>{action.risk_level || 'low'}</Tag>
                                                        </div>
                                                        <Text className="ai-pending-action-summary">
                                                            {action.summary || '该动作需要确认后执行。'}
                                                        </Text>
                                                        {action.preview && <pre className="ai-pending-action-preview">{action.preview}</pre>}
                                                        <div className="ai-pending-action-foot">
                                                            <Text className="ai-pending-action-summary">
                                                                需要权限：{action.required_role || 'operator'}
                                                            </Text>
                                                            <Button
                                                                size="small"
                                                                type="primary"
                                                                disabled={!!doneMessage}
                                                                loading={executingActionKey === actionKey}
                                                                onClick={() => executePendingAction(actionKey, action)}
                                                            >
                                                                {doneMessage ? '已执行' : action.confirm_label || '确认执行'}
                                                            </Button>
                                                        </div>
                                                        {doneMessage && <Text className="ai-pending-action-summary">{doneMessage}</Text>}
                                                    </div>
                                                );
                                            })}
                                        </div>
                                    )}
                                </div>
                            </div>
                        );
                    })}

                    {streamingContent && (
                        <div className="ai-message-row assistant">
                            <div className="ai-message-bubble assistant">
                                <MarkdownMessage content={streamingContent} />
                            </div>
                        </div>
                    )}

                    <div ref={messagesEndRef} />
                </div>
            </div>

            <div className="ai-copilot-footer">
                <div className="ai-input-wrap">
                    <Input.TextArea
                        className="ai-copilot-input"
                        value={inputValue}
                        onChange={(e) => setInputValue(e.target.value)}
                        placeholder="输入指令..."
                        autoSize={{ minRows: 1, maxRows: 5 }}
                        onPressEnter={(e) => {
                            if (!e.shiftKey) {
                                e.preventDefault();
                                void handleSend();
                            }
                        }}
                        disabled={loading}
                    />
                    <Button
                        className="ai-send-button"
                        type="primary"
                        shape="circle"
                        icon={<SendOutlined style={{ marginLeft: 2 }} />}
                        onClick={() => void handleSend()}
                        loading={loading}
                    />
                    {loading && (
                        <Button
                            className="ai-stop-button"
                            shape="circle"
                            icon={<StopOutlined />}
                            onClick={stopStreaming}
                        />
                    )}
                </div>
                <div style={{ textAlign: 'center', marginTop: 11 }}>
                    <Text style={{ fontSize: 11, color: '#98989d' }}>Argus Copilot 可能产生不准确的结果，请验证关键操作。</Text>
                </div>
            </div>
        </Drawer>
    );
};

export default GlobalAIChatDrawer;
