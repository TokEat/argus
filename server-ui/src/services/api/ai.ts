import request from '../request';
import { streamSSEPost } from '../sse';

export async function getAITriageConfig(): Promise<API.AITriageConfig> {
    return request.get('/ai/triage/config');
}

export async function updateAITriageConfig(data: Partial<API.AITriageConfig>): Promise<API.AITriageConfig> {
    return request.put('/ai/triage/config', data);
}

export async function getContentAnalysisConfig(): Promise<API.ContentAnalysisConfig> {
    return request.get('/ai/content/config');
}

export async function updateContentAnalysisConfig(data: Partial<API.ContentAnalysisConfig>): Promise<API.ContentAnalysisConfig> {
    return request.put('/ai/content/config', data);
}

export async function listSentinelEvents(params?: {
    status?: string;
    classification?: string;
    signal_type?: string;
    root_task_id?: string;
    page?: number;
    page_size?: number;
}): Promise<{ items: API.SentinelEvent[]; total: number; page: number; page_size: number }> {
    return request.get('/sentinel/events', { params });
}

export async function executeSentinelEvent(id: number, action?: string): Promise<API.SentinelEvent> {
    return request.post(`/sentinel/events/${id}/execute`, action ? { action } : {});
}

export async function dismissSentinelEvent(id: number): Promise<{ id: number; status: string }> {
    return request.post(`/sentinel/events/${id}/dismiss`);
}

export async function getSentinelConfig(): Promise<API.SentinelConfig> {
    return request.get('/sentinel/config');
}

export async function updateSentinelConfig(data: Partial<API.SentinelConfig>): Promise<API.SentinelConfig> {
    return request.put('/sentinel/config', data);
}

export async function listAIToolInvocations(params?: {
    limit?: number;
    offset?: number;
    module?: string;
    tool_name?: string;
    status?: string;
}): Promise<API.AIToolInvocationList> {
    return request.get('/ai/tool-invocations', { params });
}

export async function aiAnalyzeArsenal(data: API.AIAnalyzeRequest | string): Promise<API.AIAnalysisResult> {
    const payload: API.AIAnalyzeRequest = typeof data === 'string' ? { type: 'poc', content: data } : data;
    return request.post('/ai/arsenal/analyze', payload, { timeout: 90000 });
}

export async function confirmCopilotAction(action: API.CopilotPendingAction, pageContext?: unknown): Promise<API.CopilotActionResult> {
    return request.post('/ai/actions/confirm', { action, page_context: pageContext || {} });
}

export async function getCopilotPromptProfiles(): Promise<API.CopilotPromptRegistry> {
    return request.get('/ai/copilot/prompts');
}

export function aiAnalyzeArsenalStream(
    data: API.AIAnalyzeRequest | string,
    callbacks: {
        onStatus?: (phase: string, message: string) => void;
        onToken?: (content: string) => void;
        onToolStart?: (toolName: string, args: string) => void;
        onToolEnd?: (toolName: string, result: string) => void;
        onResult?: (result: API.AIAnalysisResult) => void;
        onError?: (message: string) => void;
    },
): { abort: () => void } {
    const payload: API.AIAnalyzeRequest = typeof data === 'string' ? { type: 'poc', content: data } : data;
    const controller = new AbortController();
    let finishedNormally = false;

    void streamSSEPost('/api/v1/ai/arsenal/analyze/stream', payload, {
        signal: controller.signal,
        onEvent: (event, frame) => {
            switch (event) {
                case 'status':
                    callbacks.onStatus?.(String(frame.phase || ''), String(frame.message || ''));
                    break;
                case 'token':
                    callbacks.onToken?.(String(frame.content || ''));
                    break;
                case 'tool_start':
                    callbacks.onToolStart?.(String(frame.name || ''), String(frame.args || ''));
                    break;
                case 'tool_end':
                    callbacks.onToolEnd?.(String(frame.name || ''), String(frame.result || ''));
                    break;
                case 'result':
                    finishedNormally = true;
                    callbacks.onResult?.(frame as unknown as API.AIAnalysisResult);
                    break;
                case 'error':
                    finishedNormally = true;
                    callbacks.onError?.(String(frame.message || 'Stream error'));
                    break;
            }
        },
        onError: (message) => {
            finishedNormally = true;
            callbacks.onError?.(message);
        },
        onComplete: () => {
            if (!finishedNormally) {
                callbacks.onError?.('流式传输意外断开');
            }
        },
    });

    return { abort: () => controller.abort() };
}

export interface CopilotChatStreamPayload {
    messages: Array<{ role: 'user' | 'assistant' | 'system'; content: string }>;
    page_context: unknown;
}

export interface CopilotChatStreamCallbacks {
    onToken?: (content: string) => void;
    onToolStart?: (data: { id?: string; name?: string; args?: string }) => void;
    onToolEnd?: (data: { id?: string; status?: string; result?: string; duration_ms?: number }) => void;
    onPendingAction?: (action: API.CopilotPendingAction) => void;
    onServerError?: (message: string) => void;
    onOpenError?: (status: number, bodyText: string) => void;
    onNetworkError?: (message: string) => void;
}

export async function streamCopilotChat(
    payload: CopilotChatStreamPayload,
    callbacks: CopilotChatStreamCallbacks,
    signal?: AbortSignal,
): Promise<boolean> {
    let openedOk = true;
    await streamSSEPost('/api/v1/ai/chat', payload, {
        signal,
        onOpenError: (status, bodyText) => {
            openedOk = false;
            callbacks.onOpenError?.(status, bodyText);
        },
        onEvent: (event, data) => {
            switch (event) {
                case 'token':
                    callbacks.onToken?.(String(data.content || ''));
                    break;
                case 'tool_start':
                    callbacks.onToolStart?.({
                        id: typeof data.id === 'string' ? data.id : undefined,
                        name: typeof data.name === 'string' ? data.name : undefined,
                        args: typeof data.args === 'string' ? data.args : undefined,
                    });
                    break;
                case 'tool_end':
                    callbacks.onToolEnd?.({
                        id: typeof data.id === 'string' ? data.id : undefined,
                        status: typeof data.status === 'string' ? data.status : undefined,
                        result: typeof data.result === 'string' ? data.result : undefined,
                        duration_ms: typeof data.duration_ms === 'number' ? data.duration_ms : undefined,
                    });
                    break;
                case 'pending_action':
                    callbacks.onPendingAction?.(data as unknown as API.CopilotPendingAction);
                    break;
                case 'error':
                    callbacks.onServerError?.(String(data.message || '未知错误'));
                    break;
            }
        },
        onError: (message) => {
            openedOk = false;
            callbacks.onNetworkError?.(message);
        },
    });
    return openedOk;
}

export async function getAIConfig(): Promise<API.AIConfig> {
    return request.get('/ai/config');
}

export async function saveAIConfig(data: API.AIConfig): Promise<API.AIConfig> {
    return request.put('/ai/config', data);
}

export async function listAIModels(params?: { base_url?: string; api_key?: string }): Promise<{ models: API.AIModelInfo[] }> {
    return request.get('/ai/models', { params });
}

export async function testAIConnection(): Promise<{ success: boolean; response?: string; error?: string; elapsed_ms: number; base_url: string; model: string }> {
    return request.post('/ai/test', {}, { timeout: 60000 });
}
