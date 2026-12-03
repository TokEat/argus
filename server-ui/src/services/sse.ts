import { getAuthToken } from '../utils/session';
import { handleUnauthorizedStatus } from './request';

export interface SSEStreamHandlers {
    onEvent: (event: string, data: Record<string, unknown>) => void;
    onOpenError?: (status: number, bodyText: string) => void;
    onError?: (message: string) => void;
    onComplete?: () => void;
    signal?: AbortSignal;
}

export async function streamSSEPost(
    url: string,
    payload: unknown,
    handlers: SSEStreamHandlers,
): Promise<void> {
    const token = getAuthToken();
    try {
        const resp = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(token ? { Authorization: `Bearer ${token}` } : {}),
            },
            body: JSON.stringify(payload),
            signal: handlers.signal,
        });

        if (resp.status === 401) {
            handleUnauthorizedStatus(token);
        }

        if (!resp.ok || !resp.body) {
            const text = await resp.text().catch(() => '');
            if (handlers.onOpenError) {
                handlers.onOpenError(resp.status, text);
            } else {
                handlers.onError?.(text || `HTTP ${resp.status}`);
            }
            return;
        }

        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        let currentEvent = '';

        const consumeLine = (rawLine: string) => {
            const line = rawLine.replace(/\r$/, '');
            if (line === '') {
                currentEvent = '';
                return;
            }
            if (line.startsWith('event: ')) {
                currentEvent = line.slice(7).trim();
                return;
            }
            if (line.startsWith('data: ') && currentEvent) {
                const eventName = currentEvent;
                currentEvent = '';
                const jsonStr = line.slice(6);
                try {
                    const data = JSON.parse(jsonStr) as Record<string, unknown>;
                    handlers.onEvent(eventName, data);
                } catch (err) {
                    console.error('Failed to parse SSE data:', jsonStr, err);
                }
            }
        };

        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split('\n');
            buffer = lines.pop() || '';
            for (const line of lines) {
                consumeLine(line);
            }
        }

        const trailing = decoder.decode();
        if (trailing) buffer += trailing;
        if (buffer) {
            for (const line of buffer.split('\n')) {
                consumeLine(line);
            }
        }

        handlers.onComplete?.();
    } catch (err: unknown) {
        if ((err as Error)?.name !== 'AbortError') {
            handlers.onError?.(err instanceof Error ? err.message : 'Stream failed');
        }
    }
}
