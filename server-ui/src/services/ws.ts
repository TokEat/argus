import { getAuthToken } from '../utils/session';

export interface ConnectWebSocketOptions {
    onReconnect?: () => void;
}

export function connectWebSocket(
    onMessage: (data: unknown) => void,
    onStatusChange?: (connected: boolean) => void,
    options?: ConnectWebSocketOptions,
): WebSocket {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';

    let reconnectDelay = 2000;
    const maxDelay = 30000;
    let destroyed = false;
    let lastEventId = 0;
    let openedOnce = false;
    let activeSocket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    function clearPendingReconnect(): void {
        if (reconnectTimer !== null) {
            clearTimeout(reconnectTimer);
            reconnectTimer = null;
        }
    }

    function connect(): WebSocket {
        const token = getAuthToken();
        const params = new URLSearchParams();
        if (token) params.set('token', token);
        if (lastEventId > 0) params.set('last_event_id', String(lastEventId));
        const url = `${protocol}//${window.location.host}/api/v1/ws?${params.toString()}`;
        const ws = new WebSocket(url);
        activeSocket = ws;

        ws.onopen = () => {
            if (destroyed || ws !== activeSocket) return;
            const reconnecting = openedOnce;
            openedOnce = true;
            reconnectDelay = 2000;
            onStatusChange?.(true);
            if (reconnecting) options?.onReconnect?.();
        };

        ws.onmessage = (event) => {
            if (destroyed || ws !== activeSocket) return;
            try {
                const data = JSON.parse(event.data);
                if (typeof data?.id === 'number') {
                    lastEventId = Math.max(lastEventId, data.id);
                }
                onMessage(data);
            } catch {
                // ignore malformed messages
            }
        };

        ws.onerror = () => {
            // 静默处理，onclose 会触发重连
        };

        ws.onclose = () => {
            if (ws !== activeSocket) return;
            onStatusChange?.(false);
            if (destroyed) return;
            clearPendingReconnect();
            const delay = reconnectDelay;
            reconnectDelay = Math.min(reconnectDelay * 1.5, maxDelay);
            reconnectTimer = setTimeout(() => {
                reconnectTimer = null;
                if (!destroyed) {
                    connect();
                }
            }, delay);
        };

        return ws;
    }

    const handle = connect();
    const initialClose = handle.close.bind(handle);
    handle.close = (code?: number, reason?: string) => {
        destroyed = true;
        clearPendingReconnect();
        const current = activeSocket;
        activeSocket = null;
        if (!current) return;
        if (current === handle) {
            initialClose(code, reason);
        } else {
            current.close(code, reason);
        }
    };

    return handle;
}
