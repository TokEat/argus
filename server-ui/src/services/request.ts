import axios from 'axios';
import type { AxiosInstance, AxiosRequestConfig, AxiosResponse } from 'axios';
import { clearExpiredToken, getAuthToken } from '../utils/session';

export interface RequestConfig extends AxiosRequestConfig {
    preserveErrorData?: boolean;
}

export interface TypedHttpClient {
    get<T = unknown>(url: string, config?: RequestConfig): Promise<T>;
    delete<T = unknown>(url: string, config?: RequestConfig): Promise<T>;
    post<T = unknown, D = unknown>(url: string, data?: D, config?: RequestConfig): Promise<T>;
    put<T = unknown, D = unknown>(url: string, data?: D, config?: RequestConfig): Promise<T>;
    patch<T = unknown, D = unknown>(url: string, data?: D, config?: RequestConfig): Promise<T>;
    request<T = unknown, D = unknown>(config: RequestConfig & { data?: D }): Promise<T>;
    interceptors: AxiosInstance['interceptors'];
    defaults: AxiosInstance['defaults'];
}

export class APIRequestError extends Error {
    readonly responseData: unknown;

    constructor(message: string, responseData: unknown) {
        super(message);
        this.name = 'APIRequestError';
        this.responseData = responseData;
    }
}

export function extractErrorMsg(err: unknown): string | null {
    if (!err) return null;
    if (typeof err === 'string') return err;
    if (err instanceof Error) return err.message;
    if (typeof err === 'object') {
        const obj = err as Record<string, unknown>;
        if (obj.errorFields) return null;
        if (obj.error) return String(obj.error);
        if (obj.message) return String(obj.message);
    }
    return String(err);
}

export function getErrorMessage(err: unknown, fallback = '请求失败'): string {
    return extractErrorMsg(err) || fallback;
}

export function handleUnauthorizedStatus(snapshotToken = ''): void {
    const currentToken = getAuthToken();
    const isStale401 = snapshotToken !== '' && currentToken !== '' && snapshotToken !== currentToken;
    if (!isStale401 && !window.location.pathname.includes('/login')) {
        clearExpiredToken();
        window.location.href = '/login';
    }
}

const rawRequest: AxiosInstance = axios.create({
    baseURL: '/api/v1',
    timeout: 30000,
    headers: { 'Content-Type': 'application/json' },
});

rawRequest.interceptors.request.use((config) => {
    const token = getAuthToken();
    (config as AxiosRequestConfig & { __authTokenSnapshot?: string }).__authTokenSnapshot = token;
    if (token) config.headers.Authorization = `Bearer ${token}`;
    return config;
}, (error) => Promise.reject(error));

rawRequest.interceptors.response.use((response: AxiosResponse) => response.data, (error) => {
    if (error.response?.status === 401) {
        const snapshotToken = ((error.config as AxiosRequestConfig & { __authTokenSnapshot?: string })?.__authTokenSnapshot || '') as string;
        handleUnauthorizedStatus(snapshotToken);
    }
    const data = error.response?.data;
    const message = typeof data === 'string' ? data.trim() : data?.error || data?.message || error.message;
    if ((error.config as RequestConfig | undefined)?.preserveErrorData) {
        return Promise.reject(new APIRequestError(String(message || '请求失败'), data));
    }
    return Promise.reject(message);
});

export async function downloadAuthorizedBlob(url: string): Promise<Blob> {
    const token = getAuthToken();
    try {
        const response = await axios.get<Blob>(url, {
            responseType: 'blob',
            headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        return response.data;
    } catch (error: unknown) {
        const status = (error as { response?: { status?: number } })?.response?.status;
        if (status === 401) {
            handleUnauthorizedStatus(token);
        }
        throw error;
    }
}

export function uploadAuthorizedFormData<T>(
    url: string,
    formData: FormData,
    onProgress?: (percent: number) => void,
    failureLabel = '上传失败',
): Promise<T> {
    const snapshotToken = getAuthToken();
    return new Promise<T>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', url);
        if (snapshotToken) {
            xhr.setRequestHeader('Authorization', `Bearer ${snapshotToken}`);
        }
        xhr.upload.onprogress = (event) => {
            if (event.lengthComputable && onProgress) {
                onProgress(Math.round((event.loaded / event.total) * 100));
            }
        };
        xhr.onload = () => {
            if (xhr.status === 401) {
                handleUnauthorizedStatus(snapshotToken);
            }
            try {
                const data = JSON.parse(xhr.responseText || '{}') as Record<string, unknown>;
                if (xhr.status >= 200 && xhr.status < 300) {
                    resolve(data as T);
                } else {
                    const detail = typeof data?.error === 'string'
                        ? data.error
                        : typeof data?.message === 'string'
                            ? data.message
                            : `${failureLabel} (${xhr.status})`;
                    reject(new Error(detail));
                }
            } catch {
                reject(new Error(`${failureLabel}: ${xhr.statusText || xhr.status}`));
            }
        };
        xhr.onerror = () => reject(new Error('网络错误'));
        xhr.send(formData);
    });
}

const request = rawRequest as unknown as TypedHttpClient;

export default request;
