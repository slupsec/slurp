import { authorizedFetch } from '@/lib/api-auth';
import { API_BASE } from './api';

export interface SendRequest {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS' | 'TRACE';
  url: string;
  headers: Record<string, string>;
  body: string;
  timeout: number;
}
export type SendResult = {
  ok: true; status: number; statusText: string; duration: number; size: number;
  responseHeaders: Record<string, string>; setCookies: string[]; responseBody: string;
} | { ok: false; error: string };

// Keep the call shape shared by Replay, Flows, Intruder, Matrix and Scan.
export async function sendHttpRequest({ data }: { data: SendRequest }): Promise<SendResult> {
  try {
    const response = await authorizedFetch(`${API_BASE}/api/replay/send`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data), signal: AbortSignal.timeout(data.timeout + 5000),
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => null);
      throw new Error(detail?.error ?? `Request failed (${response.status})`);
    }
    return await response.json() as SendResult;
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : 'Request failed' };
  }
}

export const MAX_GROUP_SEND = 30;

export type GroupSendItem = SendResult & { sentOffsetMicros?: number | null };
export type GroupSendResult =
  | { ok: true; mode: string; spreadMicros: number | null; results: GroupSendItem[] }
  | { ok: false; error: string };

/**
 * Send 2–30 requests at the same moment for race-condition tests. The backend opens one
 * connection per request, writes all but the last byte, then releases the last bytes together.
 * Results come back in the same order as `requests`.
 */
export async function sendHttpGroup(requests: SendRequest[]): Promise<GroupSendResult> {
  const longest = Math.max(1000, ...requests.map((r) => r.timeout));
  try {
    const response = await authorizedFetch(`${API_BASE}/api/replay/send-group`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ requests }), signal: AbortSignal.timeout(longest + 10000),
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => null);
      throw new Error(detail?.error ?? `Request failed (${response.status})`);
    }
    return await response.json() as GroupSendResult;
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : 'Request failed' };
  }
}
