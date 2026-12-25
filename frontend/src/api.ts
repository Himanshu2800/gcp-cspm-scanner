import type {
  AuditLogRow,
  AuthActor,
  ChatResponse,
  ComplianceControlRow,
  DashboardData,
  FindingDetail,
  FindingSummary,
  HealthStatus,
  LoginResponse,
  RemediationEntry,
  ResourceRow,
  ScanDiffResult,
  ScanRecord,
} from './types';

const BASE = '/api/v1';
const TOKEN_KEY = 'cspm_jwt_token';

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export function getToken(): string | null {
  try {
    return window.sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string): void {
  try {
    window.sessionStorage.setItem(TOKEN_KEY, token);
  } catch {
    // ignore storage errors
  }
}

export function clearToken(): void {
  try {
    window.sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore storage errors
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string> | undefined) ?? {}),
  };
  if (token && !headers.Authorization) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers,
  });
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      message = err.detail || message;
    } catch {
      // ignore parse errors
    }
    throw new ApiError(res.status, message);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<HealthStatus>('/health'),
  me: () => request<AuthActor>('/auth/me'),
  login: (email: string, password: string) =>
    request<LoginResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  dashboard: () => request<DashboardData>('/dashboard'),
  resources: () => request<{ resources: ResourceRow[] }>('/resources'),
  findings: (params?: { severity?: string; status?: string; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.status) qs.set('status', params.status);
    if (params?.search) qs.set('search', params.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ findings: FindingSummary[] }>(`/findings${suffix}`);
  },
  finding: (id: string) => request<FindingDetail>(`/findings/${id}`),
  analyzeFinding: (id: string, force = false) =>
    request<{ cached: boolean; validation_passed: boolean }>(`/ai/analyze/${id}?force_refresh=${force}`, {
      method: 'POST',
    }),
  draftRemediation: (id: string) =>
    request<RemediationEntry>(`/ai/remediation/${id}`, { method: 'POST' }),
  remediations: () => request<{ remediations: RemediationEntry[] }>('/remediations'),
  decideRemediation: (id: string, decision: 'approve' | 'reject', note: string) =>
    request<{ id: string; approval_status: string }>(`/remediations/${id}/approve`, {
      method: 'POST',
      body: JSON.stringify({ decision, note }),
    }),
  chat: (question: string, sessionId?: string | null) =>
    request<ChatResponse>('/ai/chat', {
      method: 'POST',
      body: JSON.stringify({ question, session_id: sessionId ?? undefined }),
    }),
  compliance: () => request<{ controls: ComplianceControlRow[] }>('/compliance'),
  scans: () => request<{ scans: ScanRecord[] }>('/scans'),
  scanDiff: (base: string, target: string) =>
    request<ScanDiffResult>(`/scans/diff?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`),
  importScan: (report: unknown, confirmResolveMissing = false) =>
    request<ScanRecord>('/scans/import', {
      method: 'POST',
      body: JSON.stringify({ report, confirm_resolve_missing: confirmResolveMissing }),
    }),
  importCleanDemo: () => request<ScanRecord>('/scans/import-clean-demo', { method: 'POST' }),
  triggerLiveScan: () => request<ScanRecord>('/scans', { method: 'POST', body: JSON.stringify({}) }),
  exportReport: (format: 'markdown' | 'json') =>
    request<{ format: string; filename: string; content: unknown }>(`/reports/export?format=${format}`, {
      method: 'POST',
    }),
  auditLogs: () => request<{ logs: AuditLogRow[] }>('/audit-logs'),
};
