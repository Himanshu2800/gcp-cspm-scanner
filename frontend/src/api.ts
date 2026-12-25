import type {
  AuditLogRow,
  ChatResponse,
  ComplianceControlRow,
  DashboardData,
  FindingDetail,
  FindingSummary,
  HealthStatus,
  RemediationEntry,
  ResourceRow,
  ScanDiffResult,
  ScanRecord,
} from './types';

const BASE = '/api/v1';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(sessionStorage.getItem('cspm_token')
        ? { Authorization: `Bearer ${sessionStorage.getItem('cspm_token')}` }
        : {}),
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      message = err.detail || message;
    } catch {
      // ignore parse errors
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<HealthStatus>('/health'),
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
  importScan: (report: unknown) =>
    request<ScanRecord>('/scans/import', { method: 'POST', body: JSON.stringify({ report }) }),
  importCleanDemo: () => request<ScanRecord>('/scans/import-clean-demo', { method: 'POST' }),
  triggerLiveScan: () => request<ScanRecord>('/scans', { method: 'POST', body: JSON.stringify({}) }),
  exportReport: (format: 'markdown' | 'json') =>
    request<{ format: string; filename: string; content: unknown }>(`/reports/export?format=${format}`, {
      method: 'POST',
    }),
  auditLogs: () => request<{ logs: AuditLogRow[] }>('/audit-logs'),
};
