import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  CheckSquare,
  Database,
  FileText,
  History,
  LayoutDashboard,
  Lock,
  LogOut,
  MessageSquare,
  Play,
  Shield,
  ShieldAlert,
  Upload,
  Wrench,
} from 'lucide-react';
import { ApiError, api, clearToken, getToken, setToken } from './api';
import { AssistantPage } from './components/AssistantPage';
import { DashboardPage } from './components/DashboardPage';
import { FindingDetailPage } from './components/FindingDetailPage';
import { FindingsPage } from './components/FindingsPage';
import {
  CompliancePage,
  RemediationQueuePage,
  ReportsAuditPage,
  ResourcesPage,
  ScansDiffPage,
} from './components/SecondaryPages';
import type {
  AuditLogRow,
  AuthActor,
  ComplianceControlRow,
  DashboardData,
  FindingDetail,
  FindingSummary,
  HealthStatus,
  RemediationEntry,
  ResourceRow,
  ScanRecord,
} from './types';

type PageKey =
  | 'dashboard'
  | 'resources'
  | 'findings'
  | 'finding-detail'
  | 'assistant'
  | 'remediations'
  | 'compliance'
  | 'scans'
  | 'reports';

export function App() {
  const [page, setPage] = useState<PageKey>('dashboard');
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [actor, setActor] = useState<AuthActor | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginError, setLoginError] = useState<string | null>(null);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [resources, setResources] = useState<ResourceRow[]>([]);
  const [remediations, setRemediations] = useState<RemediationEntry[]>([]);
  const [controls, setControls] = useState<ComplianceControlRow[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [logs, setLogs] = useState<AuditLogRow[]>([]);
  const [selectedDetail, setSelectedDetail] = useState<FindingDetail | null>(null);
  const [toast, setToast] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [importJson, setImportJson] = useState('');
  const [confirmResolveMissing, setConfirmResolveMissing] = useState(false);

  const flash = (kind: 'ok' | 'error', text: string) => {
    setToast({ kind, text });
    setTimeout(() => setToast(null), 4500);
  };

  const resetSessionData = useCallback(() => {
    setActor(null);
    setDashboard(null);
    setFindings([]);
    setResources([]);
    setRemediations([]);
    setControls([]);
    setScans([]);
    setLogs([]);
    setSelectedDetail(null);
  }, []);

  const refreshAll = useCallback(async () => {
    const h = await api.health();
    setHealth(h);

    let currentActor: AuthActor;
    try {
      currentActor = await api.me();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        clearToken();
        resetSessionData();
        setAuthChecked(true);
        return;
      }
      setAuthChecked(true);
      throw err;
    }

    setActor(currentActor);
    const [d, f, r, rem, c, s, l] = await Promise.all([
      api.dashboard(),
      api.findings(),
      api.resources(),
      api.remediations(),
      api.compliance(),
      api.scans(),
      currentActor.role === 'ADMIN' ? api.auditLogs() : Promise.resolve({ logs: [] as AuditLogRow[] }),
    ]);
    setDashboard(d);
    setFindings(f.findings);
    setResources(r.resources);
    setRemediations(rem.remediations);
    setControls(c.controls);
    setScans(s.scans);
    setLogs(l.logs);
    setAuthChecked(true);
  }, [resetSessionData]);

  useEffect(() => {
    refreshAll().catch((err) => {
      setAuthChecked(true);
      flash('error', `Failed to load API: ${(err as Error).message}`);
    });
  }, [refreshAll]);

  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [page]);

  const handleLoginSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLoginError(null);
    setBusy(true);
    try {
      const res = await api.login(loginEmail.trim(), loginPassword);
      setToken(res.access_token);
      setLoginPassword('');
      await refreshAll();
    } catch (err) {
      setLoginError((err as Error).message || 'Sign-in failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = () => {
    clearToken();
    resetSessionData();
    setLoginError(null);
    setPage('dashboard');
  };

  const openFinding = async (id: string) => {
    try {
      const detail = await api.finding(id);
      setSelectedDetail(detail);
      setPage('finding-detail');
    } catch (err) {
      flash('error', (err as Error).message);
    }
  };

  const handleAnalyze = async (force: boolean) => {
    if (!selectedDetail) return;
    setBusy(true);
    try {
      const res = await api.analyzeFinding(selectedDetail.id, force);
      setSelectedDetail(await api.finding(selectedDetail.id));
      await refreshAll();
      flash('ok', `AI analysis ready (${res.cached ? 'cache hit' : 'generated'}, validator=${res.validation_passed ? 'PASS' : 'FLAGGED'}).`);
    } catch (err) {
      flash('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleDraftRemediation = async () => {
    if (!selectedDetail) return;
    setBusy(true);
    try {
      await api.draftRemediation(selectedDetail.id);
      setSelectedDetail(await api.finding(selectedDetail.id));
      await refreshAll();
      flash('ok', 'Human-reviewed remediation draft created (auto-execute disabled).');
    } catch (err) {
      flash('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleApproveRemediation = async (id: string, decision: 'approve' | 'reject') => {
    setBusy(true);
    try {
      await api.decideRemediation(id, decision, decision === 'approve' ? 'Approved via dashboard' : 'Rejected');
      if (selectedDetail) setSelectedDetail(await api.finding(selectedDetail.id));
      await refreshAll();
      flash('ok', `Remediation ${decision === 'approve' ? 'approved for manual apply' : 'rejected'}.`);
    } catch (err) {
      flash('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleLiveScan = async () => {
    setBusy(true);
    try {
      await api.triggerLiveScan();
      await refreshAll();
      flash('ok', 'Live GCP scan completed.');
    } catch (err) {
      flash('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleImportCleanDemo = async () => {
    setBusy(true);
    try {
      await api.importCleanDemo();
      await refreshAll();
      flash('ok', 'Imported target clean 0-finding scan — posture transitioned to 0 open findings.');
    } catch (err) {
      flash('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleImportJson = async () => {
    setBusy(true);
    try {
      const parsed = JSON.parse(importJson);
      await api.importScan(parsed, confirmResolveMissing);
      setShowImport(false);
      setImportJson('');
      setConfirmResolveMissing(false);
      await refreshAll();
      flash(
        'ok',
        confirmResolveMissing
          ? 'Scan report imported with explicit ADMIN resolution override.'
          : 'Scan report imported without auto-resolving absent open findings.',
      );
    } catch (err) {
      flash('error', `Import failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const titles: Record<PageKey, string> = {
    dashboard: 'Security Overview',
    resources: 'Cloud Resources',
    findings: 'Security Findings',
    'finding-detail': 'Finding Investigation',
    assistant: 'AI Security Assistant',
    remediations: 'Remediation Queue',
    compliance: 'CIS & Best Practice Compliance',
    scans: 'Scan History & Diff',
    reports: 'Reports & Audit Logs',
  };

  if (!authChecked) {
    return (
      <div style={{ minHeight: '100vh', display: 'grid', placeItems: 'center', padding: 24 }}>
        <div className="card" style={{ maxWidth: 420, width: '100%', textAlign: 'center', padding: 28 }}>
          <Shield size={24} color="#1d4ed8" />
          <div style={{ marginTop: 10, fontWeight: 600 }}>Verifying session...</div>
        </div>
      </div>
    );
  }

  if (!actor) {
    const isIap = health?.auth_mode?.toLowerCase() === 'iap';
    return (
      <div style={{ minHeight: '100vh', display: 'grid', placeItems: 'center', padding: 24 }}>
        <div className="card" style={{ maxWidth: 440, width: '100%', padding: 28 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16 }}>
            <div className="brand-mark"><Shield size={18} /></div>
            <div>
              <div style={{ fontWeight: 700, fontSize: 16 }}>AI-Integrated GCP-CSPM</div>
              <div style={{ fontSize: 12, color: '#64748b' }}>
                Project <code className="mono">{health?.project_id || 'gcp-cspm-scanner-508611'}</code> · Auth: <code className="mono">{health?.auth_mode || 'jwt'}</code>
              </div>
            </div>
          </div>

          {toast && (
            <div className={`banner ${toast.kind === 'error' ? 'error' : 'ok'}`} style={{ marginBottom: 12 }}>
              <span>{toast.text}</span>
            </div>
          )}

          {isIap ? (
            <div>
              <div className="banner warn" style={{ marginBottom: 14 }}>
                <Lock size={15} style={{ flexShrink: 0 }} />
                <span>
                  This deployment requires Google Cloud Identity-Aware Proxy (IAP). Sign in through IAP or ensure the proxy forwards <code className="mono">X-Goog-IAP-JWT-Assertion</code>.
                </span>
              </div>
              <button className="btn btn-primary" style={{ width: '100%', justifyContent: 'center' }} onClick={() => void refreshAll()}>
                Retry IAP Session
              </button>
            </div>
          ) : (
            <form onSubmit={(e) => void handleLoginSubmit(e)} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <p style={{ margin: 0, fontSize: 13, color: '#475569' }}>
                Sign in with your configured CSPM account. Anonymous access is disabled by default.
              </p>
              {loginError && (
                <div className="banner error" id="login-error-banner">
                  <span>{loginError}</span>
                </div>
              )}
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12, fontWeight: 600 }}>
                Email
                <input
                  id="login-email"
                  type="email"
                  required
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  placeholder="admin@example.com"
                  style={{ padding: '8px 10px', borderRadius: 6, border: '1px solid #cbd5e1' }}
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12, fontWeight: 600 }}>
                Password
                <input
                  id="login-password"
                  type="password"
                  required
                  minLength={8}
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  placeholder="••••••••"
                  style={{ padding: '8px 10px', borderRadius: 6, border: '1px solid #cbd5e1' }}
                />
              </label>
              <button className="btn btn-primary" id="btn-login-submit" type="submit" disabled={busy} style={{ justifyContent: 'center' }}>
                <Lock size={14} /> {busy ? 'Signing in...' : 'Sign In'}
              </button>
            </form>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Shield size={18} /></div>
          <div>
            <div className="brand-title">GCP-CSPM AI</div>
            <div className="brand-sub">Deterministic + Guardrailed AI</div>
          </div>
        </div>

        <div className="nav-group">
          <div className="nav-group-label">Posture</div>
          <button className={`nav-btn ${page === 'dashboard' ? 'active' : ''}`} id="nav-dashboard" onClick={() => setPage('dashboard')}>
            <LayoutDashboard size={16} /> Overview
          </button>
          <button className={`nav-btn ${page === 'resources' ? 'active' : ''}`} id="nav-resources" onClick={() => setPage('resources')}>
            <Database size={16} /> Cloud Resources
          </button>
          <button className={`nav-btn ${page === 'findings' || page === 'finding-detail' ? 'active' : ''}`} id="nav-findings" onClick={() => setPage('findings')}>
            <ShieldAlert size={16} /> Findings
          </button>
          <button className={`nav-btn ${page === 'compliance' ? 'active' : ''}`} id="nav-compliance" onClick={() => setPage('compliance')}>
            <CheckSquare size={16} /> Compliance
          </button>
        </div>

        <div className="nav-group">
          <div className="nav-group-label">Intelligence &amp; Ops</div>
          <button className={`nav-btn ${page === 'assistant' ? 'active' : ''}`} id="nav-assistant" onClick={() => setPage('assistant')}>
            <MessageSquare size={16} /> AI Assistant
          </button>
          <button className={`nav-btn ${page === 'remediations' ? 'active' : ''}`} id="nav-remediations" onClick={() => setPage('remediations')}>
            <Wrench size={16} /> Remediation Queue
          </button>
          <button className={`nav-btn ${page === 'scans' ? 'active' : ''}`} id="nav-scans" onClick={() => setPage('scans')}>
            <History size={16} /> Scan History
          </button>
          <button className={`nav-btn ${page === 'reports' ? 'active' : ''}`} id="nav-reports" onClick={() => setPage('reports')}>
            <FileText size={16} /> Reports &amp; Audit
          </button>
        </div>

        <div className="sidebar-footer">
          <div className="mono" style={{ color: '#e2e8f0' }}>{health?.project_id || 'gcp-cspm-scanner-508611'}</div>
          <div>AI: {health?.ai_provider || '—'}</div>
          <div>KB Chunks: {health?.knowledge_chunks ?? '—'}</div>
          <div style={{ borderTop: '1px solid rgba(255,255,255,0.1)', marginTop: 8, paddingTop: 8, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <div style={{ minWidth: 0 }}>
              <div className="mono" style={{ color: '#f8fafc', fontSize: 11, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {actor.subject}
              </div>
              <div style={{ fontSize: 10, color: '#94a3b8' }}>Role: {actor.role}</div>
            </div>
            {getToken() && (
              <button className="btn btn-sm" id="btn-logout" style={{ padding: '4px 7px' }} onClick={handleLogout} title="Sign out">
                <LogOut size={12} />
              </button>
            )}
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title-block">
            <h1>{titles[page]}</h1>
            <div className="topbar-meta">
              <span>Project: <code className="mono">{health?.project_id || 'gcp-cspm-scanner-508611'}</code></span>
              <span>·</span>
              <span>Rules own detection · AI explains &amp; drafts</span>
            </div>
          </div>
          <div className="topbar-actions">
            <button
              className="btn btn-sm"
              id="btn-topbar-import"
              onClick={() => setShowImport(true)}
              disabled={actor.role !== 'ADMIN'}
              title={actor.role !== 'ADMIN' ? 'Requires ADMIN role' : 'Import v1 scanner JSON report'}
            >
              <Upload size={14} /> Import v1 JSON
            </button>
            <button
              className="btn btn-primary btn-sm"
              id="btn-run-scan"
              onClick={() => void handleLiveScan()}
              disabled={busy || actor.role === 'VIEWER'}
              title={actor.role === 'VIEWER' ? 'Requires ANALYST or ADMIN role' : 'Run live GCP scan'}
            >
              <Play size={14} /> Run Live Scan
            </button>
          </div>
        </header>

        <main className="content">
          {toast && (
            <div className={`banner ${toast.kind === 'error' ? 'error' : 'ok'}`} id="toast-banner">
              <span>{toast.text}</span>
            </div>
          )}

          {page === 'dashboard' && dashboard && (
            <DashboardPage
              data={dashboard}
              health={health}
              onSelectFinding={(id) => void openFinding(id)}
              onImportCleanDemo={() => void handleImportCleanDemo()}
              onOpenImport={() => setShowImport(true)}
              busy={busy}
            />
          )}
          {page === 'resources' && <ResourcesPage resources={resources} />}
          {page === 'findings' && (
            <FindingsPage findings={findings} onSelectFinding={(id) => void openFinding(id)} />
          )}
          {page === 'finding-detail' && selectedDetail && (
            <FindingDetailPage
              detail={selectedDetail}
              busy={busy}
              onBack={() => setPage('findings')}
              onAnalyze={(force) => void handleAnalyze(force)}
              onDraftRemediation={() => void handleDraftRemediation()}
              onApproveRemediation={(id, d) => void handleApproveRemediation(id, d)}
            />
          )}
          {page === 'assistant' && <AssistantPage />}
          {page === 'remediations' && (
            <RemediationQueuePage
              items={remediations}
              busy={busy}
              onApprove={(id, d) => void handleApproveRemediation(id, d)}
            />
          )}
          {page === 'compliance' && <CompliancePage controls={controls} />}
          {page === 'scans' && (
            <ScansDiffPage scans={scans} onOpenImport={() => setShowImport(true)} />
          )}
          {page === 'reports' && <ReportsAuditPage logs={logs} health={health} />}
        </main>
      </div>

      {showImport && (
        <div
          className="modal-backdrop"
          onClick={() => {
            setShowImport(false);
            setConfirmResolveMissing(false);
          }}
        >
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h2 className="card-title" style={{ marginBottom: 8 }}>Import v1 Scanner JSON Report</h2>
            <p style={{ fontSize: 12, color: '#64748b', marginTop: 0 }}>
              Paste the JSON output from <code>python scanners/gcp_storage_scanner.py --output findings.json</code>.
              Remediation strings inside imported files are ignored and rebuilt from canonical templates.
            </p>
            <textarea
              className="textarea mono"
              style={{ width: '100%', minHeight: 200 }}
              placeholder='{"scan_metadata": {...}, "findings": [...]}'
              value={importJson}
              onChange={(e) => setImportJson(e.target.value)}
            />
            <label style={{ display: 'flex', alignItems: 'flex-start', gap: 8, marginTop: 10, fontSize: 12, color: '#334155', cursor: 'pointer' }}>
              <input
                id="chk-confirm-resolve-missing"
                type="checkbox"
                checked={confirmResolveMissing}
                onChange={(e) => setConfirmResolveMissing(e.target.checked)}
                style={{ marginTop: 2 }}
              />
              <span>
                Mark absent open findings <strong>RESOLVED</strong> (explicit ADMIN override — leave unchecked unless this report covers every bucket).
              </span>
            </label>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 12 }}>
              <button
                className="btn"
                onClick={() => {
                  setShowImport(false);
                  setConfirmResolveMissing(false);
                }}
              >
                Cancel
              </button>
              <button className="btn btn-primary" onClick={() => void handleImportJson()} disabled={busy || !importJson.trim()}>
                Import &amp; Diff
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
