import { useCallback, useEffect, useState } from 'react';
import {
  CheckSquare,
  Database,
  FileText,
  History,
  LayoutDashboard,
  MessageSquare,
  Play,
  Shield,
  ShieldAlert,
  Upload,
  Wrench,
} from 'lucide-react';
import { api } from './api';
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

  const flash = (kind: 'ok' | 'error', text: string) => {
    setToast({ kind, text });
    setTimeout(() => setToast(null), 4500);
  };

  const refreshAll = useCallback(async () => {
    const [h, d, f, r, rem, c, s, l] = await Promise.all([
      api.health(),
      api.dashboard(),
      api.findings(),
      api.resources(),
      api.remediations(),
      api.compliance(),
      api.scans(),
      api.auditLogs(),
    ]);
    setHealth(h);
    setDashboard(d);
    setFindings(f.findings);
    setResources(r.resources);
    setRemediations(rem.remediations);
    setControls(c.controls);
    setScans(s.scans);
    setLogs(l.logs);
  }, []);

  useEffect(() => {
    refreshAll().catch((err) => flash('error', `Failed to load API: ${(err as Error).message}`));
  }, [refreshAll]);

  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [page]);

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
      await api.importScan(parsed);
      setShowImport(false);
      setImportJson('');
      await refreshAll();
      flash('ok', 'Scan report imported, normalized, and diffed successfully.');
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
            <button className="btn btn-sm" id="btn-topbar-import" onClick={() => setShowImport(true)}>
              <Upload size={14} /> Import v1 JSON
            </button>
            <button className="btn btn-primary btn-sm" id="btn-run-scan" onClick={() => void handleLiveScan()} disabled={busy}>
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
        <div className="modal-backdrop" onClick={() => setShowImport(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h2 className="card-title" style={{ marginBottom: 8 }}>Import v1 Scanner JSON Report</h2>
            <p style={{ fontSize: 12, color: '#64748b', marginTop: 0 }}>
              Paste the JSON output from <code>python scanners/gcp_storage_scanner.py --output findings.json</code>.
            </p>
            <textarea
              className="textarea mono"
              style={{ width: '100%', minHeight: 200 }}
              placeholder='{"scan_metadata": {...}, "findings": [...]}'
              value={importJson}
              onChange={(e) => setImportJson(e.target.value)}
            />
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 12 }}>
              <button className="btn" onClick={() => setShowImport(false)}>Cancel</button>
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
