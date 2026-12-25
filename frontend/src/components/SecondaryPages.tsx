import { useEffect, useState } from 'react';
import { Check, CheckCircle2, Copy, Download, ExternalLink, Upload } from 'lucide-react';
import { api } from '../api';
import type {
  AuditLogRow,
  ComplianceControlRow,
  HealthStatus,
  RemediationEntry,
  ResourceRow,
  ScanDiffResult,
  ScanRecord,
} from '../types';

export function ResourcesPage({ resources }: { resources: ResourceRow[] }) {
  return (
    <div className="card">
      <div className="card-header">
        <h2 className="card-title">Discovered Cloud Storage Buckets ({resources.length})</h2>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Bucket Name</th>
              <th>Status</th>
              <th>Open Findings</th>
              <th>Labels</th>
              <th>Failed Checks</th>
              <th>Console</th>
            </tr>
          </thead>
          <tbody>
            {resources.map((r) => (
              <tr key={r.resource_id}>
                <td className="mono" style={{ fontWeight: 600 }}>{r.resource_name}</td>
                <td><span className={`badge badge-${r.max_severity}`}>{r.max_severity}</span></td>
                <td>{r.open_findings_count}</td>
                <td>
                  {Object.entries(r.labels || {}).map(([k, v]) => (
                    <span key={k} className="badge badge-LOW" style={{ marginRight: 4 }}>
                      {k}={v}
                    </span>
                  ))}
                </td>
                <td className="mono" style={{ fontSize: 11 }}>{r.failed_checks.join(', ') || 'None'}</td>
                <td>
                  <a href={r.console_url} target="_blank" rel="noreferrer" style={{ color: '#1d4ed8' }}>
                    <ExternalLink size={14} />
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function RemediationQueuePage({
  items,
  onApprove,
  busy,
}: {
  items: RemediationEntry[];
  onApprove: (id: string, decision: 'approve' | 'reject') => void;
  busy: boolean;
}) {
  const [copied, setCopied] = useState<string | null>(null);
  const copy = async (cmd: string) => {
    await navigator.clipboard.writeText(cmd);
    setCopied(cmd);
    setTimeout(() => setCopied(null), 1500);
  };

  return (
    <div className="card">
      <div className="card-header">
        <h2 className="card-title">Human-Reviewed Remediation Queue ({items.length})</h2>
        <span className="badge badge-VERIFIED">Auto-Execute Disabled by Design</span>
      </div>
      {items.length === 0 ? (
        <div className="empty-state">
          No remediations drafted yet. Open any finding and click <strong>Draft Remediation</strong>.
        </div>
      ) : (
        items.map((r) => (
          <div
            key={r.id}
            style={{ border: '1px solid #e2e8f0', borderRadius: 8, padding: 14, marginBottom: 12 }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <div>
                <code className="mono" style={{ fontWeight: 600 }}>{r.legacy_finding_id}</code>{' '}
                {r.severity && <span className={`badge badge-${r.severity}`}>{r.severity}</span>}
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                <span className={`badge ${r.validation_passed ? 'badge-PASS' : 'badge-FAIL'}`}>
                  Validator: {r.validation_passed ? 'PASS' : 'FAIL'}
                </span>
                <span className={`badge badge-${r.approval_status}`}>{r.approval_status}</span>
              </div>
            </div>
            {r.proposal.cli_commands.map((c, idx) => (
              <div key={idx} style={{ marginTop: 8 }}>
                <pre className="code-block">{c.command}</pre>
                <button className="btn btn-sm" onClick={() => copy(c.command)}>
                  {copied === c.command ? <><Check size={12} /> Copied</> : <><Copy size={12} /> Copy Command</>}
                </button>
              </div>
            ))}
            {r.approval_status === 'PENDING_REVIEW' && (
              <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                <button
                  className="btn btn-primary btn-sm"
                  onClick={() => onApprove(r.id, 'approve')}
                  disabled={busy || !r.validation_passed}
                >
                  <CheckCircle2 size={13} /> Approve Manual Apply
                </button>
                <button className="btn btn-danger btn-sm" onClick={() => onApprove(r.id, 'reject')} disabled={busy}>
                  Reject
                </button>
              </div>
            )}
          </div>
        ))
      )}
    </div>
  );
}

export function CompliancePage({ controls }: { controls: ComplianceControlRow[] }) {
  const [tab, setTab] = useState<'official' | 'bp'>('official');
  const shown = controls.filter((c) => (tab === 'official' ? c.is_official_cis : !c.is_official_cis));

  return (
    <div className="card">
      <div className="card-header">
        <h2 className="card-title">Compliance Control Matrix</h2>
        <div className="tabs">
          <button
            className={`tab-btn ${tab === 'official' ? 'active' : ''}`}
            onClick={() => setTab('official')}
          >
            Official CIS v2.0 / v3.0
          </button>
          <button
            className={`tab-btn ${tab === 'bp' ? 'active' : ''}`}
            onClick={() => setTab('bp')}
          >
            Extended GCP Best Practices
          </button>
        </div>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Control</th>
              <th>Status</th>
              <th>Title &amp; Crosswalk</th>
              <th>Open</th>
              <th>Resolved</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((c) => (
              <tr key={c.control_id}>
                <td className="mono nowrap" style={{ fontWeight: 600 }}>{c.control_id}</td>
                <td><span className={`badge badge-${c.status}`}>{c.status}</span></td>
                <td>
                  <div style={{ fontWeight: 500 }}>{c.title}</div>
                  <div style={{ fontSize: 12, color: '#64748b' }}>{c.description}</div>
                  {c.crosswalk_refs?.legacy_readme_ids && (
                    <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>
                      Legacy v1 ID: {c.crosswalk_refs.legacy_readme_ids.join(', ')}
                      {c.crosswalk_refs.cwe ? ` · CWE: ${c.crosswalk_refs.cwe.join(', ')}` : ''}
                      {c.crosswalk_refs.mitre_attack ? ` · ATT&CK: ${c.crosswalk_refs.mitre_attack.join(', ')}` : ''}
                    </div>
                  )}
                </td>
                <td>{c.open_count}</td>
                <td style={{ color: '#047857', fontWeight: 600 }}>{c.resolved_count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function ScansDiffPage({
  scans,
  onOpenImport,
}: {
  scans: ScanRecord[];
  onOpenImport: () => void;
}) {
  const [base, setBase] = useState(scans[scans.length - 1]?.scan_id || '');
  const [target, setTarget] = useState(scans[0]?.scan_id || '');
  const [diff, setDiff] = useState<ScanDiffResult | null>(null);

  useEffect(() => {
    if (!base && scans.length > 0) setBase(scans[scans.length - 1].scan_id);
    if (!target && scans.length > 0) setTarget(scans[0].scan_id);
  }, [scans, base, target]);

  useEffect(() => {
    if (base && target) {
      api.scanDiff(base, target).then(setDiff).catch(() => setDiff(null));
    }
  }, [base, target]);

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <h2 className="card-title">Scan History ({scans.length})</h2>
          <button className="btn btn-primary btn-sm" onClick={onOpenImport}>
            <Upload size={14} /> Import v1 Scan JSON
          </button>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Date</th>
                <th>Scanner</th>
                <th>Status</th>
                <th>Total</th>
                <th>C / H / M / L</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.scan_id}>
                  <td>{new Date(s.started_at).toLocaleString()}</td>
                  <td className="mono">{s.scanner_name} {s.scanner_version}</td>
                  <td><span className="badge badge-PASS">{s.status}</span></td>
                  <td><strong>{s.total_findings}</strong></td>
                  <td className="mono nowrap">
                    {s.severity_counts.CRITICAL || 0} / {s.severity_counts.HIGH || 0} /{' '}
                    {s.severity_counts.MEDIUM || 0} / {s.severity_counts.LOW || 0}
                  </td>
                  <td style={{ fontSize: 12, color: '#64748b' }}>{s.fixture_source || 'live'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {scans.length >= 2 && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Compare Two Scans (Before vs After)</h2>
          </div>
          <div className="filter-bar">
            <label style={{ fontSize: 12, color: '#64748b' }}>Base:</label>
            <select className="select" value={base} onChange={(e) => setBase(e.target.value)}>
              {scans.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>
                  {new Date(s.started_at).toLocaleDateString()} — {s.total_findings} findings
                </option>
              ))}
            </select>
            <label style={{ fontSize: 12, color: '#64748b' }}>Target:</label>
            <select className="select" value={target} onChange={(e) => setTarget(e.target.value)}>
              {scans.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>
                  {new Date(s.started_at).toLocaleDateString()} — {s.total_findings} findings
                </option>
              ))}
            </select>
          </div>
          {diff && (
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
              <span className="badge badge-OPEN">New: {diff.counts.new}</span>
              <span className="badge badge-RESOLVED">Resolved: {diff.counts.resolved}</span>
              <span className="badge badge-MEDIUM">Persistent: {diff.counts.persistent}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function ReportsAuditPage({
  logs,
  health,
}: {
  logs: AuditLogRow[];
  health: HealthStatus | null;
}) {
  const [preview, setPreview] = useState<string>('');
  const [filename, setFilename] = useState<string>('report.md');

  const generate = async (format: 'markdown' | 'json') => {
    const res = await api.exportReport(format);
    setFilename(res.filename);
    setPreview(typeof res.content === 'string' ? res.content : JSON.stringify(res.content, null, 2));
  };

  const download = () => {
    const blob = new Blob([preview], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <h2 className="card-title">Security Posture Reports &amp; Runtime Config</h2>
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn btn-primary btn-sm" onClick={() => void generate('markdown')}>
              Generate Markdown
            </button>
            <button className="btn btn-sm" onClick={() => void generate('json')}>
              Generate JSON
            </button>
            {preview && (
              <button className="btn btn-ai btn-sm" onClick={download}>
                <Download size={13} /> Download
              </button>
            )}
          </div>
        </div>
        {health && (
          <div className="kv-grid" style={{ marginBottom: 12 }}>
            <div className="kv-key">Database Backend</div><div className="mono">{health.database_backend}</div>
            <div className="kv-key">AI Provider / Model</div><div className="mono">{health.ai_provider} / {health.ai_model}</div>
            <div className="kv-key">Embedding Model</div><div className="mono">{health.embedding_model}</div>
            <div className="kv-key">Knowledge Chunks</div><div>{health.knowledge_chunks}</div>
            <div className="kv-key">Auth Mode</div><div className="mono">{health.auth_mode}</div>
          </div>
        )}
        {preview && <pre className="json-box" style={{ maxHeight: 280 }}>{preview}</pre>}
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Immutable Audit Log ({logs.length})</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((l) => (
                <tr key={l.id}>
                  <td className="nowrap" style={{ fontSize: 12 }}>{new Date(l.created_at).toLocaleString()}</td>
                  <td className="mono nowrap" style={{ fontSize: 12 }}>{l.actor}</td>
                  <td>
                    <span className={`badge ${l.action.includes('BLOCKED') ? 'badge-BLOCKED' : 'badge-VERIFIED'}`}>
                      {l.action}
                    </span>
                  </td>
                  <td className="mono nowrap" style={{ fontSize: 12 }}>{l.target_type}</td>
                  <td className="mono details-wrap" style={{ fontSize: 11, color: '#64748b' }}>
                    {JSON.stringify(l.metadata)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
