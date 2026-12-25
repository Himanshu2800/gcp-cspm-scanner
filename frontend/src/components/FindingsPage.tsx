import { useMemo, useState } from 'react';
import { Sparkles } from 'lucide-react';
import type { FindingSummary } from '../types';

interface Props {
  findings: FindingSummary[];
  onSelectFinding: (id: string) => void;
}

export function FindingsPage({ findings, onSelectFinding }: Props) {
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (severity && f.severity !== severity) return false;
      if (status && f.status !== status) return false;
      if (q) {
        return (
          f.title.toLowerCase().includes(q) ||
          f.resource_name.toLowerCase().includes(q) ||
          f.legacy_finding_id.toLowerCase().includes(q) ||
          f.control_id.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [findings, search, severity, status]);

  const barColor = (score: number) =>
    score >= 70 ? '#b91c1c' : score >= 45 ? '#b45309' : '#334155';

  return (
    <div className="card">
      <div className="card-header">
        <h2 className="card-title">Security Findings Inventory ({filtered.length})</h2>
        <span className="badge badge-VERIFIED">Click any row for Evidence vs AI Analysis</span>
      </div>

      <div className="filter-bar">
        <input
          id="findings-search"
          className="input input-search"
          placeholder="Search bucket, finding ID, title, or control..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          id="findings-severity-filter"
          className="select"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="">All severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select
          id="findings-status-filter"
          className="select"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="">All statuses</option>
          <option value="OPEN">OPEN</option>
          <option value="TRIAGED">TRIAGED</option>
          <option value="REMEDIATION_PROPOSED">REMEDIATION_PROPOSED</option>
          <option value="VERIFICATION_PENDING">VERIFICATION_PENDING</option>
          <option value="RESOLVED">RESOLVED</option>
        </select>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Risk Score</th>
              <th>Finding</th>
              <th>Bucket</th>
              <th>Control</th>
              <th>Status</th>
              <th>AI</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((f) => (
              <tr key={f.id} className="clickable" onClick={() => onSelectFinding(f.id)}>
                <td><span className={`badge badge-${f.severity}`}>{f.severity}</span></td>
                <td>
                  <div className="risk-meter">
                    <div className="risk-bar">
                      <div
                        className="risk-bar-fill"
                        style={{ width: `${Math.min(f.risk_score, 100)}%`, background: barColor(f.risk_score) }}
                      />
                    </div>
                    <strong>{f.risk_score}</strong>
                  </div>
                </td>
                <td>
                  <div style={{ fontWeight: 500 }}>{f.title}</div>
                  <div className="mono" style={{ fontSize: 11, color: '#64748b' }}>{f.legacy_finding_id}</div>
                </td>
                <td className="mono">{f.resource_name}</td>
                <td>
                  <code className="mono">{f.control_id}</code>
                  <div style={{ fontSize: 11, color: '#64748b' }}>
                    {f.is_official_cis ? 'Official CIS' : 'Best Practice'}
                  </div>
                </td>
                <td><span className={`badge badge-${f.status}`}>{f.status}</span></td>
                <td>
                  {f.has_ai_analysis ? (
                    <span className="badge badge-AI"><Sparkles size={11} /> Analyzed</span>
                  ) : (
                    <span style={{ color: '#94a3b8', fontSize: 12 }}>—</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
