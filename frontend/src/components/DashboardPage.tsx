import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ShieldCheck, Sparkles, Upload } from 'lucide-react';
import type { DashboardData, HealthStatus } from '../types';

const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#b91c1c',
  HIGH: '#c2410c',
  MEDIUM: '#b45309',
  LOW: '#475569',
};

interface Props {
  data: DashboardData;
  health: HealthStatus | null;
  onSelectFinding: (id: string) => void;
  onImportCleanDemo: () => void;
  onOpenImport: () => void;
  busy: boolean;
}

export function DashboardPage({
  data,
  health,
  onSelectFinding,
  onImportCleanDemo,
  onOpenImport,
  busy,
}: Props) {
  const { summary, posture_trend, severity_counts, top_risk_findings } = data;
  const donutData = Object.entries(severity_counts)
    .filter(([, value]) => value > 0)
    .map(([name, value]) => ({ name, value }));

  const hasFixture = posture_trend.some((p) => Boolean(p.fixture_source));

  return (
    <div>
      {hasFixture && (
        <div className="banner warn" id="fixture-notice-banner">
          <span>
            Showing sample baseline fixtures matching your reported <strong>7 → 3</strong> counts on{' '}
            <code className="mono">{data.project_id}</code>. Import your raw GCP scan JSON anytime to replace or extend history.
          </span>
          <div style={{ display: 'flex', gap: 8, flexShrink: 0, flexWrap: 'wrap' }}>
            <button className="btn btn-sm" id="btn-import-clean-demo" onClick={onImportCleanDemo} disabled={busy}>
              <ShieldCheck size={14} /> Simulate Clean 0 Scan
            </button>
            <button className="btn btn-sm" id="btn-open-import-banner" onClick={onOpenImport}>
              <Upload size={14} /> Import JSON
            </button>
          </div>
        </div>
      )}

      {health?.ai_provider === 'offline_fallback' && (
        <div className="banner" id="ai-mode-banner">
          <span>
            <Sparkles size={14} style={{ verticalAlign: -2, marginRight: 6, color: '#0f766e' }} />
            AI Engine is running in honest <strong>offline_fallback</strong> mode (deterministic local templates, zero external API calls). Set{' '}
            <code className="mono">AI_PROVIDER=gemini</code> + <code className="mono">GEMINI_API_KEY</code> to enable live{' '}
            <code className="mono">gemini-helium</code> reasoning.
          </span>
          <span className="badge badge-VERIFIED">{health.database_backend}</span>
        </div>
      )}

      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label">Open Findings</div>
          <div className="kpi-value" id="kpi-open-findings">{summary.open_findings}</div>
          <div className="kpi-sub">
            {summary.critical_findings} critical · {summary.high_findings} high
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Verified Resolved</div>
          <div className="kpi-value" id="kpi-resolved-findings" style={{ color: '#047857' }}>
            {summary.resolved_findings}
          </div>
          <div className="kpi-sub">Across {summary.total_scans} recorded scan(s)</div>
        </div>
        <div className="card">
          <div className="kpi-label">Control Pass Rate</div>
          <div className="kpi-value" id="kpi-compliance-pct">{summary.compliance_pct}%</div>
          <div className="kpi-sub">Official CIS + extended best practices</div>
        </div>
        <div className="card">
          <div className="kpi-label">Avg Open Risk Score</div>
          <div className="kpi-value" id="kpi-avg-risk">{summary.average_risk_score}</div>
          <div className="kpi-sub">Out of 100 · {summary.resources_scanned} bucket(s)</div>
        </div>
      </div>

      <div className="charts-grid">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Security Posture Trend (Total Findings per Scan)</h2>
            <span className="badge badge-VERIFIED">Deterministic History</span>
          </div>
          <div style={{ width: '100%', height: 260 }}>
            <ResponsiveContainer>
              <AreaChart data={posture_trend} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="findingsFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#1d4ed8" stopOpacity={0.22} />
                    <stop offset="95%" stopColor="#1d4ed8" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="label" tick={{ fill: '#64748b', fontSize: 12 }} />
                <YAxis allowDecimals={false} tick={{ fill: '#64748b', fontSize: 12 }} />
                <Tooltip
                  contentStyle={{
                    borderRadius: 8,
                    border: '1px solid #e2e8f0',
                    boxShadow: '0 4px 12px rgba(15,23,42,0.08)',
                    fontSize: 12,
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="total_findings"
                  name="Findings"
                  stroke="#1d4ed8"
                  strokeWidth={2.5}
                  fill="url(#findingsFill)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Open Severity Mix</h2>
          </div>
          {donutData.length === 0 ? (
            <div className="empty-state" style={{ paddingTop: 72 }}>
              <ShieldCheck size={32} color="#047857" />
              <div style={{ marginTop: 8, fontWeight: 600, color: '#047857' }}>All clear — 0 open findings</div>
            </div>
          ) : (
            <div style={{ width: '100%', height: 260, display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
              <ResponsiveContainer>
                <PieChart>
                  <Pie
                    data={donutData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={56}
                    outerRadius={86}
                    paddingAngle={3}
                    isAnimationActive={false}
                  >
                    {donutData.map((entry) => (
                      <Cell key={entry.name} fill={SEV_COLORS[entry.name] || '#64748b'} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
              <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', fontSize: 12 }}>
                {donutData.map((d) => (
                  <span key={d.name} style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                    <span
                      style={{
                        width: 10,
                        height: 10,
                        borderRadius: '50%',
                        background: SEV_COLORS[d.name] || '#64748b',
                      }}
                    />
                    {d.name}: <strong>{d.value}</strong>
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Top Open Findings by Deterministic Risk Score</h2>
        </div>
        {top_risk_findings.length === 0 ? (
          <div className="empty-state">No open findings remaining on {data.project_id}.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>Bucket</th>
                  <th>Finding</th>
                  <th>Control</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {top_risk_findings.map((f) => (
                  <tr key={f.id} className="clickable" onClick={() => onSelectFinding(f.id)}>
                    <td><span className={`badge badge-${f.severity}`}>{f.severity}</span></td>
                    <td><strong>{f.risk_score}</strong>/100</td>
                    <td className="mono">{f.resource_name}</td>
                    <td>{f.title}</td>
                    <td>
                      <code className="mono">{f.control_id}</code>{' '}
                      <span style={{ fontSize: 11, color: '#64748b' }}>
                        {f.is_official_cis ? 'CIS' : 'BP'}
                      </span>
                    </td>
                    <td><span className={`badge badge-${f.status}`}>{f.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
