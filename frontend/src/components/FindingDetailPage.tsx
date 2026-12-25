import { useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react';
import type { FindingDetail } from '../types';

interface Props {
  detail: FindingDetail;
  busy: boolean;
  onBack: () => void;
  onAnalyze: (force: boolean) => void;
  onDraftRemediation: () => void;
  onApproveRemediation: (remId: string, decision: 'approve' | 'reject') => void;
}

export function FindingDetailPage({
  detail,
  busy,
  onBack,
  onAnalyze,
  onDraftRemediation,
  onApproveRemediation,
}: Props) {
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const rb = detail.risk_breakdown;
  const ai = detail.latest_ai_analysis;

  const copyCommand = async (cmd: string) => {
    await navigator.clipboard.writeText(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 1800);
  };

  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
        <button className="btn btn-sm" id="btn-back-findings" onClick={onBack}>
          <ArrowLeft size={14} /> Back to Findings
        </button>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-ai btn-sm" id="btn-analyze-ai" onClick={() => onAnalyze(Boolean(ai))} disabled={busy}>
            <Sparkles size={14} /> {ai ? 'Re-run AI Analysis' : 'Analyze with AI'}
          </button>
          <button className="btn btn-primary btn-sm" id="btn-draft-remediation" onClick={onDraftRemediation} disabled={busy}>
            <Wrench size={14} /> Draft Remediation
          </button>
        </div>
      </div>

      <div className="split-pane">
        {/* LEFT: VERIFIED DETERMINISTIC EVIDENCE */}
        <section className="card" id="verified-evidence-panel">
          <div className="panel-strip verified">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <ShieldAlert size={14} /> Verified Scanner Evidence (Deterministic)
            </span>
            <span className={`badge badge-${detail.severity}`}>{detail.severity}</span>
          </div>

          <h2 style={{ margin: '0 0 8px', fontSize: 17 }}>{detail.title}</h2>
          <p style={{ margin: '0 0 14px', color: '#475569' }}>{detail.description}</p>

          <div className="kv-grid">
            <div className="kv-key">Legacy Finding ID</div>
            <div className="mono">{detail.legacy_finding_id}</div>
            <div className="kv-key">Bucket Resource</div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <code className="mono">{detail.resource_name}</code>
              {detail.resource_url && (
                <a href={detail.resource_url} target="_blank" rel="noreferrer" style={{ color: '#1d4ed8', display: 'inline-flex' }}>
                  <ExternalLink size={13} />
                </a>
              )}
            </div>
            <div className="kv-key">Control Mapping</div>
            <div>
              <code className="mono">{detail.control_id}</code>{' '}
              <span className="badge badge-VERIFIED">
                {detail.is_official_cis ? 'Official CIS' : 'Extended Best Practice'}
              </span>
              {detail.legacy_control_id && detail.legacy_control_id !== detail.control_id && (
                <span style={{ fontSize: 11, color: '#64748b', marginLeft: 6 }}>
                  (v1 README label: {detail.legacy_control_id})
                </span>
              )}
            </div>
            <div className="kv-key">Lifecycle Status</div>
            <div><span className={`badge badge-${detail.status}`}>{detail.status}</span></div>
            <div className="kv-key">Composite Risk</div>
            <div>
              <strong>{detail.risk_score}/100</strong>
              <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>
                {rb.formula}: S={rb.severity_score}, E={rb.exposure_score}, A={rb.asset_criticality_score}
                {rb.criticality_is_unknown ? ' (unknown)' : ''}, D={rb.data_sensitivity_score}
                {rb.data_sensitivity_is_unknown ? ' (unknown)' : ''}, C={rb.compliance_impact_score}
              </div>
            </div>
          </div>

          <div className="section-label">Raw Evidence Metadata (Untrusted Input to AI)</div>
          <pre className="json-box">{JSON.stringify(detail.evidence, null, 2)}</pre>

          <div className="section-label">Static Scanner Remediation</div>
          <pre className="code-block">{detail.static_remediation}</pre>

          <div className="section-label">Longitudinal History</div>
          <ul className="detail-list">
            {detail.history.map((h, i) => (
              <li key={`${h.scan_id}-${i}`}>
                <span className="badge badge-LOW">{h.event_type}</span>{' '}
                {h.previous_status ? `${h.previous_status} → ` : ''}
                <strong>{h.new_status}</strong> ({new Date(h.recorded_at).toLocaleDateString()})
              </li>
            ))}
          </ul>
        </section>

        {/* RIGHT: AI ANALYSIS & REMEDIATION DRAFTS */}
        <section className="card" id="ai-analysis-panel">
          <div className="panel-strip ai">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Sparkles size={14} /> AI-Generated Analysis — Verify Before Acting
            </span>
            {ai && (
              <span className="badge badge-AI">
                {ai.provider} · {ai.model}
              </span>
            )}
          </div>

          {!ai ? (
            <div className="empty-state">
              <Sparkles size={28} color="#0f766e" />
              <div style={{ marginTop: 8, fontWeight: 500, color: '#0f172a' }}>No AI analysis cached yet</div>
              <p style={{ fontSize: 13 }}>
                Click <strong>Analyze with AI</strong> to generate a grounded explanation, known-facts vs unknowns split, and citations.
              </p>
            </div>
          ) : (
            <div>
              {ai.analysis.prompt_injection_detected && (
                <div className="banner error">
                  <AlertTriangle size={16} />
                  <span>Indirect prompt-injection text was detected in resource metadata and neutralized.</span>
                </div>
              )}

              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                <span className={`badge ${ai.validation_passed ? 'badge-PASS' : 'badge-FAIL'}`}>
                  Validator: {ai.validation_passed ? 'PASSED' : 'FLAGGED'}
                </span>
                <span className="badge badge-LOW">Priority: {ai.analysis.priority_recommendation}</span>
                <span className="badge badge-LOW">{ai.latency_ms} ms</span>
              </div>

              <p style={{ margin: '0 0 10px', fontWeight: 600 }}>{ai.analysis.summary}</p>

              <div className="section-label">Why It Is Dangerous</div>
              <p style={{ margin: 0, color: '#475569' }}>{ai.analysis.why_dangerous}</p>

              <div className="section-label">Known Verified Facts</div>
              <ul className="detail-list">
                {ai.analysis.known_facts.map((fact, idx) => <li key={idx}>{fact}</li>)}
              </ul>

              <div className="section-label">Assumptions &amp; Unknowns</div>
              <ul className="detail-list">
                {ai.analysis.assumptions_and_unknowns.map((u, idx) => <li key={idx}>{u}</li>)}
              </ul>

              <div className="section-label">Risk Score Explanation</div>
              <p style={{ margin: 0, color: '#475569', fontSize: 13 }}>{ai.analysis.risk_score_explanation}</p>

              <div className="section-label">Citations</div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {ai.analysis.citations.map((c, idx) => (
                  <span key={idx} className="badge badge-VERIFIED">
                    {c.source_type}: {c.ref}
                  </span>
                ))}
              </div>
            </div>
          )}

          {detail.remediations.length > 0 && (
            <div style={{ marginTop: 22, paddingTop: 16, borderTop: '1px solid #e2e8f0' }}>
              <div className="card-title" style={{ marginBottom: 10 }}>
                Drafted Remediations (Copy-Only · Human Approval Required)
              </div>
              {detail.remediations.map((rem) => (
                <div
                  key={rem.id}
                  style={{
                    border: '1px solid #e2e8f0',
                    borderRadius: 8,
                    padding: 12,
                    marginBottom: 10,
                    background: '#f8fafc',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                    <span className={`badge badge-${rem.approval_status}`}>{rem.approval_status}</span>
                    <span className={`badge ${rem.validation_passed ? 'badge-PASS' : 'badge-FAIL'}`}>
                      Allowlist Validator: {rem.validation_passed ? 'PASSED' : 'FAILED'}
                    </span>
                  </div>

                  {rem.proposal.cli_commands.map((cmd, idx) => (
                    <div key={idx} style={{ marginTop: 8 }}>
                      <div style={{ fontSize: 12, fontWeight: 600 }}>{cmd.purpose}</div>
                      <pre className="code-block">{cmd.command}</pre>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                        <span style={{ fontSize: 11, color: '#64748b' }}>Impact: {cmd.operational_impact}</span>
                        <button className="btn btn-sm" onClick={() => copyCommand(cmd.command)}>
                          {copiedCmd === cmd.command ? <><Check size={12} /> Copied</> : <><Copy size={12} /> Copy</>}
                        </button>
                      </div>
                    </div>
                  ))}

                  <div className="section-label" style={{ marginTop: 10 }}>Terraform Guidance</div>
                  <div style={{ fontSize: 12, color: '#475569' }}>{rem.proposal.terraform_snippet}</div>

                  {rem.approval_status === 'PENDING_REVIEW' && (
                    <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                      <button
                        className="btn btn-primary btn-sm"
                        onClick={() => onApproveRemediation(rem.id, 'approve')}
                        disabled={busy || !rem.validation_passed}
                      >
                        <CheckCircle2 size={13} /> Approve for Manual Apply
                      </button>
                      <button
                        className="btn btn-danger btn-sm"
                        onClick={() => onApproveRemediation(rem.id, 'reject')}
                        disabled={busy}
                      >
                        Reject
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
