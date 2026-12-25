export interface HealthStatus {
  status: string;
  project_id: string;
  database_backend: string;
  ai_provider: string;
  ai_model: string;
  embedding_model: string;
  auth_mode: string;
  scans_count: number;
  knowledge_chunks: number;
}

export interface AuthActor {
  subject: string;
  role: 'VIEWER' | 'ANALYST' | 'ADMIN';
}

export interface LoginResponse extends AuthActor {
  access_token: string;
  token_type: string;
}

export interface PosturePoint {
  scan_id: string;
  label: string;
  scanned_at: string;
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  fixture_source: string | null;
}

export interface FindingSummary {
  id: string;
  fingerprint: string;
  legacy_finding_id: string;
  project_id: string;
  resource_name: string;
  check_id: string;
  legacy_control_id?: string;
  control_id: string;
  is_official_cis: boolean;
  category?: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  risk_score: number;
  title: string;
  status: string;
  has_ai_analysis?: boolean;
  first_seen_at?: string;
  last_seen_at?: string;
  resolved_at?: string | null;
}

export interface DashboardData {
  project_id: string;
  summary: {
    open_findings: number;
    resolved_findings: number;
    critical_findings: number;
    high_findings: number;
    average_risk_score: number;
    compliance_pct: number;
    resources_scanned: number;
    total_scans: number;
  };
  severity_counts: Record<string, number>;
  posture_trend: PosturePoint[];
  top_risk_findings: FindingSummary[];
}

export interface FindingDetail extends FindingSummary {
  description: string;
  static_remediation: string;
  evidence: Record<string, unknown>;
  risk_breakdown: {
    severity_score: number;
    exposure_score: number;
    asset_criticality_score: number;
    data_sensitivity_score: number;
    compliance_impact_score: number;
    total_score: number;
    criticality_is_unknown: boolean;
    data_sensitivity_is_unknown: boolean;
    formula: string;
  };
  resource_url: string;
  resource_labels: Record<string, string>;
  latest_ai_analysis: {
    id: string;
    provider: string;
    model: string;
    prompt_version: string;
    validation_passed: boolean;
    validation_notes: string[];
    latency_ms: number;
    created_at: string;
    analysis: {
      summary: string;
      root_cause: string;
      why_dangerous: string;
      potential_attack_scenarios: string[];
      known_facts: string[];
      assumptions_and_unknowns: string[];
      risk_score_explanation: string;
      priority_recommendation: string;
      citations: { source_type: string; ref: string; snippet?: string }[];
      prompt_injection_detected: boolean;
    };
  } | null;
  remediations: RemediationEntry[];
  history: {
    scan_id: string;
    event_type: string;
    previous_status: string | null;
    new_status: string;
    risk_score_at_scan: number;
    recorded_at: string;
  }[];
}

export interface RemediationEntry {
  id: string;
  finding_id?: string;
  legacy_finding_id?: string;
  resource_name?: string;
  severity?: string;
  finding_status?: string;
  source: string;
  validation_passed: boolean;
  validation_notes: string[];
  approval_status: string;
  approved_by: string | null;
  approval_note: string | null;
  created_at: string;
  proposal: {
    target_resource: string;
    requires_human_approval: boolean;
    auto_execute_allowed: boolean;
    cli_commands: {
      purpose: string;
      command: string;
      is_destructive: boolean;
      operational_impact: string;
    }[];
    terraform_snippet: string;
    rollback_note: string;
    verification_steps: string[];
  };
}

export interface ResourceRow {
  resource_id: string;
  resource_name: string;
  resource_type: string;
  console_url: string;
  labels: Record<string, string>;
  open_findings_count: number;
  max_severity: string;
  failed_checks: string[];
  last_seen_at: string;
}

export interface ComplianceControlRow {
  control_id: string;
  benchmark_name: string;
  benchmark_version: string;
  title: string;
  is_official_cis: boolean;
  description: string;
  crosswalk_refs: Record<string, string[]>;
  status: 'PASS' | 'FAIL';
  open_count: number;
  resolved_count: number;
}

export interface ScanRecord {
  scan_id: string;
  project_id: string;
  scanner_name: string;
  scanner_version: string;
  status: string;
  total_findings: number;
  severity_counts: Record<string, number>;
  partial_errors: string[];
  fixture_source: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface ScanDiffResult {
  base_scan_id: string;
  target_scan_id: string;
  counts: { new: number; resolved: number; persistent: number };
  new: FindingSummary[];
  resolved: FindingSummary[];
  persistent: FindingSummary[];
}

export interface AuditLogRow {
  id: string;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ChatResponse {
  session_id: string;
  message_id: string;
  answer: string;
  route_taken: string;
  provider: string;
  model: string;
  citations: { source_type: string; ref: string; title?: string; severity?: string; score?: number }[];
  created_at: string;
}
