export const severities = ['critical', 'high', 'medium', 'low', 'informational'] as const;
export type Severity = typeof severities[number];
export type Environment = 'active_directory' | 'entra_id';

export type Entity = {
  id: string;
  name: string;
  environment: Environment;
  kind: string;
  authority: string;
  criticality: 'unknown' | 'standard' | 'high' | 'critical';
  privileged: boolean | null;
  guest: boolean | null;
  enabled: boolean | null;
  last_activity_at: string | null;
  evidence: string;
  properties: Record<string, string>;
};

export type Relationship = {
  id: string;
  from: string;
  to: string;
  kind: string;
  status: 'observed' | 'unknown';
  evidence: string;
};

export type Finding = {
  id: string;
  rule: string;
  rule_version: number;
  title: string;
  subject: string;
  target: string | null;
  relationship: string | null;
  evidence: string[];
  explanation: string;
  risk: { base: number; criticality_bonus: number; policy_adjustment: number; score: number; severity: Severity };
  confidence: 'high' | 'medium';
  impact: string;
  remediation: string;
  review: string;
};

export function matchesFinding(finding: Finding, query: string) {
  return [finding.title, finding.subject, finding.target ?? '', finding.rule, finding.id]
    .some((value) => value.toLowerCase().includes(query));
}

export type Project = {
  id: string;
  title: string;
  organization: string;
  scope: string;
  archived: boolean;
};

export type Manifest = {
  id: string;
  name: string;
  captured_at: string;
  source: string;
  source_format: string;
  sha256: string;
  input_bytes: number;
  entity_count: number;
  relationship_count: number;
};

type HybridEvidence = {
  unique_sid_pairs: number;
  ambiguous_sids: number;
  links_with_matching_sids: number;
  links_with_conflicting_sids: number;
  links_without_corroborating_sids: number;
};

export function hybridEvidenceCounts(evidence: HybridEvidence) {
  return [
    ['Unique SID pairs', evidence.unique_sid_pairs],
    ['Ambiguous SIDs', evidence.ambiguous_sids],
    ['Links with matching SIDs', evidence.links_with_matching_sids],
    ['Links with conflicting SIDs', evidence.links_with_conflicting_sids],
    ['Links without SID corroboration', evidence.links_without_corroborating_sids],
  ] as const;
}

export type Run = {
  sequence: number;
  recorded_at: string;
  assessment: {
    policy?: { stale_days: number; disabled_rules: string[]; severity_adjustments: Record<string, number> };
    summary: {
      entities: number;
      relationships: number;
      explicitly_privileged: number;
      privileged_classification_present: number;
      observed_relationships: number;
      membership_cycles: string[][];
      access_components: number;
      by_severity: Partial<Record<Severity, number>>;
      hybrid_evidence?: HybridEvidence | null;
    };
    findings: Finding[];
  };
};

export type RunSummary = Pick<Run, 'sequence' | 'recorded_at'> & Pick<Run['assessment'], 'policy' | 'summary'>;

export type FindingsPage = {
  run: number;
  items: { finding: Finding; review: (Pick<Review, 'status' | 'owner' | 'due'> & Pick<ReviewEvent, 'sequence' | 'recorded_at'>) | null }[];
  next: string | null;
};

export type FindingsQuery = { after?: string; severity?: string; rule?: string; limit?: number };
export type ReviewSummary = { run: number; by_status: Record<Review['status'], number> };

export type AnalysisJob = {
  id: string;
  requester: string;
  state: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';
  submitted_at: number;
  cancel_requested: boolean;
  run_sequence: number | null;
  failure_code: string | null;
};

export type AuditEvent = {
  actor: string | null;
  action: string;
  subject: string | null;
  project: string | null;
  result: string;
  recorded_at: number;
};

export type AuditFilters = Partial<Record<'project' | 'actor' | 'action' | 'result', string>>;
export type AuditPage = { items: (AuditEvent & { event_id?: string })[]; next: string | null };

export type EntityPage = { items: Entity[]; next: string | null };
export type Neighborhood = { entities: Entity[]; relationships: Relationship[]; complete: boolean };
export type SearchOptions = { max_depth: number; max_paths: number; max_work: number; kinds: string[] };
export type SearchResult = {
  paths: { entities: string[]; relationships: Relationship[] }[];
  examined_edges: number;
  complete: boolean;
  limits_reached: string[];
};

export const reviewStatuses = ['open', 'in_progress', 'resolved', 'false_positive', 'risk_accepted'] as const;

export type Review = {
  status: typeof reviewStatuses[number];
  note: string;
  owner: string | null;
  due: string | null;
};

export type ReviewEvent = { sequence: number; recorded_at: string; review: Review };

type Changes = { added: string[]; removed: string[]; changed: string[] };
export type Comparison = {
  baseline: string;
  current: string;
  entities: Changes;
  relationships: Changes;
  new_findings: string[];
  resolved_findings: string[];
  recurring_findings: string[];
  findings_with_score_changes: string[];
  privileged_before: number;
  privileged_after: number;
};

export type Preview = {
  id: string;
  name: string;
  source: string;
  format: string;
  sha256: string;
  input_bytes: number;
  entities: number;
  relationships: number;
};

export type Rule = {
  id: string;
  reference: string;
  version?: number;
  title?: string;
  environment?: string;
  required_data?: string;
  impact?: string;
  remediation?: string;
  review?: string;
  base_score?: number;
};
export const environmentLabel: Record<Environment, string> = {
  active_directory: 'Active Directory',
  entra_id: 'Microsoft Entra ID',
};

export function label(value: string) {
  return value.replaceAll('_', ' ').replace(/^./, (letter) => letter.toUpperCase());
}

export function date(value: string) {
  return new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeZone: 'UTC' }).format(new Date(value));
}
