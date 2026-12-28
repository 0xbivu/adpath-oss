import type {
  AnalysisJob, AuditEvent, AuditFilters, AuditPage, Comparison, EntityPage, FindingsPage, FindingsQuery, Manifest, Neighborhood, Preview, Project, Review,
  ReviewEvent, ReviewSummary, Rule, Run, RunSummary, SearchOptions, SearchResult,
} from './models';

export type Account = { username: string; administrator: boolean; active: boolean };
export type ProjectRole = 'analyst' | 'reviewer' | 'viewer';
type Member = { username: string; role: ProjectRole };
export type AccountPage<T> = { items: T[]; next: string | null };

export interface AdministrationClient {
  accounts(after: string, signal: AbortSignal): Promise<AccountPage<Account>>;
  create(username: string, password: string): Promise<Account>;
  resetPassword(username: string, password: string): Promise<void>;
  setActive(username: string, active: boolean): Promise<void>;
  members(project: string, after: string, signal: AbortSignal): Promise<AccountPage<Member>>;
  grant(project: string, username: string, role: ProjectRole): Promise<void>;
  remove(project: string, username: string): Promise<void>;
}

export type ReportSettings = {
  page_size: 'A4' | 'Letter'; report_type: 'technical' | 'executive'; brand?: string; assessor?: string;
};
export type ReportFormat = 'html' | 'pdf';
export type ConfigurationInput = { expected_version: number; name: string; run: number; format: ReportFormat; options: ReportSettings };
export type ReportConfiguration = Omit<ConfigurationInput, 'expected_version'> & {
  id: string; version: number; author: string | null; recorded_at: string;
};

export interface ReportConfigurationsClient {
  list(project: string, dataset: string, after: string, signal: AbortSignal): Promise<{ items: ReportConfiguration[]; next: string | null }>;
  versions(project: string, dataset: string, id: string, before: number | undefined, signal: AbortSignal): Promise<{
    items: ReportConfiguration[]; next: number | null;
  }>;
  save(project: string, dataset: string, id: string, input: ConfigurationInput): Promise<ReportConfiguration>;
  render(project: string, dataset: string, configuration: ReportConfiguration): Promise<Blob>;
}

export interface AnalysisJobsClient {
  list(project: string, snapshot: string, signal: AbortSignal): Promise<AnalysisJob[]>;
  submit(project: string, snapshot: string): Promise<AnalysisJob>;
  cancel(project: string, snapshot: string, job: string): Promise<AnalysisJob>;
  result(project: string, snapshot: string, job: string): Promise<Run>;
}

export interface AssessmentClient {
  readonly synthetic: boolean;
  readonly analysisJobs?: AnalysisJobsClient;
  readonly assessmentRestricted?: boolean;
  readonly reviewRestricted?: boolean;
  readonly administration?: AdministrationClient;
  readonly reportConfigurations?: ReportConfigurationsClient;
  readonly projections?: {
    summary(project: string, snapshot: string, signal: AbortSignal): Promise<RunSummary | null>;
    findings(project: string, snapshot: string, run: number, filters: FindingsQuery, signal?: AbortSignal): Promise<FindingsPage>;
    reviews(project: string, snapshot: string, run: number, signal: AbortSignal): Promise<ReviewSummary>;
    exportRun(project: string, snapshot: string, run: number): Promise<Blob>;
  };
  auditLog?(signal: AbortSignal): Promise<AuditEvent[]>;
  auditHistory?(filters: AuditFilters, after: string, signal: AbortSignal): Promise<AuditPage>;
  projectCapabilities?(project: string, signal: AbortSignal): Promise<{ assess: boolean; review: boolean; administer: boolean }>;
  projects(signal?: AbortSignal): Promise<Project[]>;
  saveProject(project: Project, create: boolean): Promise<void>;
  snapshots(project: string, signal?: AbortSignal): Promise<Manifest[]>;
  assess(project: string, snapshot: string): Promise<Run>;
  latestRun(project: string, snapshot: string, signal?: AbortSignal): Promise<Run | null>;
  entities(project: string, snapshot: string, query: string, after: string, signal?: AbortSignal): Promise<EntityPage>;
  neighborhood(project: string, snapshot: string, focus: string, signal?: AbortSignal, kind?: string): Promise<Neighborhood>;
  paths(project: string, snapshot: string, from: string, to: string, options?: SearchOptions): Promise<SearchResult>;
  previewImport(project: string, file: File): Promise<Preview>;
  importSnapshot(project: string, file: File): Promise<Manifest>;
  compare(project: string, baseline: string, current: string): Promise<Comparison>;
  simulate(project: string, snapshot: string, relationships: string[]): Promise<Comparison>;
  reviews(project: string, snapshot: string, finding: string, signal?: AbortSignal): Promise<ReviewEvent[]>;
  saveReview(project: string, snapshot: string, finding: string, review: Review): Promise<void>;
  reportData(project: string, snapshot: string, run?: number): Promise<{ project: Project; dataset: Manifest; run: Run }>;
  exportSnapshot(project: string, snapshot: string): Promise<Blob>;
  rules(signal?: AbortSignal): Promise<Rule[]>;
}
