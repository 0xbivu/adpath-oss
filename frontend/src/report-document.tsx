import { renderToStaticMarkup } from 'react-dom/server';
import { date, hybridEvidenceCounts, label, severities, type Comparison, type Manifest, type Project, type Rule, type Run, type SearchResult } from './models';
import reportStyles from './report.css?raw';

const colors = { critical: '#9f2635', high: '#9c3f21', medium: '#8d5908', low: '#1b5c83', informational: '#536577' };
export type PageSize = 'A4' | 'Letter';
export const reportKinds = {
  technical: 'Technical assessment',
  executive: 'Executive summary',
  paths: 'Access path assessment',
  finding: 'Individual finding',
  remediation: 'Remediation plan',
  exposure: 'Identity exposure assessment',
  comparison: 'Snapshot comparison',
  retest: 'Retest report',
  compliance: 'Compliance mapping report',
  custom: 'Custom assessment report',
} as const;
export type ReportKind = keyof typeof reportKinds;
export type ControlMapping = { control: string; rule: string; matches: string[] };
export type ReportData = {
  project: Project;
  snapshot: Manifest;
  run: Run;
  synthetic: boolean;
  brand: string;
  assessor: string;
  logo: string;
  kind: ReportKind;
  selectedFinding: string;
  identity: string;
  comparison: Comparison | undefined;
  mapping: { name: string; rows: ControlMapping[] } | undefined;
  includeEvidence: boolean;
  includeFindings: boolean;
  page: PageSize;
  paths: SearchResult | undefined;
  references: Rule[];
};

export function printCss(page: PageSize) {
  return `@page {
    size: ${page};
    background: white;
    margin: 18mm 18mm 17mm;
    @top-left { content: "ADPath  /  Identity security assessment"; font: 9pt system-ui; color: #536577; }
    @bottom-left { content: "Confidential"; font: 9pt system-ui; color: #536577; }
    @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 9pt system-ui; color: #536577; }
  }`;
}

export function safeReferences(rules: Rule[], report: ReportData) {
  const applicable = new Set(reportFindings(report).map(({ rule }) => rule));
  return rules.filter(({ id, reference }) => {
    if (!applicable.has(id)) return false;
    try { return new URL(reference).protocol === 'https:'; }
    catch { return false; }
  });
}

export function reportFindings(report: ReportData) {
  const all = report.run.assessment.findings;
  if (report.kind === 'finding') return all.filter(({ id }) => id === report.selectedFinding);
  if (report.kind === 'exposure') return all.filter(({ subject, target }) => report.identity === subject || report.identity === target);
  if (report.mapping) {
    const mapped = new Set(report.mapping.rows.map(({ rule }) => rule));
    return all.filter(({ rule }) => mapped.has(rule));
  }
  return all;
}

export function describeTrace(paths: SearchResult) {
  return `${paths.paths.length} ${paths.paths.length === 1 ? 'path' : 'paths'} found. ${paths.examined_edges} ${paths.examined_edges === 1 ? 'relationship' : 'relationships'} examined.`;
}

export function sections(report: ReportData) {
  return {
    paths: report.kind === 'paths' || report.kind === 'technical' || (report.kind === 'custom' && Boolean(report.paths)),
    findings: ['technical', 'finding', 'remediation', 'exposure'].includes(report.kind) || (report.kind === 'custom' && report.includeFindings),
    evidence: report.kind !== 'remediation' && (report.kind !== 'custom' || report.includeEvidence),
  };
}

export function comparisonRows(result: Comparison): [string, string[]][] {
  return [
    ['New findings', result.new_findings], ['Resolved findings', result.resolved_findings],
    ['Recurring findings', result.recurring_findings], ['Findings with score changes', result.findings_with_score_changes],
    ['Added identities', result.entities.added], ['Removed identities', result.entities.removed], ['Changed identities', result.entities.changed],
    ['Added relationships', result.relationships.added], ['Removed relationships', result.relationships.removed],
    ['Changed relationships', result.relationships.changed],
  ];
}

export function ReportDocument({ report, findingLimit, savedFindingCount }: {
  report: ReportData; findingLimit?: number; savedFindingCount?: number;
}) {
  const { project, snapshot, run, brand, assessor, logo, kind, synthetic, paths, references } = report;
  const { summary } = run.assessment;
  const findings = reportFindings(report);
  const visibleFindings = findingLimit === undefined ? findings : findings.slice(0, findingLimit);
  const findingsSampled = savedFindingCount !== undefined && savedFindingCount > run.assessment.findings.length;
  const included = sections(report);
  const highest = Math.max(1, ...severities.map((severity) => summary.by_severity[severity] ?? 0));
  return <article className="report-document">
    <section className="report-cover">
      <div className="report-brand">{logo && <img src={logo} alt="" />}<p>{brand}</p></div>
      <div>
        <p className="report-category">{reportKinds[kind]}</p>
        <h1>{project.title}</h1>
        <p className="report-cover-date">{snapshot.name} · {date(snapshot.captured_at)} UTC</p>
        {assessor && <p>Assessor · {assessor}</p>}
        {synthetic && <p className="report-notice">Synthetic development data</p>}
      </div>
      <p className="report-confidential">Confidential · Prepared for {project.organization}</p>
    </section>
    <nav className="report-contents" aria-label="Report contents">
      <h2>Contents</h2>
      <ol><li><a href="#report-summary">Executive summary and scope</a></li>
        {included.paths && <li><a href="#report-paths">Potential exposure paths</a></li>}
        {report.mapping && <li><a href="#report-controls">Mapped controls</a></li>}
        {report.comparison && <li><a href="#report-comparison">Snapshot changes</a></li>}
        {included.findings && <li><a href="#report-findings">{kind === 'remediation' ? 'Remediation actions' : 'Security findings'}</a></li>}
        <li><a href="#report-references">References and provenance</a></li>
      </ol>
    </nav>
    <section id="report-summary">
      <h2>Executive summary</h2>
      <p>The assessment recorded {savedFindingCount ?? run.assessment.findings.length} findings across {summary.entities} identities and {summary.relationships} relationships. The source explicitly designated {summary.explicitly_privileged} identities as privileged.</p>
      <figure>
        <figcaption>Findings by severity</figcaption>
        {severities.map((severity) => <div className="report-chart-row" key={severity}>
          <span>{label(severity)}</span><span className="report-chart-track">
            <span style={{ width: `${((summary.by_severity[severity] ?? 0) / highest) * 100}%`, background: colors[severity] }} />
          </span><span>{summary.by_severity[severity] ?? 0}</span>
        </div>)}
      </figure>
      <table className="report-matrix">
        <caption>{findingsSampled ? 'Severity and evidence confidence in the preview sample' : 'Severity and evidence confidence'}</caption>
        <thead><tr><th scope="col">Severity</th><th scope="col">High confidence</th><th scope="col">Medium confidence</th></tr></thead>
        <tbody>{severities.map((severity) => <tr key={severity}><th scope="row">{label(severity)}</th>
          {(['high', 'medium'] as const).map((confidence) => <td key={confidence}>
            {run.assessment.findings.filter((finding) => finding.risk.severity === severity && finding.confidence === confidence).length}
          </td>)}</tr>)}</tbody>
      </table>
      <h2>Scope and methodology</h2>
      <p>{project.scope}</p>
      {kind === 'exposure' && <p>Selected identity · {report.identity}. Detailed findings are limited to records that reference this identity.</p>}
      <p>ADPath applied deterministic rules to the authorized snapshot “{snapshot.name}”. Severity reflects the base rule score, the target criticality bonus, and any configured policy adjustment. This report reflects the supplied evidence and its coverage at capture time.</p>
      {run.assessment.policy && <p>Policy inactivity threshold · {run.assessment.policy.stale_days} days.
        Disabled rules · {run.assessment.policy.disabled_rules.join(', ') || 'None'}.</p>}
      <p>{summary.observed_relationships} of {summary.relationships} imported relationships were marked as observed. Only observed relationships that satisfy the model can appear in access traces.</p>
      {summary.hybrid_evidence && <>
        <h3>Hybrid SID evidence</h3>
        <dl>{hybridEvidenceCounts(summary.hybrid_evidence).map(([name, count]) =>
          <div key={name}><dt>{name}</dt><dd>{count.toLocaleString('en')}</dd></div>)}</dl>
      </>}
    </section>
    {included.paths && <section id="report-paths">
      <h2>Potential exposure paths</h2>
      {!paths && <p>No access trace was selected for this report.</p>}
      {paths && <>
        <p>{describeTrace(paths)}</p>
        {!paths.complete && <p>Search limits reached ({paths.limits_reached.join(', ')}). Additional paths may exist.</p>}
        {paths.paths.map((path) => <figure className="report-path" key={JSON.stringify(path.relationships.map(({ id }) => id))}>
          <figcaption>{path.entities[0]} → {path.entities.at(-1)}</figcaption>
          <ol>
            {path.relationships.map((edge) => <li key={edge.id}>
              <div className="report-diagram"><span>{edge.from}</span><span aria-hidden="true">→</span><span>{edge.to}</span></div>
              <p><strong>{label(edge.kind)}</strong> · {edge.evidence}</p>
            </li>)}
          </ol>
        </figure>)}
      </>}
    </section>}
    {report.mapping && <section id="report-controls">
      <h2>Mapped controls</h2>
      <p>{report.mapping.name} · Analyst-supplied mappings for evidence review.</p>
      <table className="report-matrix">
        <caption>Controls and matching findings</caption>
        <thead><tr><th scope="col">Control</th><th scope="col">Rule</th><th scope="col">Finding IDs</th></tr></thead>
        <tbody>{report.mapping.rows.map(({ control, rule, matches }) => <tr key={JSON.stringify([control, rule])}>
          <th scope="row">{control}</th><td>{rule}</td><td>{matches.join(', ') || 'No matching findings in this run'}</td>
        </tr>)}</tbody>
      </table>
    </section>}
    {report.comparison && <section id="report-comparison">
      <h2>Snapshot changes</h2>
      <p>Baseline {report.comparison.baseline} compared with {report.comparison.current} under the default analysis policy.</p>
      <p>Identities designated privileged · {report.comparison.privileged_before} → {report.comparison.privileged_after}</p>
      <table className="report-matrix">
        <caption>Comparison results</caption>
        <thead><tr><th scope="col">Change</th><th scope="col">Count</th></tr></thead>
        <tbody>{comparisonRows(report.comparison).map(([name, ids]) => <tr key={name}><th scope="row">{name}</th><td>{ids.length}</td></tr>)}</tbody>
      </table>
      {comparisonRows(report.comparison).filter(([, ids]) => ids.length).map(([name, ids]) =>
        <div key={name}><h3>{name}</h3><ul>{ids.map((id) => <li key={id}>{id}</li>)}</ul></div>)}
    </section>}
    {included.findings && <section id="report-findings">
      <h2>{kind === 'remediation' ? 'Remediation actions' : 'Security findings'}</h2>
      {(findingsSampled || visibleFindings.length < findings.length) &&
        <p>Preview shows {visibleFindings.length.toLocaleString('en')} of {(savedFindingCount ?? findings.length).toLocaleString('en')} findings.</p>}
      {!findings.length && <p>No findings match this report scope.</p>}
      {visibleFindings.map((finding) => <div className="report-finding" key={finding.id}>
        <h3>{finding.title}</h3>
        <p className="report-risk" style={{ color: colors[finding.risk.severity] }}>{label(finding.risk.severity)} · {finding.risk.score}/100 · {label(finding.confidence)} confidence</p>
        <p>{finding.explanation}</p>
        <dl>
          <dt>Subject</dt><dd>{finding.subject}{finding.target && ` → ${finding.target}`}</dd>
          <dt>Impact</dt><dd>{finding.impact}</dd>
          <dt>Remediation</dt><dd>{finding.remediation}</dd>
          <dt>Review</dt><dd>{finding.review}</dd>
          <dt>Score components</dt><dd>Base {finding.risk.base}, criticality {finding.risk.criticality_bonus}, policy {finding.risk.policy_adjustment}</dd>
        </dl>
        {included.evidence && <><h4>Supporting evidence</h4><ul>{finding.evidence.map((item, index) => <li key={index}>{item}</li>)}</ul></>}
      </div>)}
    </section>}
    <section id="report-references">
      <h2>References</h2>
      {references.length ? <ul>{references.map(({ id, reference }) => <li key={id}><a href={reference}>{label(id)}</a></li>)}</ul>
        : <p>No references were supplied for this assessment.</p>}
      <h2>Appendix · Provenance</h2>
      <dl>
        <dt>Project</dt><dd>{project.id}</dd>
        <dt>Snapshot</dt><dd>{snapshot.id}</dd>
        <dt>Source</dt><dd>{snapshot.source}</dd>
        <dt>Format</dt><dd>{label(snapshot.source_format)}</dd>
        <dt>Captured</dt><dd>{snapshot.captured_at}</dd>
        <dt>Run</dt><dd>{run.sequence} · {run.recorded_at}</dd>
        {snapshot.sha256 && <><dt>SHA-256</dt><dd>{snapshot.sha256}</dd></>}
      </dl>
    </section>
  </article>;
}

export function reportHtml(report: ReportData) {
  return '<!doctype html>' + renderToStaticMarkup(<html lang="en">
    <head><meta charSet="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" />
      <meta httpEquiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'" />
      <title>{`${report.project.title} · Identity security assessment`}</title>
      <style>{'html,body{margin:0}' + reportStyles + printCss(report.page)}</style>
    </head><body><ReportDocument report={report} /></body>
  </html>);
}
