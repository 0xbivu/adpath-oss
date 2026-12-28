import { Document, Footer, Header, HeadingLevel, Packer, PageBreak, PageNumber, Paragraph, TextRun } from 'docx';
import { Download, Printer } from 'lucide-react';
import { useMemo, useRef, useState } from 'react';
import type { AssessmentClient } from './client';
import { FindingPages, useFindingPages } from './findings-page';
import { date, hybridEvidenceCounts, label, matchesFinding, severities, type Comparison, type Manifest, type Project, type Rule, type Run, type RunSummary, type SearchResult } from './models';
import { Load, Problem, message, resultPageSize, saveFile } from './ui';
import { ReportDocument, comparisonRows, describeTrace, printCss, reportFindings, reportHtml, reportKinds, safeReferences, sections,
  type ControlMapping, type PageSize, type ReportData, type ReportKind } from './report-document';
import reportStyles from './report.css?raw';
import { SavedReports } from './saved-reports';

function findingsForExport(report: ReportData) {
  const included = sections(report);
  return included.findings ? reportFindings(report).map((finding) => included.evidence ? finding : { ...finding, evidence: [] }) : [];
}

function mapControls(name: string, mappings: string, rules: Rule[], run: Run): ReportData['mapping'] {
  const known = new Set(rules.map(({ id }) => id));
  if (!name.trim()) throw new Error('Enter the framework or policy name.');
  const findings = new Map<string, string[]>();
  for (const finding of run.assessment.findings) {
    let ids = findings.get(finding.rule);
    if (!ids) {
      ids = [];
      findings.set(finding.rule, ids);
    }
    ids.push(finding.id);
  }
  const rows = new Map<string, ControlMapping>();
  for (const line of mappings.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [control, rule, ...extra] = line.split(',').map((value) => value.trim());
    if (!control || !rule || extra.length || !known.has(rule)) {
      throw new Error('Provide a control identifier and a catalog rule ID on each line, separated by one comma.');
    }
    rows.set(JSON.stringify([control, rule]), {
      control, rule, matches: findings.get(rule) ?? [],
    });
  }
  if (!rows.size) throw new Error('Enter at least one control mapping.');
  return { name: name.trim(), rows: [...rows.values()] };
}

function reportSections(report: ReportData): [string, string[]][] {
  const { project, snapshot, run, paths, references } = report;
  const { summary } = run.assessment;
  const findings = reportFindings(report);
  const included = sections(report);
  const pathSection: [string, string[]] = ['Potential exposure paths', paths
    ? [
      describeTrace(paths),
      ...(paths.complete ? [] : [`Search limits reached (${paths.limits_reached.join(', ')}).`]),
      ...paths.paths.flatMap((path) => path.relationships.map((edge) => `${edge.from} → ${edge.to} · ${label(edge.kind)} · ${edge.evidence}`)),
    ] : ['No access trace was selected for this report.']];
  return [
    ['Executive summary', [
      `${run.assessment.findings.length} findings across ${summary.entities} identities and ${summary.relationships} relationships.`,
      ...severities.map((severity) => `${label(severity)}: ${summary.by_severity[severity] ?? 0}`),
    ]],
    ['Scope and methodology', [
      project.scope,
      ...(report.identity ? [`Selected identity: ${report.identity}`] : []),
      `ADPath applied deterministic rules to "${snapshot.name}". Findings reflect the authorized snapshot and its evidence coverage.`,
      `${summary.observed_relationships} of ${summary.relationships} relationships were marked observed.`,
      ...(summary.hybrid_evidence ? hybridEvidenceCounts(summary.hybrid_evidence).map(([name, count]) => `${name}: ${count}`) : []),
    ]],
    ...(included.paths ? [pathSection] : []),
    ...(report.mapping ? [['Mapped controls', [
      `${report.mapping.name} · Analyst-supplied mappings for evidence review.`,
      ...report.mapping.rows.map(({ control, rule, matches }) => `${control} · ${rule} · ${matches.join(', ') || 'No matching findings in this run'}`),
    ]] as [string, string[]]] : []),
    ...(report.comparison ? [['Snapshot changes', [
      `Baseline ${report.comparison.baseline} compared with ${report.comparison.current} under the default analysis policy.`,
      `Identities designated privileged: ${report.comparison.privileged_before} → ${report.comparison.privileged_after}`,
      ...comparisonRows(report.comparison).map(([name, ids]) => `${name}: ${ids.length}${ids.length ? ` · ${ids.join(', ')}` : ''}`),
    ]] as [string, string[]]] : []),
    ...(included.findings ? [[report.kind === 'remediation' ? 'Remediation actions' : 'Security findings',
      findings.length ? [] : ['No findings were recorded by the rules in this run.']] as [string, string[]]] : []),
    ...(included.findings ? findings : []).map((finding): [string, string[]] => [finding.title, [
      `${label(finding.risk.severity)} · ${finding.risk.score}/100 · ${label(finding.confidence)} confidence`,
      `Subject: ${finding.subject}${finding.target ? ` → ${finding.target}` : ''}`,
      finding.explanation, `Impact: ${finding.impact}`, `Remediation: ${finding.remediation}`, `Review: ${finding.review}`,
      `Score components: base ${finding.risk.base}, criticality ${finding.risk.criticality_bonus}, policy ${finding.risk.policy_adjustment}`,
      ...(included.evidence ? finding.evidence.map((item) => `Evidence: ${item}`) : []),
    ]]),
    ['References', references.length ? references.map(({ id, reference }) => `${label(id)}: ${reference}`) : ['No references were supplied.']],
    ['Appendix · Provenance', [
      `Project: ${project.id}`, `Snapshot: ${snapshot.id}`, `Source: ${snapshot.source}`,
      `Format: ${label(snapshot.source_format)}`, `Captured: ${snapshot.captured_at}`, `Run: ${run.sequence} · ${run.recorded_at}`,
      ...(snapshot.sha256 ? [`SHA-256: ${snapshot.sha256}`] : []),
    ]],
  ];
}

function escapeMarkdown(value: string) {
  return value.replace(/[\\`*_{}[\]()#+!|<>~&.\-]/g, '\\$&').replace(/\r\n?|\n/g, ' ');
}

function reportMarkdown(report: ReportData) {
  return [
    `# ${escapeMarkdown(report.project.title)}`,
    `${escapeMarkdown(report.brand)} · ${reportKinds[report.kind]} · ${date(report.snapshot.captured_at)} UTC`,
    'Confidential', ...(report.assessor ? [`Assessor: ${escapeMarkdown(report.assessor)}`] : []), ...(report.synthetic ? ['Synthetic development data'] : []),
    ...reportSections(report).flatMap(([heading, paragraphs]) => [`## ${escapeMarkdown(heading)}`, ...paragraphs.map(escapeMarkdown)]),
  ].join('\n\n');
}

function reportDocx(report: ReportData) {
  const document = new Document({
    title: report.project.title,
    sections: [{
      properties: { page: { size: report.page === 'A4' ? { width: 11906, height: 16838 } : { width: 12240, height: 15840 } } },
      headers: { default: new Header({ children: [new Paragraph('ADPath  /  Identity security assessment')] }) },
      footers: { default: new Footer({ children: [new Paragraph({
        children: [new TextRun('Confidential  ·  Page '), new TextRun({ children: [PageNumber.CURRENT] })],
      })] }) },
      children: [
        new Paragraph({ text: report.brand, heading: HeadingLevel.HEADING_2 }),
        new Paragraph({ text: report.project.title, heading: HeadingLevel.TITLE }),
        new Paragraph(`${reportKinds[report.kind]} · ${date(report.snapshot.captured_at)} UTC`),
        ...(report.assessor ? [new Paragraph(`Assessor: ${report.assessor}`)] : []),
        new Paragraph(`Confidential · Prepared for ${report.project.organization}`),
        ...(report.synthetic ? [new Paragraph('Synthetic development data')] : []),
        new Paragraph({ children: [new PageBreak()] }),
        ...reportSections(report).flatMap(([heading, paragraphs]) => [
          new Paragraph({ text: heading, heading: HeadingLevel.HEADING_1 }),
          ...paragraphs.map((text) => new Paragraph({ text, spacing: { after: 110 } })),
        ]),
      ],
    }],
  });
  return Packer.toBlob(document);
}

function reportCsv(report: ReportData) {
  const rows = [
    ['Finding ID', 'Title', 'Severity', 'Score', 'Confidence', 'Subject', 'Target', 'Evidence', 'Remediation'],
    ...findingsForExport(report).map((finding) => [
      finding.id, finding.title, finding.risk.severity, String(finding.risk.score), finding.confidence,
      finding.subject, finding.target ?? '', finding.evidence.join('\n'), finding.remediation,
    ]),
  ];
  return rows.map((row) => row.map((raw) => {
    const cell = /^[\s\u0000-\u001f]*[=+@-]/.test(raw) || /^[\t\r\n]/.test(raw) ? "'" + raw : raw;
    return '"' + cell.replaceAll('"', '""') + '"';
  }).join(',')).join('\r\n');
}

export function Reports({ client, project, snapshot, run: selectedRun, snapshots }: {
  client: AssessmentClient; project: Project; snapshot: Manifest; run: Run | RunSummary; snapshots: Manifest[];
}) {
  const [run] = useState(selectedRun);
  const [kind, setKind] = useState<ReportKind>('technical');
  const [findingId, setFindingId] = useState('');
  const [findingQuery, setFindingQuery] = useState('');
  const [identity, setIdentity] = useState('');
  const [baseline, setBaseline] = useState('');
  const [comparison, setComparison] = useState<Comparison>();
  const [framework, setFramework] = useState('');
  const [mappings, setMappings] = useState('');
  const [mapping, setMapping] = useState<ReportData['mapping']>();
  const [includeFindings, setIncludeFindings] = useState(true);
  const [includeEvidence, setIncludeEvidence] = useState(true);
  const [assessor, setAssessor] = useState('');
  const [logo, setLogo] = useState('');
  const logoRevision = useRef(0);
  const [brand, setBrand] = useState(project.organization);
  const [page, setPage] = useState<PageSize>('A4');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [paths, setPaths] = useState<SearchResult>();
  const [refs, setRefs] = useState<Rule[]>([]);
  const [source, setSource] = useState<{ project: Project; dataset: Manifest; run: Run; savedFindingCount?: number }>();
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const [exporting, setExporting] = useState(false);
  const legacy = 'assessment' in run ? run : undefined;
  const findingPages = useFindingPages({ client, project: project.id, snapshot: snapshot.id },
    kind === 'finding' && !legacy ? run.sequence : undefined);
  const allFindings = legacy?.assessment.findings ?? findingPages.result?.value?.items.map(({ finding }) => finding) ?? [];
  const findingTerm = findingQuery.trim().toLowerCase();
  const matchingFindings = useMemo(() => kind === 'finding' && findingTerm
    ? allFindings.filter((finding) => matchesFinding(finding, findingTerm))
    : allFindings, [allFindings, findingTerm, kind]);
  const report: ReportData | undefined = source && {
    project: source.project, snapshot: source.dataset, run: source.run, synthetic: client.synthetic, brand: brand.trim() || project.organization,
    kind, selectedFinding: findingId, identity: kind === 'exposure' ? identity.trim() : '', comparison, mapping, includeFindings, includeEvidence,
    assessor: assessor.trim(), logo, page, paths, references: [],
  };
  if (report) report.references = safeReferences(refs, report);
  const limited = source?.savedFindingCount !== undefined ||
    Boolean(report && sections(report).findings && reportFindings(report).length > resultPageSize);
  const filename = `adpath-${snapshot.id.replace(/[^a-zA-Z0-9_-]/g, '-')}`;

  async function loadCompleteReport() {
    const data = await client.reportData(project.id, snapshot.id, legacy ? undefined : run.sequence);
    const reportRun = data.run.sequence !== run.sequence && legacy ? legacy : data.run;
    if (reportRun.sequence !== run.sequence) throw new Error('The server did not return the selected assessment run.');
    return { ...data, run: reportRun };
  }

  async function loadPreview() {
    if ('assessment' in run || !client.projections || ['finding', 'exposure', 'compliance'].includes(kind)) return loadCompleteReport();
    const savedFindingCount = severities.reduce((total, severity) => total + (run.summary.by_severity[severity] ?? 0), 0);
    if (savedFindingCount <= resultPageSize) return loadCompleteReport();
    const { items } = await client.projections.findings(project.id, snapshot.id, run.sequence, { limit: resultPageSize });
    return {
      project, dataset: snapshot, savedFindingCount,
      run: { sequence: run.sequence, recorded_at: run.recorded_at,
        assessment: { policy: run.policy, summary: run.summary, findings: items.map(({ finding }) => finding) } },
    };
  }

  async function prepare(event: React.FormEvent) {
    event.preventDefault();
    setPending(true);
    setError('');
    setSource(undefined);
    try {
      const needsTrace = kind === 'paths' || kind === 'technical' || kind === 'custom';
      const needsBaseline = kind === 'comparison' || kind === 'retest';
      if (needsBaseline && !baseline) throw new Error('Choose a baseline snapshot.');
      if (kind === 'exposure' && !identity.trim()) throw new Error('Choose the identity to assess.');
      const start = needsTrace ? from.trim() : '';
      const end = needsTrace ? to.trim() : '';
      if (kind === 'paths' && (!start || !end)) throw new Error('Choose a start and target identity for an access path report.');
      if (kind === 'finding' && !findingId) throw new Error('Choose the finding to include.');
      if (Boolean(start) !== Boolean(end)) throw new Error('Enter both identity IDs to include a trace.');
      // The standalone server can share one admission permit between report and analysis requests.
      const reportData = await loadPreview();
      const reportRun = reportData.run;
      const selection = start ? await client.paths(project.id, snapshot.id, start, end) : undefined;
      const changes = needsBaseline ? await client.compare(project.id, baseline, snapshot.id) : undefined;
      if (kind === 'exposure') await client.neighborhood(project.id, snapshot.id, identity.trim());
      const references = await client.rules();
      if (kind === 'finding' && !reportRun.assessment.findings.some(({ id }) => id === findingId)) {
        throw new Error('The finding is missing from the selected run.');
      }
      setMapping(kind === 'compliance' ? mapControls(framework, mappings, references, reportRun) : undefined);
      setPaths(selection); setRefs(references); setComparison(changes); setSource(reportData);
    } catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }

  async function chooseLogo(file?: File) {
    const revision = ++logoRevision.current;
    setError('');
    setLogo('');
    if (!file) return;
    if (!['image/png', 'image/jpeg'].includes(file.type) || file.size > 512 * 1024) {
      setError('Select a PNG or JPEG logo up to 512 KB.'); return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const png = file.type === 'image/png' && bytes.slice(0, 8).join(',') === '137,80,78,71,13,10,26,10';
      const jpeg = file.type === 'image/jpeg' && bytes.slice(0, 3).join(',') === '255,216,255';
      if (!png && !jpeg) throw new Error('The selected file does not match the logo format.');
      const reader = new FileReader();
      reader.readAsDataURL(file);
      reader.onload = () => { if (revision === logoRevision.current && typeof reader.result === 'string') setLogo(reader.result); };
      reader.onerror = () => { if (revision === logoRevision.current) setError('The selected logo could not be read.'); };
    } catch (failure) { if (revision === logoRevision.current) setError(message(failure)); }
  }

  async function exportFile(getFile: () => Promise<Blob>, name: string) {
    setExporting(true);
    setError('');
    try { saveFile(name, await getFile()); }
    catch (failure) { setError(message(failure)); }
    finally { setExporting(false); }
  }

  function downloadSavedRun() {
    return exportFile(async () => client.projections ? client.projections.exportRun(project.id, snapshot.id, run.sequence)
      : new Blob([JSON.stringify({ project, dataset: snapshot, run: legacy, synthetic: client.synthetic || undefined })], { type: 'application/json' }),
    `${filename}-run-${run.sequence}.json`);
  }

  function download(format: 'html' | 'md' | 'docx' | 'json' | 'csv', preview: ReportData) {
    return exportFile(async () => {
      const data = source?.savedFindingCount === undefined ? undefined : await loadCompleteReport();
      const report = data ? { ...preview, project: data.project, snapshot: data.dataset, run: data.run } : preview;
      if (data) report.references = safeReferences(refs, report);
      return format === 'docx' ? reportDocx(report) : {
        html: () => new Blob([reportHtml(report)], { type: 'text/html;charset=utf-8' }),
        md: () => new Blob([reportMarkdown(report)], { type: 'text/markdown;charset=utf-8' }),
        json: () => new Blob([JSON.stringify({
          project: report.project, dataset: report.snapshot,
          run: { ...report.run, assessment: { ...report.run.assessment, findings: findingsForExport(report) } },
          report: { type: kind, synthetic: report.synthetic, selected_finding: kind === 'finding' ? findingId : null, identity: report.identity || null },
          comparison: report.comparison, mapping: report.mapping, paths: report.paths, references: report.references,
        }, null, 2)], { type: 'application/json' }),
        csv: () => new Blob([reportCsv(report)], { type: 'text/csv;charset=utf-8' }),
      }[format]();
    }, `${filename}.${format}`);
  }

  return <div className="report-workspace">
    <div className="stack">
    <section className="panel panel-pad report-options">
      <h2>Configure report</h2>
      <p className="muted">Assessment run {run.sequence} · {date(run.recorded_at)} UTC</p>
      <form onSubmit={prepare} className="stack form-stack">
        <button className="button" type="button" disabled={exporting || pending} onClick={() => void downloadSavedRun()}>
          <Download size={16} /> Download saved run JSON
        </button>
        <label>Report type<select value={kind} disabled={pending} onChange={(event) => { setKind(event.target.value as ReportKind); setSource(undefined); }}>
          {Object.entries(reportKinds).map(([value, title]) => <option value={value} key={value}>{title}</option>)}
        </select></label>
        {kind === 'finding' && <>
          {(!legacy || allFindings.length > resultPageSize) && <label>{legacy ? 'Find a report finding' : 'Search this findings page'}<input type="search" value={findingQuery} disabled={pending}
            onChange={(event) => { setFindingQuery(event.target.value); setFindingId(''); setSource(undefined); }} /></label>}
          <label>Finding<select required disabled={pending} value={findingId} onChange={(event) => { setFindingId(event.target.value); setSource(undefined); }}>
            <option value="">{matchingFindings.length ? 'Choose a finding' : 'No matching findings'}</option>
            {matchingFindings.slice(0, resultPageSize).map(({ id, title, subject }) => <option key={id} value={id}>{title} · {subject}</option>)}
          </select></label>
          {matchingFindings.length > resultPageSize && <p className="muted">Showing {resultPageSize} matching findings. Search by title or ID to narrow the list.</p>}
          {!legacy && <>
            <Load result={findingPages.result}>{() => null}</Load>
            {!pending && <FindingPages {...findingPages} label="Report finding pages"
              previous={() => { setFindingId(''); setFindingQuery(''); setSource(undefined); findingPages.previous(); }}
              next={() => { setFindingId(''); setFindingQuery(''); setSource(undefined); findingPages.next(); }} />}
          </>}
        </>}
        {(kind === 'comparison' || kind === 'retest') && <label>Report baseline<select value={baseline} required disabled={pending}
          onChange={(event) => { setBaseline(event.target.value); setSource(undefined); }}>
          <option value="">Choose a baseline</option>
          {snapshots.filter(({ id }) => id !== snapshot.id).map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
        </select></label>}
        {kind === 'exposure' && <label>Assessed identity ID<input required value={identity} disabled={pending}
          onChange={(event) => { setIdentity(event.target.value); setSource(undefined); }} /></label>}
        {kind === 'compliance' && <fieldset><legend>Control mapping</legend>
          <label>Framework or policy<input value={framework} required maxLength={200} disabled={pending}
            onChange={(event) => { setFramework(event.target.value); setSource(undefined); }} /></label>
          <label>Controls and rules<textarea value={mappings} required maxLength={30000} disabled={pending}
            onChange={(event) => { setMappings(event.target.value); setSource(undefined); }} placeholder="control ID, rule ID" /></label>
        </fieldset>}
        {kind === 'custom' && <fieldset><legend>Report sections</legend>
          <label className="checkbox"><input type="checkbox" checked={includeFindings} onChange={(event) => setIncludeFindings(event.target.checked)} /> Detailed findings</label>
          <label className="checkbox"><input type="checkbox" disabled={!includeFindings} checked={includeEvidence}
            onChange={(event) => setIncludeEvidence(event.target.checked)} /> Supporting evidence</label>
        </fieldset>}
        <label>Client branding<input value={brand} maxLength={200} onChange={(event) => setBrand(event.target.value)} /></label>
        <label>Assessor<input value={assessor} maxLength={200} onChange={(event) => setAssessor(event.target.value)} /></label>
        <label>Client logo<input type="file" accept="image/png,image/jpeg" onChange={(event) => void chooseLogo(event.target.files?.[0])} /></label>
        <label>Page size<select value={page} onChange={(event) => setPage(event.target.value as PageSize)}>
          <option>A4</option><option>Letter</option>
        </select></label>
        {(kind === 'paths' || kind === 'technical' || kind === 'custom') && <fieldset><legend>Include an access trace</legend>
          <label>Start identity ID<input disabled={pending} value={from} onChange={(event) => { setFrom(event.target.value); setSource(undefined); }} /></label>
          <label>Target identity ID<input disabled={pending} value={to} onChange={(event) => { setTo(event.target.value); setSource(undefined); }} /></label>
        </fieldset>}
        <button className="button primary" disabled={pending}>{pending ? 'Preparing…' : 'Preview report'}</button>
      </form>
      {error && <Problem>{error}</Problem>}
      {report && <div className="export-actions">
        <button className="button" onClick={() => window.print()}><Printer size={16} /> {limited ? 'Print preview / Save PDF' : 'Print / Save PDF'}</button>
        <button className="button" disabled={exporting} onClick={() => void download('docx', report)}><Download size={16} /> DOCX</button>
        <button className="button" disabled={exporting} onClick={() => void download('html', report)}><Download size={16} /> HTML</button>
        <button className="button" disabled={exporting} onClick={() => void download('md', report)}><Download size={16} /> Markdown</button>
        <button className="button" disabled={exporting} onClick={() => void download('json', report)}><Download size={16} /> JSON</button>
        {sections(report).findings && <button className="button" disabled={exporting} onClick={() => void download('csv', report)}><Download size={16} /> CSV</button>}
      </div>}
    </section>
    {client.reportConfigurations && <SavedReports api={client.reportConfigurations} project={project.id} dataset={snapshot.id}
      run={run.sequence} canWrite={!client.assessmentRestricted && !project.archived}
      options={(kind === 'technical' || kind === 'executive') && !logo && !(kind === 'technical' && (from.trim() || to.trim())) ?
        { report_type: kind, page_size: page, brand: brand.trim() || undefined, assessor: assessor.trim() || undefined } : undefined} />}
    </div>
    {report && <div className="report-preview" aria-label="Report preview">
      <style>{reportStyles + printCss(page)}</style>
      <ReportDocument report={report} findingLimit={resultPageSize} savedFindingCount={source?.savedFindingCount} />
    </div>}
  </div>;
}
