import { ArrowDownToLine, ArrowRight, Search, Upload } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { AssessmentClient } from './client';
import { FindingPages, useFindingPages } from './findings-page';
import { EntityDetails } from './graph-view';
import { date, environmentLabel, label, matchesFinding, reviewStatuses, severities, type Comparison, type Entity, type Finding, type Manifest, type Preview, type Project, type Review, type Run, type RunSummary } from './models';
import { Load, Problem, ResultPages, SeverityBadge, message, resultPageSize, saveFile, useResource } from './ui';

type Scope = { client: AssessmentClient; project: string; snapshot: string };
type Inspect = (identity: string) => void;

export function Findings({ client, project, snapshot, run, inspect, snapshots, initialFinding }: Scope & {
  run: Run | RunSummary; inspect: Inspect; snapshots: Manifest[]; initialFinding: string;
}) {
  const legacy = 'assessment' in run ? run.assessment.findings : undefined;
  const [severity, setSeverity] = useState('');
  const [rule, setRule] = useState('');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<Finding | string>(initialFinding);
  const [page, setPage] = useState(() => Math.max(0, Math.floor((legacy?.findIndex(({ id }) => id === initialFinding) ?? 0) / resultPageSize)));
  const [reviewVersion, setReviewVersion] = useState(0);
  const resultsHeading = useRef<HTMLHeadingElement>(null);
  const pages = useFindingPages({ client, project, snapshot }, legacy ? undefined : run.sequence, severity, rule, reviewVersion);
  const rules = useResource('finding-rules', (signal) => client.rules(signal));
  const term = query.trim().toLowerCase();
  const findings = useMemo(() => {
    if (!legacy) return [];
    if (!severity && !rule && !term) return legacy;
    return legacy.filter((finding) => (!severity || finding.risk.severity === severity) &&
      (!rule || finding.rule === rule) && (!term || matchesFinding(finding, term)));
  }, [legacy, severity, rule, term]);
  const currentPage = Math.min(page, Math.max(0, Math.ceil(findings.length / resultPageSize) - 1));
  const visible = legacy ? findings.slice(currentPage * resultPageSize, (currentPage + 1) * resultPageSize).map((finding) => ({ finding, review: null }))
    : pages.result?.value?.items.filter(({ finding }) => !term || matchesFinding(finding, term));
  const active = typeof selected === 'string' ? visible?.find(({ finding }) => finding.id === selected)?.finding : selected;
  function changePage(next: number) {
    setPage(next);
    setSelected('');
  }
  function resetFilters() {
    changePage(0);
    pages.reset();
  }
  return <div className="stack">
    <section className="panel">
      <div className="panel-heading"><h2 ref={resultsHeading} tabIndex={-1}>Assessment findings</h2>
        <div className="toolbar">
          <label className="compact-control"><span className="sr-only">{legacy ? 'Search findings' : 'Search this page'}</span><Search size={16} />
            <input type="search" placeholder={legacy ? 'Search findings' : 'Search this page'} value={query}
              onChange={(event) => { setQuery(event.target.value); changePage(0); }} /></label>
          <label><span className="sr-only">Filter by severity</span><select value={severity} onChange={(event) => { setSeverity(event.target.value); resetFilters(); }}>
            <option value="">All severities</option>{severities.map((value) => <option key={value} value={value}>{label(value)}</option>)}
          </select></label>
          {rules?.value && <label><span className="sr-only">Filter by rule</span><select value={rule} onChange={(event) => { setRule(event.target.value); resetFilters(); }}>
            <option value="">All rules</option>{rules.value.map(({ id, title }) => <option key={id} value={id}>{title ?? label(id)}</option>)}
          </select></label>}
        </div>
      </div>
      {visible && <div className="table-scroll"><table>
        <thead><tr><th>Finding</th><th>Severity</th><th>Score</th><th>Confidence</th><th>Subject</th>{!legacy && <th>Review status</th>}</tr></thead>
        <tbody>{visible.map(({ finding, review }) => <tr key={finding.id}>
          <td><button className="text-button" onClick={() => setSelected(finding)} aria-expanded={active?.id === finding.id}>{finding.title}</button></td>
          <td><SeverityBadge severity={finding.risk.severity} /></td><td>{finding.risk.score}</td><td>{label(finding.confidence)}</td><td>{finding.subject}</td>
          {!legacy && <td>{label(review?.status ?? 'open')}</td>}
        </tr>)}</tbody>
      </table></div>}
      {visible?.length === 0 && <p className="empty">{!legacy && term ? 'No findings match the search on this page.' : 'No findings match these filters.'}</p>}
      {legacy ? <ResultPages label="Finding pages" total={findings.length} page={currentPage} onChange={changePage} /> : <>
        <Load result={pages.result}>{() => null}</Load>
        <FindingPages {...pages} previous={() => { setSelected(''); setQuery(''); pages.previous(); resultsHeading.current?.focus(); }}
          next={() => { setSelected(''); setQuery(''); pages.next(); resultsHeading.current?.focus(); }} />
      </>}
    </section>
    {active && <FindingDetails key={active.id} client={client} project={project} snapshot={snapshot} finding={active}
      inspect={inspect} snapshots={snapshots}
      reviewed={() => { setSelected(active); setReviewVersion((previous) => previous + 1); }}
      back={() => { setSelected(''); resultsHeading.current?.focus(); }} />}
  </div>;
}

function FindingDetails({ client, project, snapshot, finding, inspect, snapshots, back, reviewed }: Scope & {
  finding: Finding; inspect: Inspect; snapshots: Manifest[]; back: () => void; reviewed: () => void;
}) {
  const [version, setVersion] = useState(0);
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => { title.current?.focus(); }, []);
  const history = useResource(String(version), (signal) => client.reviews(project, snapshot, finding.id, signal));
  async function save(review: Review) {
    await client.saveReview(project, snapshot, finding.id, review);
    setVersion((previous) => previous + 1);
    reviewed();
  }
  return <div className="two-col">
    <section className="panel panel-pad">
      <button className="text-button finding-back" onClick={back}>Back to findings</button>
      <h2 ref={title} tabIndex={-1}>{finding.title}</h2>
      <p>{finding.explanation}</p>
      <dl className="metadata">
        <div><dt>Score breakdown</dt><dd>Base {finding.risk.base} · Criticality {finding.risk.criticality_bonus} · Policy {finding.risk.policy_adjustment}</dd></div>
        <div><dt>Impact</dt><dd>{finding.impact}</dd></div>
        <div><dt>Remediation</dt><dd>{finding.remediation}</dd></div>
        <div><dt>Review considerations</dt><dd>{finding.review}</dd></div>
      </dl>
      <h3>Supporting evidence</h3>
      <ul>{finding.evidence.map((item, index) => <li key={index}>{item}</li>)}</ul>
      <button className="button" onClick={() => inspect(finding.subject)}>Explore subject <ArrowRight size={15} /></button>
    </section>
    <section className="panel panel-pad">
      <h2>{client.reviewRestricted ? 'Finding reviews' : 'Review finding'}</h2>
      {version > 0 && <p role="status">Review saved.</p>}
      <Load result={history}>{(events) => <>
        {!client.reviewRestricted && <ReviewForm existing={events[0]?.review ?? null} save={save} />}
        {client.reviewRestricted && !events.length && <p className="muted">No reviews recorded.</p>}
        {events.length > 0 && <details className="rule-entry" open={client.reviewRestricted}><summary>Review history</summary>
          <ol className="evidence-list">{events.map(({ sequence, recorded_at, review }) => <li key={sequence}>
            <strong>{label(review.status)} · {date(recorded_at)} UTC</strong>
            <p>{review.note}</p>{review.owner && <p>Owner · {review.owner}</p>}{review.due && <p>Due · {review.due}</p>}
          </li>)}</ol>
        </details>}
      </>}</Load>
      {snapshots.some(({ id }) => id !== snapshot) &&
        <FindingRetest client={client} project={project} snapshot={snapshot} finding={finding.id} snapshots={snapshots} />}
    </section>
  </div>;
}

function ReviewForm({ existing, save }: { existing: Review | null; save: (review: Review) => Promise<void> }) {
  const [review, setReview] = useState<Review>(existing ?? { status: 'open', note: '', owner: null, due: null });
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError('');
    setPending(true);
    try {
      await save({ ...review, note: review.note.trim(), owner: review.owner?.trim() || null });
    } catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  return <form className="stack form-stack" onSubmit={submit}>
    <label>Status<select value={review.status} onChange={(event) => setReview({ ...review, status: event.target.value as Review['status'] })}>
      {reviewStatuses.map((value) => <option key={value} value={value}>{label(value)}</option>)}
    </select></label>
    <label>Owner<input maxLength={200} value={review.owner ?? ''} onChange={(event) => setReview({ ...review, owner: event.target.value || null })} /></label>
    <label>Due date<input type="date" value={review.due ?? ''} onChange={(event) => setReview({ ...review, due: event.target.value || null })} /></label>
    <label>Review note<textarea required maxLength={5000} value={review.note} onChange={(event) => setReview({ ...review, note: event.target.value })} /></label>
    <button className="button primary" disabled={pending}>Save review</button>
    {error && <Problem>{error}</Problem>}
  </form>;
}

function FindingRetest({ client, project, snapshot, finding, snapshots }: Scope & { finding: string; snapshots: Manifest[] }) {
  const [target, setTarget] = useState('');
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  async function retest(event: React.FormEvent) {
    event.preventDefault();
    setPending(true); setStatus(''); setError('');
    try {
      const result = await client.compare(project, snapshot, target);
      setStatus(result.resolved_findings.includes(finding) ? 'The finding was absent in the retest snapshot.' :
        result.recurring_findings.includes(finding) ? 'The finding persisted in the retest snapshot.' :
          'Inconclusive. The default policy did not reproduce the original finding.');
    } catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  return <form className="stack form-stack retest-form" onSubmit={retest}>
    <h3>Retest this finding</h3>
    <p className="muted">Compare this snapshot with another snapshot using the default policy.</p>
    <label>Retest snapshot<select required value={target} disabled={pending}
      onChange={(event) => { setTarget(event.target.value); setStatus(''); }}>
      <option value="">Choose another snapshot</option>
      {snapshots.filter(({ id }) => id !== snapshot).map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
    </select></label>
    <button className="button" disabled={!target || pending}>Retest finding</button>
    {status && <p role="status">{status}</p>}
    {error && <Problem>{error}</Problem>}
  </form>;
}

export function Identities({ client, project, snapshot, inspect }: Scope & { inspect: Inspect }) {
  const [query, setQuery] = useState('');
  const [cursors, setCursors] = useState<string[]>(['']);
  const [selected, setSelected] = useState<Entity>();
  const cursor = cursors.at(-1) ?? '';
  const result = useResource(JSON.stringify([query, cursor]), (signal) => client.entities(project, snapshot, query, cursor, signal));
  return <div className="stack">
    <section className="panel">
      <div className="panel-heading"><h2>Identity inventory</h2>
        <label className="compact-control"><span className="sr-only">Search identities</span><Search size={16} /><input type="search" placeholder="Search identities" value={query}
          onChange={(event) => { setQuery(event.target.value); setCursors(['']); setSelected(undefined); }} /></label>
      </div>
      <Load result={result}>{({ items, next }) => <>
        <div className="table-scroll"><table>
          <thead><tr><th>Name</th><th>Directory</th><th>Type</th><th>Authority</th><th>Privileged</th></tr></thead>
          <tbody>{items.map((entry) => <tr key={entry.id}><td><button className="text-button" onClick={() => setSelected(entry)}
            aria-expanded={selected?.id === entry.id}>{entry.name}</button></td>
            <td>{environmentLabel[entry.environment]}</td><td>{label(entry.kind)}</td><td>{entry.authority}</td>
            <td>{entry.privileged === null ? 'Unknown' : entry.privileged ? 'Yes' : 'No'}</td></tr>)}</tbody>
        </table></div>
        {!items.length && <p className="empty">No identities found.</p>}
        <div className="table-actions">
          <button className="button" disabled={cursors.length === 1} onClick={() => { setSelected(undefined); setCursors(cursors.slice(0, -1)); }}>Previous</button>
          <button className="button" disabled={!next} onClick={() => { if (next) { setSelected(undefined); setCursors([...cursors, next]); } }}>Next</button>
        </div>
      </>}</Load>
    </section>
    {selected && <section className="panel panel-pad"><h2>{selected.name}</h2><EntityDetails entity={selected} />
      <button className="button" onClick={() => inspect(selected.id)}>Explore relationships <ArrowRight size={15} /></button>
    </section>}
  </div>;
}

export function Datasets({ client, project, snapshots, imported }: {
  client: AssessmentClient; project: Project; snapshots: Manifest[]; imported: (snapshot: Manifest) => void;
}) {
  const [file, setFile] = useState<File>();
  const [preview, setPreview] = useState<Preview>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  async function upload(commit: boolean) {
    if (!file) return;
    setError('');
    setPending(true);
    try {
      if (commit) {
        const result = await client.importSnapshot(project.id, file);
        imported(result);
      } else setPreview(await client.previewImport(project.id, file));
    } catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  async function download(snapshot: Manifest) {
    setError('');
    try {
      saveFile(`adpath-${snapshot.id.replace(/[^a-zA-Z0-9_-]/g, '-')}.json`, await client.exportSnapshot(project.id, snapshot.id));
    } catch (failure) { setError(message(failure)); }
  }
  return <div className="stack">
    {!client.assessmentRestricted && <section className="panel panel-pad">
      <h2>Import a snapshot</h2>
      <p className="muted">Choose an authorized JSON, native ADPath CSV, or native ADPath ZIP snapshot. Preview the detected format, record counts, and checksum before importing.</p>
      {project.archived ? <p>This project is archived.</p> : client.synthetic
        ? <p>File import is available when connected to an ADPath server.</p>
        : <form className="stack form-stack" onSubmit={(event) => { event.preventDefault(); void upload(Boolean(preview)); }}>
          <label>Snapshot file<input type="file" accept=".json,.csv,.zip,application/json,text/csv,application/zip" disabled={pending} onChange={(event) => {
            setFile(event.target.files?.[0]); setPreview(undefined); setError('');
          }} /></label>
          {preview && <dl className="metadata"><div><dt>Name</dt><dd>{preview.name}</dd></div><div><dt>Format</dt><dd>{label(preview.format)}</dd></div><div><dt>Identities</dt><dd>{preview.entities}</dd></div>
            <div><dt>Relationships</dt><dd>{preview.relationships}</dd></div><div><dt>SHA-256</dt><dd>{preview.sha256}</dd></div></dl>}
          <button className="button primary" disabled={!file || pending}><Upload size={16} /> {preview ? 'Import snapshot' : 'Validate snapshot'}</button>
        </form>}
    </section>}
    {error && <Problem>{error}</Problem>}
    <section className="panel"><div className="panel-heading"><h2>Imported snapshots</h2></div>
      {snapshots.length ? <div className="table-scroll"><table>
        <thead><tr><th>Snapshot</th><th>Data source</th><th>Captured UTC</th><th>Identities</th><th>Relationships</th><th>Export</th></tr></thead>
        <tbody>{snapshots.map((snapshot) => <tr key={snapshot.id}><td>{snapshot.name}</td><td>{snapshot.source}</td><td>{date(snapshot.captured_at)}</td>
          <td>{snapshot.entity_count}</td><td>{snapshot.relationship_count}</td><td><button className="icon-button"
            aria-label={`Export ${snapshot.name} JSON`} onClick={() => void download(snapshot)}><ArrowDownToLine size={16} /></button></td></tr>)}</tbody>
      </table></div> : <p className="empty">This project has no imported snapshots.</p>}
    </section>
  </div>;
}

const blankProject = { id: '', title: '', organization: '', scope: '', archived: false };
export function ProjectForm({ client, item, onSaved }: { client: AssessmentClient; item?: Project; onSaved: (project: Project) => void }) {
  const [draft, setDraft] = useState(item ?? blankProject);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setPending(true);
    setError('');
    try {
      const data = { ...draft, title: draft.title.trim(), organization: draft.organization.trim(), scope: draft.scope.trim() };
      await client.saveProject(data, !item);
      onSaved(data);
    } catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  return <section className="panel panel-pad narrow-panel">
    <h2>{item ? 'Project information' : 'Create a project'}</h2>
    <form className="stack form-stack" onSubmit={submit}>
      <label>Project ID<input value={draft.id} pattern="[A-Za-z0-9_.:\\-]+" maxLength={128} required disabled={Boolean(item)}
        onChange={(event) => setDraft({ ...draft, id: event.target.value })} /></label>
      <label>Project title<input value={draft.title} maxLength={200} required onChange={(event) => setDraft({ ...draft, title: event.target.value })} /></label>
      <label>Organization<input value={draft.organization} maxLength={200} required onChange={(event) => setDraft({ ...draft, organization: event.target.value })} /></label>
      <label>Scope<textarea value={draft.scope} maxLength={5000} required onChange={(event) => setDraft({ ...draft, scope: event.target.value })} /></label>
      {item && <label className="checkbox"><input type="checkbox" checked={draft.archived} onChange={(event) => setDraft({ ...draft, archived: event.target.checked })} /> Archive project</label>}
      <button className="button primary" disabled={pending}>{pending ? 'Saving…' : item ? 'Save project' : 'Create project'}</button>
      {error && <Problem>{error}</Problem>}
    </form>
  </section>;
}

export function Compare({ client, project, snapshot, snapshots }: Scope & { snapshots: Manifest[] }) {
  const [baseline, setBaseline] = useState(() => snapshots.find(({ id }) => id !== snapshot)?.id ?? '');
  const [result, setResult] = useState<Comparison>();
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setPending(true); setError(''); setResult(undefined);
    try { setResult(await client.compare(project, baseline, snapshot)); }
    catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  return <div className="stack">
    <section className="panel panel-pad"><h2>Compare snapshots</h2>
      <p className="muted">Both snapshots use the same default analysis policy.</p>
      <form className="toolbar" onSubmit={submit}>
        <label>Baseline snapshot<select required disabled={pending} value={baseline}
          onChange={(event) => { setBaseline(event.target.value); setResult(undefined); setError(''); }}>
          <option value="">Choose a baseline</option>{snapshots.filter(({ id }) => id !== snapshot).map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
        </select></label>
        <button className="button primary" disabled={!baseline || pending}>{pending ? 'Comparing…' : 'Compare'}</button>
      </form>{error && <Problem>{error}</Problem>}
    </section>
    {result && <ComparisonResult result={result} />}
  </div>;
}

export function Remediation({ client, project, snapshot }: Scope) {
  const [ids, setIds] = useState('');
  const [result, setResult] = useState<Comparison>();
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setPending(true); setError(''); setResult(undefined);
    try {
      const selected = [...new Set(ids.split(/\s*,\s*|\r?\n/).map((id) => id.trim()).filter(Boolean))];
      if (!selected.length) throw new Error('Enter at least one relationship ID.');
      setResult(await client.simulate(project, snapshot, selected));
    } catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  return <div className="stack">
    <section className="panel panel-pad"><h2>Simulate relationship removal</h2>
      <p className="muted">Review how findings change if records are removed from a hypothetical copy of this snapshot.</p>
      <form className="stack form-stack" onSubmit={submit}>
        <label>Relationship IDs<textarea value={ids} required disabled={pending} maxLength={129000}
          onChange={(event) => { setIds(event.target.value); setResult(undefined); setError(''); }} placeholder="One identifier per line" /></label>
        <button className="button primary" disabled={pending}>{pending ? 'Simulating…' : 'Simulate removal'}</button>
      </form>{error && <Problem>{error}</Problem>}
    </section>
    {result && <ComparisonResult result={result} />}
  </div>;
}

function ComparisonResult({ result }: { result: Comparison }) {
  const groups: [string, string[]][] = [
    ['Added identities', result.entities.added], ['Removed identities', result.entities.removed], ['Changed identities', result.entities.changed],
    ['Added relationships', result.relationships.added], ['Removed relationships', result.relationships.removed], ['Changed relationships', result.relationships.changed],
    ['New findings', result.new_findings], ['Resolved findings', result.resolved_findings], ['Recurring findings', result.recurring_findings],
    ['Findings with score changes', result.findings_with_score_changes],
  ];
  return <section className="panel panel-pad" aria-live="polite">
    <h2>Comparison results</h2><p>{result.baseline} → {result.current}</p>
    <p>Explicitly privileged identities: {result.privileged_before} → {result.privileged_after}</p>
    <div className="compare-results">{groups.map(([name, values]) => <ComparisonGroup key={name} name={name} values={values} />)}</div>
  </section>;
}

function ComparisonGroup({ name, values }: { name: string; values: string[] }) {
  const [open, setOpen] = useState(false);
  const [page, setPage] = useState(0);
  const visible = open ? values.slice(page * resultPageSize, (page + 1) * resultPageSize) : [];
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>{name} <span>{values.length}</span></summary>
    {open && (values.length ? <>
      <ul>{visible.map((value) => <li key={value}>{value}</li>)}</ul>
      <ResultPages label={`${name} pages`} total={values.length} page={page} onChange={setPage} />
    </> : <p className="muted">None</p>)}
  </details>;
}
