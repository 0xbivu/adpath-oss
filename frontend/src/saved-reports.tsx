import { useState } from 'react';
import type { ReportConfiguration, ReportConfigurationsClient, ReportFormat, ReportSettings } from './client';
import { FindingPages } from './findings-page';
import { date, label } from './models';
import { Load, message, Problem, saveFile, useResource } from './ui';

type Scope = { api: ReportConfigurationsClient; project: string; dataset: string };

export function SavedReports({ api, project, dataset, run, options, canWrite }: Scope & {
  run: number; options?: ReportSettings; canWrite: boolean;
}) {
  const [cursors, setCursors] = useState(['']);
  const [refresh, setRefresh] = useState(0);
  const [selected, setSelected] = useState<ReportConfiguration>();
  const [name, setName] = useState('');
  const [format, setFormat] = useState<ReportFormat>('html');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const after = cursors.at(-1) ?? '';
  const result = useResource(JSON.stringify([after, refresh]), (signal) => api.list(project, dataset, after, signal));
  const next = result?.value?.next;

  function choose(item?: ReportConfiguration) {
    setSelected(item);
    setName(item?.name ?? '');
    setFormat(item?.format ?? 'html');
    setError('');
    setNotice('');
  }

  async function save(event: React.FormEvent) {
    event.preventDefault();
    if (!options) return;
    setPending(true);
    setError('');
    setNotice('');
    try {
      const saved = await api.save(project, dataset, selected?.id ?? crypto.randomUUID(),
        { expected_version: selected?.version ?? 0, name: name.trim(), run, format, options });
      choose(saved);
      setCursors(['']);
      setRefresh((current) => current + 1);
      setNotice(`Saved version ${saved.version} for run ${saved.run}.`);
    } catch (failure) {
      setError(message(failure));
      setRefresh((current) => current + 1);
    }
    finally { setPending(false); }
  }

  return <section className="panel panel-pad report-options stack" aria-labelledby="saved-reports-heading">
    <h2 id="saved-reports-heading">Saved report configurations</h2>
    <Load result={result}>{({ items }) => items.length ? <ul className="stack saved-report-list">
      {items.map((item) => <li key={item.id}>
        <button className="text-button" aria-pressed={item.id === selected?.id} disabled={pending} onClick={() => choose(item)}>{item.name}</button>
        <div className="muted">Version {item.version} · Run {item.run} · {item.format.toUpperCase()}</div>
      </li>)}
    </ul> : <p className="muted">No saved configurations for this snapshot.</p>}</Load>
    <FindingPages label="Saved configuration pages" page={cursors.length} hasNext={Boolean(next)}
      previous={() => setCursors((current) => current.slice(0, -1))}
      next={() => { if (next) setCursors((current) => [...current, next]); }} />
    {canWrite && (options ? <form className="stack form-stack" aria-label="Save current report options" onSubmit={(event) => void save(event)}>
      <label>Configuration name<input maxLength={200} required disabled={pending} value={name} onChange={(event) => setName(event.target.value)} /></label>
      <label>Saved report format<select value={format} disabled={pending} onChange={(event) => setFormat(event.target.value as ReportFormat)}>
        <option value="html">HTML</option><option value="pdf">PDF</option>
      </select></label>
      <p className="muted">Save the current renderer options for run {run}.</p>
      <div className="toolbar">
        <button className="button" disabled={pending || !name.trim()}>{selected ? 'Save new version' : 'Save configuration'}</button>
        {selected && <button className="text-button" type="button" disabled={pending} onClick={() => choose()}>New configuration</button>}
      </div>
    </form> : <p className="muted">To save renderer options, use a technical or executive report and clear the logo and access trace.</p>)}
    {notice && <p role="status">{notice}</p>}
    {error && <Problem>{error}</Problem>}
    {selected && <VersionHistory key={`${selected.id}/${selected.version}`} api={api} project={project} dataset={dataset} selected={selected} />}
  </section>;
}

function VersionHistory({ api, project, dataset, selected }: Scope & { selected: ReportConfiguration }) {
  const [pages, setPages] = useState<number[]>([]);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const before = pages.at(-1);
  const result = useResource(String(before), (signal) => api.versions(project, dataset, selected.id, before, signal));
  const next = result?.value?.next;
  async function render(item: ReportConfiguration) {
    setPending(true);
    setError('');
    try {
      saveFile(`adpath-run-${item.run}-v${item.version}.${item.format}`, await api.render(project, dataset, item));
    } catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  return <section className="stack" aria-label="Report version history">
    <h2>Version history</h2>
    <Load result={result}>{({ items }) => <ol className="stack saved-report-list">
      {items.map((item) => <li key={item.version}>
        <strong>Version {item.version} · Run {item.run}</strong>
        <p className="muted">{label(item.options.report_type)} · {item.options.page_size} · {date(item.recorded_at)} UTC
          {item.author && ` · ${item.author}`}</p>
        {item.options.brand && <p>Brand · {item.options.brand}</p>}
        {item.options.assessor && <p>Assessor · {item.options.assessor}</p>}
        <button className="button" disabled={pending} onClick={() => void render(item)}
          aria-label={`Download ${item.format.toUpperCase()} for version ${item.version}`}>Download {item.format.toUpperCase()}</button>
      </li>)}
    </ol>}</Load>
    <FindingPages label="Report version pages" page={pages.length + 1} hasNext={Boolean(next)}
      previous={() => setPages((current) => current.slice(0, -1))}
      next={() => { if (next) setPages((current) => [...current, next]); }} />
    {error && <Problem>{error}</Problem>}
  </section>;
}
