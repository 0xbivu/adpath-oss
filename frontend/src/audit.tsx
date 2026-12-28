import { useState, type FormEvent } from 'react';
import type { AssessmentClient } from './client';
import { label, type AuditFilters, type AuditPage } from './models';
import { Load, useResource } from './ui';

export function AuditLog({ client }: { client: AssessmentClient }) {
  const [version, setVersion] = useState(0);
  const [filters, setFilters] = useState<AuditFilters>({});
  const [cursors, setCursors] = useState(['']);
  const after = cursors.at(-1) ?? '';
  const history = client.auditHistory;
  const result = useResource<AuditPage>(JSON.stringify([version, after]), async (signal) => history
    ? history(filters, after, signal) : { items: await client.auditLog!(signal), next: null });
  function refresh() {
    setCursors(['']);
    setVersion((previous) => previous + 1);
  }
  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setFilters({
      project: String(data.get('project') ?? '').trim(), actor: String(data.get('actor') ?? '').trim(),
      action: String(data.get('action') ?? '').trim(), result: String(data.get('result') ?? ''),
    });
    refresh();
  }
  return <>
    <div className="page-heading heading-with-actions">
      <div><h1>Audit log</h1><p>{history ? 'Account, access, and assessment events across all projects.'
        : 'Latest 50 account, access, and analysis job events across all projects.'}</p></div>
      <button className="button" onClick={refresh}>Refresh events</button>
    </div>
    <section className="panel" aria-label="Recent audit events">
      {history && <form className="audit-filters panel-heading" aria-label="Audit filters" onSubmit={apply} onReset={() => { setFilters({}); refresh(); }}>
        <label>Project ID<input name="project" maxLength={128} /></label>
        <label>Actor<input name="actor" maxLength={128} /></label>
        <label>Action<input name="action" maxLength={128} /></label>
        <label>Result<select name="result" defaultValue="">
          <option value="">All results</option>
          {['succeeded', 'denied', 'failed', 'cancelled'].map((value) => <option key={value} value={value}>{label(value)}</option>)}
        </select></label>
        <div className="toolbar">
          <button className="button" type="submit">Apply filters</button>
          <button className="button" type="reset">Clear filters</button>
        </div>
      </form>}
      <Load result={result}>{({ items }) => items.length ? <div className="table-scroll" tabIndex={0} role="region" aria-label="Audit event table"><table className="audit-events">
        <thead><tr><th>Time (UTC)</th><th>Action</th><th>Result</th><th>Actor</th><th>Subject</th><th>Project</th></tr></thead>
        <tbody>{items.map(({ event_id, recorded_at, action, result, actor, subject, project }, index) => {
          const timestamp = new Date(recorded_at * 1000).toISOString();
          return <tr key={event_id ?? index}>
            <td><time dateTime={timestamp}>{timestamp.slice(0, 19).replace('T', ' ')}</time></td>
            <td>{label(action)}</td><td>{label(result)}</td>
            <td>{actor ?? '—'}</td><td>{subject ?? '—'}</td><td>{project ?? '—'}</td>
          </tr>;
        })}</tbody>
      </table></div> : <p className="empty">{Object.values(filters).some(Boolean) ? 'No audit events match these filters.' : 'No audit events recorded.'}</p>}</Load>
      {(cursors.length > 1 || result?.value?.next) && <nav className="table-actions result-pages" aria-label="Audit pages">
        <span role="status">Page {cursors.length}</span>
        <button className="button" disabled={cursors.length === 1} onClick={() => setCursors((pages) => pages.slice(0, -1))}>Previous</button>
        <button className="button" disabled={!result?.value?.next} onClick={() => {
          const next = result?.value?.next;
          if (next) setCursors((pages) => [...pages, next]);
        }}>Next</button>
      </nav>}
    </section>
  </>;
}
