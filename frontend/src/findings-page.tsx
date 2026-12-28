import { useState } from 'react';
import type { AssessmentClient } from './client';
import { resultPageSize, useResource } from './ui';

export function useFindingPages({ client, project, snapshot }: { client: AssessmentClient; project: string; snapshot: string },
  run: number | undefined, severity = '', rule = '', version = 0) {
  const [cursors, setCursors] = useState<string[]>(['']);
  const after = cursors.at(-1) ?? '';
  const key = client.projections && run !== undefined ? JSON.stringify([project, snapshot, run, severity, rule, after, version]) : null;
  const result = useResource(key, (signal) => client.projections!.findings(project, snapshot, run!, { after, severity, rule, limit: resultPageSize }, signal));
  const next = result?.value?.next;
  return {
    result,
    page: cursors.length,
    hasNext: Boolean(next),
    reset: () => setCursors(['']),
    previous: () => setCursors((current) => current.length > 1 ? current.slice(0, -1) : current),
    next: () => { if (next) setCursors((current) => [...current, next]); },
  };
}

export function FindingPages({ page, hasNext, previous, next, label = 'Finding pages' }: {
  page: number; hasNext: boolean; previous: () => void; next: () => void; label?: string;
}) {
  if (page === 1 && !hasNext) return null;
  return <nav className="table-actions result-pages" aria-label={label}>
    <span role="status">Page {page}</span>
    <button className="button" type="button" disabled={page === 1} onClick={previous}>Previous</button>
    <button className="button" type="button" disabled={!hasNext} onClick={next}>Next</button>
  </nav>;
}
