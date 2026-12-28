import { useEffect, useState, type ReactNode } from 'react';
import type { Severity } from './models';
import { label } from './models';

type Result<T> = { value: T; error?: never } | { error: string; value?: never };
export function message(error: unknown) {
  return error instanceof Error ? error.message : 'The request could not be completed.';
}

export function useResource<T>(key: string | null, load: (signal: AbortSignal) => Promise<T>) {
  const [settled, setSettled] = useState<{ key: string; result: Result<T> }>();
  useEffect(() => {
    if (key === null) return;
    const controller = new AbortController();
    load(controller.signal).then(
      (value) => { if (!controller.signal.aborted) setSettled({ key, result: { value } }); },
      (error: unknown) => { if (!controller.signal.aborted) setSettled({ key, result: { error: message(error) } }); },
    );
    return () => controller.abort();
    // The key represents every parameter that changes the request.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return settled?.key === key ? settled.result : undefined;
}

export function Load<T>({ result, children }: { result?: Result<T>; children: (value: T) => ReactNode }) {
  if (!result) return <p role="status" className="panel empty">Loading…</p>;
  if (result.error !== undefined) return <Problem>{result.error}</Problem>;
  return children(result.value);
}

export function Problem({ children }: { children: ReactNode }) {
  return <p role="alert" className="problem">{children}</p>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge severity-${severity}`}><i />{label(severity)}</span>;
}

export const resultPageSize = 50;

export function ResultPages({ label, total, page, onChange }: {
  label: string; total: number; page: number; onChange: (page: number) => void;
}) {
  if (total <= resultPageSize) return null;
  const start = page * resultPageSize;
  return <nav className="table-actions result-pages" aria-label={label}>
    <span role="status">{start + 1}–{Math.min(start + resultPageSize, total)} of {total.toLocaleString('en')}</span>
    <button className="button" disabled={page === 0} onClick={() => onChange(page - 1)}>Previous</button>
    <button className="button" disabled={start + resultPageSize >= total} onClick={() => onChange(page + 1)}>Next</button>
  </nav>;
}

export function saveFile(filename: string, file: Blob) {
  const url = URL.createObjectURL(file);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
