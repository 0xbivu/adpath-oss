import { useEffect, useRef, useState } from 'react';
import type { AnalysisJobsClient } from './client';
import { label, type AnalysisJob, type Run } from './models';
import { Problem, ResultPages, message, resultPageSize } from './ui';

const dateTime = new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' });
const active = (job: AnalysisJob) => job.state === 'queued' || job.state === 'running';

export function AnalysisJobs({ jobs, project, snapshot, archived, assessmentRestricted, onCompleted }: {
  jobs: AnalysisJobsClient; project: string; snapshot: string; archived: boolean; assessmentRestricted?: boolean; onCompleted: () => void;
}) {
  const [history, setHistory] = useState<AnalysisJob[]>();
  const [result, setResult] = useState<Run>();
  const [page, setPage] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const [pending, setPending] = useState(false);
  const [listError, setListError] = useState('');
  const [actionError, setActionError] = useState('');
  const [notice, setNotice] = useState('');
  const latestRun = useRef<number | undefined>(undefined);
  const previouslyActive = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    let hasActiveJobs = false;
    async function load() {
      try {
        const entries = await jobs.list(project, snapshot, controller.signal);
        if (controller.signal.aborted) return;
        hasActiveJobs = entries.some(active);
        const newest = Math.max(0, ...entries.map((job) => job.run_sequence ?? 0));
        const previous = latestRun.current;
        latestRun.current = Math.max(previous ?? 0, newest);
        if ((previous !== undefined && newest > previous) || (previouslyActive.current && !hasActiveJobs)) onCompleted();
        previouslyActive.current = hasActiveJobs;
        setHistory(entries);
        setListError('');
      } catch (failure) {
        if (!controller.signal.aborted) setListError(message(failure));
      } finally {
        if (hasActiveJobs && !controller.signal.aborted) timer = window.setTimeout(load, 2000);
      }
    }
    void load();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [jobs, project, snapshot, refresh, onCompleted]);

  async function update(action: () => Promise<AnalysisJob>) {
    setPending(true);
    setActionError('');
    setNotice('');
    try {
      const job = await action();
      setNotice(job.cancel_requested && active(job) ? 'Cancellation requested.' : `Job ${job.state}.`);
      setRefresh((current) => current + 1);
    } catch (failure) { setActionError(message(failure)); }
    finally { setPending(false); }
  }

  async function openResult(job: string) {
    setPending(true);
    setActionError('');
    setNotice('');
    setResult(undefined);
    try { setResult(await jobs.result(project, snapshot, job)); }
    catch (failure) { setActionError(message(failure)); }
    finally { setPending(false); }
  }

  const total = history?.length ?? 0;
  const currentPage = Math.min(page, Math.max(0, Math.ceil(total / resultPageSize) - 1));
  return <section className="panel" aria-labelledby="analysis-jobs-title">
    <div className="panel-heading">
      <h2 id="analysis-jobs-title">Analysis jobs</h2>
      <div className="toolbar">
        <button className="button" onClick={() => setRefresh((current) => current + 1)}>Refresh jobs</button>
        {!archived && !assessmentRestricted && <button className="button primary" disabled={pending || !history}
          onClick={() => { setPage(0); void update(() => jobs.submit(project, snapshot)); }}>Queue analysis</button>}
      </div>
    </div>
    {(listError || actionError) && <div className="job-feedback"><Problem>{actionError || listError}</Problem></div>}
    {notice && <p className="empty" role="status">{notice}</p>}
    {!history && !listError && <p className="empty" role="status">Loading jobs…</p>}
    {history && !total && <p className="empty">No analysis jobs for this snapshot.</p>}
    {history && total > 0 && <div className="table-scroll"><table>
      <thead><tr><th>Submitted (UTC)</th><th>Requester</th><th>Status</th><th>Run</th><th>Actions</th></tr></thead>
      <tbody>{history.slice(currentPage * resultPageSize, (currentPage + 1) * resultPageSize).map((job) => (
        <tr key={job.id}>
          <td>{dateTime.format(job.submitted_at * 1000)}</td>
          <td>{job.requester}</td>
          <td>{active(job) && job.cancel_requested ? 'Cancellation requested' : label(job.state)}
            {job.failure_code && <div className="muted">{label(job.failure_code)}</div>}</td>
          <td>{job.run_sequence ?? '—'}</td>
          <td>
            {!assessmentRestricted && active(job) && !job.cancel_requested && <button className="text-button" disabled={pending}
              onClick={() => void update(() => jobs.cancel(project, snapshot, job.id))}>Cancel job</button>}
            {job.state === 'succeeded' && <button className="text-button" disabled={pending}
              onClick={() => void openResult(job.id)}>View result</button>}
          </td>
        </tr>
      ))}</tbody>
    </table></div>}
    <ResultPages label="Analysis job pages" total={total} page={currentPage} onChange={setPage} />
    {result && <div className="panel-pad" role="status">
      <h3>Saved analysis run {result.sequence}</h3>
      <p>{result.assessment.findings.length.toLocaleString('en')} findings · {result.assessment.summary.entities.toLocaleString('en')} identities</p>
    </div>}
  </section>;
}
