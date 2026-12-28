import { useState, type FormEvent } from 'react';
import type { Account, AccountPage, AdministrationClient, ProjectRole } from './client';
import { FindingPages } from './findings-page';
import { label, type Project } from './models';
import { Load, message, Problem, useResource } from './ui';

const roles = ['analyst', 'reviewer', 'viewer'] as const;
const usernamePattern = '[A-Za-z0-9_.:\\-]+';

function useAccountPages<T>(load: (after: string, signal: AbortSignal) => Promise<AccountPage<T>>) {
  const [pages, setPages] = useState(['']);
  const [version, setVersion] = useState(0);
  const after = pages.at(-1) ?? '';
  const result = useResource(JSON.stringify([version, after]), (signal) => load(after, signal));
  const next = result?.value?.next;
  return {
    result, page: pages.length, hasNext: Boolean(next),
    previous: () => setPages((current) => current.slice(0, -1)),
    next: () => { if (next) setPages((current) => [...current, next]); },
    refresh: () => { setPages(['']); setVersion((previous) => previous + 1); },
  };
}

function useAccountAction() {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const [status, setStatus] = useState('');
  async function apply(action: () => Promise<void>, success: string) {
    setPending(true);
    setStatus('');
    setError('');
    try { await action(); setStatus(success); }
    catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  return { pending, apply, feedback: <>{error && <Problem>{error}</Problem>}{status && <p role="status">{status}</p>}</> };
}

function PasswordForm({ heading, submit, create, pending, save }: {
  heading: string; submit: string; create?: boolean; pending: boolean; save: (username: string, password: string) => Promise<void>;
}) {
  const [error, setError] = useState('');
  async function handle(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    const username = String(fields.get('username') ?? '').trim();
    const password = String(fields.get('password') ?? '');
    if (password !== fields.get('confirm')) { setError('The passwords must match.'); return; }
    setError('');
    form.reset();
    await save(username, password);
  }
  return <form className="stack form-stack" aria-label={heading} onSubmit={(event) => void handle(event)}>
    <h2>{heading}</h2>
    {create && <label>Username<input name="username" pattern={usernamePattern} maxLength={128} autoComplete="off" required disabled={pending} /></label>}
    <label>New password<input name="password" type="password" autoComplete="new-password" minLength={15} maxLength={1024} required disabled={pending} /></label>
    <label>Confirm password<input name="confirm" type="password" autoComplete="new-password" required disabled={pending} /></label>
    <button className="button primary" disabled={pending}>{submit}</button>
    {error && <Problem>{error}</Problem>}
  </form>;
}

export function AccountAdministration({ api, project }: { api: AdministrationClient; project?: Project }) {
  const accounts = useAccountPages(api.accounts);
  const action = useAccountAction();
  const [selected, setSelected] = useState<Account>();
  function create(username: string, password: string) {
    return action.apply(async () => {
      setSelected(await api.create(username, password));
      accounts.refresh();
    }, `Account ${username} created.`);
  }
  return <div className="stack">
    <div className="page-heading"><h1>Accounts</h1></div>
    <div className="two-col">
      <section className="panel">
        <div className="panel-heading"><h2>User accounts</h2></div>
        <Load result={accounts.result}>{({ items }) => items.length ? <div className="table-scroll"><table>
          <thead><tr><th>Username</th><th>Account type</th><th>Status</th></tr></thead>
          <tbody>{items.map((account) => <tr key={account.username}><td>
            <button className="text-button" aria-pressed={selected?.username === account.username} disabled={action.pending}
              onClick={() => setSelected(account)}>{account.username}</button>
          </td><td>{account.administrator ? 'Administrator' : 'User'}</td><td>{account.active ? 'Active' : 'Disabled'}</td></tr>)}</tbody>
        </table></div> : <p className="empty">No user accounts on this page.</p>}</Load>
        <FindingPages {...accounts} label="User account pages" />
      </section>
      <section className="panel panel-pad stack">
        <PasswordForm heading="Create account" submit="Create account" create pending={action.pending} save={create} />
        {selected && <div className="stack"><h2>{selected.username}</h2>
          {selected.administrator ? <p>Administrator recovery is available through the local CLI.</p> : <>
            <button className="button" disabled={action.pending} onClick={() => {
              const active = !selected.active;
              void action.apply(async () => {
                await api.setActive(selected.username, active);
                setSelected({ ...selected, active });
                accounts.refresh();
              }, `Account ${selected.username} ${active ? 'enabled' : 'disabled'}.`);
            }}>{selected.active ? 'Disable account' : 'Enable account'}</button>
            <PasswordForm key={selected.username} heading="Reset password" submit="Reset password" pending={action.pending}
              save={(_, password) => action.apply(() => api.resetPassword(selected.username, password), `Password reset for ${selected.username}.`)} />
          </>}
        </div>}
        {action.feedback}
      </section>
    </div>
    {project && <ProjectMembership key={project.id} api={api} project={project} />}
  </div>;
}

function ProjectMembership({ api, project }: { api: AdministrationClient; project: Project }) {
  const members = useAccountPages((after, signal) => api.members(project.id, after, signal));
  const action = useAccountAction();
  const [username, setUsername] = useState('');
  const [role, setRole] = useState<ProjectRole>('viewer');
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const account = username.trim();
    void action.apply(async () => {
      await api.grant(project.id, account, role);
      members.refresh();
    }, `Project role saved for ${account}.`);
  }
  return <section className="panel" aria-label="Project roles">
    <div className="panel-heading"><h2>Project roles · {project.title}</h2></div>
    <form className="toolbar panel-heading" aria-label="Grant or change project role" onSubmit={submit}>
      <label>Project member username<input pattern={usernamePattern} maxLength={128} value={username}
        onChange={(event) => setUsername(event.target.value)} disabled={action.pending} required /></label>
      <label>Project role<select value={role} onChange={(event) => setRole(event.target.value as ProjectRole)} disabled={action.pending}>
        {roles.map((value) => <option key={value} value={value}>{label(value)}</option>)}
      </select></label>
      <button className="button primary" disabled={action.pending}>Save project role</button>
    </form>
    <Load result={members.result}>{({ items }) => items.length ? <div className="table-scroll"><table>
      <thead><tr><th>Username</th><th>Role</th><th>Access</th></tr></thead>
      <tbody>{items.map((member) => <tr key={member.username}><td>
        <button className="text-button" disabled={action.pending}
          onClick={() => { setUsername(member.username); setRole(member.role); }}>{member.username}</button>
      </td><td>{label(member.role)}</td><td><button className="button" aria-label={`Remove access for ${member.username}`} disabled={action.pending}
        onClick={() => void action.apply(async () => {
          await api.remove(project.id, member.username);
          if (username === member.username) setUsername('');
          members.refresh();
        }, `Project access removed for ${member.username}.`)}>Remove access</button></td></tr>)}</tbody>
    </table></div> : <p className="empty">No project roles on this page.</p>}</Load>
    <FindingPages {...members} label="Project member pages" />
    <div className="panel-pad">{action.feedback}</div>
  </section>;
}
