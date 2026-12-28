/// <reference types="vite/client" />

import {
  Activity, ArrowRight, BarChart3, BookOpen, ChevronDown, CircleDot, FileStack, FileText, FolderOpen, GitCompareArrows,
  GitFork, KeyRound, LayoutDashboard, ListChecks, LogOut, Menu, Moon, Plus, ShieldAlert, ShieldCheck, Sun,
  UsersRound, Workflow, Wrench,
} from 'lucide-react';
import { StrictMode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { connect, oidcAuthorization, oidcEnabled, type BrowserSession } from './api';
import { AccountAdministration } from './administration';
import { AuditLog } from './audit';
import type { AssessmentClient } from './client';
import { AccessPaths, GraphView } from './graph-view';
import { AnalysisJobs } from './jobs';
import { date, hybridEvidenceCounts, label, reviewStatuses, severities, type Manifest, type Project, type Run, type RunSummary } from './models';
import { Reports } from './report';
import { Load, Problem, SeverityBadge, message, useResource } from './ui';
import { Compare, Datasets, Findings, Identities, ProjectForm, Remediation } from './workflows';
import './style.css';

const navigation = [
  { title: 'Dashboard', id: 'overview', icon: LayoutDashboard },
  { title: 'Graph explorer', id: 'graph', icon: Workflow },
  { title: 'Access paths', id: 'paths', icon: GitFork },
  { title: 'Security findings', id: 'findings', icon: ShieldAlert },
  { title: 'Identities', id: 'identities', icon: UsersRound },
  { title: 'Permissions', id: 'permissions', icon: KeyRound },
  { title: 'Risk analysis', id: 'risk', icon: BarChart3 },
  { title: 'Remediation', id: 'remediation', icon: Wrench },
  { title: 'Projects', id: 'projects', icon: FolderOpen },
  { title: 'Snapshot comparison', id: 'compare', icon: GitCompareArrows },
  { title: 'Reports', id: 'reports', icon: FileText },
  { title: 'Rules', id: 'rules', icon: BookOpen },
  { title: 'Data sources', id: 'datasets', icon: FileStack },
  { title: 'Audit log', id: 'audit', icon: ListChecks },
  { title: 'Accounts', id: 'accounts', icon: UsersRound },
  { title: 'Settings', id: 'project', icon: FolderOpen },
] as const;

type View = typeof navigation[number]['id'] | 'new';
type Theme = 'dark' | 'light';
const fixtureMode = import.meta.env.DEV && import.meta.env.MODE === 'fixtures';
const singleSignOnError = 'Single sign-on could not be completed. Try again or sign in with an account.';

function readOidcResult() {
  const { protocol, pathname, search, hash } = window.location;
  if (fixtureMode || protocol !== 'https:' || pathname !== '/' ||
      (search !== '?oidc=complete' && search !== '?oidc=failed')) return;
  window.history.replaceState(window.history.state, '', pathname + hash);
  return search === '?oidc=complete' ? 'complete' : 'failed';
}

const oidcResult = readOidcResult();

function App() {
  const [{ session, expired }, setAccess] = useState<{ session?: BrowserSession; expired?: boolean }>({});
  const [accountMode, setAccountMode] = useState(oidcResult !== undefined);
  const [oidcStatus, setOidcStatus] = useState(oidcResult);
  const exchangeStarted = useRef(false);
  const onExpired = useCallback((client: AssessmentClient) =>
    setAccess((current) => current.session?.client === client ? { expired: true } : current), []);
  const [theme, setTheme] = useState<Theme>(() => localStorage.getItem('adpath-theme') === 'light' ? 'light' : 'dark');
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem('adpath-theme', theme);
  }, [theme]);
  useEffect(() => {
    if (fixtureMode) void import('./fixtures').then(({ fixtureClient }) => setAccess({ session: { client: fixtureClient } }));
  }, []);
  useEffect(() => {
    if (oidcStatus !== 'complete' || exchangeStarted.current) return;
    exchangeStarted.current = true;
    void connect({ oidc: true }, onExpired).then((next) => {
      setAccess({ session: next });
      setOidcStatus(undefined);
    }, () => setOidcStatus('failed'));
  }, [oidcStatus, onExpired]);
  const toggleTheme = () => setTheme((previous) => previous === 'dark' ? 'light' : 'dark');
  if (!session && fixtureMode) return <p role="status" className="empty">Loading synthetic development fixtures…</p>;
  if (!session && oidcStatus === 'complete') return <main className="sign-in">
    <div className="sign-in-top"><Brand /><ThemeButton theme={theme} toggle={toggleTheme} /></div>
    <section className="panel panel-pad sign-in-panel"><h1>Sign in to ADPath</h1><p role="status">Completing single sign-on…</p></section>
  </main>;
  if (!session) return <SignIn theme={theme} toggleTheme={toggleTheme} accountMode={accountMode} setAccountMode={setAccountMode}
    initialError={expired ? 'Your session ended. Sign in again.' : oidcStatus === 'failed' ? singleSignOnError : ''}
    onConnect={(next) => { setAccess({ session: next }); setOidcStatus(undefined); }} onExpired={onExpired} />;
  return <Workspace session={session} theme={theme} toggleTheme={toggleTheme} signOut={async () => {
    await session.revoke?.();
    setAccess((current) => current.session === session ? {} : current);
  }} />;
}

function Brand() {
  return <div className="brand"><span className="brand-mark"><Workflow size={21} strokeWidth={2} /></span><span>ADPath</span></div>;
}

function ThemeButton({ theme, toggle }: { theme: Theme; toggle: () => void }) {
  return <button className="icon-button" aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'} onClick={toggle}>
    {theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
  </button>;
}

function SignIn({ onConnect, onExpired, theme, toggleTheme, accountMode, setAccountMode, initialError }: {
  onConnect: (session: BrowserSession) => void; onExpired: (client: AssessmentClient) => void;
  theme: Theme; toggleTheme: () => void; accountMode: boolean; setAccountMode: (value: boolean) => void; initialError: string;
}) {
  const [token, setToken] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(initialError);
  const [pending, setPending] = useState<'local' | 'oidc'>();
  const sso = useResource('oidc-enabled', oidcEnabled);
  const firstField = useRef<HTMLInputElement>(null);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setPending('local');
    setError('');
    try {
      const credentials = accountMode ? { username: username.trim(), password } : { token: token.trim() };
      onConnect(await connect(credentials, onExpired));
    } catch (failure) { setError(message(failure)); }
    finally { setPending(undefined); setPassword(''); setToken(''); }
  }
  async function singleSignOn() {
    setPending('oidc');
    setError('');
    setPassword('');
    setToken('');
    try { window.location.assign(await oidcAuthorization()); }
    catch { setError(singleSignOnError); setPending(undefined); }
  }
  return <main className="sign-in">
    <div className="sign-in-top"><Brand /><ThemeButton theme={theme} toggle={toggleTheme} /></div>
    <section className="panel panel-pad sign-in-panel">
      <KeyRound className="sign-in-icon" size={24} />
      <h1>{accountMode ? 'Sign in to ADPath' : 'Connect to ADPath'}</h1>
      {!accountMode && <p className="muted">Enter an access token for this ADPath server.</p>}
      <form className="stack form-stack" onSubmit={submit}>
        {sso?.value && <button className="button" type="button" disabled={Boolean(pending)} onClick={() => void singleSignOn()}>
          {pending === 'oidc' ? 'Opening sign-in provider…' : 'Continue with single sign-on'} <ArrowRight size={16} />
        </button>}
        {accountMode ? <>
          <label>Username<input ref={firstField} required autoComplete="username" spellCheck={false} maxLength={128} disabled={Boolean(pending)}
            value={username} onChange={(event) => setUsername(event.target.value)} /></label>
          <label>Password<input type="password" required autoComplete="current-password" disabled={Boolean(pending)}
            value={password} onChange={(event) => setPassword(event.target.value)} /></label>
        </> : <label>Local access token<input ref={firstField} type="password" required autoComplete="off" spellCheck={false} disabled={Boolean(pending)}
          value={token} onChange={(event) => setToken(event.target.value)} /></label>}
        <button className="button primary" disabled={Boolean(pending)}>
          {pending === 'local' ? (accountMode ? 'Signing in…' : 'Connecting…') : (accountMode ? 'Sign in' : 'Connect')} <ArrowRight size={16} />
        </button>
      </form>
      <button className="text-button sign-in-method" disabled={Boolean(pending)} onClick={() => {
        setAccountMode(!accountMode); setToken(''); setPassword(''); setError('');
        window.requestAnimationFrame(() => firstField.current?.focus());
      }}>{accountMode ? 'Use an access token' : 'Sign in with an account'}</button>
      {error && <Problem>{error}</Problem>}
    </section>
  </main>;
}

function Workspace({ session, theme, toggleTheme, signOut }: {
  session: BrowserSession; theme: Theme; toggleTheme: () => void; signOut: () => Promise<void>;
}) {
  const { client, principal } = session;
  const canManageProjects = !principal || (principal.administrator && principal.project === null);
  const canReadAudit = Boolean(client.auditHistory || client.auditLog);
  const scope = principal?.operation_scope;
  const projectTokenLabel = scope && scope !== 'membership' ? `${label(scope)} token` : 'Project token';
  const [page, setPage] = useState<View>('overview');
  const [projectId, setProjectId] = useState('');
  const [version, setVersion] = useState(0);
  const [menu, setMenu] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [signOutError, setSignOutError] = useState('');
  const menuToggle = useRef<HTMLButtonElement>(null);
  const mainContent = useRef<HTMLElement>(null);
  const result = useResource(String(version), (signal) => client.projects(signal));
  const projectList = result?.value ?? [];
  const project = projectList.find(({ id }) => id === projectId) ?? projectList[0];
  function navigate(next: View) {
    setPage(next);
    setMenu(false);
    if (menu) mainContent.current?.focus();
  }
  function saved(next: Project) {
    setProjectId(next.id); setVersion((previous) => previous + 1); navigate('overview');
  }
  async function endSession() {
    setSigningOut(true);
    setSignOutError('');
    try { await signOut(); }
    catch (failure) { setSignOutError(message(failure)); setSigningOut(false); }
  }
  return <div className="app-shell" onKeyDown={(event) => {
    if (menu && event.key === 'Escape') {
      setMenu(false);
      menuToggle.current?.focus();
    }
  }}>
    <a className="skip" href="#main-content">Skip to main content</a>
    <aside className={`sidebar${menu ? ' sidebar-open' : ''}`} aria-label="Workspace navigation" id="workspace-navigation">
      <Brand />
      <nav>
        <p>Assessment</p>
        {navigation.slice(0, 8).map(({ id, title, icon: Icon }) => <button key={id}
          aria-current={page === id ? 'page' : undefined} onClick={() => navigate(id)}><Icon size={18} />{title}</button>)}
        <p>Workspace</p>
        {navigation.slice(8).filter(({ id }) => (id !== 'project' || canManageProjects) && (id !== 'audit' || canReadAudit) &&
          (id !== 'accounts' || client.administration))
          .map(({ id, title, icon: Icon }) => <button key={id}
          aria-current={page === id ? 'page' : undefined} onClick={() => navigate(id)}><Icon size={18} />{title}</button>)}
      </nav>
      <div className="sidebar-bottom">
        <span className="session-icon"><ShieldCheck size={17} /></span>
        <span className="session-label">
          <strong>{principal?.username ?? (client.synthetic ? 'Development workspace' : 'Standalone workspace')}</strong>
          <small><i />{principal?.project ? projectTokenLabel : principal?.administrator ? 'Administrator' : principal ? 'Account session' : 'Local session'}</small>
        </span>
        {!client.synthetic && <button className="icon-button signout" aria-label={principal?.project ? 'Disconnect token' : 'Sign out'}
          disabled={signingOut} onClick={() => void endSession()}><LogOut size={16} /></button>}
      </div>
    </aside>
    <div className="app-main">
      <header className="topbar">
        <div className="topbar-start">
          <button ref={menuToggle} className="icon-button nav-toggle" aria-label={menu ? 'Close navigation' : 'Open navigation'}
            aria-expanded={menu} aria-controls="workspace-navigation"
            onClick={() => setMenu(!menu)}><Menu size={20} /></button>
          {projectList.length > 0 && <label className="project-picker">
            <FolderOpen size={17} /><span className="sr-only">Active project</span>
            <select value={project?.id} onChange={(event) => { setProjectId(event.target.value); navigate(page === 'accounts' ? 'accounts' : 'overview'); }}>
              {projectList.map(({ id, title }) => <option value={id} key={id}>{title}</option>)}
            </select><ChevronDown size={14} />
          </label>}
        </div>
        <div className="topbar-end">
          <ThemeButton theme={theme} toggle={toggleTheme} />
          {canManageProjects && <button className="button top-new" aria-label="New project" onClick={() => navigate('new')}>
            <Plus size={16} /><span>New project</span>
          </button>}
        </div>
      </header>
      {client.synthetic && <p className="app-notice" role="status"><CircleDot size={14} /> Synthetic development data</p>}
      <main className="content" id="main-content" ref={mainContent} tabIndex={-1}>
        {signOutError && <Problem>Sign-out failed. {signOutError}</Problem>}
        {page === 'audit' ? canReadAudit && <AuditLog client={client} /> :
          page === 'accounts' ? client.administration && <AccountAdministration api={client.administration} project={project} /> :
            <Load result={result}>{() => !project && !canManageProjects
          ? <section className="panel panel-pad"><h1>No projects assigned</h1><p>Ask an administrator for access to a project.</p></section>
          : page === 'new' || !project
          ? canManageProjects && <><div className="page-heading"><h1>Projects</h1><p>Set the scope for your identity security assessment.</p></div><ProjectForm client={client} onSaved={saved} /></>
          : page === 'projects'
            ? <><div className="page-heading"><h1>Projects</h1><p>Open an assessment workspace or create a new project.</p></div>
              <section className="panel"><div className="table-scroll"><table><thead><tr><th>Project</th><th>Organization</th><th>Status</th></tr></thead>
                <tbody>{projectList.map((item) => <tr key={item.id}><td><button className="text-button" onClick={() => {
                  setProjectId(item.id); navigate('overview');
                }}>{item.title}</button></td><td>{item.organization}</td><td>{item.archived ? 'Archived' : 'Active'}</td></tr>)}</tbody>
              </table></div></section></>
            : page === 'rules'
              ? <><div className="page-heading"><h1>Rules</h1><p>Review assessment logic and evidence requirements.</p></div><Rules client={client} /></>
              : page === 'project'
                ? <><div className="page-heading"><h1>Project settings</h1><p>{project.title}</p></div><ProjectForm key={project.id} client={client} item={project} onSaved={saved} /></>
            : <ProjectWorkspace key={project.id} client={client} project={project} page={page} navigate={navigate} theme={theme} />
        }</Load>}
      </main>
    </div>
  </div>;
}

function ProjectWorkspace({ client: sessionClient, project, page, navigate, theme }: {
  client: AssessmentClient; project: Project; page: Exclude<View, 'new' | 'project' | 'projects' | 'rules' | 'audit' | 'accounts'>;
  navigate: (page: View) => void; theme: Theme;
}) {
  const [snapshotId, setSnapshotId] = useState('');
  const [version, setVersion] = useState(0);
  const [focus, setFocus] = useState('');
  const [graphVersion, setGraphVersion] = useState(0);
  const capabilities = useResource(sessionClient.projectCapabilities ? project.id : null,
    (signal) => sessionClient.projectCapabilities!(project.id, signal));
  const client = useMemo(() => sessionClient.projectCapabilities ? {
    ...sessionClient,
    assessmentRestricted: capabilities?.value?.assess !== true,
    reviewRestricted: capabilities?.value?.review !== true,
  } : sessionClient, [sessionClient, capabilities]);
  const snapshotResult = useResource(String(version), (signal) => client.snapshots(project.id, signal));
  const snapshots = snapshotResult?.value ?? [];
  const snapshot = snapshots.find(({ id }) => id === snapshotId) ?? snapshots[0];
  function imported(item: Manifest) {
    setSnapshotId(item.id); setVersion((previous) => previous + 1); navigate('overview');
  }
  function inspect(id: string) {
    setFocus(id); setGraphVersion((previous) => previous + 1); navigate('graph');
  }
  const title = page === 'overview' ? 'Assessment overview' : navigation.find(({ id }) => id === page)?.title;
  return <>
    <div className="page-heading heading-with-actions"><div><h1>{title}</h1>
      <p>{page === 'overview' ? project.scope : project.title}</p></div>
      {snapshot && <label className="snapshot-picker"><span>Snapshot</span><select value={snapshot.id}
        onChange={(event) => { setSnapshotId(event.target.value); setFocus(''); }}>
        {snapshots.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
      </select></label>}
    </div>
    {capabilities?.error && <Problem>Project permissions could not be loaded. Write controls are unavailable. {capabilities.error}</Problem>}
    <Load result={snapshotResult}>{() => page === 'datasets'
      ? <Datasets client={client} project={project} snapshots={snapshots} imported={imported} />
      : snapshot
        ? <SnapshotWorkspace key={snapshot.id} client={client} project={project} snapshot={snapshot} snapshots={snapshots}
          page={page} inspect={inspect} navigate={navigate} theme={theme} focus={focus} graphVersion={graphVersion} />
        : <section className="panel panel-pad"><h2>{client.assessmentRestricted ? 'No imported snapshots' : 'Import your first snapshot'}</h2>
          <p className="muted">{client.assessmentRestricted ? 'Ask a project analyst to import a snapshot.' : 'An assessment starts with an authorized directory export.'}</p>
          <button className="button primary" onClick={() => navigate('datasets')}>Open datasets <ArrowRight size={16} /></button>
        </section>
    }</Load>
  </>;
}

function SnapshotWorkspace({ client, project, snapshot, snapshots, page, inspect, navigate, theme, focus, graphVersion }: {
  client: AssessmentClient; project: Project; snapshot: Manifest; snapshots: Manifest[];
  page: Exclude<View, 'new' | 'project' | 'projects' | 'rules' | 'audit' | 'accounts' | 'datasets'>;
  inspect: (id: string) => void; navigate: (page: View) => void;
  theme: Theme; focus: string; graphVersion: number;
}) {
  const [version, setVersion] = useState(0);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');
  const [findingId, setFindingId] = useState('');
  const needsRun = page === 'overview' || page === 'findings' || page === 'reports' || page === 'risk';
  const runResult = useResource<Run | RunSummary | null>(needsRun ? String(version) : null, (signal) =>
    client.projections ? client.projections.summary(project.id, snapshot.id, signal) : client.latestRun(project.id, snapshot.id, signal));
  const refreshRun = useCallback(() => setVersion((previous) => previous + 1), []);
  const jobs = client.analysisJobs;
  const scope = { client, project: project.id, snapshot: snapshot.id };
  async function assess() {
    setRunning(true); setError('');
    try { await client.assess(project.id, snapshot.id); refreshRun(); }
    catch (failure) { setError(message(failure)); }
    finally { setRunning(false); }
  }
  function openFinding(id = '') {
    setFindingId(id);
    navigate('findings');
  }
  if (page === 'paths') return <AccessPaths {...scope} initialStart={focus} />;
  if (page === 'permissions') return <GraphView key="permissions" {...scope} initialFocus={focus} initialKind="delegated_permission" theme={theme} />;
  if (page === 'graph') return <GraphView key={graphVersion} {...scope} initialFocus={focus} theme={theme} />;
  if (page === 'identities') return <Identities {...scope} inspect={inspect} />;
  if (page === 'compare') return <Compare {...scope} snapshots={snapshots} />;
  if (page === 'remediation') return <Remediation {...scope} />;
  return <div className="stack">
    <Load result={runResult}>{(run) => <>
      {error && <Problem>{error}</Problem>}
      {run && page === 'findings' && <Findings key={run.sequence} {...scope} run={run} inspect={inspect} snapshots={snapshots} initialFinding={findingId} />}
      {run && page === 'risk' && <RiskAnalysis {...scope} run={run} snapshots={snapshots} />}
      {run && page === 'reports' && <Reports client={client} project={project} snapshot={snapshot} run={run} snapshots={snapshots} />}
      {run && page === 'overview' && <Dashboard client={client} project={project.id} run={run} snapshot={snapshot} running={running}
        assess={jobs || client.assessmentRestricted ? undefined : assess} openFinding={openFinding} />}
      {!run && client.assessmentRestricted && <section className="panel panel-pad">
        <h2>No saved assessment</h2><p className="muted">Ask a project analyst to run an assessment for this snapshot.</p>
      </section>}
      {!run && !client.assessmentRestricted && (!jobs || page !== 'overview') && <section className="panel panel-pad"><h2>Run an assessment</h2><p className="muted">Evaluate this snapshot against ADPath’s default policy.</p>
        {jobs ? <button className="button primary" onClick={() => navigate('overview')}>Open analysis jobs</button>
          : <button className="button primary" disabled={running} onClick={() => void assess()}><Activity size={17} /> {running ? 'Running…' : 'Run analysis'}</button>}
      </section>}
    </>}</Load>
    {jobs && page === 'overview' && <AnalysisJobs jobs={jobs} project={project.id} snapshot={snapshot.id}
      archived={project.archived} assessmentRestricted={client.assessmentRestricted} onCompleted={refreshRun} />}
  </div>;
}

function Dashboard({ client, project, run, snapshot, running, assess, openFinding }: {
  client: AssessmentClient; project: string; run: Run | RunSummary; snapshot: Manifest;
  running: boolean; assess?: () => void; openFinding: (id?: string) => void;
}) {
  const legacy = 'assessment' in run ? run.assessment : undefined;
  const summary = 'assessment' in run ? run.assessment.summary : run.summary;
  const projections = client.projections;
  const top = useResource(projections ? String(run.sequence) : null, (signal) =>
    projections!.findings(project, snapshot.id, run.sequence, { limit: 5 }, signal));
  const reviews = useResource(projections ? String(run.sequence) : null, (signal) =>
    projections!.reviews(project, snapshot.id, run.sequence, signal));
  const stats = [
    { icon: UsersRound, title: 'Identities', count: summary.entities },
    { icon: GitFork, title: 'Relationships', count: summary.relationships, detail: `${summary.observed_relationships} observed` },
    { icon: KeyRound, title: 'Privileged identities', count: summary.explicitly_privileged,
      detail: `${summary.privileged_classification_present} classified` },
    { icon: ShieldAlert, title: 'Findings', count: legacy?.findings.length ?? severities.reduce((total, severity) => total + (summary.by_severity[severity] ?? 0), 0),
      detail: `${summary.by_severity.high ?? 0} high · ${summary.by_severity.critical ?? 0} critical` },
  ];
  function showTop(findings: Run['assessment']['findings']) {
    return findings.length ? <div className="table-scroll"><table className="dashboard-findings">
      <thead><tr><th>Finding</th><th>Severity</th><th>Score</th><th className="confidence-column">Confidence</th></tr></thead>
      <tbody>{findings.map((finding) => <tr key={finding.id}>
        <td><button className="text-button" onClick={() => openFinding(finding.id)}>{finding.title}</button>
          <small className="inline-confidence muted">{label(finding.confidence)} confidence</small></td>
        <td><SeverityBadge severity={finding.risk.severity} /></td><td>{finding.risk.score}</td>
        <td className="confidence-column">{label(finding.confidence)}</td>
      </tr>)}</tbody>
    </table></div> : <p className="empty">No findings were recorded for this snapshot.</p>;
  }
  return <div className="stack dashboard">
    <div className="stat-grid">{stats.map(({ icon: Icon, title, count, detail }) => <section className="panel stat" key={title}>
      <div className="stat-label"><span className="stat-icon"><Icon size={17} /></span><h2>{title}</h2></div>
      <p className="stat-value">{count.toLocaleString('en')}</p>{detail && <p className="muted stat-detail">{detail}</p>}
    </section>)}</div>
    <div className="two-col dashboard-middle">
      <section className="panel panel-pad">
        <h2>Risk distribution</h2>
        <RiskBars summary={summary} />
      </section>
      <section className="panel panel-pad">
        <h2>Snapshot coverage</h2>
        <p className="muted snapshot-capture">Captured {date(snapshot.captured_at)} UTC</p>
        <dl className="coverage-list">
          <div><dt>Identities with privilege classification</dt><dd>{summary.privileged_classification_present} / {summary.entities}</dd></div>
          <div><dt>Relationships marked observed</dt><dd>{summary.observed_relationships} / {summary.relationships}</dd></div>
          <div><dt>Recorded membership cycles</dt><dd>{summary.membership_cycles.length}</dd></div>
          <div><dt>Latest assessment</dt><dd>{date(run.recorded_at)} UTC</dd></div>
        </dl>
        {summary.hybrid_evidence && <details className="hybrid-coverage">
          <summary>Hybrid SID evidence</summary>
          <dl className="coverage-list">{hybridEvidenceCounts(summary.hybrid_evidence).map(([name, count]) =>
            <div key={name}><dt>{name}</dt><dd>{count.toLocaleString('en')}</dd></div>)}</dl>
        </details>}
        {assess && <button className="button" disabled={running} onClick={assess}><Activity size={16} /> {running ? 'Running analysis…' : 'Run analysis'}</button>}
      </section>
    </div>
    <section className="panel"><div className="panel-heading"><h2>Highest-scoring findings</h2>
      <button className="text-button action-link" onClick={() => openFinding()}>View findings <ArrowRight size={16} /></button></div>
      {legacy ? showTop(legacy.findings.slice(0, 5)) : <Load result={top}>{({ items }) => showTop(items.map(({ finding }) => finding))}</Load>}
    </section>
    {projections && <section className="panel panel-pad">
      <h2>Finding workflow</h2>
      <Load result={reviews}>{({ by_status }) => <dl className="coverage-list">
        {reviewStatuses.map((status) => <div key={status}><dt>{label(status)}</dt><dd>{by_status[status].toLocaleString('en')}</dd></div>)}
      </dl>}</Load>
    </section>}
  </div>;
}

function RiskBars({ summary }: { summary: Run['assessment']['summary'] }) {
  const largest = Math.max(1, ...severities.map((value) => summary.by_severity[value] ?? 0));
  return <ul className="risk-list">{severities.map((severity) => <li className={`severity-${severity}`} key={severity}>
          <span><i />{label(severity)}</span><span className="risk-track" aria-hidden="true">
            <i style={{ width: `${((summary.by_severity[severity] ?? 0) / largest) * 100}%` }} />
          </span><strong>{summary.by_severity[severity] ?? 0}</strong>
        </li>)}</ul>;
}

function RiskAnalysis({ client, project, snapshot, run, snapshots }: {
  client: AssessmentClient; project: string; snapshot: string; run: Run | RunSummary; snapshots: Manifest[];
}) {
  const [baseline, setBaseline] = useState('');
  const earlier = useResource<Run | RunSummary | null>(baseline || null, (signal) =>
    client.projections ? client.projections.summary(project, baseline, signal) : client.latestRun(project, baseline, signal));
  const summary = 'assessment' in run ? run.assessment.summary : run.summary;
  return <div className="two-col">
    <section className="panel panel-pad"><h2>Risk distribution</h2><RiskBars summary={summary} /></section>
    <section className="panel panel-pad"><h2>Historical finding counts</h2>
      <p className="muted">Compare stored runs. Counts can differ when policy or evidence coverage changes.</p>
      <label>Historical snapshot<select value={baseline} onChange={(event) => setBaseline(event.target.value)}>
        <option value="">Choose a snapshot</option>
        {snapshots.filter(({ id }) => id !== snapshot).map(({ id, name }) => <option value={id} key={id}>{name}</option>)}
      </select></label>
      {baseline && <Load result={earlier}>{(previous) => previous ? <dl className="coverage-list">
        {severities.map((severity) => <div key={severity}><dt>{label(severity)}</dt>
          <dd>{('assessment' in previous ? previous.assessment.summary : previous.summary).by_severity[severity] ?? 0} → {summary.by_severity[severity] ?? 0}</dd>
        </div>)}
      </dl> : <p className="empty">No saved run for this snapshot.</p>}</Load>}
    </section>
  </div>;
}

function Rules({ client }: { client: AssessmentClient }) {
  const result = useResource('registry', (signal) => client.rules(signal));
  return <Load result={result}>{(rules) => <section className="panel panel-pad">
    {rules.map((rule) => {
      const reference = rule.reference.startsWith('https://') ? rule.reference : undefined;
      return <details className="rule-entry" key={rule.id}><summary>{rule.title ?? label(rule.id)}</summary>
        <dl className="metadata">
          <div><dt>ID</dt><dd>{rule.id}</dd></div>
          {rule.version !== undefined && <div><dt>Version</dt><dd>{rule.version}</dd></div>}
          {rule.required_data && <div><dt>Required evidence</dt><dd>{rule.required_data}</dd></div>}
          {rule.base_score !== undefined && <div><dt>Base score</dt><dd>{rule.base_score}</dd></div>}
          {rule.impact && <div><dt>Impact</dt><dd>{rule.impact}</dd></div>}
          {rule.remediation && <div><dt>Remediation</dt><dd>{rule.remediation}</dd></div>}
          {rule.review && <div><dt>Analyst review</dt><dd>{rule.review}</dd></div>}
        </dl>
        {reference && <a href={reference} rel="noreferrer noopener">Rule reference</a>}
      </details>;
    })}
  </section>}</Load>;
}

createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);
