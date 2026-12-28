import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

type Login = { username: string; password: string };
type TestAccounts = { administrator: Login; viewer: Login };

async function testAccounts(): Promise<TestAccounts> {
  const path = process.env.ADPATH_TEST_ACCOUNT_FILE;
  if (!path) throw new Error('Set ADPATH_TEST_ACCOUNT_FILE to a disposable account fixture.');
  return JSON.parse(await readFile(path, 'utf8'));
}

async function signIn(page: Page, login: Login) {
  await page.goto('/');
  await page.getByRole('button', { name: 'Sign in with an account' }).click();
  await page.getByLabel('Username').fill(login.username);
  await page.getByLabel('Password', { exact: true }).fill(login.password);
  const response = page.waitForResponse((value) => new URL(value.url()).pathname === '/api/v1/auth/login' && value.status() === 201);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  return (await (await response).json()).token as string;
}

async function connectToken(page: Page, token: string) {
  await page.goto('/');
  await page.getByLabel('Local access token').fill(token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
}

test('opens a scoped viewer workspace and revokes the session on sign-out', async ({ page, request, baseURL }) => {
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { viewer } = await testAccounts();
  const oidcConfig = process.env.ADPATH_TEST_OIDC_DISABLED === '1'
    ? page.waitForResponse((value) => new URL(value.url()).pathname === '/api/v1/auth/oidc/config') : undefined;
  const token = await signIn(page, viewer);
  if (oidcConfig) {
    expect(await (await oidcConfig).json()).toEqual({ enabled: false });
    await expect(page.getByRole('button', { name: 'Continue with single sign-on' })).toHaveCount(0);
  }

  const projects = page.getByRole('combobox', { name: 'Active project', exact: true });
  await expect(projects.locator('option')).toHaveCount(1);
  await expect(projects).toHaveValue('nexuscorp');
  await expect(page.getByText(viewer.username, { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'New project', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Settings', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Audit log', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Accounts', exact: true })).toHaveCount(0);
  if (process.env.ADPATH_TEST_AUDIT === '1') {
    const response = await request.get('/api/v1/auth/audit', { headers: { Authorization: `Bearer ${token}` } });
    expect(response.status()).toBe(403);
  }

  await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
  await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible();
  const assess = page.getByRole('button', { name: process.env.ADPATH_TEST_ASYNC_JOBS === '1' ? 'Queue analysis' : 'Run analysis', exact: true });
  const headers = { Authorization: `Bearer ${token}` };
  const permissions = await request.get('/api/v1/projects/nexuscorp/capabilities', { headers });
  if (permissions.ok()) {
    expect(await permissions.json()).toEqual({ assess: false, review: false, administer: false });
    await expect(assess).toHaveCount(0);
    expect((await request.post('/api/v1/projects/nexuscorp/datasets/nexuscorp-baseline/analysis', { headers, data: {} })).status()).toBe(403);
  } else {
    expect(permissions.status()).toBe(404);
    await assess.click();
    await expect(page.getByRole('alert')).toContainText('Your role does not permit this operation.');
  }
  expect(await page.evaluate(() => ({ local: Object.keys(localStorage), session: sessionStorage.length })))
    .toEqual({ local: ['adpath-theme'], session: 0 });

  const revoked = page.waitForResponse((value) => new URL(value.url()).pathname === '/api/v1/auth/session');
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  expect((await revoked).status()).toBe(204);
  await expect(page.getByRole('heading', { name: 'Sign in to ADPath' })).toBeVisible();
  const identity = await request.get('/api/v1/auth/me', { headers: { Authorization: `Bearer ${token}` } });
  expect(identity.status()).toBe(401);
});

test('updates assessment and review controls when switching projects', async ({ page, request }) => {
  const { administrator } = await testAccounts();
  const token = await signIn(page, administrator);
  const headers = { Authorization: `Bearer ${token}` };
  const api = '/api/v1';
  const permissions = await request.get(`${api}/projects/nexuscorp/capabilities`, { headers });
  test.skip(permissions.status() === 404, 'Requires the project capabilities endpoint.');
  expect(permissions.status()).toBe(200);
  const project = `permission-${randomUUID()}`;
  const username = `ui-${randomUUID()}`;
  const password = randomUUID();
  const second = `${api}/projects/${project}`;
  const created = await request.post(`${api}/projects`, { headers, data: {
    id: project, title: 'Role verification', organization: 'NexusCorp', scope: 'Synthetic role fixture', archived: false,
  } });
  expect(created.status()).toBe(201);
  expect((await request.post(`${api}/auth/users`, { headers, data: { username, password } })).status()).toBe(201);
  for (const [path, role] of [[`${api}/projects/nexuscorp`, 'analyst'], [second, 'reviewer']]) {
    const granted = await request.put(`${path}/members/${username}`, { headers, data: { role } });
    expect(granted.ok()).toBe(true);
  }
  const input = await readFile(new URL('../../datasets/nexuscorp/baseline.json', import.meta.url));
  expect((await request.post(`${second}/imports`, { headers: { ...headers, 'Content-Type': 'application/json' }, data: input })).status()).toBe(201);
  expect((await request.post(`${second}/datasets/nexuscorp-baseline/analysis`, { headers, data: {} })).status()).toBe(201);

  await signIn(page, { username, password });
  const projects = page.getByRole('combobox', { name: 'Active project', exact: true });
  await projects.selectOption('nexuscorp');
  await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
  const action = page.getByRole('button', { name: /^(Run|Queue) analysis$/ });
  await expect(action).toBeVisible();
  await projects.selectOption(project);
  await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible();
  await expect(action).toHaveCount(0);
  await page.getByRole('button', { name: 'Reports', exact: true }).click();
  await expect(page.getByRole('form', { name: 'Save current report options' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Security findings', exact: true }).click();
  await page.getByRole('table').getByRole('button').first().click();
  await expect(page.getByRole('button', { name: 'Save review', exact: true })).toBeVisible();
});

test('handles invalid passwords, administrator actions and a revoked session', async ({ page, request, baseURL }, info) => {
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { administrator } = await testAccounts();
  await page.goto('/');
  await page.getByRole('button', { name: 'Sign in with an account' }).click();
  await expect(page.getByLabel('Username')).toBeFocused();
  const audit = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations.map(({ id }) => id)).toEqual([]);
  await page.screenshot({ path: info.outputPath('account-sign-in.png') });
  await page.getByLabel('Username').fill(administrator.username);
  await page.getByLabel('Password', { exact: true }).fill('invalid-synthetic-password');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('alert')).toHaveText('The username or password was incorrect.');
  await expect(page.getByLabel('Password', { exact: true })).toHaveValue('');
  await expect(page.getByLabel('Username')).toHaveValue(administrator.username);

  await page.getByLabel('Password', { exact: true }).fill(administrator.password);
  const response = page.waitForResponse((value) => new URL(value.url()).pathname === '/api/v1/auth/login' && value.status() === 201);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const token = (await (await response).json()).token as string;
  await expect(page.getByRole('button', { name: 'New project', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Settings', exact: true })).toBeVisible();
  await page.getByRole('combobox', { name: 'Active project', exact: true }).selectOption('nexuscorp');
  await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
  await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible();
  await page.route('**/api/v1/rules', async (route) => {
    const revoked = await request.delete('/api/v1/auth/session', { headers: { Authorization: `Bearer ${token}` } });
    expect(revoked.status()).toBe(204);
    await route.continue();
  }, { times: 1 });
  await page.getByRole('button', { name: 'Rules', exact: true }).click();
  await expect(page.getByRole('alert')).toHaveText('Your session ended. Sign in again.');
  await expect(page.getByRole('heading', { name: 'Sign in to ADPath' })).toBeVisible();
});

test('disconnects a scoped token without revoking it', async ({ page, request, baseURL }) => {
  const path = process.env.ADPATH_TEST_PROJECT_TOKEN_FILE;
  test.skip(!path, 'Requires an issued token for the disposable NexusCorp viewer.');
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const token = (await readFile(path!, 'utf8')).trim();
  await connectToken(page, token);
  const projects = page.getByRole('combobox', { name: 'Active project', exact: true });
  await expect(projects.locator('option')).toHaveCount(1);
  await expect(projects).toHaveValue('nexuscorp');
  await expect(page.getByRole('button', { name: 'Audit log', exact: true })).toHaveCount(0);
  if (process.env.ADPATH_TEST_TOKEN_SCOPES === '1') {
    await expect(page.getByText('Read token', { exact: true })).toBeVisible();
    await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
    await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible();
    await expect(page.getByRole('button', { name: /^(Run|Queue) analysis$/ })).toHaveCount(0);
    await page.getByRole('button', { name: 'Data sources', exact: true }).click();
    await expect(page.getByRole('button', { name: /Export .* JSON/ }).first()).toBeVisible();
    await expect(page.getByLabel('Snapshot file')).toHaveCount(0);
    await page.getByRole('button', { name: 'Security findings', exact: true }).click();
    await page.getByRole('table').getByRole('button').first().click();
    await expect(page.getByRole('heading', { name: 'Supporting evidence' })).toBeVisible();
    await expect(page.getByText('No reviews recorded.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Save review' })).toHaveCount(0);
  }
  await page.getByRole('button', { name: 'Disconnect token', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Connect to ADPath' })).toBeVisible();
  const identity = await request.get('/api/v1/auth/me', { headers: { Authorization: `Bearer ${token}` } });
  expect(identity.status()).toBe(200);
  expect((await identity.json()).project).toBe('nexuscorp');
});

for (const scope of ['review', 'assessment'] as const) {
  test(`exposes only the matching write controls for an analyst's ${scope} token`, async ({ page, baseURL }) => {
    const tokenDirectory = process.env.ADPATH_TEST_TOKEN_SCOPE_DIR;
    test.skip(!tokenDirectory, 'Requires disposable review and assessment tokens issued to a NexusCorp analyst.');
    expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
    await connectToken(page, (await readFile(join(tokenDirectory!, scope), 'utf8')).trim());
    await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
    await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible();
    await expect(page.getByRole('button', { name: /^(Run|Queue) analysis$/ })).toHaveCount(scope === 'assessment' ? 1 : 0);
    await page.getByRole('button', { name: 'Data sources', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Imported snapshots' })).toBeVisible();
    await expect(page.getByLabel('Snapshot file')).toHaveCount(scope === 'assessment' ? 1 : 0);
    await page.getByRole('button', { name: 'Security findings', exact: true }).click();
    await page.getByRole('table').getByRole('button').first().click();
    await expect(page.getByRole('heading', { name: 'Supporting evidence' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Save review' })).toHaveCount(scope === 'review' ? 1 : 0);
  });
}

test('shows real administrator audit events and refreshes at phone width', async ({ page, request, baseURL }, info) => {
  test.skip(process.env.ADPATH_TEST_AUDIT !== '1', 'Requires the administrator audit endpoint.');
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { administrator, viewer } = await testAccounts();
  const token = await signIn(page, administrator);
  await page.getByRole('button', { name: 'Audit log', exact: true }).click();
  const table = page.getByRole('table');
  const login = table.getByRole('row').filter({ hasText: administrator.username }).filter({ hasText: 'Login succeeded' }).first();
  await expect(login.getByRole('cell', { name: 'Succeeded', exact: true })).toBeVisible();
  await expect(table.getByRole('columnheader', { name: 'Time (UTC)' })).toBeVisible();
  expect((await table.innerText()).includes(token)).toBe(false);
  await page.screenshot({ path: info.outputPath('audit-desktop.png') });

  const viewerLogin = await request.post('/api/v1/auth/login', { data: viewer });
  expect(viewerLogin.status()).toBe(201);
  const { id, token: viewerToken } = await viewerLogin.json();
  const revoked = await request.delete('/api/v1/auth/session', { headers: { Authorization: `Bearer ${viewerToken}` } });
  expect(revoked.status()).toBe(204);
  await page.setViewportSize({ width: 390, height: 844 });
  const refreshed = page.waitForResponse((response) => /^\/api\/v1\/auth\/audit(?:\/history)?$/.test(new URL(response.url()).pathname));
  await page.getByRole('button', { name: 'Refresh events' }).click();
  expect((await refreshed).status()).toBe(200);
  await expect(table.getByRole('row').filter({ hasText: 'Revoke credential' }).filter({ hasText: id })).toContainText(viewer.username);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  const audit = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations.map(({ id }) => id)).toEqual([]);
  await page.screenshot({ path: info.outputPath('audit-phone.png') });
});

test('keeps the recent audit window when history is unavailable', async ({ page, baseURL }) => {
  test.skip(process.env.ADPATH_TEST_AUDIT !== '1', 'Requires the administrator audit endpoint.');
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { administrator } = await testAccounts();
  await page.route('**/api/v1/openapi.json', async (route) => {
    const response = await route.fetch();
    const document = await response.json();
    delete document.paths['/api/v1/auth/audit/history'];
    await route.fulfill({ response, json: document });
  });
  await signIn(page, administrator);
  const recent = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/v1/auth/audit');
  await page.getByRole('button', { name: 'Audit log', exact: true }).click();
  expect((await recent).status()).toBe(200);
  await expect(page.getByRole('cell', { name: 'Login succeeded', exact: true }).first()).toBeVisible();
  await expect(page.getByRole('form', { name: 'Audit filters' })).toHaveCount(0);
});

test('queues analysis and opens the saved result of the completed job', async ({ page, baseURL }, info) => {
  test.skip(process.env.ADPATH_TEST_ASYNC_JOBS !== '1', 'Requires the durable jobs API.');
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { administrator } = await testAccounts();
  await signIn(page, administrator);
  await page.getByRole('combobox', { name: 'Active project', exact: true }).selectOption('nexuscorp');
  const snapshots = page.getByRole('combobox', { name: 'Snapshot', exact: true });
  await snapshots.selectOption('nexuscorp-baseline');
  const jobs = page.getByRole('region', { name: 'Analysis jobs' });
  await jobs.getByRole('button', { name: 'Queue analysis', exact: true }).click();
  const completed = jobs.getByRole('row').filter({ hasText: 'Succeeded' }).first();
  await expect(completed).toBeVisible({ timeout: 20_000 });
  await completed.getByRole('button', { name: 'View result', exact: true }).click();
  await expect(jobs.getByRole('heading', { name: /^Saved analysis run / })).toBeVisible();
  await expect(jobs.getByText('7 findings · 17 identities')).toBeVisible();
  await jobs.screenshot({ path: info.outputPath('analysis-jobs.png') });
  await snapshots.selectOption('nexuscorp-current');
  await expect(jobs.getByText('No analysis jobs for this snapshot.')).toBeVisible();
});

test('shows a requested cancellation until the server reaches a terminal state', async ({ page, baseURL }) => {
  test.skip(process.env.ADPATH_TEST_ASYNC_JOBS !== '1', 'Requires the durable jobs API advertised by the server.');
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { administrator } = await testAccounts();
  const path = '/api/v1/projects/nexuscorp/datasets/nexuscorp-baseline/jobs';
  let job = {
    id: 'synthetic-running-browser-job', requester: administrator.username, state: 'running',
    submitted_at: 1_786_000_000, cancel_requested: false, run_sequence: null, failure_code: null,
  };
  await page.route(`**${path}`, (route) => route.fulfill({ json: [job] }));
  await page.route(/\/api\/v1\/projects\/nexuscorp\/datasets\/nexuscorp-baseline\/analysis(?:\/summary)?$/, (route) => job.state === 'running'
    ? route.fulfill({ status: 503, json: { error: { message: 'Synthetic temporary worker admission limit.' } } })
    : route.continue());
  await page.route(`**${path}/${job.id}`, (route) => {
    expect(route.request().method()).toBe('DELETE');
    job = { ...job, cancel_requested: true };
    return route.fulfill({ status: 202, json: job });
  });
  await signIn(page, administrator);
  await page.getByRole('combobox', { name: 'Active project', exact: true }).selectOption('nexuscorp');
  await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
  const jobs = page.getByRole('region', { name: 'Analysis jobs' });
  await expect(page.getByRole('alert')).toHaveText('Synthetic temporary worker admission limit.');
  await jobs.getByRole('button', { name: 'Cancel job', exact: true }).click();
  await expect(jobs.getByRole('cell', { name: 'Cancellation requested', exact: true })).toBeVisible();
  await expect(jobs.getByRole('button', { name: 'Cancel job', exact: true })).toHaveCount(0);
  job = { ...job, state: 'cancelled' };
  await expect(jobs.getByRole('cell', { name: 'Cancelled', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible();
});

test('filters and pages administrator audit history using saved events', async ({ page, request, baseURL }) => {
  test.skip(process.env.ADPATH_TEST_AUDIT_HISTORY !== '1', 'Requires the audited review and audit history API.');
  test.setTimeout(45_000);
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { administrator, viewer } = await testAccounts();
  const token = await signIn(page, administrator);
  const headers = { Authorization: `Bearer ${token}` };
  const baseline = '/api/v1/projects/nexuscorp/datasets/nexuscorp-baseline';
  const latest = await request.get(`${baseline}/analysis`, { headers });
  expect(latest.ok()).toBe(true);
  const finding = (await latest.json()).assessment.findings[0].id;
  for (let record = 0; record < 52; record += 1) {
    const review = await request.post(`${baseline}/findings/${encodeURIComponent(finding)}/reviews`, {
      headers, data: { status: 'open', note: 'Synthetic audit history fixture.' },
    });
    expect(review.status()).toBe(201);
  }

  await page.getByRole('button', { name: 'Audit log', exact: true }).click();
  const rows = page.getByRole('table').locator('tbody tr');
  const filters = page.getByRole('form', { name: 'Audit filters' });
  const pages = page.getByRole('navigation', { name: 'Audit pages' });
  await filters.getByLabel('Project ID').fill('nexuscorp');
  await filters.getByLabel('Actor', { exact: true }).fill(administrator.username);
  await filters.getByLabel('Action', { exact: true }).fill('record_finding_review');
  await filters.getByRole('combobox', { name: 'Result', exact: true }).selectOption('succeeded');
  await filters.getByRole('button', { name: 'Apply filters' }).click();
  await expect(pages.getByRole('status')).toHaveText('Page 1');
  await expect(rows).toHaveCount(50);
  await expect(rows.getByRole('cell', { name: 'Record finding review', exact: true })).toHaveCount(50);
  const firstSubject = await rows.first().getByRole('cell').nth(4).innerText();
  expect((await page.getByRole('table').innerText()).includes('Synthetic audit history fixture.')).toBe(false);

  const nextRead = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname === '/api/v1/auth/audit/history' && url.searchParams.has('after');
  });
  await pages.getByRole('button', { name: 'Next', exact: true }).click();
  expect((await nextRead).status()).toBe(200);
  await expect(pages.getByRole('status')).toHaveText('Page 2');
  await expect(rows).toHaveCount(2);
  await expect(rows.first().getByRole('cell').nth(4)).not.toHaveText(firstSubject);

  await filters.getByRole('combobox', { name: 'Result', exact: true }).selectOption('denied');
  const filtered = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/v1/auth/audit/history');
  await filters.getByRole('button', { name: 'Apply filters' }).click();
  const filterResponse = await filtered;
  expect(filterResponse.status()).toBe(200);
  expect(new URL(filterResponse.url()).searchParams.has('after')).toBe(false);
  await expect(page.getByText('No audit events match these filters.')).toBeVisible();
  await filters.getByRole('button', { name: 'Clear filters' }).click();
  await expect(rows).toHaveCount(50);

  const viewerLogin = await request.post('/api/v1/auth/login', { data: viewer });
  expect(viewerLogin.status()).toBe(201);
  const viewerHeaders = { Authorization: `Bearer ${(await viewerLogin.json()).token}` };
  const denied = await request.get('/api/v1/auth/audit/history', { headers: viewerHeaders });
  expect(denied.status()).toBe(403);
  expect((await request.delete('/api/v1/auth/session', { headers: viewerHeaders })).status()).toBe(204);
});

test('administers account credentials, state and project roles in the browser', async ({ page, request, baseURL }) => {
  test.skip(process.env.ADPATH_TEST_ADMINISTRATION !== '1', 'Requires the account and membership administration API.');
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { administrator } = await testAccounts();
  await signIn(page, administrator);
  await page.getByRole('combobox', { name: 'Active project', exact: true }).selectOption('nexuscorp');
  await page.getByRole('button', { name: 'Accounts', exact: true }).click();
  const username = `ui-${randomUUID()}`;
  const first = randomUUID();
  const second = randomUUID();
  const create = page.getByRole('form', { name: 'Create account' });
  await create.getByLabel('Username').fill(username);
  await create.getByLabel('New password').fill(first);
  await create.getByLabel('Confirm password').fill(first);
  await create.getByRole('button', { name: 'Create account' }).click();
  await expect(page.getByText(`Account ${username} created.`, { exact: true })).toBeVisible();
  await expect(create.getByLabel('New password')).toHaveValue('');
  const member = page.getByRole('region', { name: 'Project roles' });
  await member.getByLabel('Project member username').fill(username);
  await member.getByRole('combobox', { name: 'Project role' }).selectOption('reviewer');
  await member.getByRole('button', { name: 'Save project role' }).click();
  const row = member.getByRole('row').filter({ hasText: username });
  await expect(row.getByRole('cell', { name: 'Reviewer', exact: true })).toBeVisible();
  const login = async (password: string) => request.post('/api/v1/auth/login', { data: { username, password } });
  let session = await login(first);
  expect(session.status()).toBe(201);
  let headers = { Authorization: `Bearer ${(await session.json()).token}` };
  expect((await request.get('/api/v1/auth/users', { headers })).status()).toBe(403);
  expect((await request.get('/api/v1/projects/nexuscorp/members', { headers })).status()).toBe(403);

  const reset = page.getByRole('form', { name: 'Reset password' });
  await reset.getByLabel('New password').fill(second);
  await reset.getByLabel('Confirm password').fill(second);
  await reset.getByRole('button', { name: 'Reset password' }).click();
  await expect(page.getByText(`Password reset for ${username}.`, { exact: true })).toBeVisible();
  expect((await request.get('/api/v1/auth/me', { headers })).status()).toBe(401);
  expect((await login(first)).status()).toBe(401);
  session = await login(second);
  expect(session.status()).toBe(201);
  headers = { Authorization: `Bearer ${(await session.json()).token}` };
  await page.getByRole('button', { name: 'Disable account', exact: true }).click();
  await expect(page.getByText(`Account ${username} disabled.`, { exact: true })).toBeVisible();
  expect((await request.get('/api/v1/auth/me', { headers })).status()).toBe(401);
  expect((await login(second)).status()).toBe(401);
  await page.getByRole('button', { name: 'Enable account', exact: true }).click();
  await expect(page.getByText(`Account ${username} enabled.`, { exact: true })).toBeVisible();
  session = await login(second);
  expect(session.status()).toBe(201);
  headers = { Authorization: `Bearer ${(await session.json()).token}` };

  await row.getByRole('button', { name: username, exact: true }).click();
  await member.getByRole('combobox', { name: 'Project role' }).selectOption('viewer');
  await member.getByRole('button', { name: 'Save project role' }).click();
  await expect(row.getByRole('cell', { name: 'Viewer', exact: true })).toBeVisible();
  await row.getByRole('button', { name: `Remove access for ${username}` }).click();
  await expect(row).toHaveCount(0);
  await expect(member.getByText(`Project access removed for ${username}.`, { exact: true })).toBeVisible();
  expect(await (await request.get('/api/v1/projects', { headers })).json()).toEqual([]);
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  const audit = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations.map(({ id }) => id)).toEqual([]);
});

test('reloads saved report versions and renders each pinned run', async ({ page, request, baseURL }) => {
  test.skip(process.env.ADPATH_TEST_REPORT_CONFIGURATIONS !== '1', 'Requires saved report configurations and the local renderer.');
  test.setTimeout(60_000);
  expect(new URL(baseURL!).hostname).toBe('127.0.0.1');
  const { administrator, viewer } = await testAccounts();
  const baseline = '/api/v1/projects/nexuscorp/datasets/nexuscorp-baseline';
  const configurations = `${baseline}/report-configurations`;
  async function openReports() {
    const token = await signIn(page, administrator);
    await page.getByRole('combobox', { name: 'Active project', exact: true }).selectOption('nexuscorp');
    await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
    await page.getByRole('button', { name: 'Reports', exact: true }).click();
    return { Authorization: `Bearer ${token}` };
  }
  let headers = await openReports();
  const latest = await request.get(`${baseline}/analysis/summary`, { headers });
  expect(latest.status()).toBe(200);
  const originalRun = (await latest.json()).sequence;
  const saved = page.getByRole('region', { name: 'Saved report configurations' });
  const name = 'NexusCorp release review';
  await page.getByLabel('Report type').selectOption('executive');
  await page.getByLabel('Page size').selectOption('Letter');
  await page.getByLabel('Client branding').fill('NexusCorp earlier <scope>');
  await saved.getByLabel('Configuration name').fill(name);
  await saved.getByRole('button', { name: 'Save configuration', exact: true }).click();
  await expect(saved.getByText(`Saved version 1 for run ${originalRun}.`, { exact: true })).toBeVisible();

  const anotherRun = await request.post(`${baseline}/analysis`, { headers, data: { disabled_rules: ['guest_privileged_grant'] } });
  expect(anotherRun.status()).toBe(201);
  const newerRun = (await anotherRun.json()).sequence;
  expect(newerRun).toBeGreaterThan(originalRun);

  headers = await openReports();
  await saved.getByRole('button', { name, exact: true }).click();
  const earlier = page.waitForEvent('download');
  await saved.getByRole('button', { name: 'Download HTML for version 1' }).click();
  const html = await readFile((await (await earlier).path())!, 'utf8');
  expect(html).toContain(`<dt>Run</dt><dd>${originalRun} ·`);
  expect(html).toContain('NexusCorp earlier &lt;scope&gt;');
  expect(html).toContain('size: Letter');

  const pdfUnavailable = process.env.ADPATH_TEST_CONFIGURATION_PDF_UNAVAILABLE === '1';
  const pdf = pdfUnavailable || process.env.ADPATH_TEST_CONFIGURATION_PDF === '1';
  await page.getByLabel('Report type').selectOption('technical');
  await page.getByLabel('Page size').selectOption('A4');
  await page.getByLabel('Client branding').fill('NexusCorp current scope');
  await saved.getByLabel('Saved report format').selectOption(pdf ? 'pdf' : 'html');
  await saved.getByRole('button', { name: 'Save new version', exact: true }).click();
  await expect(saved.getByText(`Saved version 2 for run ${newerRun}.`, { exact: true })).toBeVisible();
  const downloadVersion = saved.getByRole('button', { name: `Download ${pdf ? 'PDF' : 'HTML'} for version 2`, exact: true });
  if (pdfUnavailable) {
    const failed = page.waitForResponse((response) => new URL(response.url()).pathname.endsWith('/versions/2/render'));
    await downloadVersion.click();
    const response = await failed;
    expect(response.status()).toBe(503);
    expect((await response.json()).error.code).toBe('renderer_unavailable');
    await expect(saved.getByRole('alert')).toContainText('Server PDF downloads are unavailable on this deployment.');
    await expect(downloadVersion).toBeEnabled();
    const recovery = page.waitForEvent('download');
    await saved.getByRole('button', { name: 'Download HTML for version 1', exact: true }).click();
    expect(await readFile((await (await recovery).path())!, 'utf8')).toBe(html);
    await expect(saved.getByRole('alert')).toHaveCount(0);
  } else if (pdf) {
    const [current] = await Promise.all([page.waitForEvent('download'), downloadVersion.click()]);
    const currentPath = (await current.path())!;
    const info = execFileSync('pdfinfo', [currentPath], { encoding: 'utf8' });
    expect(info).toMatch(/Page size:.*\(A4\)/);
    const text = execFileSync('pdftotext', ['-layout', currentPath, '-'], { encoding: 'utf8' });
    expect(text).toMatch(new RegExp(`Run\\s+${newerRun}\\s+·`));
    expect(text).toContain('NexusCorp current scope');
  } else {
    const [current] = await Promise.all([page.waitForEvent('download'), downloadVersion.click()]);
    const nextHtml = await readFile((await current.path())!, 'utf8');
    expect(nextHtml).toContain(`<dt>Run</dt><dd>${newerRun} ·`);
    expect(nextHtml).toContain('NexusCorp current scope');
    expect(nextHtml).toContain('size: A4');
  }
  await expect(saved.getByRole('button', { name: 'Download HTML for version 1' })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  const audit = await new AxeBuilder({ page }).include('section[aria-labelledby="saved-reports-heading"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations.map(({ id }) => id)).toEqual([]);

  const items = (await (await request.get(configurations, { headers })).json()).items;
  const configuration = items.find((item: { name: string }) => item.name === name);
  const path = `${configurations}/${configuration.id}`;
  const version = { expected_version: 2, name, run: newerRun, format: 'html' };
  const writes = await Promise.all([request.put(path, { headers, data: version }), request.put(path, { headers, data: version })]);
  expect(writes.map((response) => response.status()).sort()).toEqual([201, 409]);
  const response = await request.get(`${path}/versions?limit=1`, { headers });
  expect(response.status()).toBe(200);
  const history = await response.json();
  expect(history.items.map((item: { version: number }) => item.version)).toEqual([3]);
  const nextPage = await request.get(`${path}/versions?before=${history.next}`, { headers });
  expect((await nextPage.json()).items.map((item: { version: number }) => item.version)).toEqual([2, 1]);
  const otherRun = await request.post(baseline.replace('nexuscorp-baseline', 'nexuscorp-current') + '/analysis', { headers, data: {} });
  expect(otherRun.status()).toBe(201);
  const invalidRun = await request.put(`${configurations}/wrong-dataset`, {
    headers, data: { ...version, expected_version: 0, run: (await otherRun.json()).sequence },
  });
  expect(invalidRun.status()).toBe(404);

  const viewerLogin = await request.post('/api/v1/auth/login', { data: viewer });
  const viewerHeaders = { Authorization: `Bearer ${(await viewerLogin.json()).token}` };
  expect((await request.get(configurations, { headers: viewerHeaders })).status()).toBe(200);
  expect((await request.put(path, { headers: viewerHeaders, data: version })).status()).toBe(403);
  const isolated = configurations.replace('/projects/nexuscorp/', '/projects/private-test/');
  expect((await request.get(isolated, { headers: viewerHeaders })).status()).toBe(404);
});
