import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';

type OidcFixture = {
  issuer: string;
  redirect_uri: string;
  accounts: Record<string, { username: string; password: string }>;
};

const oidcFailure = 'Single sign-on could not be completed. Try again or sign in with an account.';
const exchangePath = '/api/v1/auth/oidc/session';

async function fixture(baseURL: string | undefined): Promise<OidcFixture> {
  const app = new URL(baseURL!);
  expect(app.hostname).toBe('127.0.0.1');
  expect(app.protocol).toBe('https:');
  const data: OidcFixture = JSON.parse(await readFile(process.env.ADPATH_TEST_OIDC_FILE!, 'utf8'));
  expect(data.redirect_uri).toBe(new URL('/auth/oidc/callback', app).href);
  expect(new URL(data.issuer).hostname).toBe('localhost');
  expect(new URL(data.issuer).protocol).toBe('https:');
  return data;
}

async function openProvider(page: Page, data: OidcFixture, username: string) {
  await page.goto('/');
  await page.getByRole('button', { name: 'Continue with single sign-on' }).click();
  await page.waitForURL((url) => url.origin === new URL(data.issuer).origin);
  const flow = (await page.context().cookies(data.redirect_uri)).find(({ name }) => name === '__Host-adpath-oidc-flow');
  expect(flow?.httpOnly).toBe(true);
  expect(flow?.secure).toBe(true);
  expect(flow?.sameSite).toBe('Lax');
  await page.getByLabel('Username').fill(data.accounts[username].username);
  await page.getByLabel('Password', { exact: true }).fill(data.accounts[username].password);
}

for (const [username, project] of [['qa-analyst', 'analyst-fixture'], ['qa-viewer', 'viewer-fixture']]) {
  test(`signs in ${username} through the real provider and revokes the local session`, async ({ page, request, baseURL }) => {
    const data = await fixture(baseURL);
    let exchanges = 0;
    page.on('request', (sent) => {
      if (new URL(sent.url()).pathname === exchangePath) exchanges += 1;
    });
    await openProvider(page, data, username);
    const exchange = page.waitForResponse((response) => new URL(response.url()).pathname === exchangePath);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    const response = await exchange;
    expect(response.status()).toBe(201);
    const { token } = await response.json();
    expect(typeof token).toBe('string');

    const projects = page.getByRole('combobox', { name: 'Active project', exact: true });
    await expect(projects.locator('option')).toHaveCount(1);
    await expect(projects).toHaveValue(project);
    await expect(page.getByText(username, { exact: true })).toBeVisible();
    await expect(page).toHaveURL(new URL('/', baseURL!).href);
    expect(exchanges).toBe(1);
    expect((await page.context().cookies(baseURL)).some(({ name }) => name === '__Host-adpath-oidc-ticket')).toBe(false);
    expect(await page.evaluate(() => ({
      keys: Object.keys(localStorage).sort(),
      sessionEntries: sessionStorage.length,
    }))).toEqual({ keys: ['adpath-theme'], sessionEntries: 0 });

    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Continue with single sign-on' })).toBeVisible();
    const revoked = await request.get('/api/v1/auth/me', { headers: { Authorization: `Bearer ${token}` } });
    expect(revoked.status()).toBe(401);
  });
}

test('returns an unlinked provider account to local sign-in with a generic error', async ({ page, baseURL }) => {
  const data = await fixture(baseURL);
  await openProvider(page, data, 'qa-unlinked');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('alert')).toHaveText(oidcFailure);
  await expect(page).toHaveURL(new URL('/', baseURL!).href);
  await expect(page.getByRole('combobox', { name: 'Active project', exact: true })).toHaveCount(0);
  await expect(page.getByLabel('Username')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Use an access token' })).toBeVisible();
});

test('clears a callback marker with no ticket and allows a retry', async ({ page, baseURL }) => {
  await fixture(baseURL);
  const exchange = page.waitForResponse((response) => new URL(response.url()).pathname === exchangePath);
  await page.goto('/?oidc=complete');
  expect((await exchange).status()).toBe(401);
  await expect(page).toHaveURL(new URL('/', baseURL!).href);
  await expect(page.getByRole('alert')).toHaveText(oidcFailure);
  const sso = page.getByRole('button', { name: 'Continue with single sign-on' });
  await expect(sso).toBeEnabled();
  await page.route('**/api/v1/auth/oidc/start', (route) => route.fulfill({
    json: { authorization_url: 'http://localhost/authorize' },
  }));
  await sso.click();
  await expect(page.getByRole('alert')).toHaveText(oidcFailure);
  await expect(sso).toBeEnabled();
  await expect(page).toHaveURL(new URL('/', baseURL!).href);
  await page.setViewportSize({ width: 390, height: 844 });
  const audit = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations.map(({ id }) => id)).toEqual([]);
});
