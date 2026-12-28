import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const require = createRequire(new URL('../frontend/package.json', import.meta.url));
const { chromium } = require('@playwright/test');
const [originArg, fixtureFile, analystProject, viewerProject] = process.argv.slice(2);
assert.ok(originArg && fixtureFile && analystProject && viewerProject,
  'Usage: node scripts/verify-oidc-browser.mjs <https origin> <provider.json> <analyst project> <viewer project>');
assert.notEqual(analystProject, viewerProject, 'Use separate synthetic projects');
const origin = new URL(originArg).origin;
const application = new URL(origin);
assert.equal(application.protocol, 'https:');
assert.equal(application.hostname, '127.0.0.1');
const fixture = JSON.parse(await readFile(fixtureFile, 'utf8'));
assert.equal(fixture.redirect_uri, `${origin}/auth/oidc/callback`);
assert.equal(new URL(fixture.issuer).hostname, 'localhost');
assert.equal(new URL(fixture.issuer).protocol, 'https:');

const directory = await mkdtemp(join(tmpdir(), 'adpath-oidc-browser-qa-'));
try {
  const nss = join(directory, '.pki', 'nssdb');
  await mkdir(nss, { recursive: true, mode: 0o700 });
  const certutil = process.env.ADPATH_TEST_CERTUTIL || 'certutil';
  execFileSync(certutil, ['-N', '-d', `sql:${nss}`, '--empty-password']);
  execFileSync(certutil, ['-A', '-d', `sql:${nss}`, '-n', 'ADPath QA OIDC CA', '-t', 'C,,', '-i', fixture.ca]);

  const browser = await chromium.launch({
    executablePath: process.env.ADPATH_CHROMIUM || '/usr/bin/chromium',
    env: { ...process.env, HOME: directory, XDG_CONFIG_HOME: join(directory, '.config'),
      XDG_CACHE_HOME: join(directory, '.cache') },
  });
  try {
    async function request(page, path, method = 'GET', token) {
      return page.evaluate(async ({ path, method, token }) => {
        const headers = {};
        if (token) headers.Authorization = `Bearer ${token}`;
        if (method === 'POST') headers['Content-Type'] = 'application/json';
        const response = await fetch(path, { method, headers, body: method === 'POST' ? '{}' : undefined });
        const text = await response.text();
        return { status: response.status, body: text ? JSON.parse(text) : null };
      }, { path, method, token });
    }

    async function cookie(context, name, sameSite) {
      const match = (await context.cookies(origin)).find((entry) => entry.name === name);
      assert.ok(match, `Expected the ${name} cookie`);
      assert.equal(match.secure, true);
      assert.equal(match.httpOnly, true);
      assert.equal(match.sameSite, sameSite);
      assert.equal(match.path, '/');
    }

    async function signIn(username, allowedProject, forbiddenProject) {
      const account = fixture.accounts[username];
      const context = await browser.newContext();
      try {
        const page = await context.newPage();
        // Keep the browser on the real application origin while the harness owns ticket exchange.
        await page.route((url) => url.origin === origin, async (route) => {
          if (route.request().resourceType() === 'script') await route.abort();
          else await route.continue();
        });
        assert.ok((await page.goto(origin)).ok(), 'The application root must be available');
        const config = await request(page, '/api/v1/auth/oidc/config');
        assert.equal(config.status, 200, 'Enable the fixture issuer on the candidate before running browser verification');
        assert.equal(config.body.enabled, true);
        const start = await request(page, '/api/v1/auth/oidc/start', 'POST');
        assert.equal(start.status, 200);
        assert.equal(new URL(start.body.authorization_url).origin, fixture.issuer);
        await cookie(context, '__Host-adpath-oidc-flow', 'Lax');
        await page.goto(start.body.authorization_url);
        await page.getByLabel('Username').fill(account.username);
        await page.getByLabel('Password').fill(account.password);
        const callback = page.waitForURL(`${origin}/?oidc=${allowedProject ? 'complete' : 'failed'}`);
        await page.getByRole('button', { name: 'Sign in', exact: true }).click();
        await callback;
        assert.ok((await context.cookies(origin)).every((entry) => entry.name !== '__Host-adpath-oidc-flow'));

        if (!allowedProject) {
          assert.ok((await context.cookies(origin)).every((entry) => entry.name !== '__Host-adpath-oidc-ticket'));
          assert.equal((await request(page, '/api/v1/auth/oidc/session', 'POST')).status, 401);
          return;
        }

        await cookie(context, '__Host-adpath-oidc-ticket', 'Strict');
        const session = await request(page, '/api/v1/auth/oidc/session', 'POST');
        assert.equal(session.status, 201);
        const { token } = session.body;
        assert.equal(typeof token, 'string');
        assert.ok((await context.cookies(origin)).every((entry) => entry.name !== '__Host-adpath-oidc-ticket'));
        assert.equal((await request(page, '/api/v1/auth/oidc/session', 'POST')).status, 401);
        const principal = await request(page, '/api/v1/auth/me', 'GET', token);
        assert.equal(principal.status, 200);
        assert.equal(principal.body.username, username);
        const projects = await request(page, '/api/v1/projects', 'GET', token);
        assert.equal(projects.status, 200);
        assert.deepEqual(projects.body.map(({ id }) => id), [allowedProject]);
        const denied = await request(page, `/api/v1/projects/${encodeURIComponent(forbiddenProject)}/datasets`, 'GET', token);
        assert.equal(denied.status, 404);
        assert.equal((await request(page, '/api/v1/auth/session', 'DELETE', token)).status, 204);
        assert.equal((await request(page, '/api/v1/auth/me', 'GET', token)).status, 401);
      } finally {
        await context.close();
      }
    }

    await signIn('qa-analyst', analystProject, viewerProject);
    await signIn('qa-viewer', viewerProject, analystProject);
    await signIn('qa-unlinked');
  } finally {
    await browser.close();
  }
} finally {
  await rm(directory, { recursive: true, force: true });
}
console.log('OIDC browser redirect, app cookies, ticket exchange, project isolation and local session revocation passed.');
