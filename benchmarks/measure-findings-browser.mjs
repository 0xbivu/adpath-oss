import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';

const require = createRequire(new URL('../frontend/package.json', import.meta.url));
const { chromium, expect } = require('@playwright/test');

async function browserPssKib(rootPid) {
  const processes = execFileSync('ps', ['-e', '-o', 'pid=,ppid='], { encoding: 'utf8' });
  const children = new Map();
  for (const line of processes.trim().split('\n')) {
    const [pid, parent] = line.trim().split(/\s+/).map(Number);
    const siblings = children.get(parent) ?? [];
    siblings.push(pid);
    children.set(parent, siblings);
  }
  const descendants = [rootPid];
  for (const pid of descendants) descendants.push(...(children.get(pid) ?? []));
  const usage = await Promise.all(descendants.map(async (pid) => {
    try {
      const status = await readFile(`/proc/${pid}/smaps_rollup`, 'utf8');
      const [, kib] = status.match(/^Pss:\s+(\d+) kB$/m);
      return Number(kib);
    } catch (error) {
      // A Chromium helper can exit between the process listing and memory sample.
      if (['ENOENT', 'ESRCH'].includes(error.code)) return 0;
      throw error;
    }
  }));
  return usage.reduce((sum, kib) => sum + kib, 0);
}

const [base, tokenPath, rawCohorts, ...flags] = process.argv.slice(2);
const boundedPreview = flags.includes('--bounded-preview');
const projections = boundedPreview || flags.includes('--projections');
assert.ok(base && tokenPath && rawCohorts, 'Usage: measure-findings-browser.mjs <loopback URL> <token file> <cohort count>');
const url = new URL(base);
assert.equal(url.hostname, '127.0.0.1');
assert.equal(url.protocol, 'http:');
const cohorts = Number(rawCohorts);
assert.ok(Number.isInteger(cohorts) && cohorts >= 26);
const token = (await readFile(tokenPath, 'utf8')).trim();
const lastGuest = `qa${String(cohorts - 1).padStart(6, '0')}.guest`;
const expectedResults = (4 * cohorts).toLocaleString('en');
const datasetPath = `/api/v1/projects/workstation/datasets/qa-scale-${cohorts}`;
const analysisUrl = new URL(`${datasetPath}/analysis`, url).href;

async function assessmentReads(page) {
  return page.evaluate((dataset) => performance.getEntriesByType('resource').flatMap((entry) => {
    const url = new URL(entry.name);
    if (url.origin !== location.origin || !url.pathname.startsWith(`${dataset}/`)) return [];
    const path = url.pathname.slice(dataset.length);
    if (!/^\/(analysis(?:\/|$)|report-data$)/.test(path) || entry.decodedBodySize === 0) return [];
    return [{ path, bytes: entry.decodedBodySize, completed: entry.responseEnd }];
  }).sort((left, right) => left.completed - right.completed), datasetPath);
}

function isFindingsResponse(response) {
  const target = new URL(response.url());
  return target.origin === url.origin && target.pathname.startsWith(`${datasetPath}/analysis/runs/`)
    && target.pathname.endsWith('/findings') && response.ok();
}

const browserServer = await chromium.launchServer({ executablePath: process.env.ADPATH_BROWSER_EXECUTABLE });
try {
  const browser = await chromium.connect(browserServer.wsEndpoint());
  const context = await browser.newContext({ viewport: { width: 1366, height: 768 } });
  const page = await context.newPage();
  const browserErrors = [];
  page.on('pageerror', (error) => browserErrors.push(error.message));
  const samples = {};
  let measuredReads = 0;
  async function measure(label, action) {
    const started = performance.now();
    await action();
    const elapsedMs = performance.now() - started;
    const browserPss = await browserPssKib(browserServer.process().pid);
    const reads = await assessmentReads(page);
    const stageReads = reads.slice(measuredReads).map(({ path, bytes }) => ({ path, bytes }));
    measuredReads = reads.length;
    samples[label] = {
      elapsed_ms: elapsedMs,
      browser_pss_kib: browserPss,
      assessment_response_bytes: stageReads.reduce((sum, { bytes }) => sum + bytes, 0),
      assessment_responses: stageReads,
    };
  }

  await page.goto(base);
  const input = page.getByLabel('Local access token');
  await input.fill(token);
  const beforeSignInPssKib = await browserPssKib(browserServer.process().pid);
  await measure('dashboard_after_sign_in', async () => {
    await input.press('Enter');
    await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible({ timeout: 30_000 });
    await expect(page.getByRole('main').locator('tbody tr')).toHaveCount(5);
    if (projections) {
      const workflow = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Finding workflow' }) });
      await expect(workflow.getByText(expectedResults, { exact: true })).toBeVisible();
    }
  });
  const dashboardReads = samples.dashboard_after_sign_in.assessment_responses;
  const assessmentBytes = projections
    ? samples.dashboard_after_sign_in.assessment_response_bytes
    : await page.evaluate((requestUrl) => performance.getEntriesByName(requestUrl).at(-1)?.decodedBodySize, analysisUrl);
  assert.ok(assessmentBytes > 0, 'Missing analysis response size');
  if (projections) {
    assert.ok(dashboardReads.some(({ path }) => path === '/analysis/summary'), 'Missing dashboard summary request');
    assert.ok(dashboardReads.some(({ path }) => path.endsWith('/review-summary')), 'Missing dashboard review summary request');
  }

  const pages = page.getByRole('navigation', { name: 'Finding pages' });
  const rows = page.getByRole('main').locator('tbody tr');
  await measure('findings_first_page', async () => {
    await page.getByRole('button', { name: 'Security findings', exact: true }).click();
    await expect(pages.getByRole('status')).toHaveText(projections ? 'Page 1' : `1–50 of ${expectedResults}`);
    await expect(rows).toHaveCount(50);
  });
  const firstRow = await rows.first().innerText();
  await measure('findings_next_page', async () => {
    const secondPage = projections ? page.waitForResponse((response) =>
      isFindingsResponse(response) && new URL(response.url()).searchParams.has('after')) : null;
    await pages.getByRole('button', { name: 'Next', exact: true }).click();
    await secondPage;
    await expect(pages.getByRole('status')).toHaveText(projections ? 'Page 2' : `51–100 of ${expectedResults}`);
    await expect(rows).toHaveCount(50);
    await expect(rows.first()).not.toHaveText(firstRow);
  });
  await measure('findings_filter', async () => {
    if (projections) {
      const filtered = page.waitForResponse((response) =>
        isFindingsResponse(response) && new URL(response.url()).searchParams.get('severity') === 'high');
      await page.getByRole('combobox', { name: 'Filter by severity' }).selectOption('high');
      const cursor = new URL((await filtered).url()).searchParams.get('after');
      assert.ok(!cursor, 'Changing severity retained an old cursor');
      if (cohorts > 50) await expect(pages.getByRole('status')).toHaveText('Page 1');
      await expect(rows).toHaveCount(Math.min(50, cohorts));
      await expect(rows.locator('td:nth-child(2)').filter({ hasText: /^High$/ })).toHaveCount(Math.min(50, cohorts));
    } else {
      await page.getByRole('searchbox', { name: 'Search findings' }).fill(lastGuest);
      await expect(rows).toHaveCount(1);
      await expect(rows.first()).toContainText(lastGuest);
    }
  });
  await measure('graph_neighborhood', async () => {
    await page.getByRole('button', { name: 'Graph explorer', exact: true }).click();
    await page.getByRole('searchbox', { name: 'Find an identity' }).fill('qa000000.person');
    await page.getByRole('button', { name: 'person', exact: true }).click();
    await expect(page.getByText('qa000000.person', { exact: true }).first()).toBeVisible();
    await expect(page.locator('canvas').first()).toBeVisible();
  });

  let fullExport;
  if (projections) {
    const browsing = await assessmentReads(page);
    assert.ok(browsing.some(({ path }) => path.endsWith('/findings')), 'Missing server-side findings page');
    assert.ok(browsing.every(({ path }) => path !== '/analysis' && !path.endsWith('/report-data')),
      'Interactive browsing fetched a full assessment');
    try {
      const openReport = async () => {
        await page.getByRole('button', { name: 'Reports', exact: true }).click();
        await page.getByLabel('Report type').selectOption('technical');
      };
      const preview = page.locator('[aria-label="Report preview"]');
      if (boundedPreview) {
        await measure('bounded_technical_preview', async () => {
          await openReport();
          await page.getByRole('button', { name: 'Preview report', exact: true }).click();
          await expect(preview.locator('.report-finding')).toHaveCount(50);
        });
        const previewReads = samples.bounded_technical_preview.assessment_responses;
        assert.ok(previewReads.some(({ path }) => path.endsWith('/findings')), 'Missing bounded preview page');
        assert.ok(previewReads.every(({ path }) => path !== '/analysis' && !path.endsWith('/report-data')),
          'Technical preview fetched the complete run');
        await page.getByRole('button', { name: 'Dashboard', exact: true }).click();
        await expect(preview).toHaveCount(0);
      }
      await measure('full_json_export', async () => {
        await openReport();
        const reportResponse = page.waitForResponse((response) => {
          const target = new URL(response.url());
          return target.origin === url.origin && target.pathname.startsWith(`${datasetPath}/analysis/runs/`)
            && target.pathname.endsWith('/report-data') && response.ok();
        });
        if (!boundedPreview) await page.getByRole('button', { name: 'Preview report', exact: true }).click();
        const button = page.getByRole('button', { name: boundedPreview ? 'Download saved run JSON' : 'JSON', exact: true });
        await expect(button).toBeEnabled({ timeout: 120_000 });
        const download = page.waitForEvent('download', { timeout: 60_000 });
        await button.click({ timeout: 60_000 });
        const pinned = new URL((await reportResponse).url()).pathname.split('/').at(-2);
        if (boundedPreview) await expect(preview).toHaveCount(0);
        const directory = await mkdtemp(join(tmpdir(), 'adpath-export-qa-'));
        try {
          const path = join(directory, 'report.json');
          await (await download).saveAs(path);
          const report = JSON.parse(await readFile(path, 'utf8'));
          assert.equal(report.run.sequence, Number(pinned));
          assert.equal(report.dataset.id, `qa-scale-${cohorts}`);
          assert.equal(report.run.assessment.findings.length, 4 * cohorts);
          fullExport = { run: report.run.sequence, findings: report.run.assessment.findings.length, bytes: (await stat(path)).size };
        } finally {
          await rm(directory, { recursive: true, force: true });
        }
      });
    } catch (error) {
      fullExport = { error: error.message };
    }
  }

  assert.deepEqual(browserErrors, [], 'Uncaught browser errors');
  console.log(JSON.stringify({
    cohorts,
    findings: 4 * cohorts,
    assessment_json_bytes: assessmentBytes,
    mode: boundedPreview ? 'bounded-preview' : (projections ? 'projections' : 'legacy'),
    full_export: fullExport,
    chromium_version: browser.version(),
    before_sign_in_pss_kib: beforeSignInPssKib,
    samples,
  }));
} finally {
  await browserServer.close();
}
