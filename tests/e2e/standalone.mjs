import assert from 'node:assert/strict';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { join } from 'node:path';

const require = createRequire(new URL('../../frontend/package.json', import.meta.url));
const { chromium, expect } = require('@playwright/test');
const { default: AxeBuilder } = require('@axe-core/playwright');

const [base, tokenPath, output] = process.argv.slice(2);
assert.ok(base && tokenPath && output, 'Expected local URL, token path and artifact directory');
const token = (await readFile(tokenPath, 'utf8')).trim();
const origin = new URL(base).origin;
assert.equal(new URL(base).hostname, '127.0.0.1');
await mkdir(output, { recursive: true });

const executablePath = process.env.ADPATH_BROWSER_EXECUTABLE;
const browser = await chromium.launch({ executablePath });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  const externalRequests = [];
  const browserErrors = [];
  const accessibility = {};
  async function checkAccessibility(view) {
    const results = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    accessibility[view] = results.violations.map(({ id, impact, nodes }) => ({
      id, impact, targets: nodes.map(({ target }) => target),
    }));
  }
  page.on('pageerror', (error) => browserErrors.push(error.message));
  await page.route('**/*', (route) => {
    const url = new URL(route.request().url());
    if ((url.protocol === 'http:' || url.protocol === 'https:') && url.origin !== origin) {
      externalRequests.push(url.origin);
      return route.abort();
    }
    return route.continue();
  });

  await page.goto(base);
  await expect(page.getByRole('heading', { name: 'Connect to ADPath' })).toBeVisible();
  const input = page.getByLabel('Local access token');
  await input.fill(token);
  await input.press('Enter');
  await expect(page.getByRole('heading', { name: 'Assessment overview' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Skip to main content' })).toHaveAttribute('href', '#main-content');

  await page.getByLabel('Active project').selectOption('nexuscorp');
  await page.locator('.snapshot-picker select').selectOption('nexuscorp-baseline');
  await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible();
  const topFindings = page.getByRole('heading', { name: 'Highest-scoring findings' }).locator('../..');
  const findingWorkflow = page.getByRole('heading', { name: 'Finding workflow' }).locator('..');
  await expect(topFindings.getByRole('table')).toBeVisible();
  await expect(findingWorkflow.locator('dd').first()).toBeVisible();
  await page.screenshot({ path: join(output, 'overview.png'), fullPage: true });
  await checkAccessibility('dashboard');

  await page.getByRole('button', { name: 'Graph explorer', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Graph explorer', level: 2 })).toBeVisible();
  await page.getByLabel('Find an identity').fill('ad.user.support');
  await page.getByRole('button', { name: 'Support analyst', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Identity details' })).toBeVisible();
  await expect(page.getByText('ad.user.support', { exact: true }).first()).toBeVisible();
  await expect(page.locator('canvas').first()).toBeVisible();
  await page.getByRole('button', { name: 'Fit graph', exact: true }).click();
  await page.screenshot({ path: join(output, 'graph.png') });
  await checkAccessibility('graph');

  await page.getByRole('button', { name: 'Reports', exact: true }).click();
  await page.getByLabel('Client branding').fill('NexusCorp QA');
  await page.getByLabel('Start identity ID').fill('ad.user.support');
  await page.getByLabel('Target identity ID').fill('ad.computer.files');
  await page.getByRole('button', { name: 'Preview report' }).click();
  const preview = page.getByLabel('Report preview');
  await expect(preview.getByRole('heading', { name: 'Executive summary' })).toBeVisible();
  await expect(preview.getByRole('heading', { name: 'Security findings' })).toBeVisible();
  await expect(preview.getByText(/\b1 paths? found/)).toBeVisible();
  await expect(preview.getByText(/Synthetic NexusCorp asset administrator inventory row 1/).first()).toBeVisible();
  await page.pdf({ path: join(output, 'nexuscorp-a4.pdf'), preferCSSPageSize: true, printBackground: true });
  await page.getByLabel('Page size').selectOption('Letter');
  await page.pdf({ path: join(output, 'nexuscorp-letter.pdf'), preferCSSPageSize: true, printBackground: true });

  for (const [label, extension] of [['DOCX', 'docx'], ['HTML', 'html'], ['Markdown', 'md'], ['JSON', 'json'], ['CSV', 'csv']]) {
    const downloadEvent = page.waitForEvent('download');
    await page.getByRole('button', { name: label, exact: true }).click();
    const download = await downloadEvent;
    assert.equal(await download.failure(), null, `${label} export failed`);
    assert.equal(download.suggestedFilename(), `adpath-nexuscorp-baseline.${extension}`);
    await download.saveAs(join(output, download.suggestedFilename()));
  }

  await checkAccessibility('report');
  await writeFile(join(output, 'accessibility.json'), JSON.stringify(accessibility, null, 2) + '\n');
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Connect to ADPath' })).toBeVisible();
  assert.deepEqual(externalRequests, [], 'The offline browser flow contacted an external origin');
  assert.deepEqual(browserErrors, [], 'An uncaught browser error occurred');
  const severe = Object.values(accessibility).flat()
    .filter(({ impact }) => impact === 'critical' || impact === 'serious');
  assert.deepEqual(severe, [], 'Serious accessibility violations found. See accessibility.json.');
  console.log('Browser sign-in, keyboard form submission, graph, report preview and local exports passed.');
} finally {
  await browser.close();
}
