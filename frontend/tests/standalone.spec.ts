import { expect, test } from '@playwright/test';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('connects to bundled Rust server and completes an assessment', async ({ page }, info) => {
  const url = process.env.ADPATH_TEST_URL;
  const tokenFile = process.env.ADPATH_TEST_TOKEN_FILE;
  test.skip(!url || !tokenFile, 'Requires a local ADPath test server and its session token file.');
  const origin = new URL(url!);
  expect(origin.hostname).toBe('127.0.0.1');
  const token = (await readFile(tokenFile!, 'utf8')).trim();
  const id = `ui-${randomUUID()}`;
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto('/');
  await page.getByLabel('Local access token').fill('invalid-test-token');
  await page.getByRole('button', { name: 'Connect' }).click();
  await expect(page.getByRole('alert')).toContainText('valid local access token');
  await page.getByRole('button', { name: 'Sign in with an account' }).click();
  await page.getByLabel('Username').fill('synthetic-standalone-user');
  await page.getByLabel('Password', { exact: true }).fill('synthetic-standalone-password');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Account sign-in is unavailable.');
  await page.getByRole('button', { name: 'Use an access token' }).click();
  await expect(page.getByLabel('Local access token')).toBeFocused();
  await page.getByLabel('Local access token').fill(token);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'New project' }).click();
  await page.getByLabel('Project ID').fill(id);
  await page.getByLabel('Project title').fill('Standalone UI verification');
  await page.getByLabel('Organization').fill('Synthetic organization');
  await page.getByLabel('Scope').fill('Authorized synthetic verification dataset.');
  await page.getByRole('button', { name: 'Create project' }).click();
  await page.getByRole('button', { name: 'Open datasets' }).click();

  const snapshot = {
    schema_version: 1, id: 'assessment', name: 'Standalone synthetic snapshot', captured_at: '2026-11-30T00:00:00Z',
    source: 'Local Playwright test', entities: [{
      id: 'test-user', name: 'Test user', kind: 'user', environment: 'active_directory', authority: 'example.test',
      criticality: 'standard', privileged: true, guest: null, enabled: true, last_activity_at: '2024-11-30T00:00:00Z',
      evidence: 'Synthetic directory record', properties: { directory_object_id: 'S-1-5-21-2026-1001' },
    }, {
      id: 'test-group', name: 'Test group', kind: 'group', environment: 'active_directory', authority: 'example.test',
      criticality: 'standard', privileged: false, guest: null, enabled: true, last_activity_at: null,
      evidence: 'Synthetic group record',
    }, {
      id: 'test-cloud-user', name: 'Cloud test user', kind: 'user', environment: 'entra_id', authority: 'cloud.example.test',
      criticality: 'standard', privileged: false, guest: false, enabled: true, last_activity_at: null,
      evidence: 'Synthetic cloud directory record', properties: { on_premises_security_identifier: 'S-1-5-21-2026-1001' },
    }], relationships: [{
      id: 'test-membership', from: 'test-user', to: 'test-group', kind: 'member_of',
      status: 'observed', evidence: 'Synthetic membership record',
    }, {
      id: 'test-hybrid-link', from: 'test-user', to: 'test-cloud-user', kind: 'hybrid_link',
      status: 'observed', evidence: 'Synthetic explicit hybrid link record',
    }],
  };
  await page.getByLabel('Snapshot file').setInputFiles({
    name: 'invalid.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
  });
  await page.getByRole('button', { name: 'Validate snapshot' }).click();
  await expect(page.getByRole('alert')).toContainText('invalid native JSON');
  await page.getByLabel('Snapshot file').setInputFiles({
    name: 'fixture.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(snapshot)),
  });
  await page.getByRole('button', { name: 'Validate snapshot' }).click();
  await expect(page.getByText('SHA-256', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Import snapshot' }).click();
  await page.getByRole('button', { name: 'Run analysis' }).click();
  await expect(page.getByRole('heading', { name: 'Risk distribution' })).toBeVisible();
  await page.getByText('Hybrid SID evidence', { exact: true }).click();
  await expect(page.getByText('Unique SID pairs', { exact: true }).locator('..')).toHaveText('Unique SID pairs1');
  await expect(page.getByText('Links with matching SIDs', { exact: true }).locator('..')).toHaveText('Links with matching SIDs1');
  await page.getByRole('button', { name: 'Graph explorer' }).click();
  await page.getByLabel('Inspect an identity').selectOption('test-user');
  await expect(page.getByText('Synthetic directory record')).toBeVisible();
  await page.getByRole('button', { name: 'Access paths' }).click();
  await page.getByLabel('Start identity ID').fill('test-user');
  await page.getByLabel('Target identity ID').fill('test-group');
  await page.getByRole('button', { name: 'Trace access' }).click();
  await expect(page.getByRole('list', { name: 'Directed access diagram' }).getByRole('listitem')).toHaveCount(2);
  await page.getByRole('button', { name: 'Security findings' }).click();
  await page.getByRole('button', { name: 'Inactive enabled privileged identity' }).click();
  await page.getByLabel('Review note').fill('Verified synthetic item.');
  await page.getByRole('button', { name: 'Save review' }).click();
  await expect(page.getByText('Review saved.')).toBeVisible();
  await page.getByText('Review history').click();
  await expect(page.locator('details').getByText('Verified synthetic item.')).toBeVisible();
  await page.getByRole('button', { name: 'Remediation', exact: true }).click();
  const relationshipIds = page.getByLabel('Relationship IDs');
  await relationshipIds.fill('test-membership');
  let resumeSimulation!: () => void;
  const holdSimulation = new Promise<void>((resolve) => { resumeSimulation = resolve; });
  await page.route('**/datasets/assessment/simulate', async (route) => {
    const response = await route.fetch();
    await holdSimulation;
    await route.fulfill({ response });
  });
  try {
    await page.getByRole('button', { name: 'Simulate removal' }).click();
    await expect(relationshipIds).toBeDisabled();
  } finally { resumeSimulation(); }
  await expect(page.getByRole('heading', { name: 'Comparison results' })).toBeVisible();
  await page.getByText('Removed relationships 1').click();
  await expect(page.getByRole('listitem').filter({ hasText: /^test-membership$/ })).toBeVisible();
  await relationshipIds.fill('test-hybrid-link');
  await expect(page.getByRole('heading', { name: 'Comparison results' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Reports', exact: true }).click();
  await page.getByRole('button', { name: 'Preview report' }).click();
  await expect(page.getByRole('heading', { name: 'Inactive enabled privileged identity' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Hybrid SID evidence' })).toBeVisible();
  await page.pdf({ path: info.outputPath('standalone-assessment.pdf'), preferCSSPageSize: true, printBackground: true });
  if (process.env.ADPATH_TEST_IMPORT_MEDIA === '1') {
    await page.getByRole('button', { name: 'Data sources' }).click();
    const csv = [
      'record,id,name,captured_at,source,kind,environment,authority,from,to,status,evidence,criticality,privileged,guest,enabled,last_activity_at',
      ['snapshot', 'csv-snapshot', 'Synthetic CSV snapshot', snapshot.captured_at, 'Local Playwright test', ...Array(12).fill('')].join(','),
      ['entity', 'csv-user', 'Synthetic CSV user', '', '', 'user', 'active_directory', 'example.test', '', '', '',
        'Synthetic CSV evidence', 'standard', 'false', '', 'true', ''].join(','),
    ].join('\n');
    await page.getByLabel('Snapshot file').setInputFiles({ name: 'sample.csv', mimeType: 'application/octet-stream', buffer: Buffer.from(csv) });
    await page.getByRole('button', { name: 'Validate snapshot' }).click();
    await expect(page.getByText('Adpath csv v1', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Import snapshot' }).click();
    await page.getByRole('button', { name: 'Data sources' }).click();
    const zipped = execFileSync('python3', ['-c', [
      'import io,sys,zipfile',
      'out=io.BytesIO()',
      'with zipfile.ZipFile(out,"w") as archive: archive.writestr("snapshot.json", sys.stdin.buffer.read())',
      'sys.stdout.buffer.write(out.getvalue())',
    ].join('\n')], { input: JSON.stringify({ ...snapshot, id: 'zip-snapshot', name: 'Synthetic ZIP snapshot' }) });
    await page.getByLabel('Snapshot file').setInputFiles({ name: 'sample.zip', mimeType: 'application/x-zip-compressed', buffer: zipped });
    await page.getByRole('button', { name: 'Validate snapshot' }).click();
    await expect(page.getByText('Adpath zip v1', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Import snapshot' }).click();
    await expect(page.getByRole('heading', { name: 'Run an assessment' })).toBeVisible();
  }
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Connect to ADPath' })).toBeVisible();
  expect(errors).toEqual([]);
});

test('renders report samples from the seeded NexusCorp assessment', async ({ page }, info) => {
  test.setTimeout(60_000);
  const tokenFile = process.env.ADPATH_TEST_TOKEN_FILE;
  test.skip(!tokenFile || process.env.ADPATH_TEST_NEXUSCORP !== '1', 'Requires a local ADPath server seeded with adpath demo.');
  expect(new URL(process.env.ADPATH_TEST_URL!).hostname).toBe('127.0.0.1');
  await page.goto('/');
  await page.getByLabel('Local access token').fill((await readFile(tokenFile!, 'utf8')).trim());
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByLabel('Active project').selectOption('nexuscorp');
  await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
  await page.getByRole('button', { name: 'Reports', exact: true }).click();
  await page.getByLabel('Client branding').fill('NexusCorp · Synthetic demonstration');
  await page.getByLabel('Assessor').fill('ADPath demonstration');
  await page.getByLabel('Start identity ID').fill('ad.user.support');
  await page.getByLabel('Target identity ID').fill('ad.computer.files');
  for (let preview = 0; preview < 3; preview += 1) {
    await page.getByRole('button', { name: 'Preview report' }).click();
    await expect(page.locator('.report-diagram')).toHaveCount(3);
  }
  for (const size of ['A4', 'Letter']) {
    await page.getByLabel('Page size').selectOption(size);
    const file = await page.pdf({
      path: info.outputPath(`nexuscorp-${size.toLowerCase()}.pdf`), preferCSSPageSize: true, printBackground: true,
    });
    expect(file.subarray(0, 5).toString()).toBe('%PDF-');
  }

  await page.route(/\/api\/v1\/projects\/nexuscorp\/datasets\/nexuscorp-baseline\/(?:analysis\/runs\/\d+\/)?report-data$/, async (route) => {
    const actual = await route.fetch();
    expect(actual.ok()).toBe(true);
    const report = await actual.json();
    const sample = report.run.assessment.findings[0];
    report.run.assessment.findings = Array.from({ length: 30 }, (_, index) => ({
      ...sample, id: `extended-synthetic-${index}`, title: `Extended synthetic finding ${index + 1}`,
      evidence: [...sample.evidence, `Extended synthetic evidence ${index + 1}`],
    }));
    report.run.assessment.summary.by_severity = { [sample.risk.severity]: 30 };
    await route.fulfill({ json: report });
  });
  await page.getByRole('button', { name: 'Preview report' }).click();
  await expect(page.getByRole('heading', { name: 'Extended synthetic finding 30' })).toBeVisible();
  await page.pdf({ path: info.outputPath('nexuscorp-extended-letter.pdf'), preferCSSPageSize: true, printBackground: true });
});

test('keeps large finding lists, report selections and comparison groups bounded', async ({ page, request }) => {
  const tokenFile = process.env.ADPATH_TEST_TOKEN_FILE;
  test.skip(!tokenFile || process.env.ADPATH_TEST_NEXUSCORP !== '1', 'Requires an analyzed NexusCorp baseline on the local server.');
  const url = new URL(process.env.ADPATH_TEST_URL!);
  expect(url.hostname).toBe('127.0.0.1');
  const token = (await readFile(tokenFile!, 'utf8')).trim();
  const baseline = '/api/v1/projects/nexuscorp/datasets/nexuscorp-baseline';
  const response = await request.get(`${url.origin}${baseline}/analysis`, { headers: { Authorization: `Bearer ${token}` } });
  expect(response.ok()).toBe(true);
  const run = await response.json();
  const source = run.assessment.findings[0];
  expect(source).toBeDefined();
  const count = 56_000;
  const findings = Array.from({ length: count }, (_, index) => ({
    ...source, id: `synthetic-finding-${index}`, title: 'Synthetic volume finding', subject: `synthetic-identity-${index}`,
    target: null, relationship: null, evidence: ['Synthetic assessment evidence.'],
    explanation: 'Synthetic explanation.', impact: 'Synthetic impact.', remediation: 'Synthetic recommendation.', review: 'Synthetic review.',
  }));
  await page.route('**/api/v1/openapi.json', async (route) => {
    const response = await route.fetch();
    const document = await response.json();
    delete document.paths['/api/v1/projects/{project}/datasets/{dataset}/analysis/summary'];
    await route.fulfill({ response, json: document });
  });
  await page.route(`**${baseline}/analysis`, (route) => route.fulfill({ json: {
    ...run, assessment: { ...run.assessment, findings },
  } }));
  await page.route('**/api/v1/projects/nexuscorp/compare', async (route) => {
    const actual = await route.fetch();
    expect(actual.ok()).toBe(true);
    await route.fulfill({ json: { ...await actual.json(), new_findings: findings.map(({ id }) => id) } });
  });

  await page.goto('/');
  await page.getByLabel('Local access token').fill(token);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByLabel('Active project').selectOption('nexuscorp');
  await page.getByRole('combobox', { name: 'Snapshot', exact: true }).selectOption('nexuscorp-baseline');
  await page.getByRole('button', { name: 'Security findings' }).click();
  const pages = page.getByRole('navigation', { name: 'Finding pages' });
  await expect(pages.getByRole('status')).toHaveText('1–50 of 56,000');
  await expect(page.getByRole('table').locator('tbody tr')).toHaveCount(50);
  await pages.getByRole('button', { name: 'Next' }).click();
  await expect(pages.getByRole('status')).toHaveText('51–100 of 56,000');
  await expect(page.getByRole('cell', { name: 'synthetic-identity-50', exact: true })).toBeVisible();
  await page.getByRole('searchbox', { name: 'Search findings' }).fill('synthetic-identity-55999');
  await expect(page.getByRole('table').locator('tbody tr')).toHaveCount(1);
  await expect(page.getByRole('cell', { name: 'synthetic-identity-55999', exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Reports', exact: true }).click();
  await page.getByLabel('Report type').selectOption('finding');
  const picker = page.getByRole('combobox', { name: 'Finding', exact: true });
  await expect(picker.locator('option')).toHaveCount(51);
  await page.getByRole('searchbox', { name: 'Find a report finding' }).fill('synthetic-finding-55999');
  await expect(picker.locator('option')).toHaveCount(2);
  await picker.selectOption('synthetic-finding-55999');

  await page.getByRole('button', { name: 'Snapshot comparison' }).click();
  await page.getByRole('button', { name: 'Compare', exact: true }).click();
  await page.getByText('New findings 56000').click();
  const group = page.locator('details').filter({ has: page.locator('summary', { hasText: 'New findings' }) });
  await expect(group.getByRole('listitem')).toHaveCount(50);
  await group.getByRole('button', { name: 'Next' }).click();
  await expect(group.getByText('synthetic-finding-50', { exact: true })).toBeVisible();
});

test('uses projected findings, resets cursors and exports the selected run', async ({ page, request }) => {
  const tokenFile = process.env.ADPATH_TEST_TOKEN_FILE;
  test.skip(!tokenFile || process.env.ADPATH_TEST_PROJECTIONS !== '1', 'Requires the assessment projection API on a disposable standalone server.');
  test.setTimeout(45_000);
  page.setDefaultTimeout(8_000);
  expect(new URL(process.env.ADPATH_TEST_URL!).hostname).toBe('127.0.0.1');
  const token = (await readFile(tokenFile!, 'utf8')).trim();
  const headers = { Authorization: `Bearer ${token}` };
  const suffix = randomUUID();
  const projects = [`projection-a-${suffix}`, `projection-b-${suffix}`];
  const datasets = projects.map((project) => `/api/v1/projects/${project}/datasets/qa-scale-64`);
  const highRule = 'sensitive_asset_administration';
  const fixture = await mkdtemp(join(tmpdir(), 'adpath-projection-ui-'));
  const input = join(fixture, 'snapshot.json');
  const runs: number[] = [];
  try {
    execFileSync('python3', ['../scripts/generate-synthetic.py', '--cohorts', '64', '--output', input]);
    const data = await readFile(input);
    for (const [index, project] of projects.entries()) {
      const created = await request.post('/api/v1/projects', { headers, data: {
        id: project, title: `Projection verification ${index + 1}`, organization: 'Synthetic', scope: 'Disposable projection test', archived: false,
      } });
      expect(created.status()).toBe(201);
      const imported = await request.post(`/api/v1/projects/${project}/imports`, {
        headers: { ...headers, 'Content-Type': 'application/json' }, data,
      });
      expect(imported.status()).toBe(201);
      const analyzed = await request.post(`${datasets[index]}/analysis`, { headers, data: {} });
      expect(analyzed.status()).toBe(201);
      runs.push((await analyzed.json()).sequence);
    }
  } finally { await rm(fixture, { recursive: true }); }

  const analysisReads: URL[] = [];
  page.on('request', (sent) => {
    const url = new URL(sent.url());
    if (sent.method() === 'GET' && /\/analysis(?:\/|$)/.test(url.pathname)) analysisReads.push(url);
  });
  const findingsRead = (index: number) => page.waitForResponse((response) =>
    new URL(response.url()).pathname === `${datasets[index]}/analysis/runs/${runs[index]}/findings`);
  await page.goto('/');
  await page.getByLabel('Local access token').fill(token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await page.getByLabel('Active project').selectOption(projects[0]);
  const workflow = page.getByRole('heading', { name: 'Finding workflow' }).locator('..');
  await expect(workflow.getByText('Open', { exact: true }).locator('..')).toHaveText('Open256');
  await expect(page.getByRole('table').locator('tbody tr')).toHaveCount(5);
  const first = `${datasets[0]}/analysis`;
  expect(analysisReads.some(({ pathname }) => pathname === `${first}/summary`)).toBe(true);
  expect(analysisReads.some(({ pathname }) => pathname === `${first}/runs/${runs[0]}/review-summary`)).toBe(true);
  expect(analysisReads.some(({ pathname, searchParams }) => pathname.startsWith(`${first}/runs/`) && searchParams.get('limit') === '5')).toBe(true);

  await page.getByRole('button', { name: 'View findings', exact: true }).click();
  const pages = page.getByRole('navigation', { name: 'Finding pages' });
  const rows = page.getByRole('table').locator('tbody tr');
  await expect(pages.getByRole('status')).toHaveText('Page 1');
  const firstSubject = await rows.first().getByRole('cell').nth(4).innerText();
  const afterFirst = findingsRead(0);
  await pages.getByRole('button', { name: 'Next', exact: true }).click();
  const secondPage = await afterFirst;
  expect(new URL(secondPage.url()).searchParams.has('after')).toBe(true);
  await expect(pages.getByRole('status')).toHaveText('Page 2');
  await expect(rows.first().getByRole('cell').nth(4)).not.toHaveText(firstSubject);

  const severityChange = findingsRead(0);
  await page.getByLabel('Filter by severity').selectOption('high');
  const severityQuery = new URL((await severityChange).url()).searchParams;
  expect(severityQuery.get('severity')).toBe('high');
  expect(severityQuery.has('after')).toBe(false);
  await expect(pages.getByRole('status')).toHaveText('Page 1');
  await expect(rows.locator('td:nth-child(2)').filter({ hasText: /^High$/ })).toHaveCount(50);

  await pages.getByRole('button', { name: 'Next', exact: true }).click();
  await expect(rows).toHaveCount(14);
  const ruleChange = findingsRead(0);
  await page.getByLabel('Filter by rule').selectOption(highRule);
  const ruleQuery = new URL((await ruleChange).url()).searchParams;
  expect(ruleQuery.get('rule')).toBe(highRule);
  expect(ruleQuery.get('severity')).toBe('high');
  expect(ruleQuery.has('after')).toBe(false);
  await expect(pages.getByRole('status')).toHaveText('Page 1');

  const reviewed = rows.first();
  await reviewed.getByRole('button').click();
  await page.getByRole('combobox', { name: 'Status', exact: true }).selectOption('risk_accepted');
  await page.getByLabel('Review note').fill('Verified on the synthetic projection fixture.');
  await page.getByRole('button', { name: 'Save review', exact: true }).click();
  await expect(reviewed.getByRole('cell', { name: 'Risk accepted', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Dashboard', exact: true }).click();
  await expect(workflow.getByText('Risk accepted', { exact: true }).locator('..')).toHaveText('Risk accepted1');

  await page.getByRole('button', { name: 'Security findings', exact: true }).click();
  await pages.getByRole('button', { name: 'Next', exact: true }).click();
  await expect(pages.getByRole('status')).toHaveText('Page 2');
  await page.getByLabel('Active project').selectOption(projects[1]);
  await expect(workflow.getByText('Open', { exact: true }).locator('..')).toHaveText('Open256');
  const otherPage = findingsRead(1);
  await page.getByRole('button', { name: 'Security findings', exact: true }).click();
  const otherQuery = new URL((await otherPage).url()).searchParams;
  expect([...otherQuery.keys()]).toEqual(['limit']);
  await expect(pages.getByRole('status')).toHaveText('Page 1');
  await expect(rows.first().getByRole('cell').nth(4)).toHaveText(firstSubject);
  expect(analysisReads.some(({ pathname }) => pathname.endsWith('/analysis'))).toBe(false);

  await page.getByRole('button', { name: 'Reports', exact: true }).click();
  const reportPath = `${datasets[1]}/analysis/runs/${runs[1]}/report-data`;
  const fullReads = () => analysisReads.filter(({ pathname }) => pathname === reportPath).length;
  let newerRun = 0;
  await page.route(`**${reportPath}`, async (route) => {
    const later = await request.post(`${datasets[1]}/analysis`, { headers, data: { disabled_rules: [highRule] } });
    expect(later.status()).toBe(201);
    const result = await later.json();
    newerRun = result.sequence;
    expect(result.assessment.findings.some(({ rule }: { rule: string }) => rule === highRule)).toBe(false);
    await route.continue();
  }, { times: 1 });
  const directDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download saved run JSON', exact: true }).click();
  const fullFile = await directDownload;
  expect(fullFile.suggestedFilename()).toBe(`adpath-qa-scale-64-run-${runs[1]}.json`);
  const fullReport = JSON.parse(await readFile((await fullFile.path())!, 'utf8'));
  expect(newerRun).toBeGreaterThan(runs[1]);
  expect(fullReport.run.sequence).toBe(runs[1]);
  expect(fullReport.run.assessment.findings).toHaveLength(256);
  expect(fullReads()).toBe(1);
  await expect(page.getByLabel('Report preview')).toHaveCount(0);

  await page.getByRole('button', { name: 'Preview report', exact: true }).click();
  await expect(page.getByText('Preview shows 50 of 256 findings.', { exact: true })).toBeVisible();
  await expect(page.locator('.report-finding')).toHaveCount(50);
  expect(fullReads()).toBe(1);

  await page.getByLabel('Report type').selectOption('finding');
  const reportPages = page.getByRole('navigation', { name: 'Report finding pages' });
  await reportPages.getByRole('button', { name: 'Next', exact: true }).click();
  const picker = page.getByRole('combobox', { name: 'Finding', exact: true });
  await expect(picker.locator('option')).toHaveCount(51);
  const selected = await picker.locator('option').nth(1).getAttribute('value');
  await picker.selectOption(selected!);
  expect(fullReads()).toBe(1);
  await page.getByRole('button', { name: 'Preview report', exact: true }).click();
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'JSON', exact: true }).click();
  const file = JSON.parse(await readFile((await (await download).path())!, 'utf8'));
  expect(file.run.sequence).toBe(runs[1]);
  expect(file.run.assessment.findings.map(({ id }: { id: string }) => id)).toEqual([selected]);
  expect(fullReads()).toBe(2);
});
