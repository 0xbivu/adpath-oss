import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const entry = fileURLToPath(new URL('../dist/renderer/report-renderer.mjs', import.meta.url));
const hostile = '<img src="https://example.invalid/evidence" onerror="alert(1)"> & </style><script>invalid</script>';
const saved = {
  project: { id: 'nexuscorp', title: 'Synthetic <title>', organization: 'Synthetic & Co.', scope: hostile, archived: false },
  dataset: {
    id: 'nexuscorp-baseline', name: 'Baseline <assess>', source: hostile, captured_at: '2026-07-06T00:00:00Z',
    source_format: 'native_json', sha256: '0'.repeat(64),
  },
  run: {
    sequence: 31, recorded_at: '2026-07-06T12:34:56Z',
    assessment: {
      policy: { stale_days: 90, disabled_rules: [] },
      summary: { entities: 2, relationships: 1, observed_relationships: 1, explicitly_privileged: 1, by_severity: { high: 1 } },
      findings: [{
        id: 'synthetic|01', title: 'Synthetic finding', subject: 'Synthetic user', target: 'Synthetic group', evidence: [hostile],
        explanation: 'Synthetic explanation.', impact: 'Synthetic impact.', remediation: 'Synthetic remediation.', review: 'Synthetic review.',
        confidence: 'medium', risk: { severity: 'high', score: 78, base: 78, criticality_bonus: 0, policy_adjustment: 0 },
      }],
    },
  },
};

function request(report = saved, format = 'html', options = {}) {
  return { version: 1, format, run_sequence: report.run.sequence, report_data: report, options };
}

function run(input, env = process.env) {
  const result = spawnSync(process.execPath, [entry], {
    input: typeof input === 'string' ? input : JSON.stringify(input),
    env, timeout: 45_000, maxBuffer: 64 * 1024 * 1024,
  });
  assert.ifError(result.error);
  return result;
}

function diagnose(result, code) {
  assert.equal(result.status, 1);
  assert.equal(result.stdout.length, 0);
  assert.equal(JSON.parse(result.stderr).code, code);
}

test('emits standalone HTML with escaped data and original run provenance', () => {
  const result = run(request(saved, 'html', { page_size: 'Letter', assessor: 'Analyst <example>' }), {
    ...process.env, ADPATH_REPORT_CHROMIUM: '/no-such-chromium',
  });
  assert.equal(result.status, 0, result.stderr.toString());
  assert.equal(result.stderr.length, 0);
  const html = result.stdout.toString();
  assert.match(html, /^<!doctype html>/i);
  assert.match(html, /<dt>Run<\/dt><dd>31 · 2026-07-06T12:34:56Z<\/dd>/);
  assert.match(html, /size: Letter/);
  assert.match(html, /High · 78\/100 · Medium confidence/);
  assert.match(html, /&lt;img src=&quot;https:\/\/example.invalid\/evidence&quot;/);
  assert.match(html, /&lt;script&gt;invalid&lt;\/script&gt;/);
  assert.match(html, /Analyst &lt;example&gt;/);
  assert.match(html, /default-src &#x27;none&#x27;/);
  assert.doesNotMatch(html, /<(img|script|iframe)\b/i);
  const executive = run(request(saved, 'html', { report_type: 'executive' }));
  assert.equal(executive.status, 0, executive.stderr.toString());
  assert.doesNotMatch(executive.stdout.toString(), /id="report-findings"/);
});

test('fails without file bytes for malformed input, a wrong run or a missing runtime', () => {
  diagnose(run('{'), 'INVALID_INPUT');
  diagnose(run({ ...request(), run_sequence: 32 }), 'INVALID_INPUT');
  diagnose(run(request(saved, 'html', { page_size: 'Ledger' })), 'INVALID_INPUT');
  diagnose(run(request(saved, 'html', { brand: 'x'.repeat(201) })), 'INVALID_INPUT');
  diagnose(run(request(saved, 'pdf'), { ...process.env, ADPATH_REPORT_CHROMIUM: '/no-such-chromium' }), 'RENDERER_UNAVAILABLE');
});

test('terminates an overdue PDF subprocess and removes its work directory', { skip: process.platform !== 'linux' }, () => {
  const workspace = mkdtempSync(join(tmpdir(), 'adpath-render-timeout-test-'));
  try {
    const sleepingSandbox = join(workspace, 'delay');
    writeFileSync(sleepingSandbox, '#!/bin/sh\nexec /bin/sleep 30\n', { mode: 0o700 });
    diagnose(run(request(saved, 'pdf'), {
      ...process.env, TMPDIR: workspace, ADPATH_REPORT_BWRAP: sleepingSandbox, ADPATH_REPORT_CHROMIUM: process.execPath,
      ADPATH_REPORT_TIMEOUT_MS: '1000',
    }), 'TIMEOUT');
    assert.deepEqual(readdirSync(workspace), ['delay']);
  } finally { rmSync(workspace, { force: true, recursive: true }); }
});

function tools(name, ...args) {
  return execFileSync(name, args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
}

function inspectPdf(path, pageSize, runSequence) {
  const info = tools('pdfinfo', path);
  assert.match(info, new RegExp(`Page size:.*\\(${pageSize}\\)`, 'i'));
  const count = Number(info.match(/^Pages:\s+(\d+)/m)?.[1]);
  assert.ok(count >= 2);
  const text = tools('pdftotext', '-layout', path, '-');
  const pages = text.split('\f').filter((page) => page.trim());
  assert.equal(pages.length, count);
  for (const [index, page] of pages.entries()) {
    assert.match(page, new RegExp(`Page ${index + 1} of ${count}\\s*$`, 'm'));
    assert.ok(page.replace(/ADPath\s+\/\s+Identity security assessment|Confidential|Page \d+ of \d+/g, '').trim().length > 20);
  }
  assert.match(text, new RegExp(`Run\\s+${runSequence}\\s+·`));
  const fonts = tools('pdffonts', path).split('\n').slice(2).filter((line) => line.trim());
  assert.ok(fonts.length);
  for (const line of fonts) assert.match(line, /\s+yes\s+(?:yes|no)\s+(?:yes|no)\s+\d+\s+\d+\s*$/);
  const boxes = tools('pdftotext', '-bbox', path, '-');
  for (const [, width, height, body] of boxes.matchAll(/<page width="([^"]+)" height="([^"]+)">([\s\S]*?)<\/page>/g)) {
    for (const [, xmin, ymin, xmax, ymax] of body.matchAll(/xMin="([^"]+)" yMin="([^"]+)" xMax="([^"]+)" yMax="([^"]+)"/g)) {
      assert.ok(Number(xmin) >= 0 && Number(ymin) >= 0 && Number(xmax) <= Number(width) && Number(ymax) <= Number(height));
    }
  }
  return { text, count };
}

test('prints the saved run on A4 and Letter and keeps long, literal evidence on the page', {
  skip: process.env.ADPATH_TEST_REPORT_PDF !== '1',
}, () => {
  const real = process.env.ADPATH_TEST_SAVED_REPORT_FILE ? JSON.parse(readFileSync(process.env.ADPATH_TEST_SAVED_REPORT_FILE, 'utf8')) : saved;
  const workspace = mkdtempSync(join(tmpdir(), 'adpath-render-pdf-test-'));
  const output = process.env.ADPATH_TEST_REPORT_OUTPUT_DIR ?? workspace;
  try {
    const nested = join(workspace, 'nested temporary area for headless assessment reports', 'working directory');
    mkdirSync(nested, { recursive: true, mode: 0o700 });
    const env = { ...process.env, TMPDIR: nested };
    const html = run(request(real));
    assert.equal(html.status, 0, html.stderr.toString());
    assert.match(html.stdout.toString(), new RegExp(`<dt>Run</dt><dd>${real.run.sequence} · ${real.run.recorded_at}</dd>`));
    writeFileSync(join(output, 'nexuscorp-headless.html'), html.stdout, { mode: 0o600 });
    for (const pageSize of ['A4', 'Letter']) {
      const result = run(request(real, 'pdf', { page_size: pageSize, assessor: 'ADPath demonstration' }), env);
      assert.equal(result.status, 0, result.stderr.toString());
      const path = join(output, `nexuscorp-headless-${pageSize.toLowerCase()}.pdf`);
      writeFileSync(path, result.stdout, { mode: 0o600 });
      const { text, count } = inspectPdf(path, pageSize, real.run.sequence);
      const normalized = text.replace(/\s+/g, ' ');
      assert.ok(normalized.includes(real.project.title));
      assert.ok(normalized.includes(real.run.assessment.findings[0].title));
      process.stdout.write(`${pageSize} · run ${real.run.sequence} · ${count} pages\n`);
    }
    const stress = structuredClone(real);
    const evidence = stress.run.assessment.findings[0].evidence;
    evidence.push(hostile, ...Array.from({ length: 32 }, (_, index) =>
      `Evidence record ${index + 1} ${'records from a synthetic directory assessment '.repeat(18)}`));
    evidence.push('a7'.repeat(800) + ' end-of-evidence-marker');
    const result = run(request(stress, 'pdf', { page_size: 'Letter' }), env);
    assert.equal(result.status, 0, result.stderr.toString());
    const path = join(output, 'long-evidence.pdf');
    writeFileSync(path, result.stdout, { mode: 0o600 });
    const { text, count } = inspectPdf(path, 'Letter', stress.run.sequence);
    assert.match(text, /Evidence record 32/);
    assert.match(text, /end-of-evidence-marker/);
    assert.match(text, /<img src="https:\/\/example.invalid\/evidence"/);
    assert.deepEqual(readdirSync(nested), []);
    process.stdout.write(`Letter long evidence · ${count} pages\n`);
  } finally { rmSync(workspace, { force: true, recursive: true }); }
});
