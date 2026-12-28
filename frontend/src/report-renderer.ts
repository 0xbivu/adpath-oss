import { execFile } from 'node:child_process';
import { constants } from 'node:fs';
import { access, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { reportHtml, type ReportData } from './report-document';

type SavedReport = Pick<ReportData, 'project' | 'run'> & { dataset: ReportData['snapshot'] };
type RenderCode = 'INVALID_INPUT' | 'INPUT_TOO_LARGE' | 'RENDERER_UNAVAILABLE' | 'TIMEOUT' | 'OUTPUT_TOO_LARGE' | 'RENDER_FAILED';
const maxBytes = 64 * 1024 * 1024;
const execute = promisify(execFile);

class RenderError extends Error {
  constructor(readonly code: RenderCode, message: string) { super(message); }
}

function invalid(message: string): never {
  throw new RenderError('INVALID_INPUT', message);
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid('Expected a JSON object.');
  return value as Record<string, unknown>;
}

function optionText(value: unknown, name: string) {
  if (value === undefined) return '';
  if (typeof value !== 'string' || value.length > 200) invalid(`${name} must be a string of up to 200 characters.`);
  return value.trim();
}

function renderDocument(value: unknown) {
  const input = record(value);
  const options = input.options === undefined ? {} : record(input.options);
  if (Object.keys(options).some((key) => !['page_size', 'report_type', 'brand', 'assessor'].includes(key))) invalid('Unknown report option.');
  if (input.version !== 1) invalid('Expected renderer request version 1.');
  if (input.format !== 'html' && input.format !== 'pdf') invalid('Format must be html or pdf.');
  const page = options.page_size ?? 'A4';
  if (page !== 'A4' && page !== 'Letter') invalid('Page size must be A4 or Letter.');
  const kind = options.report_type ?? 'technical';
  if (kind !== 'technical' && kind !== 'executive') invalid('Report type must be technical or executive.');

  const data = record(input.report_data);
  const project = record(data.project);
  const dataset = record(data.dataset);
  const run = record(data.run);
  const assessment = record(run.assessment);
  const summary = record(assessment.summary);
  if (!Number.isSafeInteger(run.sequence) || Number(run.sequence) <= 0 || run.sequence !== input.run_sequence) {
    invalid('The saved assessment does not match the selected run sequence.');
  }
  const requiredText = [project.id, project.title, project.organization, project.scope, dataset.id, dataset.name,
    dataset.captured_at, dataset.source, dataset.source_format, run.recorded_at];
  if (!requiredText.every((item) => typeof item === 'string') || !Array.isArray(assessment.findings) ||
      !['entities', 'relationships', 'explicitly_privileged', 'observed_relationships'].every((key) => Number.isSafeInteger(summary[key]))) {
    invalid('Expected project, dataset, and saved analysis data from the ReportData contract.');
  }
  record(summary.by_severity);

  const saved = data as SavedReport;
  const report: ReportData = {
    project: saved.project, snapshot: saved.dataset, run: saved.run, page, kind, synthetic: false,
    brand: optionText(options.brand, 'Brand') || saved.project.organization,
    assessor: optionText(options.assessor, 'Assessor'), logo: '', selectedFinding: '', identity: '',
    comparison: undefined, mapping: undefined, includeEvidence: true, includeFindings: true, paths: undefined, references: [],
  };
  try { return { format: input.format, html: reportHtml(report) }; }
  catch { return invalid('The saved assessment could not be rendered as ReportData.'); }
}

async function readRequest(): Promise<unknown> {
  const parts: Buffer[] = [];
  let bytes = 0;
  for await (const part of process.stdin) {
    bytes += part.length;
    if (bytes > maxBytes) throw new RenderError('INPUT_TOO_LARGE', 'Report requests are limited to 64 MiB.');
    parts.push(part);
  }
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts, bytes))); }
  catch { return invalid('Expected one UTF-8 JSON renderer request.'); }
}

async function executable(path: string, name: string) {
  if (!isAbsolute(path)) throw new RenderError('RENDERER_UNAVAILABLE', `${name} requires an absolute executable path.`);
  try { await access(path, constants.X_OK); }
  catch { throw new RenderError('RENDERER_UNAVAILABLE', `${name} is unavailable or is not executable.`); }
  return path;
}

async function renderPdf(html: Buffer) {
  if (process.platform !== 'linux') throw new RenderError('RENDERER_UNAVAILABLE', 'PDF rendering requires Linux with an isolated Chromium runtime.');
  const chromium = await executable(process.env.ADPATH_REPORT_CHROMIUM ?? '/usr/bin/chromium', 'Chromium');
  const bwrap = await executable(process.env.ADPATH_REPORT_BWRAP ?? '/usr/bin/bwrap', 'Bubblewrap');
  const timeout = Number(process.env.ADPATH_REPORT_TIMEOUT_MS ?? 30_000);
  if (!Number.isInteger(timeout) || timeout < 1000 || timeout > 120_000) {
    throw new RenderError('RENDERER_UNAVAILABLE', 'The renderer timeout must be between 1000 and 120000 ms.');
  }

  const directory = await mkdtemp(join(tmpdir(), 'adpath-report-'));
  // Chromium's Unix socket must fit even when the host temporary directory has a long path.
  const sandboxDirectory = '/tmp/adpath-report';
  try {
    await writeFile(join(directory, 'report.html'), html, { mode: 0o600 });
    try {
      await execute(bwrap, [
        '--unshare-net', '--unshare-pid', '--die-with-parent', '--ro-bind', '/', '/', '--proc', '/proc', '--dev', '/dev',
        '--tmpfs', '/run', '--tmpfs', '/tmp', '--bind', directory, sandboxDirectory, '--chdir', sandboxDirectory, '--clearenv',
        '--setenv', 'PATH', '/usr/bin:/bin', '--setenv', 'LANG', 'C.UTF-8', '--setenv', 'TMPDIR', sandboxDirectory,
        '--', chromium, '--headless', '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
        '--disable-component-update', '--disable-extensions', '--disable-dev-shm-usage', '--no-pdf-header-footer',
        `--user-data-dir=${join(sandboxDirectory, 'profile')}`, `--print-to-pdf=${join(sandboxDirectory, 'report.pdf')}`,
        pathToFileURL(join(sandboxDirectory, 'report.html')).href,
      ], { timeout, killSignal: 'SIGKILL', maxBuffer: 1024 * 1024, env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' } });
    } catch (error) {
      if ((error as NodeJS.ErrnoException & { killed?: boolean }).killed) {
        throw new RenderError('TIMEOUT', 'Chromium exceeded the PDF rendering deadline.');
      }
      throw new RenderError('RENDER_FAILED', 'PDF rendering failed. Check the isolated Chromium installation.');
    }
    const output = join(directory, 'report.pdf');
    if ((await stat(output)).size > maxBytes) throw new RenderError('OUTPUT_TOO_LARGE', 'Reports are limited to 64 MiB.');
    const pdf = await readFile(output);
    if (pdf.subarray(0, 5).toString() !== '%PDF-' || !pdf.subarray(-32).toString().trimEnd().endsWith('%%EOF')) {
      throw new RenderError('RENDER_FAILED', 'Chromium did not produce a complete PDF.');
    }
    return pdf;
  } finally { await rm(directory, { force: true, recursive: true }); }
}

async function renderReport(request: unknown): Promise<Buffer> {
  const { format, html } = renderDocument(request);
  const bytes = Buffer.from(html, 'utf8');
  if (bytes.length > maxBytes) throw new RenderError('OUTPUT_TOO_LARGE', 'Reports are limited to 64 MiB.');
  return format === 'html' ? bytes : renderPdf(bytes);
}

try { process.stdout.write(await renderReport(await readRequest())); }
catch (error) {
  process.exitCode = 1;
  const diagnostic = error instanceof RenderError ? { code: error.code, message: error.message }
    : { code: 'RENDER_FAILED', message: 'The local renderer could not complete the report.' };
  process.stderr.write(`${JSON.stringify(diagnostic)}\n`);
}
