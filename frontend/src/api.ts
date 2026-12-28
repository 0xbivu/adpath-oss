import type { AssessmentClient } from './client';
import type { Manifest, Neighborhood } from './models';

const encode = encodeURIComponent;
const projectPath = (id: string) => `/projects/${encode(id)}`;
const datasetPath = (project: string, dataset: string) => `${projectPath(project)}/datasets/${encode(dataset)}`;
const runPath = (project: string, dataset: string, run: number) => `${datasetPath(project, dataset)}/analysis/runs/${run}`;
const query = (params: Record<string, string>) => new URLSearchParams(params).toString();

type Principal = {
  username: string;
  administrator: boolean;
  project: string | null;
  operation_scope?: 'read' | 'review' | 'assessment' | 'membership';
};
export type BrowserSession = {
  client: AssessmentClient;
  principal?: Principal;
  revoke?: () => Promise<void>;
};
type Credentials = { token: string } | { username: string; password: string } | { oidc: true };

class ApiError extends Error {
  constructor(readonly status: number, detail: string, readonly code?: string) { super(detail); }
}

async function request(path: string, options: RequestInit, token?: string) {
  const headers = new Headers(options.headers);
  if (token) headers.set('Authorization', `Bearer ${token}`);
  headers.set('Accept', 'application/json');
  const response = await fetch(`/api/v1${path}`, {
    ...options, headers, credentials: options.credentials ?? 'omit', cache: 'no-store', redirect: 'error',
  });
  if (!response.ok) {
    const detail = response.headers.get('content-type')?.includes('application/json')
      ? await response.json().catch(() => undefined) : undefined;
    throw new ApiError(response.status, detail?.error?.message ?? `ADPath returned HTTP ${response.status}.`, detail?.error?.code);
  }
  return response;
}

async function readJson<T>(response: Response): Promise<T> {
  if (!response.headers.get('content-type')?.includes('application/json')) {
    throw new Error('The local server did not return an ADPath API response.');
  }
  return response.json();
}

function jsonBody(body: object, method = 'POST'): RequestInit {
  return { method, body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } };
}

export async function oidcEnabled(signal: AbortSignal): Promise<boolean> {
  if (window.location.protocol !== 'https:') return false;
  try {
    const { enabled } = await readJson<{ enabled: boolean }>(await request('/auth/oidc/config', { signal }));
    return enabled === true;
  } catch { return false; }
}

export async function oidcAuthorization(): Promise<string> {
  const { authorization_url } = await readJson<{ authorization_url: string }>(
    await request('/auth/oidc/start', { ...jsonBody({}), credentials: 'same-origin' }),
  );
  const url = new URL(authorization_url);
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Invalid sign-in provider URL.');
  return url.href;
}

async function revoke(token: string) {
  try {
    const response = await request('/auth/session', { method: 'DELETE' }, token);
    if (response.status !== 204) throw new Error('The server did not confirm session revocation.');
  }
  catch (error) {
    if (!(error instanceof ApiError && error.status === 401)) throw error;
  }
}

async function serverFeatures(token: string) {
  const dataset = '/api/v1/projects/{project}/datasets/{dataset}';
  const base = `${dataset}/jobs`;
  const configurations = `${dataset}/report-configurations`;
  try {
    const { paths } = await readJson<{ paths?: Record<string, Record<string, unknown>> }>(
      await request('/openapi.json', {}, token),
    );
    return {
      projectCapabilities: Boolean(paths?.['/api/v1/projects/{project}/capabilities']?.get),
      analysisJobs: Boolean(paths?.[base]?.get && paths[base].post && paths[`${base}/{job}`]?.delete && paths[`${base}/{job}/result`]?.get),
      auditLog: Boolean(paths?.['/api/v1/auth/audit']?.get),
      auditHistory: Boolean(paths?.['/api/v1/auth/audit/history']?.get),
      administration: Boolean(paths?.['/api/v1/auth/users']?.get && paths['/api/v1/auth/users'].post &&
        paths?.['/api/v1/auth/users/{username}']?.patch && paths?.['/api/v1/auth/users/{username}/password']?.put &&
        paths?.['/api/v1/projects/{project}/members']?.get &&
        paths?.['/api/v1/projects/{project}/members/{username}']?.put && paths['/api/v1/projects/{project}/members/{username}'].delete),
      reportConfigurations: Boolean(paths?.[configurations]?.get && paths?.[`${configurations}/{id}`]?.put &&
        paths?.[`${configurations}/{id}/versions`]?.get && paths?.[`${configurations}/{id}/versions/{version}/render`]?.post),
      projections: Boolean(paths?.[`${dataset}/analysis/summary`]?.get &&
        ['findings', 'review-summary', 'report-data'].every((path) => paths?.[`${dataset}/analysis/runs/{run}/${path}`]?.get)),
    };
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) throw error;
    return undefined;
  }
}

export async function connect(credentials: Credentials, expired: (client: AssessmentClient) => void): Promise<BrowserSession> {
  const accountLogin = !('token' in credentials);
  let token: string;
  if ('token' in credentials) token = credentials.token;
  else {
    try {
      const response = 'oidc' in credentials
        ? await request('/auth/oidc/session', { ...jsonBody({}), credentials: 'same-origin' })
        : await request('/auth/login', jsonBody(credentials));
      const { token: issued } = await readJson<{ token: string }>(response);
      if (typeof issued !== 'string' || !issued) throw new Error('The server did not issue a session.');
      token = issued;
    } catch (error) {
      if ('password' in credentials && error instanceof ApiError) {
        if (error.status === 404) throw new Error('Account sign-in is unavailable. Use an access token.');
        if (error.status === 401) throw new Error('The username or password was incorrect.');
      }
      throw error;
    }
  }

  try {
    let principal: Principal | undefined;
    try { principal = await readJson<Principal>(await request('/auth/me', {}, token)); }
    catch (error) {
      if (accountLogin || !(error instanceof ApiError && error.status === 404)) throw error;
    }
    const features = await serverFeatures(token);
    const client = createClient(token, () => expired(client), features, principal);
    if (!principal) await client.projects();
    return { client, principal, revoke: principal?.project === null ? () => revoke(token) : undefined };
  } catch (error) {
    if (accountLogin) await revoke(token).catch(() => undefined);
    throw error;
  }
}

function createClient(token: string, onExpired: () => void, features: Awaited<ReturnType<typeof serverFeatures>>,
  principal?: Principal): AssessmentClient {
  async function authorized(path: string, options: RequestInit = {}) {
    try { return await request(path, options, token); }
    catch (error) {
      if (error instanceof ApiError && error.status === 401) onExpired();
      throw error;
    }
  }

  async function json<T>(path: string, options?: RequestInit): Promise<T> {
    return readJson(await authorized(path, options));
  }

  function write<T>(path: string, body: object, method = 'POST'): Promise<T> {
    return json<T>(path, jsonBody(body, method));
  }

  function upload<T>(path: string, file: File): Promise<T> {
    const extension = file.name.toLowerCase().split('.').at(-1);
    const types: Record<string, string> = { json: 'application/json', csv: 'text/csv', zip: 'application/zip' };
    const contentType = extension && Object.hasOwn(types, extension) ? types[extension] : undefined;
    if (!contentType) return Promise.reject(new Error('Choose a JSON, CSV, or ZIP snapshot.'));
    return json<T>(path, { method: 'POST', body: file, headers: { 'Content-Type': contentType } });
  }

  const scope = principal?.project ? principal.operation_scope : undefined;
  const administrator = principal?.administrator && principal.project === null;
  const users = '/auth/users';
  const setPath = (project: string, dataset: string) => `${datasetPath(project, dataset)}/report-configurations`;
  return {
    synthetic: false,
    projectCapabilities: features?.projectCapabilities ? (project, signal) => json(`${projectPath(project)}/capabilities`, { signal }) : undefined,
    assessmentRestricted: scope === 'read' || scope === 'review',
    reviewRestricted: scope === 'read' || scope === 'assessment',
    administration: features?.administration && administrator ? {
      accounts: (after, signal) => json(after ? `${users}?${query({ after })}` : users, { signal }),
      create: (username, password) => write(users, { username, password }),
      async resetPassword(username, password) { await authorized(`${users}/${encode(username)}/password`, jsonBody({ password }, 'PUT')); },
      async setActive(username, active) { await authorized(`${users}/${encode(username)}`, jsonBody({ active }, 'PATCH')); },
      members: (project, after, signal) =>
        json(`${projectPath(project)}/members${after ? `?${query({ after })}` : ''}`, { signal }),
      async grant(project, username, role) { await authorized(`${projectPath(project)}/members/${encode(username)}`, jsonBody({ role }, 'PUT')); },
      async remove(project, username) { await authorized(`${projectPath(project)}/members/${encode(username)}`, { method: 'DELETE' }); },
    } : undefined,
    reportConfigurations: features?.reportConfigurations ? {
      list: (project, dataset, after, signal) => json(`${setPath(project, dataset)}${after ? `?${query({ after })}` : ''}`, { signal }),
      versions: (project, dataset, id, before, signal) =>
        json(`${setPath(project, dataset)}/${encode(id)}/versions${before ? `?${query({ before: String(before) })}` : ''}`, { signal }),
      save: (project, dataset, id, input) => write(`${setPath(project, dataset)}/${encode(id)}`, input, 'PUT'),
      async render(project, dataset, configuration) {
        const root = `${setPath(project, dataset)}/${encode(configuration.id)}`;
        const response = await authorized(`${root}/versions/${configuration.version}/render`, { method: 'POST' }).catch((error: unknown) => {
          if (configuration.format === 'pdf' && error instanceof ApiError && error.status === 503 && error.code === 'renderer_unavailable') {
            throw new Error('Server PDF downloads are unavailable on this deployment. Download an HTML version or use a server with native PDF support.');
          }
          throw error;
        });
        const media = configuration.format === 'pdf' ? 'application/pdf' : 'text/html';
        if (response.headers.get('content-type')?.split(';', 1)[0] !== media) throw new Error('The server returned an unexpected report format.');
        return response.blob();
      },
    } : undefined,
    projections: features?.projections ? {
      summary: (project, snapshot, signal) => json(`${datasetPath(project, snapshot)}/analysis/summary`, { signal }),
      findings: (project, snapshot, run, { after, severity, rule, limit = 50 }, signal) => {
        const params = new URLSearchParams({ limit: String(limit) });
        if (after) params.set('after', after);
        if (severity) params.set('severity', severity);
        if (rule) params.set('rule', rule);
        return json(`${runPath(project, snapshot, run)}/findings?${params}`, { signal });
      },
      reviews: (project, snapshot, run, signal) => json(`${runPath(project, snapshot, run)}/review-summary`, { signal }),
      async exportRun(project, snapshot, run) {
        const response = await authorized(`${runPath(project, snapshot, run)}/report-data`);
        if (!response.headers.get('content-type')?.includes('application/json')) {
          throw new Error('The server did not return a JSON assessment file.');
        }
        return response.blob();
      },
    } : undefined,
    auditLog: features?.auditLog && administrator
      ? (signal) => json('/auth/audit?limit=50', { signal }) : undefined,
    auditHistory: features?.auditHistory && administrator ? (filters, after, signal) => {
      const params = new URLSearchParams({ limit: '50' });
      for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value);
      if (after) params.set('after', after);
      return json(`/auth/audit/history?${params}`, { signal });
    } : undefined,
    analysisJobs: features?.analysisJobs ? {
      list: (project, snapshot, signal) => json(`${datasetPath(project, snapshot)}/jobs`, { signal }),
      submit: (project, snapshot) => write(`${datasetPath(project, snapshot)}/jobs`, {}),
      cancel: (project, snapshot, job) => json(`${datasetPath(project, snapshot)}/jobs/${encode(job)}`, { method: 'DELETE' }),
      result: (project, snapshot, job) => json(`${datasetPath(project, snapshot)}/jobs/${encode(job)}/result`),
    } : undefined,
    projects: (signal) => json('/projects', { signal }),
    async saveProject(project, create) { await write(create ? '/projects' : projectPath(project.id), project, create ? 'POST' : 'PUT'); },
    snapshots: (project, signal) => json(`${projectPath(project)}/datasets`, { signal }),
    assess: (project, snapshot) => write(`${datasetPath(project, snapshot)}/analysis`, {}),
    latestRun: (project, snapshot, signal) => json(`${datasetPath(project, snapshot)}/analysis`, { signal }),
    entities: (project, snapshot, q, after, signal) =>
      json(`${datasetPath(project, snapshot)}/entities?${query({ q, after })}`, { signal }),
    async neighborhood(project, snapshot, focus, signal, kind = ''): Promise<Neighborhood> {
      const path = datasetPath(project, snapshot);
      const page = focus ? null : await this.entities(project, snapshot, '', '', signal);
      const id = focus || page?.items[0]?.id;
      if (!id) return { entities: [], relationships: [], complete: true };
      const result = await json<Neighborhood>(`${path}/entities/${encode(id)}/neighborhood?${query({ kind })}`, { signal });
      return { ...result, complete: Boolean(focus) && result.complete };
    },
    paths: (project, snapshot, from, to, options) => write(`${datasetPath(project, snapshot)}/paths`, { from, to, options }),
    previewImport: (project, file) => upload(`${projectPath(project)}/imports/preview`, file),
    async importSnapshot(project, file) {
      const imported = await upload<{ id: string }>(`${projectPath(project)}/imports`, file);
      const manifests = await this.snapshots(project);
      const manifest = manifests.find((item): item is Manifest => item.id === imported.id);
      if (!manifest) throw new Error('The snapshot was imported. Refresh the project to see it.');
      return manifest;
    },
    compare: (project, baseline, current) => write(`${projectPath(project)}/compare`, { baseline, current }),
    simulate: (project, snapshot, relationships) => write(`${datasetPath(project, snapshot)}/simulate`, { relationships }),
    reviews: (project, snapshot, finding, signal) => json(
      `${datasetPath(project, snapshot)}/findings/${encode(finding)}/reviews`, { signal },
    ),
    async saveReview(project, snapshot, finding, review) {
      await write(`${datasetPath(project, snapshot)}/findings/${encode(finding)}/reviews`, review);
    },
    reportData: (project, snapshot, run) => json(`${run === undefined ? datasetPath(project, snapshot) : runPath(project, snapshot, run)}/report-data`),
    async exportSnapshot(project, snapshot) { return (await authorized(`${datasetPath(project, snapshot)}/export`)).blob(); },
    rules: (signal) => json('/rules', { signal }),
  };
}
