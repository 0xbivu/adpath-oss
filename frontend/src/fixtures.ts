import type { AssessmentClient } from './client';
import type { Entity, Finding, Manifest, Project, Relationship, ReviewEvent, Run, Severity } from './models';

const captured = '2026-11-30T14:00:00Z';
const project: Project = {
  id: 'northwind', title: 'Northwind Identity Review', organization: 'Northwind Research',
  scope: 'An authorized synthetic Active Directory domain and Microsoft Entra test tenant.', archived: false,
};
function entity(id: string, name: string, kind: string, options: Partial<Entity> = {}): Entity {
  return {
    id, name, kind, environment: 'active_directory', authority: 'northwind.example', criticality: 'standard',
    privileged: false, guest: null, enabled: true, last_activity_at: captured, evidence: `Synthetic identity record ${id}`,
    properties: {}, ...options,
  };
}
const entra = { environment: 'entra_id', authority: 'northwind-cloud.example' } as const;
const entries = [
  entity('ada', 'Ada Okafor', 'user'),
  entity('analysts', 'Operations Analysts', 'group'),
  entity('admins', 'Directory Administrators', 'group', { privileged: true, criticality: 'high' }),
  entity('controller', 'NW-DC01', 'computer', { criticality: 'critical' }),
  entity('backup', 'Backup Service', 'service_account', { privileged: true, last_activity_at: '2026-03-02T12:00:00Z' }),
  entity('helpdesk', 'Help Desk', 'group'),
  entity('domain', 'northwind.example', 'domain', { criticality: 'critical' }),
  entity('guest', 'Taylor (Guest)', 'user', { ...entra, guest: true }),
  entity('app-admin', 'Application Administrator', 'directory_role', { ...entra, privileged: true, criticality: 'high' }),
  entity('connector', 'Directory Connector', 'service_principal', entra),
  entity('inventory', 'Inventory Portal', 'application', { ...entra, criticality: 'high' }),
  entity('ada-cloud', 'Ada Okafor (Entra)', 'user', { ...entra, enabled: false }),
];
function relationship(id: string, from: string, to: string, kind: string, status: Relationship['status'] = 'observed'): Relationship {
  return { id, from, to, kind, status, evidence: `Synthetic source record ${id} (${status}).` };
}
const edges = [
  relationship('e1', 'ada', 'analysts', 'member_of'),
  relationship('e2', 'analysts', 'admins', 'member_of'),
  relationship('e3', 'admins', 'controller', 'administers'),
  relationship('e4', 'backup', 'admins', 'member_of'),
  relationship('e5', 'helpdesk', 'analysts', 'member_of'),
  relationship('e6', 'domain', 'controller', 'contains'),
  relationship('e7', 'guest', 'app-admin', 'role_assignment'),
  relationship('e8', 'connector', 'inventory', 'owns'),
  relationship('e9', 'ada', 'ada-cloud', 'hybrid_link'),
  relationship('e10', 'helpdesk', 'controller', 'delegated_permission', 'unknown'),
];
function finding(
  rule: string, title: string, subject: string, target: string | null, edge: string | null,
  base: number, bonus: number, severity: Severity, impact: string, remediation: string, review: string,
): Finding {
  return {
    id: [rule, subject, target].filter(Boolean).join(':'), rule, rule_version: 1, title, subject, target, relationship: edge,
    evidence: [...entries.filter(({ id }) => id === subject || id === target).map(({ evidence }) => evidence),
      ...edges.filter(({ id }) => id === edge).map(({ evidence }) => evidence)],
    explanation: impact, risk: { base, criticality_bonus: bonus, policy_adjustment: 0, score: base + bonus, severity },
    confidence: severity === 'informational' ? 'medium' : 'high', impact, remediation, review,
  };
}
const findings = [
  finding('guest_privileged_grant', 'Guest directly assigned privileged access', 'guest', 'app-admin', 'e7', 64, 12, 'high',
    'An external identity holds an entitlement designated as privileged.', 'Confirm the sponsor and business need. Remove unnecessary assignments.', 'The assignment may be approved and time-limited.'),
  finding('sensitive_asset_administration', 'Direct administration of a sensitive asset', 'admins', 'controller', 'e3', 60, 20, 'high',
    'An identity has recorded administrative access to a sensitive asset.', 'Review the assignment against least privilege and use time-bound access where supported.', 'Approved administrators may legitimately require access.'),
  finding('nested_privileged_group', 'Standard group nested in a privileged group', 'analysts', 'admins', 'e2', 55, 12, 'high',
    'Membership of a standard group contributes to inherited privileged access.', 'Review both groups and remove unneeded nesting.', 'Confirm the classification of the source group.'),
  finding('sensitive_ownership', 'Service identity owns a sensitive object', 'connector', 'inventory', 'e8', 52, 12, 'medium',
    'Governance of a sensitive object depends on a non-human identity.', 'Verify the ownership requirement and document accountable owners.', 'An application lifecycle process may require service ownership.'),
  finding('stale_privileged_identity', 'Inactive enabled privileged identity', 'backup', null, null, 48, 0, 'medium',
    'A privileged account remains enabled after the inactivity threshold.', 'Validate the activity source and retire unused access through the change process.', 'Confirm emergency access and other known exceptions.'),
  finding('hybrid_enabled_mismatch', 'Linked identities have different enablement states', 'ada', 'ada-cloud', 'e9', 38, 0, 'low',
    'The linked accounts have different lifecycle states across directories.', 'Reconcile the link and confirm whether the difference is intended.', 'Synchronization delays may explain the difference.'),
  finding('unknown_relationship', 'Relationship lacks verified evidence', 'helpdesk', 'controller', 'e10', 0, 0, 'informational',
    'The relationship contributes to uncertainty about access coverage.', 'Check the record against an authorized source and import a corrected snapshot.', 'The source may intentionally omit this evidence.'),
].sort((left, right) => right.risk.score - left.risk.score);

const snapshots: Manifest[] = [
  {
    id: 'nov-2026', name: 'November baseline', source: 'Northwind synthetic exercise', source_format: 'adpath_json_v1',
    captured_at: captured, sha256: '', input_bytes: 0, entity_count: entries.length, relationship_count: edges.length,
  },
  {
    id: 'oct-2026', name: 'October baseline', source: 'Northwind synthetic exercise', source_format: 'adpath_json_v1',
    captured_at: '2026-10-31T14:00:00Z', sha256: '', input_bytes: 0, entity_count: entries.length, relationship_count: edges.length - 1,
  },
];
const older = (snapshot: string) => snapshot === 'oct-2026';
const relationships = (snapshot: string) => older(snapshot) ? edges.filter(({ id }) => id !== 'e7') : edges;
function run(snapshot: string): Run {
  const availableEdges = relationships(snapshot);
  const current = older(snapshot) ? findings.filter(({ relationship }) => relationship !== 'e7') : findings;
  return {
    sequence: 1, recorded_at: snapshots.find(({ id }) => id === snapshot)!.captured_at,
    assessment: {
      policy: { stale_days: 90, disabled_rules: [], severity_adjustments: {} },
      findings: current,
      summary: {
        entities: entries.length, relationships: availableEdges.length,
        explicitly_privileged: entries.filter(({ privileged }) => privileged).length,
        privileged_classification_present: entries.length,
        observed_relationships: availableEdges.filter(({ status }) => status === 'observed').length,
        membership_cycles: [], access_components: older(snapshot) ? 8 : 7,
        by_severity: Object.fromEntries(['critical', 'high', 'medium', 'low', 'informational'].map(
          (severity) => [severity, current.filter(({ risk }) => risk.severity === severity).length],
        )),
      },
    },
  };
}

const projects = [project];
const reviews = new Map<string, ReviewEvent[]>();
const grants = new Set(['member_of', 'role_assignment', 'administers']);
const unsupportedImport = () => Promise.reject(new Error('File import requires a connected ADPath server. Synthetic mode does not read imports.'));
const noChanges = () => ({ added: [], removed: [], changed: [] });

export const fixtureClient: AssessmentClient = {
  synthetic: true,
  async projects() { return [...projects]; },
  async saveProject(entry, create) {
    const index = projects.findIndex(({ id }) => id === entry.id);
    if (create && index >= 0) throw new Error('A project with this ID already exists.');
    if (index < 0) projects.push(entry);
    else projects[index] = entry;
  },
  async snapshots(id) { return id === project.id ? snapshots : []; },
  async assess(_, snapshot) { return run(snapshot); },
  async latestRun(_, snapshot) { return run(snapshot); },
  async entities(_, __, query, after) {
    const term = query.trim().toLowerCase();
    const results = entries.filter(({ id, name, kind }) => [id, name, kind].some((value) => value.toLowerCase().includes(term)));
    const start = after ? results.findIndex(({ id }) => id === after) + 1 : 0;
    const items = results.slice(start, start + 8);
    return { items, next: results.length > start + items.length ? items.at(-1)?.id ?? null : null };
  },
  async neighborhood(_, snapshot, focus, _signal, kind) {
    const available = relationships(snapshot);
    return {
      entities: entries, relationships: available.filter((edge) => (!kind || edge.kind === kind) && (!focus || [edge.from, edge.to].includes(focus) || available.some(
        (near) => [near.from, near.to].includes(focus) && [edge.from, edge.to].some((id) => [near.from, near.to].includes(id)),
      ))),
      complete: true,
    };
  },
  async paths(_, snapshot, from, to, options) {
    const scripted = [
      { entities: ['ada', 'analysts', 'admins', 'controller'], ids: ['e1', 'e2', 'e3'] },
      { entities: ['guest', 'app-admin'], ids: ['e7'] },
    ];
    const match = scripted.find((item) => item.entities[0] === from && item.entities.at(-1) === to);
    const available = relationships(snapshot);
    const pathEdges = match?.ids.flatMap((id) => available.filter((edge) => edge.id === id && grants.has(edge.kind))) ?? [];
    if (!match) throw new Error('This synthetic fixture includes Ada Okafor → NW-DC01 and Taylor (Guest) → Application Administrator.');
    if (options?.kinds.length && pathEdges.some(({ kind }) => !options.kinds.includes(kind))) {
      return { paths: [], examined_edges: pathEdges.length, complete: true, limits_reached: [] };
    }
    if (options && pathEdges.length > Math.min(options.max_depth, options.max_work)) {
      const limits = options.max_work < pathEdges.length ? ['work'] : ['depth'];
      return { paths: [], examined_edges: Math.min(options.max_work, pathEdges.length), complete: false, limits_reached: limits };
    }
    return {
      paths: pathEdges.length === match.ids.length ? [{ entities: match.entities, relationships: pathEdges }] : [],
      examined_edges: pathEdges.length, complete: true, limits_reached: [],
    };
  },
  previewImport: unsupportedImport,
  importSnapshot: unsupportedImport,
  async compare(_, baseline, current) {
    const before = run(baseline).assessment.findings;
    const after = run(current).assessment.findings;
    const added = relationships(current).filter(({ id }) => !relationships(baseline).some((edge) => edge.id === id)).map(({ id }) => id);
    const removed = relationships(baseline).filter(({ id }) => !relationships(current).some((edge) => edge.id === id)).map(({ id }) => id);
    return {
      baseline, current, entities: noChanges(), relationships: { added, removed, changed: [] },
      new_findings: after.filter(({ id }) => !before.some((item) => item.id === id)).map(({ id }) => id),
      resolved_findings: before.filter(({ id }) => !after.some((item) => item.id === id)).map(({ id }) => id),
      recurring_findings: after.filter(({ id }) => before.some((item) => item.id === id)).map(({ id }) => id),
      findings_with_score_changes: [], privileged_before: 3, privileged_after: 3,
    };
  },
  async simulate(_, snapshot, selected) {
    const result = await fixtureClient.compare(project.id, snapshot, snapshot);
    const resolved = run(snapshot).assessment.findings
      .filter(({ relationship }) => relationship && selected.includes(relationship)).map(({ id }) => id);
    return {
      ...result, current: `hypothetical:${snapshot}`, relationships: { ...noChanges(), removed: selected },
      resolved_findings: resolved, recurring_findings: result.recurring_findings.filter((id) => !resolved.includes(id)),
    };
  },
  async reviews(projectId, snapshot, id) { return reviews.get(JSON.stringify([projectId, snapshot, id])) ?? []; },
  async saveReview(projectId, snapshot, id, review) {
    const key = JSON.stringify([projectId, snapshot, id]);
    const history = reviews.get(key) ?? [];
    reviews.set(key, [{ sequence: history.length + 1, recorded_at: new Date().toISOString(), review }, ...history]);
  },
  async reportData(id, snapshot) {
    return { project: projects.find((entry) => entry.id === id)!, dataset: snapshots.find((entry) => entry.id === snapshot)!, run: run(snapshot) };
  },
  async exportSnapshot(_, snapshot) {
    const manifest = snapshots.find((entry) => entry.id === snapshot)!;
    return new Blob([JSON.stringify({
      schema_version: 1, id: manifest.id, name: manifest.name, captured_at: manifest.captured_at,
      source: manifest.source, entities: entries, relationships: relationships(snapshot),
    }, null, 2)], { type: 'application/json' });
  },
  async rules() {
    return [
      { id: 'guest_privileged_grant', reference: 'https://learn.microsoft.com/en-us/entra/id-governance/access-reviews-overview' },
      { id: 'unknown_relationship', reference: 'https://www.nist.gov/cyberframework' },
    ];
  },
};
