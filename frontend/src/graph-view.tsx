import cytoscape, { type Core } from 'cytoscape';
import { Crosshair, Download, Maximize, Minus, Plus } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import type { AssessmentClient } from './client';
import { environmentLabel, label, type Entity, type Neighborhood, type Relationship, type SearchResult } from './models';
import { Load, Problem, message, saveFile, useResource } from './ui';

type Scope = { client: AssessmentClient; project: string; snapshot: string };
const nodeColors = {
  dark: { identity: '#4fd8f1', group: '#a598ff', asset: '#fac178', text: '#e5edf4', edge: '#527085', unknown: '#d89948' },
  light: { identity: '#055f75', group: '#5946a3', asset: '#8a4c0b', text: '#182639', edge: '#597080', unknown: '#815317' },
};

export function GraphView({ client, project, snapshot, theme, initialFocus = '', initialKind = '' }: Scope & { theme: 'dark' | 'light'; initialFocus?: string; initialKind?: string }) {
  const [focus, setFocus] = useState(initialFocus);
  const [selection, setSelection] = useState(initialFocus);
  const [showUnknown, setShowUnknown] = useState(false);
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState(initialKind);
  const [edgeId, setEdgeId] = useState('');
  const clearFocus = () => { setFocus(''); setSelection(''); setEdgeId(''); };
  const visible = (edge: Relationship) => showUnknown || edge.status === 'observed';
  const identities = useResource(query, (signal) => client.entities(project, snapshot, query, '', signal));
  const graph = useResource(JSON.stringify([focus, kind]), (signal) => client.neighborhood(project, snapshot, focus, signal, kind));
  return <div className="two-col graph-columns">
    <section className="panel panel-pad">
      <h2>Graph explorer</h2>
      <div className="toolbar">
        <label>Find an identity<input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Name or identifier" type="search" /></label>
        <label>Relationship type<select value={kind} onChange={(event) => { setKind(event.target.value); setEdgeId(''); }}>
          <option value="">All relationships</option>
          {['member_of', 'role_assignment', 'administers', 'owns', 'delegated_permission', 'application_permission', 'trusts', 'contains', 'hybrid_link']
            .map((value) => <option key={value} value={value}>{label(value)}</option>)}
        </select></label>
        <label className="checkbox"><input type="checkbox" checked={showUnknown} onChange={(event) => setShowUnknown(event.target.checked)} /> Show unverified relationships</label>
      </div>
      <Load result={identities}>{(page) => query && <ul className="result-list">
        {page.items.map((item) => <li key={item.id}><button className="text-button" onClick={() => {
          setFocus(item.id); setSelection(item.id); setEdgeId(''); setQuery('');
        }}>{item.name}</button></li>)}
        {!page.items.length && <li>No matching identities.</li>}
        {page.next && <li>Refine your search for more specific matches.</li>}
      </ul>}</Load>
      {focus && <button className="text-button reset-focus" onClick={clearFocus}>Show overview</button>}
      <Load result={graph}>{(data) => <GraphCanvas key={focus} data={data} theme={theme} showUnknown={showUnknown} selection={selection} onSelect={setSelection} edgeId={edgeId} onEdge={setEdgeId} />}</Load>
    </section>
    <div className="stack">
      <Load result={graph}>{(data) => {
        const active = data.entities.find(({ id }) => id === selection);
        const available = data.relationships.filter(visible);
        const edges = available.filter(({ from, to }) => from === selection || to === selection);
        const edge = available.find(({ id }) => id === edgeId);
        return <section className="panel panel-pad">
          <h2>Identity details</h2>
          <label>Inspect an identity<select value={active?.id ?? ''} onChange={(event) => setSelection(event.target.value)}>
            <option value="">Choose an identity</option>
            {data.entities.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
          </select></label>
          {active && <>
            <EntityDetails entity={active} />
            {selection !== focus && <button className="button" onClick={() => setFocus(selection)}>Explore this identity</button>}
            <h3>Relationships</h3>
            {edges.length ? <ul className="evidence-list">
              {edges.map((edge) => <li key={edge.id}><strong>{label(edge.kind)} · {label(edge.status)}</strong>
                <p>{data.entities.find(({ id }) => id === edge.from)?.name ?? edge.from} → {data.entities.find(({ id }) => id === edge.to)?.name ?? edge.to}</p>
                <p>{edge.evidence}</p></li>)}
            </ul> : <p className="muted">No visible relationships for this identity.</p>}
          </>}
          <hr />
          <h2>Relationship details</h2>
          <label>Inspect a relationship<select value={edge?.id ?? ''} onChange={(event) => setEdgeId(event.target.value)}>
            <option value="">Choose a relationship</option>
            {available.map(({ id, from, to, kind }) => <option key={id} value={id}>{from} → {to} · {label(kind)}</option>)}
          </select></label>
          {edge && <dl className="metadata">
            <div><dt>ID</dt><dd>{edge.id}</dd></div><div><dt>Direction</dt><dd>{edge.from} → {edge.to}</dd></div>
            <div><dt>Type</dt><dd>{label(edge.kind)}</dd></div><div><dt>Evidence status</dt><dd>{label(edge.status)}</dd></div>
            <div><dt>Evidence</dt><dd>{edge.evidence}</dd></div>
          </dl>}
        </section>;
      }}</Load>
      <AccessPaths client={client} project={project} snapshot={snapshot} initialStart={initialFocus} />
    </div>
  </div>;
}

export function EntityDetails({ entity }: { entity: Entity }) {
  return <dl className="metadata">
    <div><dt>Identifier</dt><dd>{entity.id}</dd></div>
    <div><dt>Directory</dt><dd>{environmentLabel[entity.environment]}</dd></div>
    <div><dt>Authority</dt><dd>{entity.authority}</dd></div>
    <div><dt>Type</dt><dd>{label(entity.kind)}</dd></div>
    <div><dt>Criticality</dt><dd>{label(entity.criticality)}</dd></div>
    <div><dt>Privileged</dt><dd>{entity.privileged === null ? 'Unknown' : entity.privileged ? 'Yes' : 'No'}</dd></div>
    <div><dt>Enabled</dt><dd>{entity.enabled === null ? 'Unknown' : entity.enabled ? 'Yes' : 'No'}</dd></div>
    <div><dt>Evidence</dt><dd>{entity.evidence}</dd></div>
    {Object.entries(entity.properties).map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}
  </dl>;
}

function GraphCanvas({ data, theme, showUnknown, selection, onSelect, edgeId, onEdge }: {
  data: Neighborhood; theme: 'dark' | 'light'; showUnknown: boolean; selection: string; onSelect: (value: string) => void;
  edgeId: string; onEdge: (value: string) => void;
}) {
  const container = useRef<HTMLDivElement>(null);
  const graph = useRef<Core | null>(null);
  const surface = useRef<HTMLDivElement>(null);
  const [layout, setLayout] = useState<'breadthfirst' | 'circle' | 'cose'>('breadthfirst');
  const [error, setError] = useState('');
  const edgeCount = data.relationships.filter((edge) => showUnknown || edge.status === 'observed').length;
  useEffect(() => {
    if (!container.current || !data.entities.length) return;
    const colors = nodeColors[theme];
    const cy = cytoscape({
      container: container.current,
      elements: [
        ...data.entities.map(({ id, name, kind, criticality }) => ({
          data: { id: `n:${id}`, sourceId: id, name,
            shape: kind === 'group' || kind === 'directory_role' ? 'round-rectangle' :
              criticality === 'critical' || kind === 'application' ? 'diamond' : 'ellipse',
            color: kind === 'group' || kind === 'directory_role' ? colors.group :
            criticality === 'critical' || kind === 'application' ? colors.asset : colors.identity },
        })),
        ...data.relationships.filter((edge) => showUnknown || edge.status === 'observed').map(({ id, from, to, status }) => ({
          data: { id: `e:${id}`, sourceId: id, source: `n:${from}`, target: `n:${to}`, status },
        })),
      ],
      style: [
        { selector: 'node', style: {
          'background-color': 'data(color)', 'border-width': 3, 'border-opacity': 0.34,
          'border-color': 'data(color)', color: colors.text, label: 'data(name)', 'text-margin-y': 8,
          'text-valign': 'bottom', 'font-size': 11, 'text-wrap': 'ellipsis', 'text-max-width': '100px', width: 19, height: 19,
        } },
        { selector: 'node[shape = "round-rectangle"]', style: { shape: 'round-rectangle' } },
        { selector: 'node[shape = "diamond"]', style: { shape: 'diamond' } },
        { selector: 'edge', style: {
          width: 1.5, 'line-color': colors.edge, 'target-arrow-color': colors.edge, 'target-arrow-shape': 'triangle',
          'curve-style': 'bezier', 'arrow-scale': 0.85,
        } },
        { selector: 'edge[status = "unknown"]', style: {
          'line-color': colors.unknown, 'line-style': 'dashed', 'target-arrow-color': colors.unknown,
        } },
        { selector: 'edge:selected', style: { width: 4, 'line-color': colors.identity, 'target-arrow-color': colors.identity } },
        { selector: 'node:selected', style: { 'border-width': 5, 'border-opacity': 1, 'border-color': colors.text } },
      ],
      layout: layout === 'breadthfirst'
        ? { name: 'breadthfirst', directed: true, padding: 42, spacingFactor: 1.55, avoidOverlap: true }
        : { name: layout, padding: 42, animate: false },
      minZoom: 0.15, maxZoom: 4,
    });
    graph.current = cy;
    cy.on('tap', 'node', (event) => onSelect(event.target.data('sourceId')));
    cy.on('tap', 'edge', (event) => onEdge(event.target.data('sourceId')));
    const resize = new ResizeObserver(() => cy.resize());
    resize.observe(container.current);
    return () => { resize.disconnect(); cy.destroy(); graph.current = null; };
  }, [data, theme, showUnknown, onSelect, onEdge, layout]);

  useEffect(() => {
    graph.current?.nodes(':selected').unselect();
    if (selection) graph.current?.getElementById(`n:${selection}`).select();
    graph.current?.edges(':selected').unselect();
    if (edgeId) graph.current?.getElementById(`e:${edgeId}`).select();
  }, [selection, edgeId, data, theme, showUnknown, layout]);

  async function exportGraph(format: 'png' | 'svg') {
    if (!graph.current) return;
    setError('');
    try {
      const image = format === 'svg' ? exportSvg(graph.current) :
        await graph.current.png({ output: 'blob-promise', bg: theme === 'dark' ? '#101821' : '#f1f6fb', maxWidth: 2600, full: true });
      saveFile(`adpath-identity-graph.${format}`, image);
    } catch (failure) { setError(message(failure)); }
  }

  async function fullscreen() {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await surface.current?.requestFullscreen();
    } catch (failure) { setError(message(failure)); }
  }

  return <>
    <div className="toolbar graph-tools"><label>Layout<select value={layout} onChange={(event) => setLayout(event.target.value as typeof layout)}>
      <option value="breadthfirst">Layered</option><option value="circle">Circular</option><option value="cose">Force directed</option>
    </select></label>
      <span className="graph-legend"><i /> Identity <i /> Group / role <i /> Sensitive asset / application</span>
    </div>
    <div className="graph-surface" ref={surface}>
      <div className="graph-canvas" ref={container} aria-hidden="true" />
      {!data.entities.length ? <p className="graph-empty">No identities to display.</p> : <div className="graph-controls">
        <button className="icon-button" aria-label="Zoom in" onClick={() => graph.current?.zoom(graph.current.zoom() * 1.2)}><Plus size={17} /></button>
        <button className="icon-button" aria-label="Zoom out" onClick={() => graph.current?.zoom(graph.current.zoom() / 1.2)}><Minus size={17} /></button>
        <button className="icon-button" aria-label="Fit graph" onClick={() => graph.current?.fit(undefined, 42)}><Crosshair size={17} /></button>
        <button className="icon-button" aria-label="Export graph PNG" onClick={() => void exportGraph('png')}><Download size={17} /></button>
        <button className="icon-button" aria-label="Fullscreen graph" onClick={() => void fullscreen()}><Maximize size={17} /></button>
      </div>}
    </div>
    {data.entities.length > 0 && <button className="text-button" onClick={() => void exportGraph('svg')}>Export diagram SVG</button>}
    {error && <Problem>{error}</Problem>}
    <p className="muted graph-caption">{data.entities.length} identities · {edgeCount} visible relationships{!data.complete && ' · Results are limited. Focus on an identity to inspect its neighborhood.'}</p>
  </>;
}

export function AccessPaths({ client, project, snapshot, initialStart }: Scope & { initialStart: string }) {
  const [from, setFrom] = useState(initialStart);
  const [to, setTo] = useState('');
  const [result, setResult] = useState<SearchResult>();
  const [active, setActive] = useState(0);
  const [depth, setDepth] = useState(8);
  const [count, setCount] = useState(5);
  const [work, setWork] = useState(25000);
  const [kind, setKind] = useState('');
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  async function search(event: React.FormEvent) {
    event.preventDefault();
    setResult(undefined);
    setActive(0);
    setError('');
    setPending(true);
    try {
      setResult(await client.paths(project, snapshot, from.trim(), to.trim(), {
        max_depth: depth, max_paths: count, max_work: work, kinds: kind ? [kind] : [],
      }));
    }
    catch (failure) { setError(message(failure)); }
    finally { setPending(false); }
  }
  return <section className="panel panel-pad">
    <h2>Access paths</h2>
    <p className="muted">Trace observed membership, role assignments, and administrative access in this snapshot.</p>
    {client.synthetic && <p className="muted">Try <code>ada</code> to <code>controller</code>.</p>}
    <form className="stack form-stack" onSubmit={search}>
      <label>Start identity ID<input required value={from} onChange={(event) => setFrom(event.target.value)} /></label>
      <label>Target identity ID<input required value={to} onChange={(event) => setTo(event.target.value)} /></label>
      <details><summary>Search scope and limits</summary>
        <div className="stack form-stack path-options">
          <label>Maximum depth<input type="number" min={1} max={64} required value={depth || ''} onChange={(event) => setDepth(event.target.valueAsNumber)} /></label>
          <label>Maximum paths<input type="number" min={1} max={50} required value={count || ''} onChange={(event) => setCount(event.target.valueAsNumber)} /></label>
          <label>Maximum work<input type="number" min={1} max={500000} required value={work || ''} onChange={(event) => setWork(event.target.valueAsNumber)} /></label>
          <label>Traversal relationship<select value={kind} onChange={(event) => setKind(event.target.value)}>
            <option value="">All supported grants</option>
            {['member_of', 'role_assignment', 'administers'].map((value) => <option key={value} value={value}>{label(value)}</option>)}
          </select></label>
        </div>
      </details>
      <button className="button" disabled={pending}>{pending ? 'Searching…' : 'Trace access'}</button>
    </form>
    {error && <Problem>{error}</Problem>}
    {result && <div aria-live="polite">
      <p>{result.paths.length} paths · {result.examined_edges} relationships examined</p>
      {!result.complete && <p>Search limits reached ({result.limits_reached.join(', ')}). Additional paths may exist.</p>}
      {result.paths.length > 1 && <label>Displayed path<select value={active} onChange={(event) => setActive(Number(event.target.value))}>
        {result.paths.map((path, index) => <option key={index} value={index}>Path {index + 1} · {path.relationships.length} relationships</option>)}
      </select></label>}
      {result.paths[active] && <>
        <ol className="path-diagram" aria-label="Directed access diagram">
          {result.paths[active].entities.map((id, index) => <li key={`${id}:${index}`}>{index !== 0 && <span aria-hidden="true">→</span>}<strong>{id}</strong></li>)}
        </ol>
        <ol className="evidence-list">
          {result.paths[active].relationships.map((edge) => <li key={edge.id}><strong>{edge.from} → {edge.to}</strong>
            <p>{label(edge.kind)} · {edge.evidence}</p></li>)}
        </ol>
      </>}
    </div>}
  </section>;
}

function exportSvg(graph: Core) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  const { x1, y1, w, h } = graph.elements().boundingBox();
  svg.setAttribute('viewBox', `${x1 - 18} ${y1 - 18} ${w + 36} ${h + 36}`);
  const add = (kind: string, attrs: Record<string, string | number>, parent: Element = svg) => {
    const element = document.createElementNS(ns, kind);
    for (const [name, value] of Object.entries(attrs)) element.setAttribute(name, String(value));
    parent.appendChild(element);
    return element;
  };
  add('title', {}).textContent = 'ADPath identity relationships';
  add('rect', { x: x1 - 18, y: y1 - 18, width: w + 36, height: h + 36, fill: '#f4f8fb' });
  const marker = add('marker', { id: 'arrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto' }, add('defs', {}));
  add('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: '#465f74' }, marker);
  graph.edges().forEach((edge) => {
    const from = edge.source().position();
    const to = edge.target().position();
    const distance = Math.hypot(to.x - from.x, to.y - from.y);
    if (!distance) {
      add('path', { d: `M ${from.x} ${from.y - 9} c -30 -35 32 -35 4 0`, fill: 'none', stroke: '#465f74', 'marker-end': 'url(#arrow)' });
      return;
    }
    add('line', {
      x1: from.x, y1: from.y, x2: to.x - (to.x - from.x) * 11 / distance, y2: to.y - (to.y - from.y) * 11 / distance,
      stroke: '#465f74', 'marker-end': 'url(#arrow)', 'stroke-dasharray': edge.data('status') === 'unknown' ? '4 3' : 'none',
    });
  });
  graph.nodes().forEach((node) => {
    const { x, y } = node.position();
    const shape = node.data('shape');
    if (shape === 'diamond') add('path', { d: `M ${x} ${y - 9} l 9 9 -9 9 -9 -9 z`, fill: '#84581b' });
    else if (shape === 'round-rectangle') add('rect', { x: x - 9, y: y - 9, width: 18, height: 18, rx: 3, fill: '#6552a7' });
    else add('circle', { cx: x, cy: y, r: 9, fill: '#09647a' });
    const name = String(node.data('name'));
    add('text', { x, y: y + 23, 'text-anchor': 'middle', 'font-size': 11, 'font-family': 'sans-serif', fill: '#182636' }).textContent =
      name.length > 21 ? name.slice(0, 19) + '…' : name;
  });
  return new Blob([new XMLSerializer().serializeToString(svg)], { type: 'image/svg+xml' });
}
