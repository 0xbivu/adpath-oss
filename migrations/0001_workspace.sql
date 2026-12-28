CREATE TABLE projects (
    id TEXT PRIMARY KEY NOT NULL,
    title TEXT NOT NULL,
    organization TEXT NOT NULL,
    scope TEXT NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1))
);

CREATE TABLE snapshots (
    project TEXT NOT NULL REFERENCES projects(id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    source TEXT NOT NULL,
    source_format TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    input_bytes INTEGER NOT NULL,
    entity_count INTEGER NOT NULL,
    relationship_count INTEGER NOT NULL,
    PRIMARY KEY (project, id)
);

CREATE TABLE entities (
    project TEXT NOT NULL,
    dataset TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (project, dataset, id),
    FOREIGN KEY (project, dataset) REFERENCES snapshots(project, id)
);

CREATE INDEX entities_kind ON entities(project, dataset, kind, id);

CREATE TABLE relationships (
    project TEXT NOT NULL,
    dataset TEXT NOT NULL,
    id TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    kind TEXT NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (project, dataset, id),
    FOREIGN KEY (project, dataset, source) REFERENCES entities(project, dataset, id),
    FOREIGN KEY (project, dataset, target) REFERENCES entities(project, dataset, id)
);

CREATE INDEX relationships_source ON relationships(project, dataset, source, id);
CREATE INDEX relationships_target ON relationships(project, dataset, target, id);

CREATE TABLE analysis_runs (
    sequence INTEGER PRIMARY KEY,
    project TEXT NOT NULL,
    dataset TEXT NOT NULL,
    recorded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    assessment TEXT NOT NULL,
    FOREIGN KEY (project, dataset) REFERENCES snapshots(project, id)
);

CREATE INDEX analysis_runs_snapshot ON analysis_runs(project, dataset, sequence DESC);

CREATE TABLE reviews (
    sequence INTEGER PRIMARY KEY,
    project TEXT NOT NULL,
    dataset TEXT NOT NULL,
    finding TEXT NOT NULL,
    recorded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    record TEXT NOT NULL,
    FOREIGN KEY (project, dataset) REFERENCES snapshots(project, id)
);

CREATE INDEX reviews_snapshot ON reviews(project, dataset, sequence DESC);
CREATE INDEX reviews_finding ON reviews(project, dataset, finding, sequence DESC);
