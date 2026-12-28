CREATE TABLE projects (
    id TEXT COLLATE "C" PRIMARY KEY NOT NULL,
    title TEXT COLLATE "C" NOT NULL,
    organization TEXT COLLATE "C" NOT NULL,
    scope TEXT COLLATE "C" NOT NULL,
    archived BIGINT NOT NULL DEFAULT 0 CHECK (archived IN (0, 1))
);

CREATE TABLE snapshots (
    project TEXT COLLATE "C" NOT NULL REFERENCES projects(id),
    id TEXT COLLATE "C" NOT NULL,
    name TEXT COLLATE "C" NOT NULL,
    captured_at TEXT COLLATE "C" NOT NULL,
    source TEXT COLLATE "C" NOT NULL,
    source_format TEXT COLLATE "C" NOT NULL,
    sha256 TEXT COLLATE "C" NOT NULL,
    input_bytes BIGINT NOT NULL,
    entity_count BIGINT NOT NULL,
    relationship_count BIGINT NOT NULL,
    PRIMARY KEY (project, id)
);

CREATE TABLE entities (
    project TEXT COLLATE "C" NOT NULL,
    dataset TEXT COLLATE "C" NOT NULL,
    id TEXT COLLATE "C" NOT NULL,
    name TEXT COLLATE "C" NOT NULL,
    kind TEXT COLLATE "C" NOT NULL,
    record TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (project, dataset, id),
    FOREIGN KEY (project, dataset) REFERENCES snapshots(project, id)
);

CREATE INDEX entities_kind ON entities(project, dataset, kind, id);

CREATE TABLE relationships (
    project TEXT COLLATE "C" NOT NULL,
    dataset TEXT COLLATE "C" NOT NULL,
    id TEXT COLLATE "C" NOT NULL,
    source TEXT COLLATE "C" NOT NULL,
    target TEXT COLLATE "C" NOT NULL,
    kind TEXT COLLATE "C" NOT NULL,
    record TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (project, dataset, id),
    FOREIGN KEY (project, dataset, source) REFERENCES entities(project, dataset, id),
    FOREIGN KEY (project, dataset, target) REFERENCES entities(project, dataset, id)
);

CREATE INDEX relationships_source ON relationships(project, dataset, source, id);
CREATE INDEX relationships_target ON relationships(project, dataset, target, id);

CREATE TABLE analysis_runs (
    sequence BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project TEXT COLLATE "C" NOT NULL,
    dataset TEXT COLLATE "C" NOT NULL,
    recorded_at TEXT COLLATE "C" NOT NULL DEFAULT (to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    assessment TEXT COLLATE "C" NOT NULL,
    FOREIGN KEY (project, dataset) REFERENCES snapshots(project, id)
);

CREATE INDEX analysis_runs_snapshot ON analysis_runs(project, dataset, sequence DESC);

CREATE TABLE reviews (
    sequence BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project TEXT COLLATE "C" NOT NULL,
    dataset TEXT COLLATE "C" NOT NULL,
    finding TEXT COLLATE "C" NOT NULL,
    recorded_at TEXT COLLATE "C" NOT NULL DEFAULT (to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    record TEXT COLLATE "C" NOT NULL,
    FOREIGN KEY (project, dataset) REFERENCES snapshots(project, id)
);

CREATE INDEX reviews_snapshot ON reviews(project, dataset, sequence DESC);
CREATE INDEX reviews_finding ON reviews(project, dataset, finding, sequence DESC);
