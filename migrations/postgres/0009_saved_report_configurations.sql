CREATE UNIQUE INDEX analysis_runs_report_scope ON analysis_runs(project, dataset, sequence);

CREATE TABLE report_configuration_versions (
    project TEXT COLLATE "C" NOT NULL,
    dataset TEXT COLLATE "C" NOT NULL,
    id TEXT COLLATE "C" NOT NULL,
    version BIGINT NOT NULL CHECK (version > 0),
    name TEXT NOT NULL,
    run_sequence BIGINT NOT NULL,
    rendering TEXT NOT NULL,
    author TEXT,
    recorded_at TEXT NOT NULL DEFAULT (to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    PRIMARY KEY (project, dataset, id, version),
    FOREIGN KEY (project, dataset, run_sequence) REFERENCES analysis_runs(project, dataset, sequence) ON DELETE CASCADE
);

CREATE INDEX report_configurations_run ON report_configuration_versions(project, dataset, run_sequence);
