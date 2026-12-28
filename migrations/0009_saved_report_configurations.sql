CREATE UNIQUE INDEX analysis_runs_report_scope ON analysis_runs(project, dataset, sequence);

CREATE TABLE report_configuration_versions (
    project TEXT NOT NULL,
    dataset TEXT NOT NULL,
    id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    name TEXT NOT NULL,
    run_sequence INTEGER NOT NULL,
    rendering TEXT NOT NULL,
    author TEXT,
    recorded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (project, dataset, id, version),
    FOREIGN KEY (project, dataset, run_sequence) REFERENCES analysis_runs(project, dataset, sequence) ON DELETE CASCADE
);

CREATE INDEX report_configurations_run ON report_configuration_versions(project, dataset, run_sequence);
