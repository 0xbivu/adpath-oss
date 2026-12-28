CREATE TABLE analysis_jobs (
    id TEXT PRIMARY KEY NOT NULL,
    project TEXT NOT NULL,
    dataset TEXT NOT NULL,
    requester TEXT NOT NULL REFERENCES access_accounts(username),
    requester_revision BIGINT NOT NULL,
    policy TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    submitted_at BIGINT NOT NULL,
    started_at BIGINT,
    finished_at BIGINT,
    claim TEXT,
    lease_until BIGINT,
    cancel_requested BIGINT NOT NULL DEFAULT 0 CHECK (cancel_requested IN (0, 1)),
    run_sequence BIGINT REFERENCES analysis_runs(sequence),
    failure_code TEXT,
    FOREIGN KEY (project, dataset) REFERENCES snapshots(project, id)
);

CREATE INDEX analysis_jobs_queue ON analysis_jobs(state, submitted_at, id);
CREATE INDEX analysis_jobs_dataset ON analysis_jobs(project, dataset, submitted_at DESC, id DESC);
CREATE INDEX analysis_jobs_project_state ON analysis_jobs(project, state);
