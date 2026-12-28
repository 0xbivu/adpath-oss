CREATE TABLE analysis_run_summaries (
    run_sequence BIGINT PRIMARY KEY NOT NULL REFERENCES analysis_runs(sequence) ON DELETE CASCADE,
    policy TEXT NOT NULL,
    summary TEXT NOT NULL
);

CREATE TABLE analysis_run_findings (
    run_sequence BIGINT NOT NULL REFERENCES analysis_runs(sequence) ON DELETE CASCADE,
    id TEXT COLLATE "C" NOT NULL,
    score BIGINT NOT NULL,
    severity TEXT NOT NULL,
    rule TEXT NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (run_sequence, id)
);

CREATE INDEX analysis_findings_rank ON analysis_run_findings(run_sequence, score DESC, id);
CREATE INDEX analysis_findings_severity ON analysis_run_findings(run_sequence, severity, score DESC, id);
CREATE INDEX analysis_findings_rule ON analysis_run_findings(run_sequence, rule, score DESC, id);

CREATE TABLE analysis_current_reviews (
    project TEXT NOT NULL,
    dataset TEXT NOT NULL,
    finding TEXT NOT NULL,
    sequence BIGINT NOT NULL REFERENCES reviews(sequence) ON DELETE CASCADE,
    status TEXT NOT NULL,
    PRIMARY KEY (project, dataset, finding),
    FOREIGN KEY (project, dataset) REFERENCES snapshots(project, id)
);

INSERT INTO analysis_run_summaries (run_sequence, policy, summary)
SELECT sequence, (assessment::json -> 'policy')::text, (assessment::json -> 'summary')::text
FROM analysis_runs;

INSERT INTO analysis_run_findings (run_sequence, id, score, severity, rule, record)
SELECT run.sequence, item.value ->> 'id', (item.value -> 'risk' ->> 'score')::bigint,
       item.value -> 'risk' ->> 'severity', item.value ->> 'rule', item.value::text
FROM analysis_runs AS run, json_array_elements(run.assessment::json -> 'findings') AS item;

INSERT INTO analysis_current_reviews (project, dataset, finding, sequence, status)
SELECT r.project, r.dataset, r.finding, r.sequence, r.record::json ->> 'status'
FROM reviews r JOIN (
    SELECT MAX(sequence) AS sequence FROM reviews GROUP BY project, dataset, finding
) AS latest ON latest.sequence = r.sequence;
