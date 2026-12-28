# Analysis execution contract

The standalone API runs assessment requests synchronously. A successful request stores one result with acquisition scope, sequence, timestamp, policy and findings. Graph work has a separate explicit completeness flag. The account profile supports durable jobs and the same synchronous analysis path. [Implemented job API](../api/analysis-jobs.md)

## Durable job interface

An enterprise job owns a project, dataset, immutable policy input and requester. Job states are queued, running, succeeded, failed and cancelled. Only partial graph results have a completeness flag and limit reason codes. An incomplete result may be stored as succeeded with that explicit flag.

Workers claim jobs transactionally. Queued work can be cancelled before claiming. Running work observes a cooperative cancellation request and records one terminal outcome. The controller must handle a restart, interrupted ownership and late completion without duplicating a saved result. Job status, cancellation and result reads require the same project authorization as the source dataset. Responses expose progress counters only where the engine can derive them from evidence.

The [enterprise access contract](ENTERPRISE_ACCESS.md) defines requester authorization, project membership and status/result checks. Keep those checks at job submission, worker claim and result access boundaries.

The core provides `analysis::assess_cancellable(snapshot, policy, cancelled)`. A worker can supply a callback that reads in-memory cancellation or ownership state. The engine checks between rule and graph phases and during rule scans. A cancelled run returns `AssessmentError::Cancelled` without a partial result. A graph routine or sorting operation can finish its current phase before cancellation is observed. The worker must also verify job ownership and cancellation at the transaction that publishes the final assessment.
