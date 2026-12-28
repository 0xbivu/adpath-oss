# Durable analysis jobs

In account mode, jobs run deterministic assessments of a project snapshot with the policy supplied at submission. The existing synchronous analysis endpoint remains available. Submit the policy as a JSON object, using `{}` for defaults.

| Method and suffix under `/api/v1/projects/{project}/datasets/{dataset}` | Response |
| --- | --- |
| POST `/jobs` | Queues a job and returns HTTP 202 with its status record |
| GET `/jobs` | Returns the 100 most recent jobs for the snapshot |
| GET `/jobs/{job}` | Returns the current record for that job |
| DELETE `/jobs/{job}` | Requests cancellation and returns the job record with HTTP 202 |
| GET `/jobs/{job}/result` | Returns the saved analysis run for that specific job. Returns HTTP 409 until the job succeeds. |

Project roles and token scopes that can run synchronous assessments can queue or cancel jobs. Project members can read status and successful results. The worker rechecks the requester's account and project role before claiming or completing work. Loss of requester authorization marks the job failed with `authorization_changed`. Archiving a project cancels queued jobs, requests cancellation of running jobs, and blocks new submissions. Existing successful results remain available to authorized readers. HTTP 404 covers a job outside the project and snapshot in the URL. Each project can hold 128 queued or running jobs.

The job record has `id, project, dataset, requester, state, submitted_at, started_at, finished_at, cancel_requested, run_sequence, failure_code`. Timestamps are Unix seconds. `started_at`, `finished_at`, `run_sequence` and `failure_code` are nullable. States are `queued`, `running`, `succeeded`, `failed` and `cancelled`. A queued job can be cancelled immediately. A running worker checks cancellation and ownership every two seconds and passes the signal to the assessment engine's checkpoints. Graph construction or sorting can complete its current phase before observing cancellation. A cancelled job discards its result.

Jobs and foreground assessments share the configured worker capacity. A worker renews its database lease during each active job. After interruption, another worker can take over an expired lease. The lease holder can persist at most one run. A late worker cannot commit results after another worker takes over or the user cancels. Shutdown lets work already in progress reach a normal completion boundary. A forced stop leaves recovery to the lease.

## Headless use

The trusted database CLI supports the same job lifecycle. A submitted job must name an active account with analysis permission in the selected project. Use `--json` to capture job IDs and status in automation.

```sh
adpath --project nexuscorp --json jobs submit --dataset nexuscorp-baseline --requester analyst
adpath --project nexuscorp --json jobs list --dataset nexuscorp-baseline
adpath --project nexuscorp --json jobs status --dataset nexuscorp-baseline --job JOB_ID
adpath --project nexuscorp --json jobs cancel --dataset nexuscorp-baseline --job JOB_ID
adpath --project nexuscorp jobs result --dataset nexuscorp-baseline --job SUCCEEDED_JOB_ID
```

Start an account-mode server against the same database to process queued jobs.
