use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, interval_at, sleep},
};

use crate::{
    analysis::{Assessment, Policy, assess_cancellable},
    model::Limits,
    store::Store,
};

pub async fn run_workers(
    store: Store,
    limits: Limits,
    admission: Arc<Semaphore>,
    count: usize,
    shutdown: watch::Receiver<bool>,
) {
    let mut workers = JoinSet::new();
    for _ in 0..count {
        workers.spawn(worker(
            store.clone(),
            limits,
            admission.clone(),
            shutdown.clone(),
        ));
    }
    while let Some(result) = workers.join_next().await {
        if result.is_err() {
            tracing::error!("an assessment worker stopped unexpectedly");
        }
    }
}

async fn worker(
    store: Store,
    limits: Limits,
    admission: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        if let Ok(_permit) = admission.clone().try_acquire_owned() {
            match store.claim_analysis_job().await {
                Ok(Some(job)) => {
                    if let Err(error) = execute(&store, limits, job).await {
                        tracing::warn!(
                            kind = error_kind(&error),
                            "assessment worker could not update a job"
                        );
                    }
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(
                    kind = error_kind(&error),
                    "assessment worker could not claim a job"
                ),
            }
        }
        tokio::select! {
            _ = sleep(Duration::from_millis(500)) => {},
            _ = shutdown.changed() => break,
        }
    }
}

fn error_kind(error: &crate::store::StoreError) -> &'static str {
    match error {
        crate::store::StoreError::Sql(_) => "database",
        _ => "storage",
    }
}

async fn execute(
    store: &Store,
    limits: Limits,
    job: crate::store::ClaimedJob,
) -> crate::store::Result<()> {
    let store = match store.pin_project(&job.project).await {
        Err(crate::store::StoreError::Missing(_)) => return Ok(()),
        result => result?,
    };
    if !store.renew_analysis_job(&job).await? {
        return Ok(());
    }
    let allowed = Arc::new(AtomicBool::new(true));
    let running = compute(&store, limits, &job, allowed.clone());
    tokio::pin!(running);
    let period = Duration::from_secs(2);
    let mut heartbeat = interval_at(Instant::now() + period, period);
    loop {
        tokio::select! {
            result = &mut running => {
                if allowed.load(Ordering::Relaxed) {
                    store.complete_analysis_job(&job, result).await?;
                }
                return Ok(());
            }
            _ = heartbeat.tick(), if allowed.load(Ordering::Relaxed) => {
                match store.renew_analysis_job(&job).await {
                    Ok(renewed) => allowed.store(renewed, Ordering::Relaxed),
                    Err(error) => tracing::warn!(kind = error_kind(&error), "assessment worker could not renew a job lease"),
                }
            }
        }
    }
}

async fn compute(
    store: &Store,
    limits: Limits,
    job: &crate::store::ClaimedJob,
    allowed: Arc<AtomicBool>,
) -> Result<Assessment, &'static str> {
    let policy: Policy = serde_json::from_str(&job.policy).map_err(|_| "invalid_policy")?;
    let snapshot = store
        .snapshot(&job.project, &job.dataset, limits)
        .await
        .map_err(|_| "dataset_load_failed")?;
    if !allowed.load(Ordering::Relaxed) {
        return Err("job_stopped");
    }
    tokio::task::spawn_blocking(move || {
        assess_cancellable(&snapshot, &policy, || !allowed.load(Ordering::Relaxed))
    })
    .await
    .map_err(|_| "assessment_worker_failed")?
    .map_err(|_| "assessment_failed")
}
