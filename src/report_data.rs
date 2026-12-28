use serde::Serialize;
use utoipa::ToSchema;

use crate::store::{Manifest, Project, Result, Run, Store, StoreError};

#[derive(Debug, Serialize, ToSchema)]
pub struct ReportData {
    pub project: Project,
    pub dataset: Manifest,
    pub run: Run,
}

impl ReportData {
    pub async fn load(store: &Store, project: &str, dataset: &str) -> Result<Self> {
        Self::load_selected(store, project, dataset, None).await
    }

    pub async fn load_run(
        store: &Store,
        project: &str,
        dataset: &str,
        sequence: i64,
    ) -> Result<Self> {
        Self::load_selected(store, project, dataset, Some(sequence)).await
    }

    pub(crate) async fn load_for_render(
        store: &Store,
        project: &str,
        dataset: &str,
        sequence: Option<i64>,
        max_bytes: i64,
    ) -> Result<Self> {
        let project = store.project(project).await?;
        let dataset = store.manifest(&project.id, dataset).await?;
        let run = store
            .analysis_run_for_render(&project.id, &dataset.id, sequence, max_bytes)
            .await?;
        Ok(Self {
            project,
            dataset,
            run,
        })
    }

    async fn load_selected(
        store: &Store,
        project: &str,
        dataset: &str,
        sequence: Option<i64>,
    ) -> Result<Self> {
        let project = store.project(project).await?;
        let dataset = store.manifest(&project.id, dataset).await?;
        let run = match sequence {
            Some(sequence) => {
                store
                    .analysis_run(&project.id, &dataset.id, sequence)
                    .await?
            }
            None => store
                .latest_run(&project.id, &dataset.id)
                .await?
                .ok_or(StoreError::Missing("saved analysis"))?,
        };
        Ok(Self {
            project,
            dataset,
            run,
        })
    }
}
