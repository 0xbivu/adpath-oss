use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use utoipa::ToSchema;

use crate::{
    analysis::{Assessment, Policy, assess},
    graph::{Graph, ReachabilityOptions, SearchResult},
    model::{Snapshot, ValidationError},
};

#[derive(Debug, Default, Serialize, ToSchema)]
pub struct Changes {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Comparison {
    pub baseline: String,
    pub current: String,
    pub entities: Changes,
    pub relationships: Changes,
    pub new_findings: Vec<String>,
    pub resolved_findings: Vec<String>,
    pub recurring_findings: Vec<String>,
    pub findings_with_score_changes: Vec<String>,
    pub privileged_before: usize,
    pub privileged_after: usize,
}

fn changes<T: PartialEq>(baseline: BTreeMap<&str, &T>, current: BTreeMap<&str, &T>) -> Changes {
    let mut delta = Changes::default();
    for (&id, before) in &baseline {
        match current.get(id) {
            None => delta.removed.push(id.into()),
            Some(after) if before != after => delta.changed.push(id.into()),
            Some(_) => {}
        }
    }
    delta.added = current
        .keys()
        .filter(|&&id| !baseline.contains_key(id))
        .map(|&id| id.into())
        .collect();
    delta
}

impl Comparison {
    pub fn new(
        baseline: &Snapshot,
        current: &Snapshot,
        policy: &Policy,
    ) -> Result<Self, ValidationError> {
        let before = assess(baseline, policy)?;
        let after = assess(current, policy)?;
        Ok(Self::from_assessments(baseline, current, &before, &after))
    }

    fn from_assessments(
        baseline: &Snapshot,
        current: &Snapshot,
        before: &Assessment,
        after: &Assessment,
    ) -> Self {
        let old: BTreeMap<_, _> = before
            .findings
            .iter()
            .map(|finding| (finding.id.as_str(), finding.risk.score))
            .collect();
        let new: BTreeMap<_, _> = after
            .findings
            .iter()
            .map(|finding| (finding.id.as_str(), finding.risk.score))
            .collect();
        Self {
            baseline: baseline.id.clone(),
            current: current.id.clone(),
            entities: changes(
                baseline
                    .entities
                    .iter()
                    .map(|entity| (entity.id.as_str(), entity))
                    .collect(),
                current
                    .entities
                    .iter()
                    .map(|entity| (entity.id.as_str(), entity))
                    .collect(),
            ),
            relationships: changes(
                baseline
                    .relationships
                    .iter()
                    .map(|edge| (edge.id.as_str(), edge))
                    .collect(),
                current
                    .relationships
                    .iter()
                    .map(|edge| (edge.id.as_str(), edge))
                    .collect(),
            ),
            new_findings: new
                .keys()
                .filter(|&&id| !old.contains_key(id))
                .map(|&id| id.into())
                .collect(),
            resolved_findings: old
                .keys()
                .filter(|&&id| !new.contains_key(id))
                .map(|&id| id.into())
                .collect(),
            recurring_findings: old
                .keys()
                .filter(|&&id| new.contains_key(id))
                .map(|&id| id.into())
                .collect(),
            findings_with_score_changes: old
                .iter()
                .filter(|(id, score)| new.get(*id).is_some_and(|next| next != *score))
                .map(|(&id, _)| id.into())
                .collect(),
            privileged_before: before.summary.explicitly_privileged,
            privileged_after: after.summary.explicitly_privileged,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExposureComparison {
    pub baseline: String,
    pub current: String,
    pub origin: String,
    pub before: Option<SearchResult>,
    pub after: Option<SearchResult>,
    pub newly_reachable: Vec<String>,
    pub no_longer_reachable: Vec<String>,
    pub still_reachable: Vec<String>,
    pub complete: bool,
}

pub fn compare_exposure(
    baseline: &Snapshot,
    current: &Snapshot,
    origin: &str,
    options: &ReachabilityOptions,
) -> Result<ExposureComparison, ValidationError> {
    let before = snapshot_reachability(baseline, origin, options)?;
    let after = snapshot_reachability(current, origin, options)?;
    if before.is_none() && after.is_none() {
        return Err(ValidationError::Invalid(format!(
            "origin {origin} is absent from both snapshots"
        )));
    }
    let old = destinations(&before);
    let new = destinations(&after);
    let complete_before = before.as_ref().is_none_or(|result| result.complete);
    let complete_after = after.as_ref().is_none_or(|result| result.complete);

    Ok(ExposureComparison {
        baseline: baseline.id.clone(),
        current: current.id.clone(),
        origin: origin.into(),
        newly_reachable: if complete_before {
            new.difference(&old).map(|&id| id.into()).collect()
        } else {
            Vec::new()
        },
        no_longer_reachable: if complete_after {
            old.difference(&new).map(|&id| id.into()).collect()
        } else {
            Vec::new()
        },
        still_reachable: old.intersection(&new).map(|&id| id.into()).collect(),
        complete: complete_before && complete_after,
        before,
        after,
    })
}

fn snapshot_reachability(
    snapshot: &Snapshot,
    origin: &str,
    options: &ReachabilityOptions,
) -> Result<Option<SearchResult>, ValidationError> {
    snapshot
        .entities
        .iter()
        .any(|entity| entity.id == origin)
        .then(|| Graph::new(snapshot).reachable(origin, options))
        .transpose()
}

fn destinations(search: &Option<SearchResult>) -> BTreeSet<&str> {
    search
        .iter()
        .flat_map(|result| &result.paths)
        .filter_map(|path| path.entities.last().map(String::as_str))
        .collect()
}

pub fn simulate_removal(
    snapshot: &Snapshot,
    edges: &[String],
    policy: &Policy,
) -> Result<Comparison, ValidationError> {
    Comparison::new(snapshot, &remove_relationships(snapshot, edges)?, policy)
}

pub fn simulate_exposure_removal(
    snapshot: &Snapshot,
    edges: &[String],
    origin: &str,
    options: &ReachabilityOptions,
) -> Result<ExposureComparison, ValidationError> {
    compare_exposure(
        snapshot,
        &remove_relationships(snapshot, edges)?,
        origin,
        options,
    )
}

fn remove_relationships(
    snapshot: &Snapshot,
    edges: &[String],
) -> Result<Snapshot, ValidationError> {
    if edges.is_empty() || edges.len() > 1000 {
        return Err(ValidationError::Invalid(
            "choose 1–1000 relationship IDs to remove".into(),
        ));
    }
    let remove: BTreeSet<_> = edges.iter().map(String::as_str).collect();
    let mut hypothetical = snapshot.clone();
    hypothetical.id = format!("hypothetical:{}", snapshot.id);
    hypothetical
        .relationships
        .retain(|edge| !remove.contains(edge.id.as_str()));
    if snapshot.relationships.len() - hypothetical.relationships.len() != remove.len() {
        return Err(ValidationError::Invalid(
            "one or more simulated relationships do not exist".into(),
        ));
    }
    Ok(hypothetical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{import::Import, model::Limits};

    #[test]
    fn bounded_exposure_comparison_reports_only_verified_differences() {
        let input = br#"{
          "schema_version": 1, "id": "baseline", "name": "Reachability fixture",
          "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic",
          "entities": [
            {"id":"user","name":"User","kind":"user","environment":"active_directory","authority":"test","evidence":"users:1"},
            {"id":"group","name":"Group","kind":"group","environment":"active_directory","authority":"test","evidence":"groups:1"},
            {"id":"asset","name":"Asset","kind":"computer","environment":"active_directory","authority":"test","evidence":"assets:1","criticality":"critical"}
          ],
          "relationships": [
            {"id":"membership","from":"user","to":"group","kind":"member_of","status":"observed","evidence":"group:1"},
            {"id":"admin","from":"group","to":"asset","kind":"administers","status":"observed","evidence":"asset:1"}
          ]
        }"#;
        let snapshot = Import::parse(input, Limits::default()).unwrap().snapshot;
        let limits = ReachabilityOptions {
            high_value_only: true,
            ..ReachabilityOptions::default()
        };
        let result =
            simulate_exposure_removal(&snapshot, &["admin".into()], "user", &limits).unwrap();
        assert!(result.complete);
        assert_eq!(result.no_longer_reachable, ["asset"]);
        assert_eq!(snapshot.relationships.len(), 2);

        let reduced = remove_relationships(&snapshot, &["admin".into()]).unwrap();
        let limits = ReachabilityOptions {
            max_work: 1,
            ..limits
        };
        let limited = compare_exposure(&reduced, &snapshot, "user", &limits).unwrap();
        assert!(!limited.complete);
        assert!(limited.newly_reachable.is_empty());
        assert_eq!(limited.after.as_ref().unwrap().limits_reached, ["work"]);

        let mut without_origin = reduced;
        without_origin.entities.retain(|entity| entity.id != "user");
        without_origin.relationships.clear();
        let result = compare_exposure(
            &snapshot,
            &without_origin,
            "user",
            &ReachabilityOptions::default(),
        )
        .unwrap();
        assert!(result.after.is_none());
        assert!(result.complete);
        assert_eq!(result.no_longer_reachable, ["asset", "group"]);
    }
}
