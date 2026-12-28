use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    analysis::Severity,
    model::{Limits, Snapshot, ValidationError, validate_id, validate_text},
    store::{Manifest, Project, Review, Run},
};

pub const FORMAT: &str = "adpath_project_bundle_v1";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectBundle {
    pub manifest: BundleManifest,
    pub snapshots: Vec<BundledSnapshot>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub format: String,
    pub project: Project,
    pub snapshot_count: usize,
    pub run_count: usize,
    pub review_count: usize,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundledSnapshot {
    pub provenance: Manifest,
    pub snapshot: Snapshot,
    pub runs: Vec<Run>,
    pub reviews: Vec<BundledReview>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundledReview {
    pub sequence: i64,
    pub finding: String,
    pub recorded_at: String,
    pub review: Review,
}

impl ProjectBundle {
    pub fn new(project: Project, snapshots: Vec<BundledSnapshot>) -> Self {
        let manifest = BundleManifest {
            format: FORMAT.into(),
            project,
            snapshot_count: snapshots.len(),
            run_count: snapshots.iter().map(|dataset| dataset.runs.len()).sum(),
            review_count: snapshots.iter().map(|dataset| dataset.reviews.len()).sum(),
        };
        Self {
            manifest,
            snapshots,
        }
    }

    pub fn decode(input: &[u8], limits: Limits) -> Result<Self, ValidationError> {
        if input.len() > limits.bytes {
            return Err(ValidationError::Limit("project bundle size"));
        }
        let mut bundle: Self = serde_json::from_slice(
            input.strip_prefix(b"\xef\xbb\xbf").unwrap_or(input),
        )
        .map_err(|error| {
            invalid(
                "project_bundle_schema",
                format!(
                    "invalid project bundle JSON at line {}, column {}",
                    error.line(),
                    error.column()
                ),
            )
        })?;
        bundle.validate(limits)?;
        Ok(bundle)
    }

    pub fn encode(mut self, limits: Limits) -> Result<Vec<u8>, ValidationError> {
        self.validate(limits)?;
        let mut output = BoundedOutput {
            bytes: Vec::new(),
            limit: limits.bytes,
            exceeded: false,
        };
        serde_json::to_writer(&mut output, &self).map_err(|_| {
            if output.exceeded {
                ValidationError::Limit("project bundle size")
            } else {
                invalid(
                    "project_bundle_schema",
                    "could not encode project bundle data",
                )
            }
        })?;
        Ok(output.bytes)
    }

    fn validate(&mut self, mut limits: Limits) -> Result<(), ValidationError> {
        if self.manifest.format != FORMAT {
            return Err(invalid(
                "project_bundle_version",
                "manifest must declare adpath_project_bundle_v1",
            ));
        }
        self.manifest.project.validate()?;
        if self.manifest.snapshot_count != self.snapshots.len()
            || self.manifest.run_count
                != self
                    .snapshots
                    .iter()
                    .map(|dataset| dataset.runs.len())
                    .sum::<usize>()
            || self.manifest.review_count
                != self
                    .snapshots
                    .iter()
                    .map(|dataset| dataset.reviews.len())
                    .sum::<usize>()
        {
            return Err(invalid(
                "project_bundle_counts",
                "manifest counts differ from the supplied records",
            ));
        }

        let mut snapshot_ids = BTreeSet::new();
        let mut run_sequences = BTreeSet::new();
        let mut review_sequences = BTreeSet::new();
        for dataset in &mut self.snapshots {
            dataset.snapshot.validate(limits)?;
            limits.entities -= dataset.snapshot.entities.len();
            limits.relationships -= dataset.snapshot.relationships.len();
            if !snapshot_ids.insert(&dataset.snapshot.id) {
                return Err(invalid(
                    "project_bundle_duplicate",
                    format!("duplicate snapshot ID {}", dataset.snapshot.id),
                ));
            }
            dataset.validate_provenance()?;
            dataset.validate_history(&mut run_sequences, &mut review_sequences)?;
            dataset.runs.sort_unstable_by_key(|run| run.sequence);
            dataset
                .reviews
                .sort_unstable_by_key(|review| review.sequence);
        }
        self.snapshots
            .sort_unstable_by(|left, right| left.snapshot.id.cmp(&right.snapshot.id));
        Ok(())
    }
}

impl BundledSnapshot {
    fn validate_provenance(&self) -> Result<(), ValidationError> {
        let source = &self.provenance;
        let snapshot = &self.snapshot;
        let error = || {
            invalid(
                "project_bundle_provenance",
                format!("invalid provenance for snapshot {}", snapshot.id),
            )
        };
        if source.id != snapshot.id
            || source.name != snapshot.name
            || source.source != snapshot.source
            || source.captured_at.parse::<DateTime<Utc>>().ok() != Some(snapshot.captured_at)
            || usize::try_from(source.entity_count).ok() != Some(snapshot.entities.len())
            || usize::try_from(source.relationship_count).ok() != Some(snapshot.relationships.len())
            || source.input_bytes <= 0
            || source.sha256.len() != 64
            || !source
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(error());
        }
        validate_id(&source.source_format).map_err(|_| error())?;
        Ok(())
    }

    fn validate_history(
        &self,
        run_sequences: &mut BTreeSet<i64>,
        review_sequences: &mut BTreeSet<i64>,
    ) -> Result<(), ValidationError> {
        let snapshot = &self.snapshot;
        let mut available_findings = BTreeSet::new();
        for run in &self.runs {
            check_event(run.sequence, &run.recorded_at, run_sequences)?;
            let assessment = &run.assessment;
            assessment.policy.validate()?;
            let mut run_findings = BTreeSet::new();
            let mut by_severity: BTreeMap<Severity, usize> = BTreeMap::new();
            let summary = &assessment.summary;
            if summary.entities != snapshot.entities.len()
                || summary.relationships != snapshot.relationships.len()
            {
                return Err(invalid(
                    "project_bundle_counts",
                    format!("run {} counts differ from its snapshot", run.sequence),
                ));
            }
            let has_entity = |id: &str| {
                snapshot
                    .entities
                    .binary_search_by(|entity| entity.id.as_str().cmp(id))
                    .is_ok()
            };
            for finding in &assessment.findings {
                validate_finding_id(&finding.id)?;
                if !run_findings.insert(finding.id.as_str()) {
                    return Err(invalid(
                        "project_bundle_duplicate",
                        format!("duplicate finding ID in run {}", run.sequence),
                    ));
                }
                if !has_entity(&finding.subject)
                    || finding.target.as_deref().is_some_and(|id| !has_entity(id))
                    || finding.relationship.as_ref().is_some_and(|id| {
                        snapshot
                            .relationships
                            .binary_search_by(|edge| edge.id.cmp(id))
                            .is_err()
                    })
                {
                    return Err(invalid(
                        "project_bundle_reference",
                        format!(
                            "run {} finding references a missing snapshot record",
                            run.sequence
                        ),
                    ));
                }
                if finding.rule_version == 0
                    || finding.risk.score > 100
                    || finding.evidence.is_empty()
                {
                    return Err(invalid(
                        "project_bundle_history",
                        format!("invalid finding metadata in run {}", run.sequence),
                    ));
                }
                validate_text("finding title", &finding.title, 200)?;
                for text in [
                    &finding.explanation,
                    &finding.impact,
                    &finding.remediation,
                    &finding.review,
                ]
                .into_iter()
                .chain(&finding.evidence)
                {
                    validate_text("finding text", text, 5_000)?;
                }
                *by_severity.entry(finding.risk.severity).or_default() += 1;
            }
            if !summary
                .by_severity
                .iter()
                .filter(|(_, count)| **count > 0)
                .eq(by_severity.iter())
            {
                return Err(invalid(
                    "project_bundle_counts",
                    format!(
                        "run {} severity counts differ from its findings",
                        run.sequence
                    ),
                ));
            }
            available_findings.extend(run_findings);
        }
        for event in &self.reviews {
            check_event(event.sequence, &event.recorded_at, review_sequences)?;
            if !available_findings.contains(event.finding.as_str()) {
                return Err(invalid(
                    "project_bundle_reference",
                    format!(
                        "review {} has no finding in the snapshot's saved runs",
                        event.sequence
                    ),
                ));
            }
            event.review.validate()?;
        }
        Ok(())
    }
}

fn check_event(
    sequence: i64,
    recorded_at: &str,
    sequences: &mut BTreeSet<i64>,
) -> Result<(), ValidationError> {
    if sequence <= 0 || recorded_at.parse::<DateTime<Utc>>().is_err() {
        return Err(invalid(
            "project_bundle_history",
            "event requires a positive sequence and an RFC 3339 time",
        ));
    }
    if !sequences.insert(sequence) {
        return Err(invalid(
            "project_bundle_duplicate",
            format!("duplicate event sequence {sequence}"),
        ));
    }
    Ok(())
}

fn validate_finding_id(id: &str) -> Result<(), ValidationError> {
    if id.is_empty()
        || id.len() > 512
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:|".contains(&byte))
    {
        return Err(invalid(
            "project_bundle_history",
            "invalid saved finding ID",
        ));
    }
    Ok(())
}

fn invalid(code: &'static str, message: impl Into<String>) -> ValidationError {
    ValidationError::Import {
        code,
        message: message.into(),
    }
}

struct BoundedOutput {
    bytes: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl Write for BoundedOutput {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if chunk.len() > self.limit - self.bytes.len() {
            self.exceeded = true;
            return Err(io::Error::other("project bundle size limit reached"));
        }
        self.bytes.write(chunk)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
