use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    graph::Graph,
    hybrid::{self, HybridEvidence},
    model::{
        Criticality, Entity, EntityKind, Environment, EvidenceStatus, Relationship,
        RelationshipKind, Snapshot, ValidationError, validate_id,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleId {
    GuestPrivilegedGrant,
    StalePrivilegedIdentity,
    SensitiveAssetAdministration,
    NestedPrivilegedGroup,
    SensitiveOwnership,
    SensitiveDelegatedPermission,
    SensitiveApplicationPermission,
    SensitiveDirectoryTrust,
    ConflictingEntitlements,
    HybridEnabledMismatch,
    HybridSidConflict,
    UnknownRelationship,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Rule {
    pub id: RuleId,
    pub version: u32,
    pub title: &'static str,
    pub environment: &'static str,
    pub required_data: &'static str,
    pub impact: &'static str,
    pub remediation: &'static str,
    pub review: &'static str,
    pub reference: &'static str,
    pub base_score: u8,
}

use RuleId::*;
const RULES: &[Rule] = &[
    Rule {
        id: GuestPrivilegedGrant,
        version: 1,
        title: "Guest directly assigned privileged access",
        environment: "Microsoft Entra ID",
        required_data: "Observed membership or role assignment, guest marker and explicit target privilege",
        impact: "An external identity holds an entitlement designated as privileged.",
        remediation: "Confirm its sponsor and business need, remove unnecessary assignments and review guest access regularly.",
        review: "The assignment may be approved and time-limited elsewhere.",
        reference: "https://learn.microsoft.com/en-us/entra/id-governance/access-reviews-overview",
        base_score: 64,
    },
    Rule {
        id: StalePrivilegedIdentity,
        version: 1,
        title: "Inactive enabled privileged identity",
        environment: "Active Directory and Microsoft Entra ID",
        required_data: "Explicit enabled and privileged flags, activity timestamp and snapshot capture time",
        impact: "An enabled privileged identity remains available after the configured inactivity interval.",
        remediation: "Validate the activity source, confirm ownership and retire unused access through the change process.",
        review: "Emergency accounts and accounts with activity outside the source may be valid exceptions.",
        reference: "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-manage-inactive-user-accounts",
        base_score: 48,
    },
    Rule {
        id: SensitiveAssetAdministration,
        version: 1,
        title: "Direct administration of a sensitive asset",
        environment: "Active Directory and Microsoft Entra ID",
        required_data: "Observed administration assignment and explicit high or critical target designation",
        impact: "An identity has recorded administrative access to a sensitive asset.",
        remediation: "Review the assignment against least privilege and use time-bound access where supported.",
        review: "Approved administrators may legitimately require this assignment.",
        reference: "https://csrc.nist.gov/projects/risk-management/sp800-53-controls",
        base_score: 60,
    },
    Rule {
        id: NestedPrivilegedGroup,
        version: 2,
        title: "Standard group nested in a privileged group",
        environment: "Active Directory",
        required_data: "Observed group membership with explicitly standard source and privileged target",
        impact: "Membership of a standard group contributes to inherited privileged access.",
        remediation: "Review both groups and remove unneeded nesting or restrict who may join the source group.",
        review: "The source group's privilege classification may be outdated.",
        reference: "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups",
        base_score: 55,
    },
    Rule {
        id: SensitiveOwnership,
        version: 1,
        title: "Service identity owns a sensitive object",
        environment: "Active Directory and Microsoft Entra ID",
        required_data: "Observed ownership, a service identity and explicit high or critical target designation",
        impact: "Governance of a sensitive object depends on a non-human identity.",
        remediation: "Validate ownership requirements and assign accountable owners under the organization's policy.",
        review: "An application lifecycle process may require service ownership.",
        reference: "https://learn.microsoft.com/en-us/entra/architecture/govern-service-accounts",
        base_score: 52,
    },
    Rule {
        id: SensitiveDelegatedPermission,
        version: 1,
        title: "Delegated permission on a sensitive object",
        environment: "Active Directory and Microsoft Entra ID",
        required_data: "Observed delegation and explicit high or critical target designation",
        impact: "A sensitive object's access policy includes a recorded delegation.",
        remediation: "Confirm the permitted actions and their owner, and reduce the delegation to the required scope.",
        review: "The export may describe a narrow permission that is approved for this object.",
        reference: "https://csrc.nist.gov/projects/risk-management/sp800-53-controls",
        base_score: 48,
    },
    Rule {
        id: SensitiveApplicationPermission,
        version: 1,
        title: "Application permission on a sensitive resource",
        environment: "Microsoft Entra ID",
        required_data: "Observed application permission and explicit high or critical target designation",
        impact: "A non-human principal has a recorded application grant on a sensitive resource.",
        remediation: "Review the grant with its owner and retain the minimum permission required for the workload.",
        review: "Evaluate the grant scope using the source records before concluding that it is excessive.",
        reference: "https://learn.microsoft.com/en-us/entra/architecture/govern-service-accounts",
        base_score: 54,
    },
    Rule {
        id: SensitiveDirectoryTrust,
        version: 1,
        title: "Directory trust with a sensitive target",
        environment: "Active Directory",
        required_data: "Observed trust between distinct authorities and explicit high or critical target designation",
        impact: "A directory trust links two authorities and reaches a domain designated as sensitive.",
        remediation: "Confirm the trust owner, stated purpose, approved direction and scope with the directory teams.",
        review: "A business-approved trust can be appropriate. Review the safeguards and scope from the source records.",
        reference: "https://csrc.nist.gov/projects/risk-management/sp800-53-controls",
        base_score: 43,
    },
    Rule {
        id: ConflictingEntitlements,
        version: 1,
        title: "Identity holds conflicting direct entitlements",
        environment: "Active Directory and Microsoft Entra ID",
        required_data: "Configured conflicting access pair and both directly observed grants to one non-group principal",
        impact: "The supplied assignments conflict with the organization's separation of duties policy.",
        remediation: "Confirm the policy and retain only the access needed for the identity's approved responsibilities.",
        review: "A documented exception or temporary assignment may explain the overlap.",
        reference: "https://csrc.nist.gov/projects/risk-management/sp800-53-controls",
        base_score: 62,
    },
    Rule {
        id: HybridEnabledMismatch,
        version: 1,
        title: "Linked identities have different enablement states",
        environment: "Hybrid",
        required_data: "Observed authoritative identity link and explicit enabled state on both objects",
        impact: "The linked accounts have different lifecycle states across directories.",
        remediation: "Reconcile the identity link and confirm whether the state difference is intended.",
        review: "Synchronization delays or approved lifecycle exceptions can explain the difference.",
        reference: "https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-syncservice-features",
        base_score: 38,
    },
    Rule {
        id: HybridSidConflict,
        version: 1,
        title: "Recorded hybrid link has conflicting security identifiers",
        environment: "Hybrid",
        required_data: "Observed hybrid link and explicit AD and Entra synchronized on-premises SIDs",
        impact: "The recorded cross-directory link conflicts with the supplied identity identifiers.",
        remediation: "Reconcile the linked directory records with their data owners before relying on the link for a lifecycle change.",
        review: "Confirm the exports cover the same collection scope and whether a migration explains the identifier difference.",
        reference: "https://learn.microsoft.com/en-us/graph/api/resources/user/",
        base_score: 41,
    },
    Rule {
        id: UnknownRelationship,
        version: 1,
        title: "Relationship lacks verified evidence",
        environment: "Active Directory and Microsoft Entra ID",
        required_data: "Relationship explicitly supplied with unknown evidence status",
        impact: "The relationship contributes to uncertainty about access coverage.",
        remediation: "Validate the record against an authorized source and import a corrected snapshot.",
        review: "The data owner may intentionally omit this information from the export.",
        reference: "https://www.nist.gov/cyberframework",
        base_score: 0,
    },
];

pub fn rules() -> &'static [Rule] {
    RULES
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EntitlementConflict {
    pub id: String,
    pub first: String,
    pub second: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub disabled_rules: BTreeSet<RuleId>,
    pub stale_days: i64,
    pub severity_adjustments: BTreeMap<RuleId, i8>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicting_access: Vec<EntitlementConflict>,
    pub max_conflict_findings: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            disabled_rules: BTreeSet::new(),
            stale_days: 90,
            severity_adjustments: BTreeMap::new(),
            conflicting_access: Vec::new(),
            max_conflict_findings: 10_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Risk {
    pub base: u8,
    pub criticality_bonus: u8,
    pub policy_adjustment: i8,
    pub score: u8,
    pub severity: Severity,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Finding {
    pub id: String,
    pub rule: RuleId,
    pub rule_version: u32,
    pub title: String,
    pub subject: String,
    pub target: Option<String>,
    pub relationship: Option<String>,
    pub evidence: Vec<String>,
    pub explanation: String,
    pub risk: Risk,
    pub confidence: Confidence,
    pub impact: String,
    pub remediation: String,
    pub review: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Summary {
    pub entities: usize,
    pub relationships: usize,
    pub explicitly_privileged: usize,
    pub privileged_classification_present: usize,
    pub observed_relationships: usize,
    pub membership_cycles: Vec<Vec<String>>,
    pub access_components: usize,
    pub by_severity: BTreeMap<Severity, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid_evidence: Option<HybridEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Assessment {
    pub policy: Policy,
    pub summary: Summary,
    pub findings: Vec<Finding>,
}

impl Policy {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(1..=3650).contains(&self.stale_days)
            || self
                .severity_adjustments
                .values()
                .any(|value| !(-30..=30).contains(value))
            || self.severity_adjustments.contains_key(&UnknownRelationship)
        {
            return Err(ValidationError::Invalid(
                "policy requires stale_days 1–3650 and adjustments −30 to 30 on risk rules".into(),
            ));
        }
        if !(1..=100_000).contains(&self.max_conflict_findings) {
            return Err(ValidationError::Invalid(
                "maximum conflicting entitlement findings must be 1–100,000".into(),
            ));
        }
        if self.conflicting_access.len() > 128 {
            return Err(ValidationError::Limit("conflicting entitlement pairs"));
        }
        let mut ids = BTreeSet::new();
        let mut pairs = BTreeSet::new();
        for conflict in &self.conflicting_access {
            validate_id(&conflict.id)?;
            validate_id(&conflict.first)?;
            validate_id(&conflict.second)?;
            let mut pair = [conflict.first.as_str(), conflict.second.as_str()];
            pair.sort_unstable();
            if pair[0] == pair[1] || !ids.insert(&conflict.id) || !pairs.insert(pair) {
                return Err(ValidationError::Invalid(
                    "conflicting access requires distinct, unique entitlement pairs and policy IDs"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    fn risk(&self, rule: &Rule, target: &Entity) -> Risk {
        let criticality_bonus = match (rule.id, target.criticality) {
            (UnknownRelationship, _) => 0,
            (_, Criticality::High) => 10,
            (_, Criticality::Critical) => 20,
            _ => 0,
        };
        let policy_adjustment = self
            .severity_adjustments
            .get(&rule.id)
            .copied()
            .unwrap_or_default();
        let score = (i16::from(rule.base_score)
            + i16::from(criticality_bonus)
            + i16::from(policy_adjustment))
        .clamp(0, 100) as u8;
        let severity = match score {
            90..=100 => Severity::Critical,
            70..=89 => Severity::High,
            40..=69 => Severity::Medium,
            1..=39 => Severity::Low,
            0 => Severity::Informational,
            _ => unreachable!("score is clamped"),
        };
        Risk {
            base: rule.base_score,
            criticality_bonus,
            policy_adjustment,
            score,
            severity,
        }
    }
}

fn finding(
    policy: &Policy,
    rule: &Rule,
    subject: &Entity,
    linked: Option<(&Relationship, &Entity)>,
    explanation: String,
) -> Finding {
    let mut evidence = vec![format!("{}: {}", subject.id, subject.evidence)];
    if let Some((relationship, target)) = linked {
        evidence.push(format!("{}: {}", relationship.id, relationship.evidence));
        evidence.push(format!("{}: {}", target.id, target.evidence));
    }
    let identity = linked.map_or(subject.id.as_str(), |(edge, _)| edge.id.as_str());
    // The rule's serialized ID is the stable namespace used for review and comparisons.
    let rule_key = match rule.id {
        GuestPrivilegedGrant => "guest_privileged_grant",
        StalePrivilegedIdentity => "stale_privileged_identity",
        SensitiveAssetAdministration => "sensitive_asset_administration",
        NestedPrivilegedGroup => "nested_privileged_group",
        SensitiveOwnership => "sensitive_ownership",
        SensitiveDelegatedPermission => "sensitive_delegated_permission",
        SensitiveApplicationPermission => "sensitive_application_permission",
        SensitiveDirectoryTrust => "sensitive_directory_trust",
        ConflictingEntitlements => "conflicting_entitlements",
        HybridEnabledMismatch => "hybrid_enabled_mismatch",
        HybridSidConflict => "hybrid_sid_conflict",
        UnknownRelationship => "unknown_relationship",
    };
    Finding {
        id: format!("{rule_key}|{identity}"),
        rule: rule.id,
        rule_version: rule.version,
        title: rule.title.into(),
        subject: subject.id.clone(),
        target: linked.map(|(_, target)| target.id.clone()),
        relationship: linked.map(|(edge, _)| edge.id.clone()),
        evidence,
        explanation,
        risk: policy.risk(rule, linked.map_or(subject, |(_, target)| target)),
        confidence: if matches!(rule.id, StalePrivilegedIdentity | UnknownRelationship) {
            Confidence::Medium
        } else {
            Confidence::High
        },
        impact: rule.impact.into(),
        remediation: rule.remediation.into(),
        review: rule.review.into(),
    }
}

fn evaluate_edge(
    rule: RuleId,
    edge: &Relationship,
    from: &Entity,
    to: &Entity,
) -> Option<&'static str> {
    if edge.status == EvidenceStatus::Unknown {
        return (rule == UnknownRelationship)
            .then_some("The imported record marks this relationship unknown.");
    }
    let sensitive = matches!(to.criticality, Criticality::High | Criticality::Critical);
    match rule {
        GuestPrivilegedGrant
            if matches!(
                edge.kind,
                RelationshipKind::MemberOf | RelationshipKind::RoleAssignment
            ) && from.guest == Some(true)
                && to.privileged == Some(true) =>
        {
            Some(
                "An explicitly marked guest is directly assigned to an explicitly privileged group or role.",
            )
        }
        SensitiveAssetAdministration if edge.kind == RelationshipKind::Administers && sensitive => {
            Some(
                "The target is designated high or critical and an administration relationship was observed.",
            )
        }
        NestedPrivilegedGroup
            if from.environment == Environment::ActiveDirectory
                && edge.kind == RelationshipKind::MemberOf
                && from.kind == EntityKind::Group
                && from.privileged == Some(false)
                && to.privileged == Some(true) =>
        {
            Some(
                "An explicitly standard group is directly nested in an explicitly privileged group.",
            )
        }
        SensitiveOwnership
            if edge.kind == RelationshipKind::Owns && from.kind.is_service() && sensitive =>
        {
            Some(
                "The observed owner is a service identity and the target is designated high or critical.",
            )
        }
        SensitiveDelegatedPermission
            if edge.kind == RelationshipKind::DelegatedPermission && sensitive =>
        {
            Some(
                "The export records a delegated permission on an object designated high or critical.",
            )
        }
        SensitiveApplicationPermission
            if edge.kind == RelationshipKind::ApplicationPermission && sensitive =>
        {
            Some(
                "The export records an application permission on a resource designated high or critical.",
            )
        }
        SensitiveDirectoryTrust
            if edge.kind == RelationshipKind::Trusts
                && !from.authority.eq_ignore_ascii_case(&to.authority)
                && sensitive =>
        {
            Some("The recorded trust points to a high or critical domain in a different authority.")
        }
        HybridSidConflict
            if edge.kind == RelationshipKind::HybridLink
                && matches!((hybrid::synchronized_sid(from), hybrid::synchronized_sid(to)),
                (Some(left), Some(right)) if left != right) =>
        {
            Some(
                "The AD SID and the Entra synchronized on-premises SID differ on this recorded link.",
            )
        }
        HybridEnabledMismatch
            if edge.kind == RelationshipKind::HybridLink
                && matches!(
                    (from.enabled, to.enabled),
                    (Some(true), Some(false)) | (Some(false), Some(true))
                ) =>
        {
            Some("The authoritative link joins identities whose recorded enablement states differ.")
        }
        _ => None,
    }
}

fn entitlement_conflicts<E: From<ValidationError>>(
    snapshot: &Snapshot,
    policy: &Policy,
    rule: &Rule,
    entities: &BTreeMap<&str, &Entity>,
    checkpoint: &impl Fn() -> Result<(), E>,
) -> Result<Vec<Finding>, E> {
    let targets: BTreeSet<_> = policy
        .conflicting_access
        .iter()
        .flat_map(|conflict| [conflict.first.as_str(), conflict.second.as_str()])
        .collect();
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let mut grants: BTreeMap<&str, BTreeMap<&str, &Relationship>> = BTreeMap::new();
    for batch in snapshot.relationships.chunks(256) {
        checkpoint()?;
        for edge in batch.iter().filter(|edge| {
            targets.contains(edge.to.as_str())
                && edge.status == EvidenceStatus::Observed
                && matches!(
                    edge.kind,
                    RelationshipKind::MemberOf | RelationshipKind::RoleAssignment
                )
                && entities[edge.from.as_str()].kind != EntityKind::Group
        }) {
            grants.entry(&edge.to).or_default().insert(&edge.from, edge);
        }
    }

    let mut findings = Vec::new();
    for conflict in &policy.conflicting_access {
        checkpoint()?;
        let (Some(first), Some(second)) = (
            grants.get(conflict.first.as_str()),
            grants.get(conflict.second.as_str()),
        ) else {
            continue;
        };
        let (smaller, larger) = if first.len() <= second.len() {
            (first, second)
        } else {
            (second, first)
        };
        for (index, (&id, &grant)) in smaller.iter().enumerate() {
            if index.is_multiple_of(256) {
                checkpoint()?;
            }
            let Some(other) = larger.get(id) else {
                continue;
            };
            if findings.len() == policy.max_conflict_findings {
                return Err(ValidationError::Limit("conflicting entitlement findings").into());
            }
            let targets = [entities[grant.to.as_str()], entities[other.to.as_str()]];
            let subject = entities[id];
            let explanation = format!(
                "Policy {} restricts holding both {} and {}. Both direct grants appear in the imported snapshot.",
                conflict.id, conflict.first, conflict.second
            );
            let mut entry = finding(policy, rule, subject, None, explanation);
            entry.id = format!("conflicting_entitlements|{}|{id}", conflict.id);
            entry
                .evidence
                .extend([grant, other].map(|edge| format!("{}: {}", edge.id, edge.evidence)));
            entry
                .evidence
                .extend(targets.map(|object| format!("{}: {}", object.id, object.evidence)));
            let [first, second] = targets;
            entry.risk = policy.risk(
                rule,
                if first.criticality >= second.criticality {
                    first
                } else {
                    second
                },
            );
            findings.push(entry);
        }
    }
    Ok(findings)
}

#[derive(Debug, thiserror::Error)]
pub enum AssessmentError {
    #[error(transparent)]
    Validation(#[from] ValidationError),
    #[error("assessment cancelled")]
    Cancelled,
}

pub fn assess(snapshot: &Snapshot, policy: &Policy) -> Result<Assessment, ValidationError> {
    run_assessment(snapshot, policy, &|| Ok(()))
}

/// Runs a complete assessment or returns cancellation at an engine checkpoint.
pub fn assess_cancellable(
    snapshot: &Snapshot,
    policy: &Policy,
    cancelled: impl Fn() -> bool,
) -> Result<Assessment, AssessmentError> {
    run_assessment(snapshot, policy, &|| {
        if cancelled() {
            return Err(AssessmentError::Cancelled);
        }
        Ok(())
    })
}

fn run_assessment<E: From<ValidationError>>(
    snapshot: &Snapshot,
    policy: &Policy,
    checkpoint: &impl Fn() -> Result<(), E>,
) -> Result<Assessment, E> {
    checkpoint()?;
    policy.validate()?;
    let graph = Graph::new(snapshot);
    checkpoint()?;
    let entities: BTreeMap<_, _> = snapshot
        .entities
        .iter()
        .map(|entity| (entity.id.as_str(), entity))
        .collect();
    let mut findings = Vec::new();

    for rule in RULES
        .iter()
        .filter(|rule| !policy.disabled_rules.contains(&rule.id))
    {
        checkpoint()?;
        if rule.id == ConflictingEntitlements {
            findings.extend(entitlement_conflicts(
                snapshot, policy, rule, &entities, checkpoint,
            )?);
            continue;
        }
        if rule.id == StalePrivilegedIdentity {
            for batch in snapshot.entities.chunks(256) {
                checkpoint()?;
                for entity in batch.iter().filter(|entry| {
                    entry.kind.is_principal()
                        && entry.kind != EntityKind::Group
                        && entry.privileged == Some(true)
                        && entry.enabled == Some(true)
                }) {
                    if let Some(days) = entity
                        .last_activity_at
                        .map(|activity| (snapshot.captured_at - activity).num_days())
                        .filter(|&days| days >= policy.stale_days)
                    {
                        findings.push(finding(policy, rule, entity, None,
                            format!("Last recorded activity was {days} days before capture. The policy threshold is {} days.", policy.stale_days)));
                    }
                }
            }
            continue;
        }
        for batch in snapshot.relationships.chunks(256) {
            checkpoint()?;
            for edge in batch {
                let from = entities[edge.from.as_str()];
                let to = entities[edge.to.as_str()];
                if let Some(explanation) = evaluate_edge(rule.id, edge, from, to) {
                    findings.push(finding(
                        policy,
                        rule,
                        from,
                        Some((edge, to)),
                        explanation.into(),
                    ));
                }
            }
        }
    }
    checkpoint()?;
    findings.sort_unstable_by(|left, right| {
        right
            .risk
            .score
            .cmp(&left.risk.score)
            .then(left.id.cmp(&right.id))
    });
    let mut by_severity = BTreeMap::new();
    for entry in &findings {
        *by_severity.entry(entry.risk.severity).or_default() += 1;
    }
    checkpoint()?;
    let membership_cycles = graph.membership_cycles();
    checkpoint()?;
    let access_components = graph.access_components();
    checkpoint()?;
    let hybrid_evidence = hybrid::summarize(snapshot, &entities);
    checkpoint()?;
    let assessment = Assessment {
        policy: policy.clone(),
        summary: Summary {
            entities: entities.len(),
            relationships: snapshot.relationships.len(),
            explicitly_privileged: entities
                .values()
                .filter(|entity| entity.privileged == Some(true))
                .count(),
            privileged_classification_present: entities
                .values()
                .filter(|entity| entity.privileged.is_some())
                .count(),
            observed_relationships: snapshot
                .relationships
                .iter()
                .filter(|edge| edge.status == EvidenceStatus::Observed)
                .count(),
            membership_cycles,
            access_components,
            by_severity,
            hybrid_evidence,
        },
        findings,
    };
    checkpoint()?;
    Ok(assessment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::Import;
    use crate::model::Limits;

    #[test]
    fn governance_rules_require_observed_sensitive_relationships() {
        let input = br#"{
          "schema_version": 1, "id": "scope", "name": "Governance fixture",
          "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic",
          "entities": [
            {"id":"ad-a","name":"Domain A","kind":"domain","environment":"active_directory","authority":"a","evidence":"domains:1"},
            {"id":"ad-b","name":"Domain B","kind":"domain","environment":"active_directory","authority":"b","evidence":"domains:2","criticality":"high"},
            {"id":"ad-group","name":"Group","kind":"group","environment":"active_directory","authority":"a","evidence":"groups:1"},
            {"id":"cloud-svc","name":"Service","kind":"service_principal","environment":"entra_id","authority":"cloud","evidence":"principals:1"},
            {"id":"cloud-app","name":"Application","kind":"application","environment":"entra_id","authority":"cloud","evidence":"applications:1","criticality":"critical"}
          ],
          "relationships": [
            {"id":"trust","from":"ad-a","to":"ad-b","kind":"trusts","status":"observed","evidence":"trusts:1"},
            {"id":"delegate","from":"ad-group","to":"ad-b","kind":"delegated_permission","status":"observed","evidence":"acl:1"},
            {"id":"app-grant","from":"cloud-svc","to":"cloud-app","kind":"application_permission","status":"observed","evidence":"grants:1"}
          ]
        }"#;
        let mut snapshot = Import::parse(input, Limits::default()).unwrap().snapshot;
        let policy = Policy::default();
        let report = assess(&snapshot, &policy).unwrap();
        let calls = std::cell::Cell::new(0);
        assert!(matches!(
            assess_cancellable(&snapshot, &policy, || {
                calls.set(calls.get() + 1);
                calls.get() == 4
            }),
            Err(AssessmentError::Cancelled)
        ));
        assert_eq!(calls.get(), 4);
        assert_eq!(
            serde_json::to_value(assess_cancellable(&snapshot, &policy, || false).unwrap())
                .unwrap(),
            serde_json::to_value(&report).unwrap()
        );
        assert_eq!(
            report
                .findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>(),
            [
                SensitiveApplicationPermission,
                SensitiveDelegatedPermission,
                SensitiveDirectoryTrust
            ]
        );
        assert_eq!(report.findings[0].risk.score, 74);
        assert_eq!(report.findings[0].evidence[1], "app-grant: grants:1");

        for entity in &mut snapshot.entities {
            entity.criticality = Criticality::Unknown;
        }
        assert!(assess(&snapshot, &policy).unwrap().findings.is_empty());

        for entity in &mut snapshot.entities {
            entity.criticality = Criticality::Critical;
        }
        for edge in &mut snapshot.relationships {
            edge.status = EvidenceStatus::Unknown;
        }
        let report = assess(&snapshot, &policy).unwrap();
        assert_eq!(report.findings.len(), 3);
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.rule == UnknownRelationship)
        );
    }
    #[test]
    fn policy_conflicts_require_two_observed_direct_grants() {
        let input = br#"{
          "schema_version": 1, "id": "duties", "name": "Duties fixture",
          "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic",
          "entities": [
            {"id":"user","name":"User","kind":"user","environment":"active_directory","authority":"test","evidence":"users:1"},
            {"id":"approve","name":"Approvers","kind":"group","environment":"active_directory","authority":"test","evidence":"groups:1"},
            {"id":"pay","name":"Payment operators","kind":"group","environment":"active_directory","authority":"test","evidence":"groups:2","criticality":"high"}
          ],
          "relationships": [
            {"id":"approval","from":"user","to":"approve","kind":"member_of","status":"observed","evidence":"memberships:1"},
            {"id":"payment","from":"user","to":"pay","kind":"member_of","status":"observed","evidence":"memberships:2"}
          ]
        }"#;
        let mut snapshot = Import::parse(input, Limits::default()).unwrap().snapshot;
        let mut policy = Policy {
            conflicting_access: vec![EntitlementConflict {
                id: "payment-duties".into(),
                first: "approve".into(),
                second: "pay".into(),
            }],
            ..Policy::default()
        };
        let report = assess(&snapshot, &policy).unwrap();
        let finding = &report.findings[0];
        assert_eq!(finding.id, "conflicting_entitlements|payment-duties|user");
        assert_eq!(finding.risk.score, 72);
        assert_eq!(finding.evidence.len(), 5);

        let mut parallel = snapshot.clone();
        let mut second_user = parallel
            .entities
            .iter()
            .find(|entry| entry.id == "user")
            .unwrap()
            .clone();
        second_user.id = "alternate".into();
        parallel.entities.push(second_user);
        for mut edge in snapshot.relationships.clone() {
            edge.id = format!("other:{}", edge.id);
            edge.from = "alternate".into();
            parallel.relationships.push(edge);
        }
        parallel.validate(Limits::default()).unwrap();
        policy.max_conflict_findings = 1;
        assert!(matches!(
            assess(&parallel, &policy),
            Err(ValidationError::Limit("conflicting entitlement findings"))
        ));

        snapshot.relationships[0].status = EvidenceStatus::Unknown;
        let report = assess(&snapshot, &policy).unwrap();
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.rule != ConflictingEntitlements)
        );
        policy.conflicting_access.push(EntitlementConflict {
            id: "duplicate".into(),
            first: "pay".into(),
            second: "approve".into(),
        });
        assert!(policy.validate().is_err());
    }
}
