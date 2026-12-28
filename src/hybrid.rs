use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::model::{Entity, EntityKind, Environment, EvidenceStatus, RelationshipKind, Snapshot};

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HybridEvidence {
    pub unique_sid_pairs: usize,
    pub ambiguous_sids: usize,
    pub links_with_matching_sids: usize,
    pub links_with_conflicting_sids: usize,
    pub links_without_corroborating_sids: usize,
}

pub(crate) fn synchronized_sid(entity: &Entity) -> Option<&str> {
    let key = match entity.environment {
        Environment::ActiveDirectory => "directory_object_id",
        Environment::EntraId => "on_premises_security_identifier",
    };
    decimal_sid(entity.properties.get(key)?)
}

fn decimal_sid(value: &str) -> Option<&str> {
    let (prefix, fields) = value.split_once('-')?;
    let mut parts = fields.split('-');
    if !prefix.eq_ignore_ascii_case("s") || parts.next() != Some("1") {
        return None;
    }
    let authority = parts.next()?;
    let valid =
        sid_number(authority) && (1..=15).contains(&parts.clone().count()) && parts.all(sid_number);
    valid.then_some(fields)
}

fn sid_number(value: &str) -> bool {
    (value == "0" || !value.starts_with('0'))
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u32>().is_ok()
}

pub(crate) fn summarize(
    snapshot: &Snapshot,
    entities: &BTreeMap<&str, &Entity>,
) -> Option<HybridEvidence> {
    let mut summary = HybridEvidence::default();
    let mut authorities = [BTreeMap::new(), BTreeMap::new()];
    for entity in snapshot
        .entities
        .iter()
        .filter(|entity| matches!(entity.kind, EntityKind::User | EntityKind::Group))
    {
        if let Some(sid) = synchronized_sid(entity) {
            let directory = usize::from(entity.environment == Environment::EntraId);
            authorities[directory]
                .entry(sid)
                .or_insert_with(Vec::new)
                .push(entity.kind);
        }
    }
    let [on_premises, cloud] = authorities;
    if on_premises.is_empty() || cloud.is_empty() {
        return None;
    }
    for (sid, kinds) in on_premises {
        if let Some(matches) = cloud.get(sid) {
            if kinds.len() == 1 && matches.as_slice() == kinds.as_slice() {
                summary.unique_sid_pairs += 1;
            } else {
                summary.ambiguous_sids += 1;
            }
        }
    }

    for link in snapshot
        .relationships
        .iter()
        .filter(|edge| edge.kind == RelationshipKind::HybridLink)
    {
        let source = synchronized_sid(entities[link.from.as_str()]);
        let target = synchronized_sid(entities[link.to.as_str()]);
        match (link.status, source, target) {
            (EvidenceStatus::Observed, Some(source), Some(target)) if source == target => {
                summary.links_with_matching_sids += 1
            }
            (EvidenceStatus::Observed, Some(_), Some(_)) => {
                summary.links_with_conflicting_sids += 1
            }
            _ => summary.links_without_corroborating_sids += 1,
        }
    }
    Some(summary)
}

#[cfg(test)]
mod tests {
    use crate::{
        analysis::{Policy, RuleId, assess},
        import::Import,
        model::Limits,
    };

    #[test]
    fn decimal_sid_requires_numeric_bounds_and_supported_component_counts() {
        let largest = "s-1-4294967295-4294967295";
        assert_eq!(super::decimal_sid(largest), Some("1-4294967295-4294967295"));
        for invalid in [
            "S-1-4294967296-0",
            "S-1-5-4294967296",
            "S-1-5",
            "S-1-5-001",
            "S-1-5-+1",
        ] {
            assert!(super::decimal_sid(invalid).is_none(), "{invalid}");
        }
        let max_components = format!("S-1-5{}", "-0".repeat(15));
        assert!(super::decimal_sid(&max_components).is_some());
        assert!(super::decimal_sid(&format!("{max_components}-0")).is_none());
    }

    #[test]
    fn hybrid_correlation_uses_sids_and_discards_ambiguous_pairs() {
        let input = br#"{
          "schema_version": 1, "id": "hybrid", "name": "SID evidence",
          "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic",
          "entities": [
            {"id":"ad-a","name":"Shared name","kind":"user","environment":"active_directory","authority":"lab",
             "properties":{"directory_object_id":"S-1-5-21-100-1001"},"evidence":"ad:1"},
            {"id":"ad-b","name":"Shared name","kind":"user","environment":"active_directory","authority":"lab",
             "properties":{"directory_object_id":"S-1-5-21-100-1002"},"evidence":"ad:2"},
            {"id":"entra-a","name":"Different name","kind":"user","environment":"entra_id","authority":"cloud",
             "properties":{"on_premises_security_identifier":"s-1-5-21-100-1001"},"evidence":"entra:1"},
            {"id":"entra-b","name":"Shared name","kind":"user","environment":"entra_id","authority":"cloud",
             "properties":{"on_premises_security_identifier":"S-1-5-21-100-1002"},"evidence":"entra:2"},
            {"id":"entra-c","name":"Shared name","kind":"user","environment":"entra_id","authority":"other",
             "properties":{"on_premises_security_identifier":"S-1-5-21-100-1002"},"evidence":"entra:3"},
            {"id":"entra-d","name":"Shared name","kind":"user","environment":"entra_id","authority":"other",
             "properties":{"on_premises_security_identifier":"bad-sid"},"evidence":"entra:4"}
          ],
          "relationships": [
            {"id":"link-a","from":"ad-a","to":"entra-a","kind":"hybrid_link","status":"observed","evidence":"links:1"},
            {"id":"link-b","from":"ad-a","to":"entra-b","kind":"hybrid_link","status":"observed","evidence":"links:2"},
            {"id":"link-c","from":"ad-b","to":"entra-d","kind":"hybrid_link","status":"observed","evidence":"links:3"}
          ]
        }"#;
        let snapshot = Import::parse(input, Limits::default()).unwrap().snapshot;
        let assessment = assess(&snapshot, &Policy::default()).unwrap();
        let summary = assessment.summary.hybrid_evidence.unwrap();
        assert_eq!(summary.unique_sid_pairs, 1);
        assert_eq!(summary.ambiguous_sids, 1);
        assert_eq!(summary.links_with_matching_sids, 1);
        assert_eq!(summary.links_with_conflicting_sids, 1);
        assert_eq!(summary.links_without_corroborating_sids, 1);
        assert_eq!(assessment.findings.len(), 1);
        assert_eq!(assessment.findings[0].rule, RuleId::HybridSidConflict);
        assert_eq!(assessment.findings[0].evidence[1], "link-b: links:2");

        let mut older_result =
            serde_json::to_value(assess(&snapshot, &Policy::default()).unwrap()).unwrap();
        older_result["summary"]
            .as_object_mut()
            .unwrap()
            .remove("hybrid_evidence");
        let restored: crate::analysis::Assessment = serde_json::from_value(older_result).unwrap();
        assert!(restored.summary.hybrid_evidence.is_none());

        let mut snapshot = snapshot;
        for entity in &mut snapshot.entities {
            let key = match entity.id.as_str() {
                "ad-a" => "directory_object_id",
                "entra-a" => "on_premises_security_identifier",
                _ => continue,
            };
            entity
                .properties
                .insert(key.into(), "S-1-5-21-100-4294967296".into());
        }
        let unsupported = assess(&snapshot, &Policy::default())
            .unwrap()
            .summary
            .hybrid_evidence
            .unwrap();
        assert_eq!(unsupported.unique_sid_pairs, 0);
        assert_eq!(unsupported.links_with_matching_sids, 0);
        assert_eq!(unsupported.links_with_conflicting_sids, 0);
        for entity in &mut snapshot.entities {
            entity.properties.clear();
        }
        let unknown = assess(&snapshot, &Policy::default()).unwrap();
        assert!(unknown.summary.hybrid_evidence.is_none());
        let json = serde_json::to_value(unknown).unwrap();
        assert!(json["summary"].get("hybrid_evidence").is_none());
    }
}
