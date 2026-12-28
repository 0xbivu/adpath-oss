use std::collections::{BTreeMap, BTreeSet, VecDeque};

use petgraph::{algo::kosaraju_scc, graph::DiGraph, unionfind::UnionFind};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::model::{
    Criticality, EntityKind, Environment, Relationship, RelationshipKind, Snapshot, ValidationError,
};

pub struct Graph<'a> {
    snapshot: &'a Snapshot,
    nodes: BTreeMap<&'a str, usize>,
    outgoing: Vec<Vec<(usize, usize)>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SearchOptions {
    pub max_depth: usize,
    pub max_paths: usize,
    pub max_work: usize,
    pub kinds: Vec<RelationshipKind>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_paths: 5,
            max_work: 25_000,
            kinds: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ReachabilityOptions {
    pub max_depth: usize,
    pub max_results: usize,
    pub max_work: usize,
    pub kinds: Vec<RelationshipKind>,
    pub high_value_only: bool,
}

impl Default for ReachabilityOptions {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_results: 200,
            max_work: 25_000,
            kinds: Vec::new(),
            high_value_only: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AccessPath {
    pub entities: Vec<String>,
    pub relationships: Vec<Relationship>,
}

#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct SearchResult {
    pub paths: Vec<AccessPath>,
    pub examined_edges: usize,
    pub complete: bool,
    pub limits_reached: Vec<&'static str>,
}

struct SearchStep {
    node: usize,
    parent: Option<(usize, usize)>,
    depth: usize,
}

impl<'a> Graph<'a> {
    /// Builds a graph from a validated snapshot.
    pub fn new(snapshot: &'a Snapshot) -> Self {
        let nodes: BTreeMap<_, _> = snapshot
            .entities
            .iter()
            .enumerate()
            .map(|(index, entity)| (entity.id.as_str(), index))
            .collect();
        let mut outgoing = vec![Vec::new(); nodes.len()];
        for (index, edge) in snapshot
            .relationships
            .iter()
            .enumerate()
            .filter(|(_, edge)| edge.models_access())
        {
            outgoing[nodes[edge.from.as_str()]].push((nodes[edge.to.as_str()], index));
        }
        Self {
            snapshot,
            nodes,
            outgoing,
        }
    }

    pub fn paths(
        &self,
        from: &str,
        to: &str,
        options: &SearchOptions,
    ) -> Result<SearchResult, ValidationError> {
        if !(1..=50).contains(&options.max_paths) {
            return Err(ValidationError::Invalid("path count must be 1–50".into()));
        }
        let kinds = Self::validate_traversal(options.max_depth, options.max_work, &options.kinds)?;
        let start = self.index(from)?;
        let target = self.index(to)?;
        if start == target {
            return Err(ValidationError::Invalid(
                "choose distinct start and target identities".into(),
            ));
        }

        let mut steps = vec![SearchStep {
            node: start,
            parent: None,
            depth: 0,
        }];
        let mut queue = VecDeque::from([0]);
        let mut paths = Vec::new();
        let mut examined_edges = 0;
        let mut limits_reached = BTreeSet::new();

        'search: while let Some(current) = queue.pop_front() {
            for &(next, edge_index) in &self.outgoing[steps[current].node] {
                if examined_edges == options.max_work {
                    limits_reached.insert("work");
                    break 'search;
                }
                examined_edges += 1;
                let edge = &self.snapshot.relationships[edge_index];
                let depth = steps[current].depth;
                if !self.traversable(start, depth, edge.kind, &kinds)
                    || (next != target && edge.kind != RelationshipKind::MemberOf)
                    || Self::has_ancestor(&steps, current, next)
                {
                    continue;
                }

                if depth == options.max_depth {
                    limits_reached.insert("depth");
                    continue;
                }
                let depth = depth + 1;
                steps.push(SearchStep {
                    node: next,
                    parent: Some((current, edge_index)),
                    depth,
                });
                let index = steps.len() - 1;
                if next == target {
                    if paths.len() == options.max_paths {
                        limits_reached.insert("paths");
                        break 'search;
                    }
                    paths.push(self.materialize(&steps, index));
                } else {
                    queue.push_back(index);
                }
            }
        }

        Ok(SearchResult {
            paths,
            examined_edges,
            complete: limits_reached.is_empty(),
            limits_reached: limits_reached.into_iter().collect(),
        })
    }

    /// Returns one shortest recorded trace per reachable destination.
    pub fn reachable(
        &self,
        from: &str,
        options: &ReachabilityOptions,
    ) -> Result<SearchResult, ValidationError> {
        if !(1..=1_000).contains(&options.max_results) {
            return Err(ValidationError::Invalid(
                "reachability results must be 1–1,000".into(),
            ));
        }
        let start = self.index(from)?;
        let kinds = Self::validate_traversal(options.max_depth, options.max_work, &options.kinds)?;
        let mut seen = vec![false; self.nodes.len()];
        seen[start] = true;
        let mut steps = vec![SearchStep {
            node: start,
            depth: 0,
            parent: None,
        }];
        let mut queue = VecDeque::from([0]);
        let mut paths = Vec::new();
        let mut examined_edges = 0;
        let mut limits_reached = BTreeSet::new();

        'search: while let Some(current) = queue.pop_front() {
            let depth = steps[current].depth;
            for &(next, edge_index) in &self.outgoing[steps[current].node] {
                if examined_edges == options.max_work {
                    limits_reached.insert("work");
                    break 'search;
                }
                examined_edges += 1;
                let edge = &self.snapshot.relationships[edge_index];
                if seen[next] || !self.traversable(start, depth, edge.kind, &kinds) {
                    continue;
                }
                if depth == options.max_depth {
                    limits_reached.insert("depth");
                    continue;
                }

                seen[next] = true;
                let index = steps.len();
                steps.push(SearchStep {
                    node: next,
                    depth: depth + 1,
                    parent: Some((current, edge_index)),
                });
                if edge.kind == RelationshipKind::MemberOf {
                    queue.push_back(index);
                }
                let entity = &self.snapshot.entities[next];
                let is_high_value = entity.privileged == Some(true)
                    || matches!(
                        entity.criticality,
                        Criticality::High | Criticality::Critical
                    );
                if !options.high_value_only || is_high_value {
                    if paths.len() == options.max_results {
                        limits_reached.insert("results");
                        break 'search;
                    }
                    paths.push(self.materialize(&steps, index));
                }
            }
        }

        Ok(SearchResult {
            paths,
            examined_edges,
            complete: limits_reached.is_empty(),
            limits_reached: limits_reached.into_iter().collect(),
        })
    }

    pub fn membership_cycles(&self) -> Vec<Vec<String>> {
        let mut membership = DiGraph::<&str, ()>::new();
        let index: Vec<_> = self
            .snapshot
            .entities
            .iter()
            .map(|entity| membership.add_node(&entity.id))
            .collect();
        for (from, edges) in self.outgoing.iter().enumerate() {
            for &(to, edge) in edges {
                if self.snapshot.relationships[edge].kind == RelationshipKind::MemberOf {
                    membership.add_edge(index[from], index[to], ());
                }
            }
        }
        let mut cycles: Vec<Vec<_>> = kosaraju_scc(&membership)
            .into_iter()
            .filter(|group| group.len() > 1 || membership.contains_edge(group[0], group[0]))
            .map(|group| {
                let mut ids: Vec<_> = group
                    .into_iter()
                    .map(|node| membership[node].to_owned())
                    .collect();
                ids.sort_unstable();
                ids
            })
            .collect();
        cycles.sort_unstable();
        cycles
    }

    pub fn access_components(&self) -> usize {
        let mut groups = UnionFind::new(self.nodes.len());
        for (from, edges) in self.outgoing.iter().enumerate() {
            for &(to, _) in edges {
                groups.union(from, to);
            }
        }
        (0..self.nodes.len())
            .filter(|&index| groups.find(index) == index)
            .count()
    }

    pub fn transitive_groups(
        &self,
        from: &str,
        max_work: usize,
    ) -> Result<(Vec<String>, bool), ValidationError> {
        if !(1..=500_000).contains(&max_work) {
            return Err(ValidationError::Invalid("work must be 1–500,000".into()));
        }
        let start = self.index(from)?;
        let mut seen = BTreeSet::from([start]);
        let mut groups = BTreeSet::new();
        let mut queue = VecDeque::from([start]);
        let mut work = 0;
        while let Some(current) = queue.pop_front() {
            for &(next, edge) in &self.outgoing[current] {
                if work == max_work {
                    return Ok((groups.into_iter().collect(), false));
                }
                work += 1;
                if self.snapshot.relationships[edge].kind == RelationshipKind::MemberOf
                    && seen.insert(next)
                {
                    let entity = &self.snapshot.entities[next];
                    debug_assert_eq!(entity.kind, EntityKind::Group);
                    groups.insert(entity.id.clone());
                    queue.push_back(next);
                }
            }
        }
        Ok((groups.into_iter().collect(), true))
    }

    fn validate_traversal(
        max_depth: usize,
        max_work: usize,
        kinds: &[RelationshipKind],
    ) -> Result<BTreeSet<RelationshipKind>, ValidationError> {
        if !(1..=64).contains(&max_depth) || !(1..=500_000).contains(&max_work) {
            return Err(ValidationError::Invalid(
                "search limits must be depth 1–64 and work 1–500,000".into(),
            ));
        }
        let kinds: BTreeSet<_> = kinds.iter().copied().collect();
        if kinds.iter().any(|kind| {
            !matches!(
                kind,
                RelationshipKind::MemberOf
                    | RelationshipKind::RoleAssignment
                    | RelationshipKind::Administers
            )
        }) {
            return Err(ValidationError::Invalid(
                "only membership, role assignment and administration can appear in access paths"
                    .into(),
            ));
        }
        Ok(kinds)
    }

    fn traversable(
        &self,
        start: usize,
        depth: usize,
        kind: RelationshipKind,
        kinds: &BTreeSet<RelationshipKind>,
    ) -> bool {
        if !kinds.is_empty() && !kinds.contains(&kind) {
            return false;
        }
        let source = &self.snapshot.entities[start];
        if source.environment != Environment::EntraId {
            return true;
        }
        match kind {
            RelationshipKind::Administers => depth == 0,
            RelationshipKind::RoleAssignment => {
                depth == 0 || (depth == 1 && source.kind == EntityKind::User)
            }
            _ => true,
        }
    }

    fn index(&self, id: &str) -> Result<usize, ValidationError> {
        self.nodes
            .get(id)
            .copied()
            .ok_or_else(|| ValidationError::Invalid(format!("unknown entity {id}")))
    }

    fn has_ancestor(steps: &[SearchStep], mut current: usize, next: usize) -> bool {
        loop {
            if steps[current].node == next {
                return true;
            }
            match steps[current].parent {
                Some((parent, _)) => current = parent,
                None => return false,
            }
        }
    }

    fn materialize(&self, steps: &[SearchStep], mut current: usize) -> AccessPath {
        let mut entities = vec![self.snapshot.entities[steps[current].node].id.clone()];
        let mut relationships = Vec::new();
        while let Some((parent, edge)) = steps[current].parent {
            relationships.push(self.snapshot.relationships[edge].clone());
            current = parent;
            entities.push(self.snapshot.entities[steps[current].node].id.clone());
        }
        entities.reverse();
        relationships.reverse();
        AccessPath {
            entities,
            relationships,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::Import;

    #[test]
    fn entra_role_access_uses_direct_membership_only() {
        let data = br#"{
          "schema_version": 1, "id": "entra-demo", "name": "Entra test",
          "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic",
          "entities": [
            {"id":"direct","name":"Direct","kind":"user","environment":"entra_id","authority":"test","evidence":"users:1"},
            {"id":"nested","name":"Nested","kind":"user","environment":"entra_id","authority":"test","evidence":"users:2"},
            {"id":"group-a","name":"A","kind":"group","environment":"entra_id","authority":"test","evidence":"groups:1"},
            {"id":"group-b","name":"B","kind":"group","environment":"entra_id","authority":"test","evidence":"groups:2"},
            {"id":"role","name":"Role","kind":"directory_role","environment":"entra_id","authority":"test","evidence":"roles:1","privileged":true}
          ],
          "relationships": [
            {"id":"r1","from":"direct","to":"group-b","kind":"member_of","status":"observed","evidence":"r:1"},
            {"id":"r2","from":"nested","to":"group-a","kind":"member_of","status":"observed","evidence":"r:2"},
            {"id":"r3","from":"group-a","to":"group-b","kind":"member_of","status":"observed","evidence":"r:3"},
            {"id":"r4","from":"group-b","to":"role","kind":"role_assignment","status":"observed","evidence":"r:4"}
          ]
        }"#;
        let dataset = Import::parse(data, crate::model::Limits::default()).unwrap();
        let graph = Graph::new(&dataset.snapshot);
        let options = SearchOptions::default();
        let direct = graph.paths("direct", "role", &options).unwrap();
        assert_eq!(direct.paths[0].entities, ["direct", "group-b", "role"]);
        assert!(
            graph
                .paths("nested", "role", &options)
                .unwrap()
                .paths
                .is_empty()
        );
        assert!(
            graph
                .paths("group-a", "role", &options)
                .unwrap()
                .paths
                .is_empty()
        );
        assert_eq!(
            graph.transitive_groups("nested", 100).unwrap().0,
            ["group-a", "group-b"]
        );
        let options = ReachabilityOptions {
            high_value_only: true,
            ..ReachabilityOptions::default()
        };
        let result = graph.reachable("direct", &options).unwrap();
        assert_eq!(result.paths[0].entities, ["direct", "group-b", "role"]);
        assert!(result.complete);
        assert!(
            graph
                .reachable("nested", &options)
                .unwrap()
                .paths
                .is_empty()
        );
        let options = ReachabilityOptions {
            max_results: 1,
            ..ReachabilityOptions::default()
        };
        let bounded = graph.reachable("direct", &options).unwrap();
        assert_eq!(bounded.paths.len(), 1);
        assert_eq!(bounded.limits_reached, ["results"]);
    }
}
