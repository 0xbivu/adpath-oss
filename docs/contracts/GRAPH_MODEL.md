# Recorded access semantics

Edges point from the principal holding the relation to the group, role or object to which it applies. An access trace follows observed `member_of` edges transitively and can end with an observed `role_assignment` or `administers` edge. Membership targets are groups. Role assignment targets are Entra directory roles. Recorded administration targets are computers, applications or domains with valid same-environment endpoints.

Ownership, trust, containment, delegated permissions, application permissions, unknown edges and hybrid links are visible for review. They convey no traversable access in this implementation. The graph does not infer directory behavior or exploitation. The presence of a path is evidence about supplied assignments and group relationships. Export incompleteness, active group state or external controls may affect interpretation.

Breadth-first exploration returns shortest paths first and stable alternatives by edge ID. Paths are simple and never repeat a node. The response indicates configured depth, path count and examination budgets that limited coverage. Membership cycles are strongly connected components of the observed membership graph. Access component counts use weak connectivity of modeled access edges, including isolated entities.

Entra group nesting is represented as a membership chain. A directory role trace can use direct assignment or one direct non-group membership followed by a recorded group role assignment. It excludes role inheritance through nested groups. Entra administration records are terminal direct grants. The export must distinguish active grants from eligibility and include the applicable authority and scope in its evidence. The graph treats observed grants as supplied by the data owner. [Microsoft Entra group management](https://learn.microsoft.com/en-us/entra/fundamentals/how-to-manage-groups)

The [Entra membership adapter](ENTRA_MEMBERSHIP.md) joins explicit direct membership records to same-tenant inventory objects and preserves their source page and record. It leaves directory role assignments and transitive relations to separate evidence.

## Reachability

The core library exposes bounded breadth-first reachability with one shortest trace per destination. It takes a starting ID, relationship kind filter, maximum depth, maximum reported destinations and maximum examined edges. A high-value filter selects explicitly privileged identities and assets explicitly marked high or critical. Evidence remains attached to each trace. Results disclose `depth`, `results` and `work` limits. A group-membership trace represents membership structure. In Entra, only a direct user-to-group membership can extend to a recorded role grant. This core function is available to the platform adapters for a future REST and CLI operation.

### Exposure change and hypothetical removal

The core comparison interface applies the same reachability options across two validated snapshots. A starting identity absent from one snapshot has no paths in that snapshot. The result uses a null search to disclose that absence. Newly reachable destinations require a complete baseline search or absent baseline identity. Lost destinations require a complete current search or absent current identity. Both sides retain their evidence and completeness flags. Hypothetical changes share the same comparison on a separate graph with the selected relationships removed.
