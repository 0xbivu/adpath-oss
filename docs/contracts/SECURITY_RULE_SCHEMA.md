# Security rule and risk contract

The built-in registry is evaluated against a validated snapshot and a declarative Policy. It has no runtime extension mechanism. Each rule has an ID, integer version, title, environment, required facts, impact, review guidance, remediation, reference and baseline score. Changes to evidence requirements or finding semantics need a rule version review. Source labels identify supplied records. They are strings and must be escaped in reports and interfaces.

Findings include the stable rule ID and version, entity and relationship IDs, explanation, supporting evidence and each scoring factor. Edge findings use the rule ID plus the stable relationship ID. Identity findings use the rule ID plus the stable entity ID. Use exactly the same stable IDs across snapshots for retests.

Risk is the baseline for the rule plus 10 for high or 20 for critical asset designation plus the configured adjustment, clamped to 0–100. Data-quality findings have a score of 0. The severity bands are 90–100 critical, 70–89 high, 40–69 medium, 1–39 low and 0 informational. Confidence is a separate qualitative signal. Stale activity and unknown evidence records have medium confidence. Other matching rules have high confidence in the recorded conditions. A score is ADPath's internal prioritization rather than a CVSS calculation.

Policy accepts a list of disabled registry IDs, a staleness threshold of 1–3650 days and per-rule score adjustments from −30 to 30. The default staleness threshold is 90 days measured against snapshot capture time. Schema and validation reject unknown rule identifiers and policy fields. Independent tests should include an evidence-backed positive case, an explicit negative case and representative missing-evidence cases.

## Sensitive relationships

Recorded delegated permissions, application grants and directory trusts generate separate review findings when the target is explicitly high or critical. A trust must connect distinct directory authorities. A rule describes the observed relationship and rationale for review using the source evidence. It does not infer unrestricted control. A missing criticality designation or unknown relationship status prevents these risk findings. Cross-authority trust, delegated permissions and application permissions remain non-traversable.

The nested privileged-group rule is version 2 and applies to Active Directory. Its evidence requirements retain the explicit standard source and privileged target. Review Entra group relationships according to the independent platform semantics documented in GRAPH_MODEL.md.

## Organization-defined separation of duties

Set the optional policy field `conflicting_access` to an array of objects with `id, first, second`. The last two fields select distinct stable entitlement IDs for groups or directory roles. Each policy ID must be unique. There can be up to 128 configured pairs. A finding requires one identity with both direct observed grants to the selected entitlements. Nested membership, unobserved edges, and absent entitlements do not satisfy this rule. A stable finding ID records the policy pair and subject. Evidence contains both assignments and both entitlement records. The rule considers the higher declared criticality of the two entitlements.

The optional `max_conflict_findings` policy field bounds how many findings this rule produces per run. The default is 10,000 and the supported range is 1–100,000. If a matching result would exceed the configured limit, the run stops with a resource limit error so that partial findings cannot be mistaken for a complete assessment.

The hybrid SID conflict rule requires a supplied observed hybrid link, a decimal AD object SID and a different decimal on-premises SID on its linked Entra object. It reports a data reconciliation finding with both entity records and the link evidence. Missing or malformed SID values produce no conflict finding. Equal SID text is counted separately from pair ambiguity. Display names do not participate in any hybrid identity inference.
