# Native snapshot format v1

A snapshot object contains `schema_version: 1, id, name, captured_at, source, entities, relationships`. Capture and activity timestamps are RFC 3339. IDs have 1–128 ASCII letters, digits, hyphens, underscores, dots or colons. Use stable, authority-unique identifiers across snapshots. Names are display text. A project scopes all snapshots, entities, relationships, analyses and reviews.

## Entities

Required fields are `id, name, kind, environment, authority, evidence`. Environment is `active_directory` or `entra_id`. An entity's authority identifies the originating directory/domain/tenant. Evidence is a traceable reference from the export. Types are `user, group, computer, domain, forest, organizational_unit, group_policy, service_account, directory_role, administrative_unit, application, service_principal, managed_identity`.

Optional properties include `criticality` (defaults to `unknown`, other values `standard, high, critical`), `privileged, guest, enabled` (nullable booleans), `last_activity_at` (nullable timestamp), and `properties` (map of strings, default empty). The guest flag is available for Entra users. Omitted boolean flags represent unknown values. Identifiers such as immutable directory object IDs and SIDs can appear in `properties` or be used as IDs when appropriately namespaced.

## Relationships

Fields are `id, from, to, kind, status, evidence`. Types are `member_of, role_assignment, administers, owns, delegated_permission, application_permission, trusts, contains, hybrid_link`. Status is `observed` or `unknown`. Every relationship has a source evidence reference and existing typed endpoints. Hybrid links are explicitly supplied AD-to-Entra user or group links. The importer does not infer a link from matching names. Duplicate IDs and duplicate typed edges fail validation. See GRAPH_MODEL.md for traversal semantics.

## Import adapters under implementation

The CLI detects a native CSV snapshot by its exact header and a native single-member ZIP snapshot by its archive signature. The CSV layout uses a first snapshot metadata row followed by entity and relationship rows. The ZIP format is one regular entry named `snapshot.json`, compressed with stored or deflate compression. Both adapters map into this same v1 normalized model. Duplicate and endpoint validation remain identical. The archive is never extracted to the filesystem.

External export compatibility is declared for specific documented versions after testing. Importing an arbitrary schema with coincidentally matching field names is outside the native adapters' contract.

### CSV v1

Use this exact UTF-8 header in the given order.

```csv
record,id,name,captured_at,source,kind,environment,authority,from,to,status,evidence,criticality,privileged,guest,enabled,last_activity_at
```

The initial `snapshot` row uses `id,name,captured_at,source`. Subsequent `entity` rows use `id,name,kind,environment,authority,evidence` and the optional classification and activity fields. Relationship rows use `relationship` as their record type and require `id,kind,from,to,status,evidence`. Leave unused and unknown fields empty. Enter optional booleans as `true` or `false`. Use normal CSV quoting for values containing commas, line breaks or quotes. Use native JSON when you need the free-form entity properties map.

### ZIP v1

The archive limit applies before decompression and to the expanded snapshot. The importer verifies entry name, compression method, entry size and central-directory consistency. Its provenance digest covers the exact submitted archive bytes. Use the published source format in the preview to confirm interpretation.

The [offline Entra inventory bundle](ENTRA_BUNDLE.md) has its own versioned ZIP layout and combines the four Graph inventory adapters into one native snapshot.

A staged consumer can use the [streaming import boundary](STREAMING_IMPORT.md) to read native JSON records or Entra ZIP collections without constructing a complete snapshot in the decoder.

The separate [Entra group membership adapter](ENTRA_MEMBERSHIP.md) adds evidence-backed direct membership edges to an authorized Entra inventory.

The [Entra directory role assignment adapter](ENTRA_DIRECTORY_ROLES.md) combines that inventory and optional membership evidence with supplied role definitions and tenant-wide assignments. Its role definition IDs have a separate namespace from directory objects.

The [project portability bundle](PROJECT_BUNDLE.md) preserves a project's native snapshots, original source manifests and saved assessment history in a versioned JSON file.

### Entra user inventory adapter

Use an explicit ADPath envelope around authorized Microsoft Graph v1.0 `/users` response pages. Its fields are `format: "microsoft_graph_v1_users", id, name, captured_at, source, tenant_id, pages`. Preserve the original `@odata.context` and any paging marker in each response. The final page must omit `@odata.nextLink`. Supply the pages in source order. ADPath reads those JSON objects locally, never follows URLs and rejects a paging sequence with a missing final page.

The adapter uses `id`, `displayName` or `userPrincipalName`, `accountEnabled`, `userType`, `onPremisesImmutableId`, `onPremisesSecurityIdentifier` and optional `signInActivity.lastSuccessfulSignInDateTime`. It namespaces identities by the declared tenant. Guest and enabled flags reflect the export, and omitted values remain unknown. Successful sign-in is the only activity field mapped. Directory entitlements and hybrid links require separate evidence in a native snapshot. [Microsoft Graph v1.0 users](https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0)

### SharpHound v6 inventory and membership adapter

Use an offline ADPath envelope with `format: "sharphound_v6_memberships", id, name, captured_at, source, files`. Each element of `files` is an unchanged SharpHound JSON object with its `data` and `meta` fields. Supported metadata types are `users, groups, computers, domains, ous, gpos`. Files must use `meta.version: 6` and an accurate `meta.count`. Include the files containing both endpoints of every imported membership.

The adapter uses `ObjectIdentifier`, `Properties.domain`, optional name and enablement fields, and explicit group `Members` records. Member object types must match their inventory entity. Membership points from member to group. The adapter does not infer privilege from an object name or copy external path semantics. Unresolved references, unknown member types and inconsistent metadata cause validation errors. ACLs, local administration, trust mapping, sessions, enrollment and other SharpHound payload fields are outside this adapter's coverage. [SharpHound v6 writer](https://github.com/SpecterOps/SharpHound/blob/4a6ec0f0bc579447f34f553cfd3bedb0b3d4414f/src/Writers/JsonDataWriter.cs)

### Hybrid identifier evidence

Native user or group records can preserve an AD SID in `properties.directory_object_id` and an Entra synchronized on-premises SID in `properties.on_premises_security_identifier`. The assessment recognizes decimal SID text and compares the identifiers across sources. A unique pair requires one record of the same entity kind on each side. Repeated identifiers and object-kind conflicts remain ambiguous. When both directory environments supply SID evidence, assessments report counts of unique pairs and ambiguous SIDs, along with matching, mismatched and unverified explicit hybrid links. These results preserve both identities and do not create a traversable access relationship. [Microsoft Graph users](https://learn.microsoft.com/en-us/graph/api/resources/user/) · [Microsoft Graph groups](https://learn.microsoft.com/en-us/graph/api/resources/group?view=graph-rest-1.0)

For the SID comparison, keep the decimal fields in canonical form without leading zeros. The prefix `S` is accepted regardless of letter case. The distinct SID and authority objects stay separate even when associated by the imported evidence.

### Entra group inventory adapter

Use `format: "microsoft_graph_v1_groups"` with the same metadata and ordered pages as the user-inventory envelope. Supply Microsoft Graph v1.0 `/groups` responses and preserve the group page contexts. The adapter maps the immutable group ID, display name, synchronized SID and available security, mail, role eligibility and group type properties. Eligibility remains metadata. Role grants and membership need their own evidence. [Microsoft Graph v1.0 group listing](https://learn.microsoft.com/en-us/graph/api/group-list?view=graph-rest-1.0)

ADPath's decimal SID comparison requires revision 1, a 32-bit decimal identifier authority and one to fifteen 32-bit subauthorities. Out-of-range values remain visible as imported text and are excluded from corroboration. Windows also defines a hexadecimal authority notation outside this decimal adapter's scope. [Microsoft SID text syntax](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/c92a27b1-c772-4fa7-a432-15df5f1b66a1) · [Microsoft SID packet representation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/f992ad60-0fe4-4b87-9fed-beb478836861)

### Entra application identities

Use the inventory envelope and ordered pages above with `microsoft_graph_v1_applications` for `/applications` and `microsoft_graph_v1_service_principals` for `/servicePrincipals`. The record's object `id` and the declared tenant determine its identity. `appId` is preserved as `application_client_id`, and `signInAudience` is preserved when supplied. An application and a service principal with the same client ID remain distinct inventory objects. [Microsoft Graph v1.0 application listing](https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0)

Service principal records preserve available `accountEnabled`, `appOwnerOrganizationId`, `servicePrincipalType` and `appRoleAssignmentRequired`. A record is classified as a managed identity only when `servicePrincipalType` is `ManagedIdentity`. When an OData type is present it must be the expected base resource type. Separately typed resources such as agent identity blueprint principals are outside this adapter's scope and cause validation to fail. Inventory imports create zero relationships. Privilege and grants require separate evidence. App role definitions, requested permission manifests and credential records are excluded from the normalized inventory. [Microsoft Graph v1.0 service principal listing](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0) · [Service principal resource](https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0)
