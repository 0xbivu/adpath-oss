# Entra directory role assignment evidence v1

`microsoft_graph_v1_directory_role_assignments` adds tenant-wide directory role assignments from user-provided Microsoft Graph v1.0 JSON pages. The adapter recognizes the directory provider's role definitions and assignments. [List role definitions](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-1.0) · [List role assignments](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0)

## JSON envelope

| Field | Contents |
| --- | --- |
| `format` | `microsoft_graph_v1_directory_role_assignments` |
| `tenant_id` | Tenant declared by the export operator, without a namespace separator |
| `snapshot` | Native v1 Entra inventory with normalized object IDs and optional direct membership evidence. Set its capture timestamp to the final evidence cutoff. |
| `role_definitions` | Collection envelope for `/v1.0/roleManagement/directory/roleDefinitions` |
| `role_assignments` | Collection envelope for `/v1.0/roleManagement/directory/roleAssignments` |

Each collection contains `tenant_id`, the exact base `request_path` without query parameters, RFC 3339 `captured_at`, `page_count`, `record_count` and the original ordered `pages`. The tenant must agree with the base inventory, and collection captures must be at or before the snapshot cutoff. Preserve the public-cloud `@odata.context` for the indicated collection and its paging markers. A nonfinal page needs a nonblank `@odata.nextLink`, and the final page ends the sequence. ADPath reads only the supplied JSON. One final page with an empty `value` represents an empty collection. Coverage is limited to the supplied evidence.

## Normalization

- Base directory objects use exact `entra:<tenant_id>:<directory_object_id>` IDs. Existing typed direct membership records retain their evidence.
- A role definition becomes a `directory_role` entity with ID `entra-role:<tenant_id>:<roleDefinitionId>`. The entity preserves the definition ID, optional template ID and available built-in and assignment availability flags. The model takes privilege classification from the supplied `isPrivileged`. A missing or null value remains unknown, and assignment availability remains role metadata. [Role definition properties](https://learn.microsoft.com/en-us/graph/api/resources/unifiedroledefinition?view=graph-rest-1.0)
- Each assignment needs an opaque record ID, `principalId`, `roleDefinitionId` and `directoryScopeId: "/"`. A supplied legacy `resourceScope` must agree with `"/"`. App scopes must be absent or null. The principal must resolve to a user, service principal, managed identity or role-assignable group in the supplied inventory. A group explicitly marked ineligible is a type conflict. The target resolves by exact definition ID. [Role assignment properties](https://learn.microsoft.com/en-us/graph/api/resources/unifiedroleassignment?view=graph-rest-1.0)
- Accepted assignments produce observed `role_assignment` edges from principal to role. Stable edge IDs use both normalized endpoints. Evidence keeps the request path, capture time, one-based page and row positions and original record ID. It excludes continuation URLs. Eligibility schedules, application permission grants and assignments scoped to a resource or administrative unit are outside v1.

## Rejections and limits

| Error code | Meaning |
| --- | --- |
| `entra_role_schema` | Invalid envelope, malformed required field, or invalid opaque assignment ID |
| `entra_role_scope` | Invalid tenant, source endpoint, capture cutoff, base inventory or assignment scope |
| `entra_role_page` | Inconsistent page counts, record counts, context or paging markers |
| `entra_role_reference` | Principal or role definition missing from the supplied collections |
| `entra_role_type` | Unexpected resource type, deleted role definition or nonprincipal assignee |
| `entra_role_duplicate` | Repeated object, role definition, assignment ID or tenant-wide grant |

Existing byte, entity and relationship limits apply to the combined snapshot. The JSON envelope is decoded within the byte limit and the combined snapshot is validated before persistence. Use `application/json` for HTTP previews and imports. Run `cargo test --locked --test entra_roles` with the [synthetic fixture](../../tests/fixtures/entra-directory-roles-v1.json).
