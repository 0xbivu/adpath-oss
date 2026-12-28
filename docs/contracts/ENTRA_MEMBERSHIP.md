# Direct Entra group membership evidence v1

`microsoft_graph_v1_group_memberships` imports direct memberships from user-provided Microsoft Graph v1.0 `/groups/{id}/members` response pages. It combines those records with a native Entra inventory and produces one validated snapshot. Microsoft describes this endpoint as a direct membership listing and documents limitations on returned service principals and hidden memberships. [Microsoft Graph group members](https://learn.microsoft.com/en-us/graph/api/group-list-members?view=graph-rest-1.0)

## JSON envelope

| Required field | Contents |
| --- | --- |
| `format` | `microsoft_graph_v1_group_memberships` |
| `tenant_id` | Tenant declared by the export operator. It must match the inventory and each collection. |
| `snapshot` | Native v1 snapshot with the final assessment capture time, source metadata, Entra inventory and an empty `relationships` array |
| `collections` | One or more direct member collections, with a single collection per group |

Each collection contains `tenant_id`, `request_path`, RFC 3339 `captured_at`, `page_count`, `record_count`, and `pages`. Use the exact base path `/v1.0/groups/<directory-object-id>/members` from the original request without query parameters. Set the snapshot capture time to the final evidence cutoff. Every collection must have been captured by that cutoff. Preserve response pages in source order. Counts describe the enclosed pages and raw records. An empty member collection has one final page whose `value` is empty.

This adapter uses the public cloud Graph v1.0 `directoryObjects` response context, including selected-property suffixes. Every nonfinal page needs a nonblank `@odata.nextLink` and the final page ends the sequence. The importer reads JSON locally and never follows the links. Tenant and endpoint declarations come from the export operator. The supplied pages do not establish directory-wide completeness or provide independent proof of the live tenant.

## Relationship semantics

- Each endpoint must exist in the supplied inventory by exact `directory_object_id`. The inventory entity's normalized ID is `entra:<tenant_id>:<directory_object_id>`. A display name or an application client ID cannot identify an endpoint.
- Targets must be groups. Member types supported in v1 are users, groups, service principals and managed identities represented by an exact service principal object ID. If Graph returns `@odata.type`, it must agree with the inventory entity. An omitted type uses the inventory's existing classification. The adapter rejects missing objects, unsupported types, self-memberships and repeated records.
- Each accepted record produces one observed `member_of` edge from member to group. Its ID is derived from the two normalized endpoint IDs. Evidence preserves the declared request path, the collection timestamp, the one-based page and record numbers, and the directory object ID. Continuation links are excluded from the evidence. A group nested in another group contributes its one direct edge.
- Inventory-only adapters produce zero relationships. This adapter produces the enclosed direct memberships. The [directory role adapter](ENTRA_DIRECTORY_ROLES.md) can combine a native membership snapshot with separately supplied role definitions and tenant-wide assignments. App permissions, eligibility and transitive listings remain outside this adapter's scope.

## Rejections and limits

| Error code | Meaning |
| --- | --- |
| `entra_membership_schema` | Invalid JSON or membership envelope |
| `entra_membership_scope` | Wrong tenant or inventory scope, a collection after capture, or an unsupported source path |
| `entra_membership_page` | Wrong context, invalid paging sequence, or page and record counts that disagree |
| `entra_membership_reference` | Missing inventory group or member |
| `entra_membership_type` | Unsupported or conflicting member type or self-membership |
| `entra_membership_duplicate` | Repeated inventory object, group collection or member record |

The existing upload, entity and relationship limits apply across the import. The whole JSON envelope is decoded within the input byte limit and validated before persistence. The REST endpoint accepts it as `application/json`. Verify with the [synthetic fixture](../../tests/fixtures/entra-membership-v1.json) and `cargo test --locked --test entra_membership`.
