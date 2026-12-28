# Offline Entra inventory bundle v1

An Entra bundle combines authorized Microsoft Graph v1.0 user, group, application and service principal inventories from one declared tenant. ADPath validates the whole bundle before producing one [native snapshot](DATA_MODEL.md). The importer uses the existing single-collection adapters.

## Archive layout

| Required root file | Contents |
| --- | --- |
| `manifest.json` | Bundle metadata and counts |
| `users.json` | `microsoft_graph_v1_users` envelope |
| `groups.json` | `microsoft_graph_v1_groups` envelope |
| `applications.json` | `microsoft_graph_v1_applications` envelope |
| `service_principals.json` | `microsoft_graph_v1_service_principals` envelope |

Use these exact case-sensitive names. Each must occur once. Directories, extra members, encrypted members and special files are rejected. Use stored or deflate compression. The importer checks headers and entry lengths and never extracts files to disk. Both the uploaded byte count and the sum of the expanded member sizes must fit `Limits.bytes`. Every raw source record counts against `Limits.entities`, including repeated records. The default limits are 32 MiB and 100,000 records.

## Manifest and member metadata

```json
{
  "format": "adpath_entra_bundle_v1",
  "id": "nexus-entra-inventory",
  "name": "NexusCorp Entra inventory",
  "captured_at": "2026-01-01T00:10:00Z",
  "source": "Fictional NexusCorp Graph inventory",
  "tenant_id": "nexus-tenant",
  "collections": {
    "users": { "pages": 2, "records": 2 },
    "groups": { "pages": 1, "records": 1 },
    "applications": { "pages": 1, "records": 1 },
    "service_principals": { "pages": 1, "records": 2 }
  }
}
```

All fields are required. `format` versions the bundle. The manifest's `id`, `name`, `captured_at` and `source` become the corresponding snapshot fields. IDs use the native ID syntax. Names and source labels have limits of 200 and 1,000 bytes, respectively. Each member uses the [Graph inventory envelope](DATA_MODEL.md#entra-user-inventory-adapter) with its own export `id`, `name`, RFC 3339 `captured_at`, `source`, `tenant_id` and original Graph `pages` in collection order. The member tenant must exactly equal the manifest tenant. Each member capture time must be at or before the manifest time. Successful sign-in activity must be at or before that member's capture time.

Count source pages and raw records before packaging. Each collection needs at least one page, including an empty final response for a collection with zero records. Both counts must agree with the enclosed pages. The adapters check the v1.0 collection context, require a nonempty paging marker on every nonfinal page, and require the final page to end the sequence. ADPath never fetches a paging link. These checks validate the supplied sequence and declarations. The importer cannot verify that an export was unfiltered, that the pages came from the declared tenant, or that collections were captured atomically.

## Normalization and evidence

- The tenant and Graph object `id` determine the normalized entity ID `entra:<tenant_id>:<id>`. `appId` is kept as `application_client_id`. Application registrations and service principals with the same client ID remain separate objects. A service principal's `appOwnerOrganizationId` describes application ownership and may refer to a different tenant.
- Every retained entity references its member filename, export ID and capture time, collection, one-based page and row, and directory object ID. Identical normalized records for the same object in one collection retain the first source location in page order. Differences in normalized fields or reuse of an object ID across collections reject the bundle. Unmapped fields do not participate in duplicate comparison.
- The result has zero relationships. The inventories do not establish membership, ownership edges, privilege, grants or hybrid links. Credential and permission-manifest fields stay outside the normalized inventory.
- Entities are sorted by normalized ID. ZIP member order has no effect on the normalized snapshot. The preview's SHA-256 always describes the exact submitted archive, so repackaging can change the digest and the byte count.

## Errors

In the CLI, bundle diagnostics include the stable code. In the REST API, the existing `error.code` and `error.message` fields carry the code and a human-readable explanation. An invalid bundle yields no preview or partial snapshot.

| Code | HTTP | Meaning |
| --- | --- | --- |
| `entra_bundle_archive` | 400 | Recognized bundle with missing, additional, duplicate, unreadable or disallowed ZIP entries |
| `entra_bundle_manifest` | 400 | Unsupported version, malformed manifest or invalid manifest metadata |
| `entra_bundle_member` | 400 | Malformed member, unexpected collection or record type, invalid page context or paging markers, or invalid timestamps or record fields |
| `entra_bundle_tenant_mismatch` | 400 | Member `tenant_id` differs from the manifest |
| `entra_bundle_incomplete_collection` | 400 | Missing pages or mismatch in the declared page or record counts |
| `entra_bundle_conflicting_duplicate` | 400 | Same directory object ID has conflicting observations or occurs in different collections |
| `resource_limit` | 413 | Submitted or expanded bytes, raw record count or another import limit exceeded |

An archive that cannot be opened or lacks the bundle marker `manifest.json` follows the general ZIP error handling. The importer reports the first rejection encountered.

## Try the synthetic fixture

From the repository root with a locally built ADPath binary and the `zip` utility installed:

```sh
repo_dir=$PWD
bundle_dir=$(mktemp -d)
cd "$repo_dir/tests/fixtures/entra-bundle-v1"
zip -q "$bundle_dir/nexus-entra.zip" manifest.json users.json groups.json applications.json service_principals.json
"$repo_dir/target/debug/adpath" --database "$bundle_dir/demo.sqlite" import --input "$bundle_dir/nexus-entra.zip" --preview
```

The expected preview has format `adpath_entra_bundle_v1`, six entities and zero relationships. The integrated REST preview and import endpoints accept `Content-Type: application/zip`.
