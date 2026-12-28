mod archive;
mod entra_bundle;
mod entra_inventory;
mod entra_membership;
mod entra_roles;
mod native_csv;
mod sharphound;
mod stream;

use std::{
    io::{Read, Seek},
    path::Path,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use utoipa::ToSchema;

use crate::model::{Limits, Snapshot, ValidationError};
pub use stream::{
    ImportRecord, StreamError, StreamedImport, decode_entra_bundle, decode_native_json,
};

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Preview {
    pub id: String,
    pub name: String,
    pub source: String,
    pub format: String,
    pub sha256: String,
    pub input_bytes: usize,
    pub entities: usize,
    pub relationships: usize,
}

#[derive(Debug)]
pub struct Import {
    pub snapshot: Snapshot,
    pub preview: Preview,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImportMedia {
    Json,
    Csv,
    Zip,
}

impl ImportMedia {
    pub(crate) fn detect(input: &[u8]) -> Self {
        let content = strip_bom(input);
        if content.starts_with(b"PK\x03\x04") || content.starts_with(b"PK\x05\x06") {
            Self::Zip
        } else if content.starts_with(b"record,") {
            Self::Csv
        } else {
            Self::Json
        }
    }
}

pub(crate) fn is_entra_archive(input: impl Read + Seek) -> Result<bool, ValidationError> {
    archive::open(input).map(|archive| entra_bundle::recognizes(&archive))
}

pub(crate) fn has_export_marker(input: impl Read) -> bool {
    #[derive(Deserialize)]
    struct Marker {
        #[serde(rename = "format")]
        _format: String,
    }
    stream::json_reader(input)
        .and_then(serde_json::from_reader::<_, Marker>)
        .is_ok()
}

impl Import {
    pub fn parse(input: &[u8], limits: Limits) -> Result<Self, ValidationError> {
        if input.len() > limits.bytes {
            return Err(ValidationError::Limit("import size"));
        }
        let content = strip_bom(input);
        let (mut snapshot, format) = match ImportMedia::detect(input) {
            ImportMedia::Zip => {
                let mut archive = archive::open(std::io::Cursor::new(content))?;
                if entra_bundle::recognizes(&archive) {
                    (
                        entra_bundle::parse(&mut archive, limits)?,
                        entra_bundle::FORMAT,
                    )
                } else {
                    archive::validate(&mut archive, 1)?;
                    let mut remaining = limits.bytes;
                    let bytes = archive::read(&mut archive, "snapshot.json", &mut remaining)?;
                    (parse_json(strip_bom(&bytes))?, "adpath_zip_v1")
                }
            }
            ImportMedia::Csv => (native_csv::parse(content, limits)?, "adpath_csv_v1"),
            ImportMedia::Json => parse_export(content, limits)?,
        };
        snapshot.validate(limits).map_err(|error| {
            if format == entra_bundle::FORMAT {
                entra_bundle::record_error(error)
            } else {
                error
            }
        })?;
        let preview = Preview {
            id: snapshot.id.clone(),
            name: snapshot.name.clone(),
            source: snapshot.source.clone(),
            format: format.into(),
            sha256: format!("{:x}", Sha256::digest(input)),
            input_bytes: input.len(),
            entities: snapshot.entities.len(),
            relationships: snapshot.relationships.len(),
        };
        Ok(Self { snapshot, preview })
    }
}

fn strip_bom(input: &[u8]) -> &[u8] {
    input.strip_prefix(b"\xef\xbb\xbf").unwrap_or(input)
}

fn parse_json(content: &[u8]) -> Result<Snapshot, ValidationError> {
    serde_json::from_slice(content)
        .map_err(|error| ValidationError::Invalid(format!("invalid native JSON: {error}")))
}

fn parse_export(
    content: &[u8],
    limits: Limits,
) -> Result<(Snapshot, &'static str), ValidationError> {
    #[derive(Deserialize)]
    struct ExportMarker {
        format: String,
    }

    match serde_json::from_slice::<Snapshot>(content) {
        Ok(snapshot) => Ok((snapshot, "adpath_json_v1")),
        Err(native_error) => match serde_json::from_slice::<ExportMarker>(content) {
            Ok(marker)
                if matches!(
                    marker.format.as_str(),
                    "microsoft_graph_v1_users"
                        | "microsoft_graph_v1_groups"
                        | "microsoft_graph_v1_applications"
                        | "microsoft_graph_v1_service_principals"
                ) =>
            {
                entra_inventory::parse(content, limits)
            }
            Ok(marker) if marker.format == "sharphound_v6_memberships" => Ok((
                sharphound::parse(content, limits)?,
                "sharphound_v6_memberships",
            )),
            Ok(marker) if marker.format == entra_membership::FORMAT => Ok((
                entra_membership::parse(content, limits)?,
                entra_membership::FORMAT,
            )),
            Ok(marker) if marker.format == entra_roles::FORMAT => {
                Ok((entra_roles::parse(content, limits)?, entra_roles::FORMAT))
            }
            Ok(_) => Err(ValidationError::Invalid(
                "unsupported dataset export format".into(),
            )),
            Err(_) => Err(ValidationError::Invalid(format!(
                "invalid native JSON: {native_error}"
            ))),
        },
    }
}

pub async fn read_bounded(path: &Path, limit: usize) -> anyhow::Result<Vec<u8>> {
    if !tokio::fs::metadata(path).await?.is_file() {
        anyhow::bail!("input must be a regular file");
    }
    let file = tokio::fs::File::open(path).await?;
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data).await?;
    if data.len() > limit {
        return Err(ValidationError::Limit("input size").into());
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    use super::*;

    const NATIVE: &[u8] = br#"{
        "schema_version": 1, "id": "csv-demo", "name": "Nexus test",
        "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic",
        "entities": [
          {"id":"test.user","name":"Example, User","kind":"user","environment":"active_directory",
           "authority":"example.test","enabled":true,"evidence":"users:1"},
          {"id":"test.group","name":"Example Group","kind":"group","environment":"active_directory",
           "authority":"example.test","privileged":true,"evidence":"groups:1"}],
        "relationships": [
          {"id":"test.edge","kind":"member_of","from":"test.user","to":"test.group",
           "status":"observed","evidence":"membership:1"}]
    }"#;

    fn archive(name: &str, data: &[u8]) -> Vec<u8> {
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file(
                name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
        archive.write_all(data).unwrap();
        archive.finish().unwrap().into_inner()
    }

    #[test]
    fn native_formats_normalize_to_the_same_snapshot() {
        let mut writer = csv::Writer::from_writer(Vec::new());
        writer.write_record(native_csv::HEADER.split(',')).unwrap();
        writer
            .write_record([
                "snapshot",
                "csv-demo",
                "Nexus test",
                "2026-01-01T00:00:00Z",
                "synthetic",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
            ])
            .unwrap();
        writer
            .write_record([
                "entity",
                "test.user",
                "Example, User",
                "",
                "",
                "user",
                "active_directory",
                "example.test",
                "",
                "",
                "",
                "users:1",
                "",
                "",
                "",
                "true",
                "",
            ])
            .unwrap();
        writer
            .write_record([
                "entity",
                "test.group",
                "Example Group",
                "",
                "",
                "group",
                "active_directory",
                "example.test",
                "",
                "",
                "",
                "groups:1",
                "",
                "true",
                "",
                "",
                "",
            ])
            .unwrap();
        writer
            .write_record([
                "relationship",
                "test.edge",
                "",
                "",
                "",
                "member_of",
                "",
                "",
                "test.user",
                "test.group",
                "observed",
                "membership:1",
                "",
                "",
                "",
                "",
                "",
            ])
            .unwrap();

        let csv = writer.into_inner().unwrap();
        let zip = archive("snapshot.json", NATIVE);
        let native = Import::parse(NATIVE, Limits::default()).unwrap();
        for (bytes, format) in [(&csv, "adpath_csv_v1"), (&zip, "adpath_zip_v1")] {
            let imported = Import::parse(bytes, Limits::default()).unwrap();
            assert_eq!(imported.snapshot, native.snapshot);
            assert_eq!(imported.preview.format, format);
            assert_ne!(imported.preview.sha256, native.preview.sha256);
        }

        let invalid = String::from_utf8(csv)
            .unwrap()
            .replace("test.group,observed", "missing,observed");
        assert!(matches!(
            Import::parse(invalid.as_bytes(), Limits::default()),
            Err(ValidationError::Invalid(_))
        ));
    }

    #[test]
    fn entra_inventory_keeps_unknown_fields_and_rejects_incomplete_pages() {
        let mut export = serde_json::json!({
            "format": "microsoft_graph_v1_users", "id": "users", "name": "Test inventory",
            "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic", "tenant_id": "tenant-a",
            "pages": [{
                "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#users",
                "value": [
                    {"id": "a", "displayName": "Shared name", "userType": "Guest", "accountEnabled": true,
                     "signInActivity": {"lastSignInDateTime": "2025-12-01T00:00:00Z"}},
                    {"id": "b", "displayName": "Shared name",
                     "signInActivity": {"lastSuccessfulSignInDateTime": "2025-12-01T00:00:00Z"}}
                ]
            }]
        });
        let imported =
            Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()).unwrap();
        assert_eq!(imported.preview.format, "microsoft_graph_v1_users");
        assert_eq!(imported.snapshot.entities.len(), 2);
        let first = &imported.snapshot.entities[0];
        let second = &imported.snapshot.entities[1];
        assert_eq!(first.id, "entra:tenant-a:a");
        assert_eq!(first.guest, Some(true));
        assert_eq!(first.last_activity_at, None);
        assert_eq!(second.enabled, None);
        assert!(second.last_activity_at.is_some());
        assert!(imported.snapshot.relationships.is_empty());
        export["pages"][0]["@odata.nextLink"] = serde_json::json!("opaque");
        assert!(matches!(
            Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()),
            Err(ValidationError::Invalid(_))
        ));
    }

    #[test]
    fn entra_group_inventory_preserves_eligibility_as_a_property() {
        let mut export = serde_json::json!({
            "format":"microsoft_graph_v1_groups", "id":"groups", "name":"Group inventory",
            "captured_at":"2026-01-01T00:00:00Z", "source":"synthetic", "tenant_id":"tenant-a",
            "pages":[{
                "@odata.context":"https://graph.microsoft.com/v1.0/$metadata#groups(id,displayName,isAssignableToRole)",
                "value":[{
                    "id":"group-a","displayName":"Synchronized group","onPremisesSecurityIdentifier":"S-1-5-21-100-2000",
                    "securityEnabled":true,"mailEnabled":false,"isAssignableToRole":true,
                    "groupTypes":["Unified","DynamicMembership","Unified"]
                }]
            }]
        });
        let imported =
            Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()).unwrap();
        assert_eq!(imported.preview.format, "microsoft_graph_v1_groups");
        let group = &imported.snapshot.entities[0];
        assert_eq!(group.kind, crate::model::EntityKind::Group);
        assert_eq!(group.properties["assignable_to_role"], "true");
        assert_eq!(
            group.properties["group_types"],
            "DynamicMembership, Unified"
        );
        assert_eq!(group.privileged, None);
        assert!(imported.snapshot.relationships.is_empty());

        export["pages"][0]["@odata.context"] =
            serde_json::json!("https://graph.microsoft.com/v1.0/$metadata#users");
        assert!(matches!(
            Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()),
            Err(ValidationError::Invalid(_))
        ));
    }

    #[test]
    fn entra_application_and_service_principal_are_distinct_inventory_objects() {
        use crate::model::EntityKind;

        let mut export = serde_json::json!({
            "format": "microsoft_graph_v1_applications", "id": "apps", "name": "Application inventory",
            "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic", "tenant_id": "tenant-a",
            "pages": [{
                "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#applications",
                "value": [{
                    "id": "app-object", "appId": "client-a", "displayName": "Shared label",
                    "signInAudience": "AzureADMyOrg", "accountEnabled": false,
                    "requiredResourceAccess": [{"resourceAppId": "synthetic-api"}],
                    "passwordCredentials": [{"displayName": "synthetic credential placeholder"}]
                }]
            }]
        });
        let parse = |value: &serde_json::Value| {
            Import::parse(&serde_json::to_vec(value).unwrap(), Limits::default())
        };
        let registration = parse(&export).unwrap();
        assert_eq!(
            registration.preview.format,
            "microsoft_graph_v1_applications"
        );
        let application = &registration.snapshot.entities[0];
        assert_eq!(application.kind, EntityKind::Application);
        assert_eq!(application.enabled, None);
        assert_eq!(application.properties.len(), 3);
        assert_eq!(application.properties["sign_in_audience"], "AzureADMyOrg");
        assert!(registration.snapshot.relationships.is_empty());

        export["format"] = serde_json::json!("microsoft_graph_v1_service_principals");
        export["pages"] = serde_json::json!([{
            "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#servicePrincipals(id,appId)",
            "@odata.nextLink": "opaque",
            "value": [{
                "id": "principal-object", "appId": "client-a", "displayName": "Shared label",
                "@odata.type": "#microsoft.graph.servicePrincipal", "appOwnerOrganizationId": "tenant-b",
                "servicePrincipalType": "Application", "accountEnabled": false, "appRoleAssignmentRequired": true
            }]
        }, {
            "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#servicePrincipals(id,appId)",
            "value": [{"id": "managed-object", "servicePrincipalType": "ManagedIdentity"}]
        }]);
        let inventory = parse(&export).unwrap();
        assert_eq!(
            inventory.preview.format,
            "microsoft_graph_v1_service_principals"
        );
        let [managed, principal] = inventory.snapshot.entities.as_slice() else {
            panic!("expected exactly two inventory records");
        };
        assert_eq!(principal.id, "entra:tenant-a:principal-object");
        assert_eq!(principal.authority, "tenant-a");
        assert_eq!(principal.kind, EntityKind::ServicePrincipal);
        assert_ne!(principal.id, application.id);
        assert_eq!(
            principal.properties["application_client_id"],
            application.properties["application_client_id"]
        );
        assert_eq!(principal.enabled, Some(false));
        assert_eq!(principal.privileged, None);
        assert_eq!(
            principal.properties["application_owner_tenant_id"],
            "tenant-b"
        );
        assert_eq!(principal.properties["app_role_assignment_required"], "true");
        assert_eq!(managed.kind, EntityKind::ManagedIdentity);
        assert_eq!(managed.enabled, None);
        assert!(managed.evidence.contains("page 2 record 1"));
        assert!(inventory.snapshot.relationships.is_empty());

        export["pages"][1]["value"][0]["@odata.type"] =
            serde_json::json!("#microsoft.graph.agentIdentityBlueprintPrincipal");
        assert!(matches!(
            parse(&export),
            Err(ValidationError::Invalid(message)) if message.contains("unsupported Microsoft Graph record type")
        ));
    }

    #[test]
    fn sharphound_v6_maps_members_to_groups_with_stable_identity() {
        let mut export = serde_json::json!({
            "format": "sharphound_v6_memberships", "id": "ad-demo", "name": "AD inventory",
            "captured_at": "2026-01-01T00:00:00Z", "source": "synthetic",
            "files": [
                {"meta": {"version":6, "type":"groups", "count":1}, "data":[
                    {"ObjectIdentifier":"S-1-5-21-100-500", "Properties":{"domain":"EXAMPLE.TEST","name":"Group"},
                     "Members":[{"ObjectIdentifier":"s-1-5-21-100-1000","ObjectType":"User"}]}
                ]},
                {"meta":{"version":6, "type":"users", "count":1},"data":[
                    {"ObjectIdentifier":"S-1-5-21-100-1000","Properties":{"domain":"EXAMPLE.TEST","name":"User","enabled":true}}
                ]}
            ]
        });
        let original =
            Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()).unwrap();
        let edge = &original.snapshot.relationships[0];
        assert_eq!(edge.from, "ad:S-1-5-21-100-1000");
        assert_eq!(edge.to, "ad:S-1-5-21-100-500");
        assert_eq!(edge.kind, crate::model::RelationshipKind::MemberOf);
        export["files"].as_array_mut().unwrap().reverse();
        let reordered =
            Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()).unwrap();
        assert_eq!(edge.id, reordered.snapshot.relationships[0].id);
        export["files"][1]["data"][0]["Members"][0]["ObjectType"] = serde_json::json!("Computer");
        assert!(matches!(
            Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()),
            Err(ValidationError::Invalid(_))
        ));
    }

    #[test]
    fn zip_rejects_wrong_entry_name_and_expansion_over_budget() {
        let traversal = archive("../snapshot.json", NATIVE);
        assert!(matches!(
            Import::parse(&traversal, Limits::default()),
            Err(ValidationError::Invalid(_))
        ));
        let compressed = archive("snapshot.json", &[b' '; 16_384]);
        assert!(compressed.len() < 1_024);
        let limits = Limits {
            bytes: 1_024,
            ..Limits::default()
        };
        assert!(matches!(
            Import::parse(&compressed, limits),
            Err(ValidationError::Limit("expanded archive size"))
        ));
    }
}
