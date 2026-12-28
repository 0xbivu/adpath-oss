use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::io::{AsyncBufReadExt, BufReader as AsyncBufReader};

use super::*;
use crate::{
    import::{
        ImportMedia, ImportRecord, StreamError, StreamedImport, decode_entra_bundle,
        decode_native_json, has_export_marker, is_entra_archive,
    },
    model::Limits,
};

const BATCH_ROWS: usize = 128;
const BATCH_BYTES: usize = 1024 * 1024;

pub(crate) enum PreparedImport {
    Preview(Preview),
    Buffered(Import),
    Staged {
        header: StreamedImport,
        entities: File,
        relationships: File,
    },
}

#[derive(Default)]
pub(crate) struct ImportCancellation(pub(crate) Arc<AtomicBool>);

impl Drop for ImportCancellation {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct Cancellable<R> {
    input: R,
    flag: Arc<AtomicBool>,
}

impl<R> Cancellable<R> {
    fn check(&self) -> io::Result<()> {
        if self.flag.load(Ordering::Relaxed) {
            return Err(io::Error::other("import cancelled"));
        }
        Ok(())
    }
}

impl<R: Read> Read for Cancellable<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        self.input.read(buffer)
    }
}

impl<R: Seek> Seek for Cancellable<R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.check()?;
        self.input.seek(position)
    }
}

impl PreparedImport {
    pub(crate) fn read(
        file: File,
        limits: Limits,
        preview_only: bool,
        declared: Option<ImportMedia>,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self> {
        // The complete private spool is immutable while the ZIP decoder seeks.
        let mut reader = BufReader::new(Cancellable {
            input: file,
            flag: cancelled.clone(),
        });
        let mut prefix = Vec::with_capacity(10);
        (&mut reader).take(10).read_to_end(&mut prefix)?;
        reader.rewind()?;
        let actual = ImportMedia::detect(&prefix);
        if declared.is_some_and(|declared| declared != actual) {
            return Err(ValidationError::Import {
                code: "import_media_mismatch",
                message: "The dataset format does not match Content-Type.".into(),
            }
            .into());
        }

        let bundle = actual == ImportMedia::Zip && is_entra_archive(&mut reader)?;
        reader.rewind()?;
        if actual == ImportMedia::Json || bundle {
            let mut output = if preview_only {
                None
            } else {
                Some((
                    BufWriter::new(tempfile::tempfile()?),
                    BufWriter::new(tempfile::tempfile()?),
                ))
            };
            let emit = |record| {
                if cancelled.load(Ordering::Relaxed) {
                    return Err(StoreError::from(io::Error::other("import cancelled")));
                }
                if let Some((entities, relationships)) = &mut output {
                    match record {
                        ImportRecord::Entity(record) => write_stage_row(entities, &record)?,
                        ImportRecord::Relationship(record) => {
                            write_stage_row(relationships, &record)?
                        }
                    }
                }
                Ok(())
            };
            let parsed = if bundle {
                decode_entra_bundle(&mut reader, limits, emit)
            } else {
                decode_native_json(&mut reader, limits, emit)
            };
            match parsed {
                Ok(header) => {
                    return match output {
                        Some((entities, relationships)) => Ok(Self::Staged {
                            header,
                            entities: rewind_stage(entities)?,
                            relationships: rewind_stage(relationships)?,
                        }),
                        None => Ok(Self::Preview(header.preview)),
                    };
                }
                Err(StreamError::Sink(error)) => return Err(error),
                Err(StreamError::Validation(error)) => {
                    drop(output);
                    reader.rewind()?;
                    if bundle || !has_export_marker(&mut reader) {
                        return Err(error.into());
                    }
                    reader.rewind()?;
                }
            }
        }

        // Existing CSV, native ZIP and documented external JSON adapters retain their buffered path.
        let mut input = Vec::new();
        reader
            .take(limits.bytes as u64 + 1)
            .read_to_end(&mut input)?;
        let import = Import::parse(&input, limits)?;
        if preview_only {
            Ok(Self::Preview(import.preview))
        } else {
            Ok(Self::Buffered(import))
        }
    }

    pub(crate) fn preview(self) -> Preview {
        match self {
            Self::Preview(preview) => preview,
            Self::Buffered(import) => import.preview,
            Self::Staged { header, .. } => header.preview,
        }
    }
}

fn write_stage_row(writer: &mut BufWriter<File>, row: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *writer, row)?;
    writer.write_all(b"\n")?;
    Ok(())
}

fn rewind_stage(writer: BufWriter<File>) -> Result<File> {
    let mut file = writer.into_inner().map_err(|error| error.into_error())?;
    file.rewind()?;
    Ok(file)
}

impl Store {
    /// Validate an authorized local file or commit it as one snapshot.
    pub async fn import_file(
        &self,
        project: &str,
        path: &Path,
        limits: Limits,
        preview_only: bool,
    ) -> Result<Preview> {
        let scoped = if preview_only {
            None
        } else {
            Some(self.pin_project(project).await?)
        };
        let path = path.to_owned();
        let cancellation = ImportCancellation::default();
        let flag = cancellation.0.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            if !fs::metadata(&path)?.is_file() {
                return Err(ValidationError::Invalid("input must be a regular file".into()).into());
            }
            let source = Cancellable {
                input: File::open(&path)?,
                flag: flag.clone(),
            };
            let mut spool = tempfile::tempfile()?;
            let size = io::copy(&mut source.take(limits.bytes as u64 + 1), &mut spool)?;
            if size > limits.bytes as u64 {
                return Err(ValidationError::Limit("import size").into());
            }
            spool.rewind()?;
            PreparedImport::read(spool, limits, preview_only, None, flag)
        })
        .await
        .map_err(io::Error::other)??;
        match scoped {
            Some(store) => store.commit_import(project, prepared, None).await,
            None => Ok(prepared.preview()),
        }
    }

    pub(crate) async fn commit_import(
        &self,
        project: &str,
        prepared: PreparedImport,
        actor: Option<&str>,
    ) -> Result<Preview> {
        let (header, entities, relationships) = match prepared {
            PreparedImport::Buffered(import) => {
                self.import_as(project, &import, actor).await?;
                return Ok(import.preview);
            }
            PreparedImport::Staged {
                header,
                entities,
                relationships,
            } => (header, entities, relationships),
            PreparedImport::Preview(_) => {
                return Err(io::Error::other("cannot commit an import preview").into());
            }
        };
        let preview = header.preview;
        let mut transaction = self.pool.begin().await?;
        self.insert_snapshot_header(
            &mut transaction,
            project,
            &preview,
            SnapshotMetadata {
                id: &preview.id,
                name: &preview.name,
                source: &preview.source,
                captured_at: header.captured_at,
            },
            (preview.entities, preview.relationships),
        )
        .await?;
        let mut entity_file = AsyncBufReader::new(tokio::fs::File::from_std(entities));
        let mut read_entities = 0;
        loop {
            let chunk = read_stage_batch(&mut entity_file).await?;
            if chunk.is_empty() {
                break;
            }
            read_entities += chunk.len();
            Self::insert_entity_batch(&mut transaction, project, &preview.id, &chunk).await?;
        }
        let mut edge_file = AsyncBufReader::new(tokio::fs::File::from_std(relationships));
        let mut read_edges = 0;
        loop {
            let chunk = read_stage_batch(&mut edge_file).await?;
            if chunk.is_empty() {
                break;
            }
            read_edges += chunk.len();
            Self::insert_relationship_batch(&mut transaction, project, &preview.id, &chunk).await?;
        }
        if (read_entities, read_edges) != (preview.entities, preview.relationships) {
            return Err(io::Error::other("staged import record counts changed").into());
        }
        access::audit(
            &mut transaction,
            actor,
            "import_snapshot",
            Some(&preview.id),
            Some(project),
        )
        .await?;
        transaction.commit().await?;
        Ok(preview)
    }
}

async fn read_stage_batch<T: DeserializeOwned>(
    input: &mut AsyncBufReader<tokio::fs::File>,
) -> Result<Vec<T>> {
    let mut rows = Vec::with_capacity(BATCH_ROWS);
    let mut line = String::new();
    let mut bytes = 0;
    while rows.len() < BATCH_ROWS && bytes < BATCH_BYTES {
        line.clear();
        let read = input.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        bytes += read;
        rows.push(serde_json::from_str(&line)?);
    }
    Ok(rows)
}
