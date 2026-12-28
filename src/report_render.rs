use std::{
    env,
    fs::{self, File},
    io::{self, Seek, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    process::Command,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use utoipa::ToSchema;

use crate::{
    report_data::ReportData,
    store::{Store, StoreError},
};

const RENDERER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/report-renderer.mjs"));
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DIAGNOSTIC: u64 = 4096;
const DEADLINE: Duration = Duration::from_secs(150);
const MAX_JS_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Html,
    Pdf,
}

impl Format {
    pub(crate) fn content_type(self) -> &'static str {
        match self {
            Self::Html => "text/html; charset=utf-8",
            Self::Pdf => "application/pdf",
        }
    }

    pub(crate) fn extension(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Pdf => "pdf",
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema, ValueEnum,
)]
pub enum PageSize {
    #[default]
    A4,
    Letter,
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum ReportType {
    #[default]
    Technical,
    Executive,
}

#[derive(Args, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    /// Page size for a formatted report.
    #[arg(long, value_enum, default_value_t)]
    pub page_size: PageSize,
    /// Layout for a formatted report.
    #[arg(long, value_enum, default_value_t)]
    pub report_type: ReportType,
    /// Override the project organization in a formatted report.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    /// Include an assessor display name in a formatted report.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessor: Option<String>,
}

impl Options {
    pub(crate) fn validate(&self) -> std::result::Result<(), &'static str> {
        if [&self.brand, &self.assessor]
            .into_iter()
            .flatten()
            .any(|value| value.encode_utf16().count() > 200)
        {
            return Err("Report brand and assessor must fit within 200 UTF-16 code units.");
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RenderError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{0}")]
    Invalid(&'static str),
    #[error("The report exceeds the renderer's 64 MiB limit.")]
    TooLarge,
    #[error("A formatted report is already being rendered or transferred.")]
    Busy,
    #[error("The local report renderer or its runtime is unavailable.")]
    Unavailable,
    #[error("The local report renderer exceeded its deadline.")]
    Timeout,
    #[error("The local report renderer could not complete the report.")]
    Failed,
}

impl From<io::Error> for RenderError {
    fn from(_: io::Error) -> Self {
        Self::Failed
    }
}

type Result<T> = std::result::Result<T, RenderError>;

#[derive(Clone)]
pub struct Renderer {
    slot: Arc<Semaphore>,
}

impl Default for Renderer {
    fn default() -> Self {
        Self {
            slot: Arc::new(Semaphore::new(1)),
        }
    }
}

#[derive(Serialize)]
struct Request {
    version: u8,
    format: Format,
    run_sequence: i64,
    report_data: ReportData,
    options: Options,
}

pub struct RenderedReport {
    pub(crate) file: tokio::fs::File,
    pub(crate) length: u64,
    pub(crate) sequence: i64,
    _directory: TempDir,
    _permit: OwnedSemaphorePermit,
}

impl Renderer {
    pub async fn render(
        &self,
        store: &Store,
        project: &str,
        dataset: &str,
        sequence: Option<i64>,
        format: Format,
        options: Options,
    ) -> Result<RenderedReport> {
        options.validate().map_err(RenderError::Invalid)?;
        let permit = self
            .slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| RenderError::Busy)?;
        let report_data =
            ReportData::load_for_render(store, project, dataset, sequence, MAX_BYTES as i64)
                .await?;
        store.check_project_instance().await?;
        let sequence = report_data.run.sequence;
        if !(1..=MAX_JS_INTEGER).contains(&sequence) {
            return Err(RenderError::Invalid(
                "The saved run sequence is outside the renderer's supported range.",
            ));
        }
        if RENDERER.is_empty() {
            return Err(RenderError::Unavailable);
        }
        let program = match env::var_os("ADPATH_REPORT_NODE") {
            None => PathBuf::from("node"),
            Some(value) => {
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err(RenderError::Unavailable);
                }
                path
            }
        };
        let request = Request {
            version: 1,
            format,
            run_sequence: sequence,
            report_data,
            options,
        };
        // A detached serialization still holds the render slot and owns its private files.
        let (directory, input, output, permit) = tokio::task::spawn_blocking(move || {
            let directory = tempfile::Builder::new()
                .prefix("adpath-render-")
                .tempdir()?;
            fs::write(directory.path().join("report-renderer.mjs"), RENDERER)?;
            let mut input = tempfile::tempfile_in(directory.path())?;
            write_request(&mut input, &request)?;
            input.rewind()?;
            let output = tempfile::tempfile_in(directory.path())?;
            Ok::<_, RenderError>((directory, input, output, permit))
        })
        .await
        .map_err(|_| RenderError::Failed)??;
        let command = renderer_command(&program, &directory.path().canonicalize()?, input);
        let mut file = tokio::fs::File::from_std(output);
        let length = run_renderer(command, &mut file, format, DEADLINE).await?;
        Ok(RenderedReport {
            file,
            length,
            sequence,
            _directory: directory,
            _permit: permit,
        })
    }
}

impl RenderedReport {
    pub async fn write(self, destination: Option<&Path>) -> io::Result<()> {
        let destination = destination.map(Path::to_owned);
        let mut source = self.file.into_std().await;
        let private_files = (self._directory, self._permit);
        tokio::task::spawn_blocking(move || {
            let _guard = private_files;
            match destination {
                Some(destination) => {
                    let parent = destination
                        .parent()
                        .filter(|path| !path.as_os_str().is_empty());
                    let mut output =
                        tempfile::NamedTempFile::new_in(parent.unwrap_or_else(|| Path::new(".")))?;
                    io::copy(&mut source, output.as_file_mut())?;
                    output.as_file().sync_all()?;
                    output
                        .persist_noclobber(destination)
                        .map_err(|error| error.error)?;
                }
                None => {
                    let mut output = io::stdout().lock();
                    io::copy(&mut source, &mut output)?;
                    output.flush()?;
                }
            }
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }
}

fn renderer_command(program: &Path, directory: &Path, input: File) -> Command {
    let mut command = Command::new(program);
    command
        .arg(directory.join("report-renderer.mjs"))
        .current_dir(directory)
        .env_clear()
        .env("TMPDIR", directory)
        .env("TEMP", directory)
        .env("TMP", directory)
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for key in [
        "PATH",
        "SystemRoot",
        "ADPATH_REPORT_CHROMIUM",
        "ADPATH_REPORT_BWRAP",
        "ADPATH_REPORT_TIMEOUT_MS",
    ] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

async fn run_renderer(
    mut command: Command,
    output: &mut tokio::fs::File,
    format: Format,
    deadline: Duration,
) -> Result<u64> {
    let mut child = command.spawn().map_err(|error| match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => RenderError::Unavailable,
        _ => RenderError::Failed,
    })?;
    let stdout = child.stdout.take().ok_or(RenderError::Failed)?;
    let stderr = child.stderr.take().ok_or(RenderError::Failed)?;
    let result = tokio::time::timeout(deadline, async {
        let capture_output = async {
            let length = tokio::io::copy(&mut stdout.take(MAX_BYTES + 1), output).await?;
            if length > MAX_BYTES {
                return Err(RenderError::TooLarge);
            }
            output.flush().await?;
            Ok(length)
        };
        let capture_diagnostic = async {
            let mut diagnostic = Vec::new();
            stderr
                .take(MAX_DIAGNOSTIC + 1)
                .read_to_end(&mut diagnostic)
                .await?;
            if diagnostic.len() as u64 > MAX_DIAGNOSTIC {
                return Err(RenderError::Failed);
            }
            Ok(diagnostic)
        };
        let (length, diagnostic) = tokio::try_join!(capture_output, capture_diagnostic)?;
        if !child.wait().await?.success() {
            return Err(renderer_error(&diagnostic));
        }
        if length == 0 {
            return Err(RenderError::Failed);
        }
        output.rewind().await?;
        if matches!(format, Format::Pdf) {
            let mut header = [0; 5];
            output.read_exact(&mut header).await?;
            if &header != b"%PDF-" {
                return Err(RenderError::Failed);
            }
            output.rewind().await?;
        }
        Ok(length)
    })
    .await
    .unwrap_or(Err(RenderError::Timeout));
    if result.is_err() {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.kill()).await;
    }
    result
}

fn renderer_error(diagnostic: &[u8]) -> RenderError {
    #[derive(Deserialize)]
    struct Diagnostic {
        code: String,
    }
    match serde_json::from_slice::<Diagnostic>(diagnostic)
        .as_ref()
        .map(|error| error.code.as_str())
    {
        Ok("INPUT_TOO_LARGE" | "OUTPUT_TOO_LARGE") => RenderError::TooLarge,
        Ok("RENDERER_UNAVAILABLE") => RenderError::Unavailable,
        Ok("TIMEOUT") => RenderError::Timeout,
        _ => RenderError::Failed,
    }
}

fn write_request(file: &mut File, request: &Request) -> Result<()> {
    struct Bounded<'a> {
        file: &'a mut File,
        remaining: u64,
        exceeded: bool,
    }

    impl Write for Bounded<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() as u64 > self.remaining {
                self.exceeded = true;
                return Err(io::Error::other("report input too large"));
            }
            let written = self.file.write(bytes)?;
            self.remaining -= written as u64;
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    let mut output = Bounded {
        file,
        remaining: MAX_BYTES,
        exceeded: false,
    };
    if serde_json::to_writer(&mut output, request).is_err() {
        return Err(if output.exceeded {
            RenderError::TooLarge
        } else {
            RenderError::Failed
        });
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn renderer_failures_return_a_coded_error_and_terminate_at_the_deadline() {
        let file = tempfile::tempfile().unwrap();
        let mut output = tokio::fs::File::from_std(file);
        let mut failed = Command::new("sh");
        failed
            .args(["-c", r#"printf 'partial file'; printf '{"code":"RENDERER_UNAVAILABLE","message":"private"}' >&2; exit 1"#])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        assert!(matches!(
            run_renderer(failed, &mut output, Format::Pdf, Duration::from_secs(5)).await,
            Err(RenderError::Unavailable)
        ));

        let mut stalled = Command::new("sh");
        stalled
            .args(["-c", "exec sleep 30"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        assert!(matches!(
            run_renderer(
                stalled,
                &mut output,
                Format::Html,
                Duration::from_millis(40)
            )
            .await,
            Err(RenderError::Timeout)
        ));
    }
}
