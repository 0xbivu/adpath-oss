use std::io::{self, Read, Seek};

use zip::{CompressionMethod, ZipArchive};

use crate::model::ValidationError;

pub type Archive<R> = ZipArchive<R>;

pub fn open<R: Read + Seek>(input: R) -> Result<Archive<R>, ValidationError> {
    ZipArchive::new(input).map_err(archive_error)
}

pub fn validate<R: Read + Seek>(
    archive: &mut Archive<R>,
    entries: usize,
) -> Result<(), ValidationError> {
    if archive.len() != entries || archive.has_duplicate_names() {
        return Err(ValidationError::Invalid(format!(
            "ZIP must contain exactly {entries} unique entries"
        )));
    }
    archive.validate_header_consistency().map_err(archive_error)
}

pub fn read<R: Read + Seek>(
    archive: &mut Archive<R>,
    name: &str,
    remaining: &mut usize,
) -> Result<Vec<u8>, ValidationError> {
    with_entry(archive, name, remaining, |reader| {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).map_err(read_error)?;
        Ok(bytes)
    })
}

pub fn with_entry<R: Read + Seek, T>(
    archive: &mut Archive<R>,
    name: &str,
    remaining: &mut usize,
    decode: impl FnOnce(&mut dyn Read) -> Result<T, ValidationError>,
) -> Result<T, ValidationError> {
    let entry = archive.by_name(name).map_err(archive_error)?;
    if entry.name_raw() != name.as_bytes()
        || !entry.is_file()
        || entry
            .unix_mode()
            .is_some_and(|mode| !matches!(mode & 0o170000, 0 | 0o100000))
        || entry.encrypted()
        || !matches!(
            entry.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        )
    {
        return Err(ValidationError::Invalid(format!(
            "{name} must be a regular, unencrypted ZIP entry using store or deflate"
        )));
    }
    if entry.size() > *remaining as u64 {
        return Err(ValidationError::Limit("expanded archive size"));
    }
    let declared = entry.size();
    let budget = (*remaining as u64).saturating_add(1);
    let mut bounded = entry.take(budget);
    let result = decode(&mut bounded);
    // Finish CRC and size checks even if the decoder stopped before EOF.
    io::copy(&mut bounded, &mut io::sink()).map_err(read_error)?;
    let size = budget - bounded.limit();
    if size > *remaining as u64 {
        return Err(ValidationError::Limit("expanded archive size"));
    }
    if size != declared {
        return Err(ValidationError::Invalid(
            "ZIP entry length differs from its declared size".into(),
        ));
    }
    *remaining -= size as usize;
    result
}

fn archive_error(error: zip::result::ZipError) -> ValidationError {
    ValidationError::Invalid(format!("invalid import ZIP: {error}"))
}

fn read_error(error: io::Error) -> ValidationError {
    ValidationError::Invalid(format!("could not read ZIP entry: {error}"))
}
