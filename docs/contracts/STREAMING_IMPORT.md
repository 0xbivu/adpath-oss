# Streaming import boundary

The Rust core exposes `adpath::import::decode_native_json` and `decode_entra_bundle` for staged imports. Existing format versions, snapshot semantics and source digests apply. The CLI and HTTP use staged, atomic writes for native JSON and Entra ZIP imports.

## Interface

| Item | Contract |
| --- | --- |
| `decode_native_json` | Takes a `std::io::Read` positioned at the start of a native v1 JSON object. It accepts fields in any order and strips an optional UTF-8 BOM from the parser input. |
| `decode_entra_bundle` | Takes `Read + Seek` for a complete, stable ZIP byte stream. It seeks to offset zero, accounts for bytes and hashes the original archive, then seeks to read the central directory and its members. Use a completed private spool for nonseekable uploads. |
| `Limits` | Applies the existing byte and record budgets. Entra additionally applies the cumulative expanded archive budget and counts raw records before deduplication. |
| `emit(ImportRecord)` | Receives an owned `Entity` or `Relationship`. The caller supplies `FnMut(ImportRecord) -> Result<(), E>`. It may stage records in a bounded batch, discard them for preview, or stop with its own error or cancellation. |
| `StreamedImport` | Returned after full validation. Contains `schema_version`, `captured_at` and the existing `Preview` fields, including raw SHA-256, raw bytes, output counts and detected source format. |
| `StreamError<E>` | `Validation(ValidationError)` for rejected input or read failure and `Sink(E)` for an error returned by the consumer. `Sink` preserves the error and stops further callbacks. |

Preview can discard records with `|_| Ok::<(), std::convert::Infallible>(())`. The bytes, digest, metadata and counts on success describe the same source as a buffered import.

## Staging and visibility

Record callbacks are provisional. Use a private staging area scoped to one import or an uncommitted transaction. Publish the snapshot, counts, evidence and audit event only after success and the platform's project and permission checks. Discard all staged records on validation error, consumer error, upload timeout or cancellation. Do not perform any live-directory operation from a callback.

Native records are emitted in wire order. Relationships can precede their endpoint records and the header can follow both lists. The platform can stage types separately and insert the validated metadata, then entities, then relationships. Entra emits users, groups, applications and service principals in that fixed order, with rows in source page order. It emits only the first equivalent record with that record's provenance. Native decoding can fail late on a reference or trailing JSON. Entra can fail after earlier collections on a conflicting record, CRC failure or malformed final member.

Run synchronous decoding outside the async request executor. The consumer controls the batch size and ownership of the staged data. Use bounded backpressure if the consumer uses a worker or database connection. Do not publish on sink completion alone. Wait for the final successful decoder result. Stop the producer when the consumer fails. For cancellation during source reads or inside a large record, provide a reader that checks cancellation or enforces the input deadline.

## Bounds and diagnostics

- Native v1 deserializes one typed record at a time. Its validation index retains entity IDs and types plus edge IDs, endpoints and kinds. It uses those keys to check references and uniqueness even when records arrive before header fields. It retains only the latest activity timestamp and its entity ID for the capture-time check. Memory still grows with graph size and the largest record. The decoder does not retain full entity and relationship payloads.
- Entra ZIP verifies the original fixed member layout, tenant and collection counts. It reads expanded JSON through a bounded member reader, without retaining an expanded file buffer. The Graph v1 adapter still holds one decoded collection during normalization. The cross-collection duplicate index retains object IDs, first evidence locations and digests of the normalized records. This is a collection-at-a-time decoder with a whole-archive byte scan for source integrity.
- Native ZIP, native CSV, single-collection Graph JSON and SharpHound envelopes remain on the buffered entry point. The existing HTTP upload and CLI import remain buffered until platform wiring lands. Analysis still loads its validated graph.
- Malformed native JSON or schema uses `import_json_schema`. Read failures use `import_read`. Byte and record budget rejections use the existing `resource_limit` mapping. Native invariant failures retain the existing validation class. Entra ZIP keeps the bundle-specific codes and archive budgets. Structured parser messages include location and exclude values from malformed JSON. [Entra bundle errors](ENTRA_BUNDLE.md#errors)

## Verification

```sh
CARGO_BUILD_JOBS=2 cargo test --locked --test streaming_import --test entra_bundle
```

The tests compare the native snapshot and source digest to the buffered decoder, check callbacks before EOF on a short-reading source, cover late semantic and schema errors, and exercise byte, count and consumer limits. Entra tests cover repacked order, source provenance, atomic upload on the existing path and a late mismatch after earlier collections were staged. Platform acceptance still needs rollback checks against the new batched SQLite and PostgreSQL writers and a repeatable scale measurement.
