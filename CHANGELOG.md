# Changelog

## Unreleased

- Add V2-native detached batch signing and verification to the Rust SDK, including buffered MJKSMAP and separate MJKSIG output modes, reader-based bounded-memory signing/verification, one-pass multi-algorithm digesting, trusted signer verification, relocation/tamper statuses, and public crate-root/V2 handler facades.
- Expand V2 batch regression coverage for empty manifests/batches, normalized duplicate paths, malformed manifests and root commitments, cancellation, byte limits, mixed signer hash algorithms, and corrupted detached MJKSIG sidecars.


## 2.0.2 - 2026-12-11

- Add explicit SignRoom `FileVersion` commitments and bind no-revision session signatures to the existing revision-chain hash without appending a new version.
- Validate explicit revision order, previous-entry linkage, creator fingerprint, canonical timestamp, and document content digest before signing.
- Add session-aware detached-file signing and participant verification APIs, including MJKSIG sidecar output, revision-chain checks, allowlist/seal integrity validation, and optional pinned TSA verification.
- Add SignRoom session-context commitments, digest-only hybrid verification, and signature-scoped TSA attestations with optional trusted TSA fingerprint pinning.
- Extend JSON, compact-signature, and CBOR representations while preserving legacy signatures and content-scoped TSA payloads.
- Update key-management integration and civil date/time handling while preserving UTC parsing semantics; require Rust 1.88 or newer.
- Harden optional CLI secret handling with zeroizing passphrase and Majik Key JSON input buffers and enforce the 16 MiB JSON key/metadata input budget.
- Harden CLI filesystem handling with no-follow input opens, regular-file checks, bounded folder enumeration, and staged output persistence.
- Expand regression coverage for SignRoom session flows, revision-chain validation, TSA trust, cross-language V2 interoperability, and Unix/Windows CLI filesystem behavior.

## 1.6.0 - 2026-11-28
- Make MJKSMAP container version 2 with CBOR the default binary output; continue reading legacy version 1 JSON containers.
- Encode MJKSMAP entry content hashes and nested envelope binary fields (keys, signatures, signer IDs, digests, hashes, and anchors) as raw CBOR byte strings instead of Base64/hex text.
- Preserve the public version-1 `MjksMapJSON` schema and existing JSON conversion APIs.
- Keep the 16 MiB limit on binary payloads; allow a 24 MiB JSON model input budget for Base64 expansion while preserving the legacy v1 container's 16 MiB limit.
- Align the core release version with the TypeScript package.
- Match TypeScript and Rust streaming chunk-size limits at 64 KiB–64 MiB, retaining a 1 MiB default and 8 MiB automatic threshold.
- Enforce declared total stream lengths, rejecting both truncated and overlong readers before accepting a digest.
- Add regression coverage for expected-length validation and cross-path hash equivalence.
- Add `MajikSignature::sign_batch_detached_stream()` with sequential reader consumption, bounded chunking, per-file progress, cancellation, and per-file failure collection.
- Preserve existing `.mjksmap` / `.mjksig` batch result formats for streaming inputs.
- Add `MajikSignature::verify_files_from_mjksmap_stream()` with single-pass digest verification, path-first tamper detection, and content-hash relocation.
- Cover both MJKSMAP and separate MJKSIG output modes in streaming batch signing tests.
- Bound MJKSMAP payloads to 16 MiB, entries to 10,000, and normalized paths to 4,096 UTF-16 code units; reject traversal, spoofing controls, duplicate normalized paths, malformed UTF-8, trailing bytes, invalid header fields, and file sizes above JavaScript's safe-integer range.
- Apply the 16 MiB envelope ceiling to typed objects and immutable builders; reject oversized Base64 before decoding and validate builder-supplied signatures, allowlists, seals, anchors, and revision metadata.
- Add virtual 32 MiB multi-chunk stress tests and an opt-in 10 GiB reader stress test, plus read-failure and invalid chunk configuration regressions.

## 1.5.1 - 2026-11-27
- Raise the configurable reader-hashing chunk ceiling to 128 MiB.
- Allocate streaming hash buffers fallibly before reading input, returning a normal error on reservation failure.
- Add minimum/maximum chunk-boundary validation tests.

## 1.0.0
- Initial pure-Rust port of `@majikah/majik-signature` 0.10.0 (core, envelope, MJKSMAP, signing order, embed handlers, revision chains, TSA, chain anchors, stamp, `mjksig` CLI).
- Verified wire-compatible with the TypeScript package in both directions (signatures, multi-sig, allowlist, seal, DOCX, PNG).
- Image stamp reworked (see README → *Deliberate differences*).
