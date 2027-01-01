# Changelog

## 3.0.1 - 2027-01-02 (unpublished release candidate)
- Fix V2 envelope contract item ordering and borrow/ownership issues in the versioned protocol and signing-order regression tests; apply rustfmt corrections; document the Windows OS error 1455 paging-file validation blocker without treating it as a source failure.

- Make the root facade V3-first while retaining explicit V1/V2 compatibility APIs.
- Unify V1/V2/V3 logical protocol identity across the version detector, shared contracts, and executable implementation registry.
- Implement version-neutral signature-record and envelope contracts for V1, V2, and V3.
- Implement the generic V3 record handler and reader-based sign/verify operations on the root facade.
- Exercise caller-owned TSA trust resolution, active key lifecycle, exact request matching, and timestamp freshness.
- Pin TypeScript 3.0.1 runtime commit 35b17b8a2a92623b2baf76b219979d2adf82f27c and add bidirectional V3 JSON/CBOR/MJKSIG interoperability with tamper rejection.
- Add Rust 1.89 MSRV validation.
- Align the package version and public documentation with the V3-first 3.0.1 candidate.
- Preserve V1/V2 wire formats and canonical payload behavior; do not fall back across protocol versions.
- This candidate is unpublished and has no tag or GitHub Release.


## 2.3.0 - 2026-12-16

- Add root-facade version-aware commitment verification for V1 and V2 records, with strict version-matched trusted signer inputs.
- Add root `verify_digest_versioned` for legacy V1 Base64 SHA-256 digests and algorithm-tagged V2 MajikHash values, explicitly marking V2 digest results as commitment-only while retaining the existing V2-only `verify_digest` method for source compatibility.
- Add root MajikKey content verification that derives V2 trusted keys from the algorithms recorded in each signature instead of assuming the default profile.
- Add root Base64 JSON deserialization and CBOR signature parsing that dispatch from the declared schema version; decode CBOR once and pass the decoded value to the matching V1/V2 adapter.
- Expose typed digest and version-aware verification result enums from the crate root, plus a root protocol-version helper.
- Add integration coverage for V1/V2 commitment, digest, MajikKey, Base64, CBOR, unsupported-version, and cross-version trust-input behavior.
- Update the public API reference and Rust V2 compatibility matrix for the 2.3.0 root-facade parity additions.

## 2.2.0 - 2026-12-13

- Make the crate-root `MajikSignature` facade V2-first for new signing workflows while retaining explicit V1 compatibility APIs.
- Add V2-native detached batch signing and verification, including buffered MJKSMAP and separate MJKSIG output modes, reader-based bounded-memory signing/verification, one-pass multi-algorithm digesting, trusted signer verification, and path-tamper/relocation statuses.
- Add revision-aware embedded and detached file verification. The latest file revision is verified against supplied bytes; historical records are checked against their signed revision commitments and explicitly reported as commitment-only.
- Add archive-assisted verification for retained historical revisions, with per-revision status, digest, signer identity, caller/embedded key provenance, and policy/version-chain/seal integrity.
- Add chronological signing-order verification for embedded and detached evidence, strict unexpected-signer detection, soft timestamp-tie reporting, and explicit caller-pinned TSA trust.
- Add V2 envelope and file inspection APIs for allowlists, issuer/signatory state, signer admission, envelope integrity, seals, and chain anchors.
- Add V2 MJKSMAP path/hash lookup, envelope lookup, immutable removal, relocation resolution, structural validation, and magic-prefix detection helpers.
- Expose the new revision, order, inspection, and map helpers through the V2 module, protocol handler, and stable crate-root facade.
- Align the Rust SDK with `majik-key 1.4.0`; retain Rust 1.88 as the minimum supported compiler version.
- Expand regression coverage for revision-chain verification, archived revisions, signing order, and MJKSMAP relocation lookup, alongside the V2 batch and streaming test suite.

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
