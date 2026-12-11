# Stage 1 — TypeScript 2.0.2 / Rust parity completion

**Status snapshot:** 11 December 2026  
**Merged baseline:** [PR #17 — Stage 1 parity foundation and hardening](https://github.com/Majikah/majik-signature-rs/pull/17), merged as `08616d9ecc2540e058f9a092cc846fa9f260e1b8`.  
**Active follow-up:** [PR #18](https://github.com/Majikah/majik-signature-rs/pull/18), tracked in [STAGE_1_PARITY_FOLLOW_UP.md](STAGE_1_PARITY_FOLLOW_UP.md). This file documents the substantial delivered implementation baseline; the follow-up tracker contains only remaining acceptance work. See [TEST_PARITY.md](TEST_PARITY.md) for suite-by-suite coverage and exclusions. The merge does not claim exhaustive TypeScript 2.0.2 parity.


## Scope and compatibility baseline

Stage 1 targets stable, non-image-stamping behavioral and public-API parity between:

- TypeScript: `Majikah/majik-signature`, package `2.0.2`.
- Rust: `Majikah/majik-signature-rs`, crate `2.0.0`.

The original PR #17 baseline pinned the exact merge commit of TypeScript PR [#19](https://github.com/Majikah/majik-signature/pull/19), `0f9a1897bef45db6d11f6d112bfbd61b1af091d6`; both directions passed in Rust CI run [#604](https://github.com/Majikah/majik-signature-rs/actions/runs/48490384922). The active PR #18 workflow now targets the published npm package `@majikah/majik-signature@2.0.2` (tag `v2.0.2`, release commit `f954bfbb1c3861b16fa78d3e15bccf70d005ccbf`) rather than a source checkout. Comparing the 2.0.1 code baseline with the 2.0.2 release shows only package-version changes in `package.json` and `package-lock.json`; no TypeScript source or test files changed. TypeScript PR [#18](https://github.com/Majikah/majik-signature/pull/18) is closed without merging; its fail-closed Falcon-removal direction was superseded by the padded Round 3 compatibility implementation in #19.

Rust base commit for this PR: `96542b1812b5255099556f4a11a209cb85c5be08`.

The experimental image-stamping package and `experimental/stamp` implementation are excluded. The historical `PARITY_AUDIT.md` is a pre-V2 snapshot and is not evidence of the current implementation state. Use this file and [TEST_PARITY.md](TEST_PARITY.md) as the active acceptance documents.

## Implemented and covered in PR #17

These are completed slices, not a claim that every TypeScript assertion or API edge case now has a Rust equivalent.

### Streaming signatures and hashing

- [x] Add algorithm-agile bounded reader hashing backed by the incremental `MajikHashWriter`.
- [x] Validate chunk bounds, checked byte counts, declared/maximum lengths, cancellation, progress callbacks, and reader errors.
- [x] Add V2 reader signing with the selected hash algorithm and V2 reader verification using the algorithm declared by the signature.
- [x] Expose stream sign/verify through V1 and V2 `ProtocolHandler` implementations and the crate-root `MajikSignature` facade.
- [x] Test SHA-256, SHA-384, SHA-512, SHA3-256, and SHA3-512; fragmented readers; tampering; length limits; cancellation; and generic protocol/facade dispatch.

The Rust interface is synchronous and reader-based (`Read`); it does not imitate Node/Web stream classes. Parity means equivalent byte commitments, wire records, and accept/reject behavior with bounded memory.

### Versioned public API and protocol handlers

- [x] Add the shared `ProtocolFileHandler` contract with typed, version-specific file, envelope, signer, sealer, TSA, and result models.
- [x] Implement the shared file/TSA contract for V1 and V2 while keeping trusted signer material explicit and version-specific.
- [x] Expose V1/V2 embedded and detached signing, embedded/detached verification, sealing, TSA issuance, and SignRoom operations through versioned handlers.
- [x] Expand the root `MajikSignature` facade with version-tagged compact record import/verification, V1-to-V2 migration, V2 file operations, envelope extraction/sealing, SignRoom, and TSA operations.
- [x] Test generic trait dispatch, versioned handler facades, cross-version trust rejection, compact record workflows, and root-facade operations.
- [x] Exercise cross-generation signature/envelope JSON and CBOR parsing, V1/V2 trust separation, compact/stream verification, and MJKSIG container rules. V2 import of valid legacy V1 containers is explicitly tested as migration; malformed logical V2 content inside a legacy JSON container is rejected without V1 fallback.
- [x] Enforce the TypeScript facade's 16 MiB UTF-8 byte limit before parsing signature JSON text, including multibyte input.

### ECMAScript string-normalization parity

- [x] Match TypeScript `String.prototype.trim()` code-point membership in MJKSMAP path normalization: U+FEFF is trimmed, while U+0085 is preserved.
- [x] Match TypeScript SignRoom identifier validation: U+0085 remains accepted at the boundary; U+FEFF is rejected for both session and challenge identifiers.
- [x] Exercise the public MJKSMAP and SignRoom APIs in `tests/whitespace_parity.rs`; internal trim-set behavior remains covered by `src/core/text.rs` tests.

### CLI and cross-language interoperability

- [x] Add subprocess coverage for detached V2 sidecars, source-file immutability, no-overwrite/explicit-overwrite behavior, tamper rejection, and V1 CLI selection.
- [x] Add a folder-output containment regression that rejects an output directory nested inside the input tree.
- [x] Retain TypeScript 2.0.2 usage-validation regressions for incompatible CLI options and protocol/hash/TSA selection.
- [x] Add subprocess coverage for selected algorithm/hash signing, repeated algorithm flags for a hybrid profile, allowlisted map creation and co-signing, ZIP bundle contents, `can-sign`, and continue-on-error batch results.
- [x] Verify V2 batch failure entries serialize as `{ path, error }` objects and preserve partial-success behavior.
- [x] Expand parser rejection coverage for missing signing keys, `--bundle` without map/co-sign, conflicting map/co-sign and detached/co-sign modes, allowlist-plus-co-sign, strict/order, V1 hash selection, and TSA mode.
- [x] Assert help/version output, unknown-option rejection for every command, conflicting V1/V2 selectors, valid/malformed Majik Key JSON backup loading, the documented PNG-backup rejection, and whitespace/empty-item normalization for repeated `--order` values.
- [x] Pin the TypeScript CLI source used by CI rather than testing against floating `main`.
- [x] Run bidirectional CLI interoperability: TypeScript-generated V2 artifacts are verified by Rust, and Rust-generated V2 artifacts are verified by TypeScript.

The remaining CLI result-schema gaps are limited to command/mode families not yet asserted end-to-end. Map creation, map co-signing, detached-folder batch, missing/unexpected map-file results, malformed/PNG key-backup rejection, and abrupt child termination during output staging have dedicated assertions. Windows CI now executes direct file-symlink refusal, symlinked file/directory traversal skipping, destination-link overwrite/no-clobber checks, concurrent no-overwrite writers, and interrupted staging. Exhaustive per-command result schemas and all diagnostic comparisons remain open.

### Signature algorithms and cryptographic compatibility

- [x] Keep TypeScript algorithm identifiers `pq:falcon-512` and `pq:falcon-1024` mapped to Falcon Round 3—not FN-DSA.
- [x] Use the pinned `falcon-rs = 0.4.0` package's `round3` compatibility feature (re-exporting the Round 3 0.3.1 API) with `fpemu` enabled; use the low-level Round 3 signer/verifier so the transcript remains raw `nonce || message`, without the FN-DSA domain-separation header.
- [x] Use fixed-size padded Falcon signatures matching Noble's `falcon512padded` and `falcon1024padded`: 666 bytes and 1280 bytes; validate exact parameter-set/key sizes and signature headers.
- [x] Verify Rust validates Noble-generated Falcon signatures and Noble validates Rust-generated signatures using the same TypeScript-generated private/public key bytes.
- [x] Self-verify every Rust-generated Falcon signature before returning it; zeroize temporary secret buffers and retain the Ed25519 + ML-DSA-87 default profile.
- [x] Align registry behavior with TypeScript: canonical ordering, 18 registered algorithms, 32-item selection limit, and 64-character algorithm identifier limit.
- [x] Expose explicit byte-context signing and verification for ML-DSA and SLH-DSA, enforce the FIPS 204/205 255-byte context limit, and reject nonempty contexts for other signature algorithms.
- [x] Verify representative independent NIST ACVP pure-mode positive vectors for ML-DSA-44 and SLH-DSA-SHA2-128s using their explicit context bytes, and reject each signature under a one-byte-modified context (CI run #700).

The Rust Majik Key port can consume TypeScript-created Falcon key bytes, but does not claim mnemonic/seed-based Falcon key-generation parity. FN-DSA remains a distinct, unregistered algorithm family.

### Office/ZIP hardening

- [x] Add bounded ZIP32 preflight and reject unsupported ZIP64 inputs, malformed/trailing data, invalid offsets, duplicate names, and inconsistent local/central directory metadata.
- [x] Cross-check local and central entry names and prevent multiple central entries from reusing a local-header offset.
- [x] Bound compressed input, uncompressed expansion, entry count, declared entry reads, and checked ZIP32 size/offset conversions.
- [x] Add unit tests for duplicate names with matching local/central headers, local/central name disagreement, reused local offsets, declared-size mismatches, expansion accounting, compressed-input limits, and entry-count limits.
- [x] Add Office integration tests for canonical round trips, rejecting generic ZIPs, duplicate package names, oversized entries, and trailing bytes.

The remaining Office/text format matrices and additional adversarial fixtures are listed below. The earlier ZIP fixture-literal issue is resolved; there is no pending fixture correction from that failure.

### TypeScript handler mutation parity

- [x] Add `tests/handler_mutation_matrix.rs` for the pinned TypeScript 2.0.2 mutation cases across text, PDF, JPEG, WAV, MP3, and OOXML Word, including detached marker/PDF mutations and the additional five-byte WAV append.
- [x] Assert MSIX/Appx package detection with detached-only behavior: embedding an attached signature is unsupported, extraction is empty, and stripping leaves the package unchanged.

This ports the targeted mutation families; unsupported MIME permutations and the complete malformed-payload/canonicalization/legacy-append matrix across every format remain open.

### V2 embedded-handler integration

- [x] Add `tests/handler_signature_matrix.rs`: V2 embedded sign, caller-pinned trusted-key verification, and content-tamper rejection across text, PDF, PNG, JPEG, WAV, MP3, MP4, FLAC, Matroska, OOXML (DOCX/XLSX/PPTX), and ODF (ODT/ODS/ODP). This passed in the full PR validation in CI run #805.

The remaining unsupported-MIME, malformed-payload, canonicalization, and legacy-append combinations remain listed in the acceptance checklist.

### V2 policy, SignRoom, MJKSMAP, migration, and inspection

- [x] Add issuer-policy tests for issuer-first signing, signed policy commitments, tampered commitment rejection during parsing, allowlisted participants, permitted algorithm subsets, non-allowlisted signers, and mismatched key profiles.
- [x] Add SignRoom tests for multiple participants, per-participant algorithm profiles under issuer policy, distinct challenge IDs, authoritative challenge/context mismatch, different-session mismatch, signed revision chains, and rejection of an unsigned latest revision.
- [x] Test signature-scoped TSA attestation with pinned trust in the SignRoom flow, alongside existing V2 TSA integrity/trust coverage.
- [x] Add buffered/reader MJKSMAP V2 entry-builder parity and reject content, MIME, path, and signer-content mismatches; cover expected length, maximum length, and cancellation.
- [x] Add a discriminated `migrate_to_latest` entry point for typed V1/V2 artifacts, JSON values/text, and binary MJKSIG/MJKSMAP containers.
- [x] Preserve historical V1 payload versions and signature bytes during logical migration; re-encode binary containers to the current representation without treating migration as verification.
- [x] Add migration and inspection tests for V1/V2 JSON and binary inputs, malformed/unknown inputs, and distinct container versus logical schema versions.
- [x] Preserve and verify V1 envelope seal and revision-chain links across V1-to-V2 logical migration; retain historical payload/hash versions through JSON and CBOR round trips and reject a broken previous-version link.
- [x] Verify V2 policy-v0 allowlist preimage/seal compatibility through JSON and CBOR round trips; exercise selected hash algorithms for allowlist, revision-entry, revision-chain, and seal commitments; verify the envelope algorithm union is derived and canonically sorted from all contained signature records.

Durable one-time challenge consumption is not an SDK responsibility; the stateless SDK checks challenge uniqueness and authoritative context in the supplied envelope. Persistent replay prevention belongs to the SignRoom service.

## Remaining Stage 1 acceptance work — merge checklist

Do not mark Stage 1 complete just because the current CI is green. The following parity work remains. Each item must either be implemented and tested or explicitly excluded with a documented compatibility rationale and matching Rust behavior.

### 1. Signature algorithms and cryptographic compatibility

- [x] Merge TypeScript padded Falcon Round 3 compatibility prerequisite [PR #19](https://github.com/Majikah/majik-signature/pull/19); merged commit: `0f9a1897bef45db6d11f6d112bfbd61b1af091d6`.
- [x] Pin Rust CI to that exact merged TypeScript commit and rerun both CLI interoperability directions; both directions passed in Rust CI run [#603](https://github.com/Majikah/majik-signature-rs/actions/runs/48488920126).
- [x] Register Falcon-512 and Falcon-1024 using Noble's padded Round 3 wire format; cross-language signing and verification pass in both directions.
- [x] Add signature-registry vectors for canonical sorted listing, reverse-order normalization, duplicate/empty/oversized/unknown selections, Falcon parameter sets, and non-signature KEM/hash IDs.
- [x] Check exact public-key, private-key, and signature lengths for all 18 supported registry entries in both raw-byte and canonical-Base64 forms.
- [x] Match TypeScript's 32-algorithm per-record cap and 64-character algorithm-identifier limit.
- [x] Verify malformed/noncanonical Base64 rejection and typed key-versus-signature validation errors; prove raw buffers are copied and private-key copies use zeroizing storage.
- [x] Verify the Ed25519 primitive against the RFC 8032 empty-message known-answer vector and reject tampered messages and signatures.
- [x] Generate deterministic-seed TypeScript fixtures for ML-DSA-44/65/87 and all twelve SLH-DSA SHA2/SHAKE parameter sets from the pinned 2.0.2 source; Rust verifies each TypeScript signature and signs/self-verifies each matching fixture.
- [x] Verify Rust-generated ML-DSA-44/65/87 and all twelve SLH-DSA signatures with Noble in the reverse interoperability job.
- [x] Add representative independent NIST ACVP FIPS 204/205 pure-mode positive vectors (ML-DSA-44 and SLH-DSA-SHA2-128s) in `tests/fips_acvp.rs`; keep these distinct from seeded cross-SDK interoperability fixtures.
- [x] Expand independent pure-mode ACVP FIPS 204/205 `sigVer` verification across ML-DSA-44/65/87 and all twelve SLH-DSA parameter sets, including representative negative vectors and explicit context-mismatch rejection; see `tests/fips_acvp.rs` and the pinned fixtures. ACVP `keyGen` is Majik Key-owned, while deterministic ACVP `sigGen` inputs are not exposed by the Majik Signature signing API and remain an explicit exclusion.
- [x] Add direct V1/V2 signature and envelope parser-boundary rejection for JSON and raw CBOR, plus V2 JSON/CBOR key/signature identifier rejection for FN-DSA, KEM/hash IDs, and unknown signature IDs. Further historical payload-version/container combinations remain open in the follow-up tracker.

Do not substitute FN-DSA/FIPS 206 for Falcon Round 3. The Rust adapter uses the separate Round 3 API and the padded encoding confirmed against Noble. FN-DSA is not a fallback and remains unregistered.

### 2. Public API, serialization, and validation parity

- [x] Add TypeScript-equivalent typed/read-only inspection helpers for V1 and V2 records, V2 envelopes, and V2 MJKSMAP, including typed digest/seal values, V2 expiry/validity, policy/seal/revision metadata, and extracted embedded signer keys.
- [x] Add direct V2 record JSON/CBOR/compact/Base64 serialization round trips and V2 envelope JSON/CBOR/Base64 serialization verification in both directions against published TypeScript 2.0.2.
- [x] Add inspection limit regressions for over-limit declared MJKSIG and MJKSMAP payload lengths without allocating the declared payload.
- [ ] Finish remaining TypeScript static/helper overloads and inspection result parity where a meaningful Rust equivalent exists; preserve JS-only Blob/object snapshot semantics as explicit exclusions.
- [x] Add `tests/protocol_v2_validation_matrix.rs` for table-driven V2 JSON-model rejection across schema versions, timestamp/hash boundaries, signer/key/signature set consistency, Base64 shape, unknown/missing JSON fields, CBOR round-trip, and trailing top-level CBOR data.
- [x] Add focused cross-generation record/envelope JSON and CBOR tests, V1/V2 compact and streaming trust-separation tests, and legacy MJKSIG migration tests that preserve historical V1 payload signatures.
- [x] Test root-facade schema dispatch rejects unknown versions and never retries a malformed record declaring V2 as V1; a malformed V2 envelope inside a legacy JSON container is also rejected by both versioned loaders.
- [x] Enforce signature JSON text's 16 MiB UTF-8 byte limit before parsing and add JSON-text artifact inspection with valid V1/V2, malformed JSON, and non-object-root cases.
- [x] Extend fail-closed/no-downgrade coverage across the root facade's typed/JSON/compact/stream entrypoints, V1/V2 record and envelope JSON/CBOR parsers, legacy JSON and current-CBOR MJKSIG containers, MJKSMAP schema/container headers, migration, and inspection. Additional historical payload/container combinations remain separately tracked.
- [x] Complete primitive key/signature length and Base64/raw-byte validation, canonical Base64 checks, validation error typing, defensive-copy behavior, zeroizing private-key output, and an Ed25519 verification KAT.
- [x] Add bidirectional SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512 hash fixtures in canonical JSON, lowercase hex, and native-byte CBOR; add bidirectional V2 record/envelope JSON, CBOR, compact, and canonical Base64 serialization fixtures.
- [x] Add bidirectional V1 signature **and envelope** JSON/CBOR/canonical-Base64 fixture generation and verification paths against the published TypeScript 2.0.2 SDK. Rust consumes and verifies TypeScript-generated fixtures; the TypeScript reverse verifier consumes and verifies Rust-generated fixtures. PR run [#883](https://github.com/Majikah/majik-signature-rs/actions/runs/48731179962) compiles the tests and syntax-checks both scripts; fixture-dependent tests skip without the generated interop directory.
- [ ] Execute the published-package V1 signature and envelope fixture exchange on a master-push interop run, then expand additional V1 migration, historical-container, inspection, and malformed-field combinations beyond the current standalone fixtures and supported matrix.

### 3. CLI behavior and output contract

- [x] Add CLI subprocess coverage for selected algorithm/hash, repeated hybrid algorithm flags, allowlisted MJKSMAP creation/co-signing, ZIP bundle entries, `can-sign`, structured batch failures, and continue-on-error partial success.
- [x] Cover usage rejections for missing signing keys, invalid bundle use, conflicting map/co-sign and detached/co-sign modes, allowlist-plus-co-sign, strict/order, V1 hash selection, and incompatible TSA mode.
- [x] Assert JSON result fields for map creation, map co-signing, detached-folder continue-on-error, and verification with missing/unexpected MJKSMAP paths.
- [x] Kill a child process after a partial write reaches the same-directory staging file and assert that the published destination remains byte-for-byte unchanged.
- [x] Add parser-level unknown-option checks for every CLI command, conflicting V1/V2 selector checks, help/version contracts, real/malformed/PNG Majik Key backup handling, and TypeScript-equivalent comma-separated `--order` trimming/filtering.
- [x] Extend Windows CI with symlink file input rejection, symlinked file/directory traversal skipping, safe symlink-destination overwrite/no-clobber behavior, concurrent no-overwrite writers, and interrupted staging.
- [x] Add macOS filesystem regression coverage for Unix symlink handling, no-clobber contention, interrupted staging, and nested folder-output containment; macOS and Windows jobs passed on code head `e82c16f6d6e47376310c66deaffb30238aac4346` in [CI run #858](https://github.com/Majikah/majik-signature-rs/actions/runs/48725912267). The current PR workflow reserves those jobs for pushes to `master`.
- [ ] Complete remaining command-specific diagnostic comparisons and exhaustive platform-specific filesystem race coverage. Same-directory staging, sync-before-persist, no-clobber race, replacement failure, and Windows symlink boundaries are now tested.
- [x] Assert stable JSON result fields for the currently exercised `can-sign`, `sign`, `verify`, `inspect`, and `seal` command paths, including operation-failure exit 1 versus usage-error exit 2 behavior.
- [ ] Complete JSON result schemas and stable result/error fields for every remaining command, mode, and failure family; map, cosign-map, detached-folder, and map missing/unexpected-path cases are now explicitly covered.
- [ ] Compare TypeScript and Rust validation diagnostics and exit codes for every command/option family, not only the currently covered usage regressions.
- [x] Test same-directory staged output, sync-before-persist, no-clobber and overwrite behavior, exactly-one-winner behavior for twelve concurrent no-overwrite writers, and preservation of an existing directory when atomic replacement fails.
- [x] On Unix, test direct symlink input rejection and folder-walk skipping of symlinked files/directories; these are explicit no-follow boundaries, not a claim of a filesystem sandbox.
- [x] Add process-interruption testing at the output-staging boundary; abrupt child termination leaves the published destination unchanged.
- [ ] Add further OS-specific rename/replacement-race tests only where macOS/Windows/Linux expose distinct guarantees not already exercised. Existing metadata, staging, symlink, contention, and interruption tests do not make the CLI a filesystem sandbox or eliminate TOCTOU races.

### 4. Embedded format handlers and archive hardening

- [x] Add `tests/handler_matrix.rs` coverage for every built-in handler's declared MIME claims; PDF malformed/trailing signature trailers; PNG truncated-chunk safety and metadata replacement; OOXML package sniffing; all three ODF MIME families; and JPEG APP15, WAV INFO/ISIG, MP3 ID3/TXXX, MP4 box, FLAC metadata, and Matroska trailer round-trip/mutation cases.
- [x] Add V2 trusted-key sign/verify/tamper round trips for all built-in handler families in `tests/handler_signature_matrix.rs` (validated in CI run #697).
- [x] Port the pinned TypeScript handler mutation matrix for text/PDF/JPEG/WAV/MP3/OOXML Word and add MSIX detached-only capability coverage.
- [x] Cover unrelated declared-MIME hints across every signature-detectable built-in handler; TextHandler's MIME-family routing is separately asserted.
- [x] Add MP3 legacy appended-audio preservation through extraction, stripping, and canonicalization in `mp3_legacy_audio_append_is_preserved_by_strip_and_canonicalization`.
- [x] Add parseable embedded-envelope tamper rejection for PNG, ODF, MP4, FLAC, and Matroska in `tests/handler_mutation_matrix.rs`.
- [ ] Complete remaining malformed-payload/truncation/trailing-data boundaries and canonicalization/legacy-append behavior across formats not represented by the current handler matrix.
- [x] Add Office ZIP adversarial fixtures for unsupported compression, CRC mismatch, local/central declared-size disagreement, reused local-header offsets/overlapping records, a high-ratio DEFLATE expansion bomb, and traversal-named members that remain inert virtual entries during in-memory processing.
- [x] Add text-handler byte-fidelity tests for BOM and invalid UTF-8, U+FFFD distinction, source marker planting, exact LF/CRLF and EOF behavior, diagnostics, noncanonical Base64, and a deterministic arbitrary-byte corpus.
- [x] Port the currently asserted ECMAScript trim code-point cases for MJKSMAP paths and SignRoom session/challenge identifiers.
- [x] Extend the TypeScript-derived mutation coverage to the additional Rust handlers PNG/ODF/MP4/FLAC/Matroska; MP3 legacy append preservation is independently covered.
- [ ] Complete other legacy-append and malformed-marker cases not represented by these format-specific regressions.
- [x] Keep MSIX/Appx detached-only; `msix_is_detected_but_embedded_signature_mutation_is_explicitly_unsupported` locks the unsupported embedded capability.
- [ ] Complete any remaining capability/skip behavior and malformed/trailing-data cases outside the current format-specific mutation tests.

### 5. V2 envelope, TSA, SignRoom, and MJKSMAP

- [x] Cover issuer-first policy signing, signed policy commitments, allowlisted signer/key-profile checks, and permitted algorithm subsets; reject unlisted signers and mismatched public-key sets.
- [x] Add an issuer-policy regression that binds the issuer to a single allowed algorithm and rejects an allowlisted participant record that introduces an algorithm outside that policy.
- [x] Cover all six V2 signer-rule × algorithm-rule append combinations and constrained-case rejection for allowlisted identity, issuer-exact key profile, and algorithm allowlist; unsupported envelope/policy versions and tampered policy commitments also fail closed.
- [x] Migrate a V1 signature-scoped TSA token to V2 without re-signing; preserve V1 payload versions, digest bytes, nonce/timestamp/identity, and the original nested TSA signature bytes, then verify with the trusted TSA key after CBOR round-trip.
- [x] Cover V1 seal/revision-link migration and V2 policy-v0 seal compatibility, including JSON/CBOR round trips and selected commitment-hash algorithms.
- [x] Verify V2 revision-chain and seal commitments, chain-anchor digest binding/mismatch rejection, immutable anchor replacement, and seal-tamper detection.
- [x] Reject appending a new signature to a sealed V2 envelope while preserving its existing signature and seal; basic detached V2 sidecar sign/verify, content-tamper, overwrite, multi-signer, and expiry cases are also covered.
- [x] Cover detached-sidecar missing-path, malformed-container, and filesystem-read-error cases; add direct V1/V2 record/envelope generation boundaries and unsupported V1/V2 envelope schema plus V2 policy-version rejection in JSON/raw CBOR.
- [x] Add a physical-container × logical-schema matrix for supported V1/V2 MJKSIG and MJKSMAP combinations, including legacy JSON V1 import, current CBOR with V1/V2 payloads, fail-closed invalid combinations, and migration integrity.
- [x] Test independent content/signature-request/TSA-token digest algorithms, trusted verification, and signature-scope CBOR round trips.
- [x] Test generated 32-byte canonical Base64 nonces, malformed/short/noncanonical nonce rejection, invalid timestamps, blank/oversized token IDs, and blank/mismatched TSA identities.
- [x] Verify generated TSA nonces are unique, reject a second TSA attachment in the same signature slot, and bound nested TSA records by rejecting excessive depth.
- [x] Verify `validUntil` expiry immediately before and at the exact boundary and rejection immediately after it; invalid calendar timestamps are also rejected.
- [x] Add `tests/tsa_payload_matrix_v2.rs` for malformed nested token versions, token/identity bounds, calendar/clock timestamp rejection, canonical nonce failures, digest algorithm/length failures, and nested signature byte validation.
- [x] Cover trusted-signer serialization and authority-preserving verification round trips, content/signature/TSA digest scopes, canonical nonce and timestamp validation, token identity bounds, single-token attachment, nesting bounds, `validUntil` boundaries, and V1 TSA migration.
- [ ] Complete the remaining TSA nested-token and migration combinations not represented by the current matrix.
- [x] Reject reuse of the same challenge ID across participant signatures in one supplied SignRoom envelope.
- [ ] Expand remaining SignRoom participant replay and TSA-orchestration combinations. Persistent one-time challenge consumption remains service-owned and is excluded from this stateless SDK.
- [x] Add V1/V2 logical-map tests for normalized path lookup, immutable replacement/removal, duplicate normalized JSON-path rejection, algorithm-tagged hash lookup, content resolution, missing/tampered status, and V1 relocation-by-content outcomes.
- [x] Test V2 root-hash tampering, pre-hash JSON normalization, SHA3-512 root commitments, and framed CBOR round trips with reserved-byte/trailing-data rejection.
- [x] Verify V2 `find_by_hash` returns every candidate for duplicate-content relocation lookups; keep V2 `resolve` path-exact, matching the TypeScript 2.0.2 contract. TypeScript V2 does not define a separate `Relocated` status.
- [x] Add CLI JSON assertions for map creation/co-signing and MJKSMAP verification with both unexpected on-disk files and manifest entries whose files are missing.
- [x] Cover buffered/reader MJKSMAP builder parity and the tested content/MIME/path/signer-hash, length, cancellation, short-read, and source-error preconditions; cover map and map-co-sign fail-fast/continue-on-error, partial results, missing/unexpected files, and duplicate-content ambiguity. V2 `resolve` remains path-exact; a new `Relocated` status would be additive.

### 6. Migration, inspection, and shared cross-language fixtures

- [x] Add JSON-text inspection parity for V1/V2 signatures, including the `Json` encoding result, validation-disabled mode, malformed JSON, and non-object-root handling.
- [x] Cover V2 buffered/reader builder preconditions, JSON-text inspection modes and malformed/non-object input, and the historical SignRoom detached-PDF migration fixture with preserved V1 signature bytes.
- [x] Add V1/V2 typed-hash and metadata accessors, V2 record validity/expiry/public-key inspection, V2 envelope policy/seal/revision getters, and V2 MJKSMAP typed hash/time/version getters with public-API tests.
- [x] Add typed-instance `migrate_to_latest` variants for V1/V2 signature, envelope, and MJKSMAP models; verify all six variants and V1 payload preservation in `migrate_to_latest_accepts_typed_v1_and_v2_protocol_instances`.
- [x] Reject non-MJKSIG input at the V1 signature migration API and assert MJKSIG/MJKSMAP declared payload-size ceilings in artifact inspection.
- [ ] Complete remaining migration error/precondition, inspection result/limit, and utility failure cases; JavaScript Blob metadata/object snapshot behavior remains an API-shape difference without a direct Rust equivalent.
- [x] Verify V2 CLI artifacts and the new standalone V2 record/envelope/hash encodings in both directions against the exact published `@majikah/majik-signature@2.0.2` package; full PR workflow run [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565) passed.
- [x] Add bidirectional V2 signature/envelope JSON, CBOR, compact/Base64 serialization, and five-algorithm SHA-2/SHA-3 JSON/hex/CBOR fixtures against the pinned TypeScript 2.0.2 package.
- [ ] Expand additional V1 envelope, historical migration/container, inspection, and malformed-field fixtures beyond the new standalone V1 record/envelope encoding paths and current supported matrix; execute the live TypeScript 2.0.2 ↔ Rust V1 record/envelope fixture exchange on master.
- [x] Refresh [TEST_PARITY.md](TEST_PARITY.md) for accepted #18 slices and keep each completed status tied to concrete tests, CI evidence, or an explicit language-specific exclusion; continue updating it as new slices land.

## Validation status and merge gate

**Latest code/test validation:** Head `be5828f5f0fe4f29fefef97df6dacb33a0f85cca` passed both interop-script syntax checks, `cargo fmt --all -- --check`, strict workspace Clippy, all workspace tests, and docs in [CI run #883](https://github.com/Majikah/majik-signature-rs/actions/runs/48731179962). The Windows, macOS, and published-package jobs were skipped on this PR event. All four jobs passed earlier in [run #849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565) on head `72cf60c6eb039315d0edbbbf5fd72db1e18be8c3`; the three gated jobs also passed individually in [run #858](https://github.com/Majikah/majik-signature-rs/actions/runs/48725912267) on head `e82c16f6d6e47376310c66deaffb30238aac4346`, while its core `ci` job was cancelled. Those earlier runs predate the latest V1 envelope fixture additions. The V1 record/envelope fixture paths now compile in PR CI, but their live published-package exchange remains pending a master-push run because fixture-dependent tests skip without `MAJIK_TS_INTEROP_DIR`. The current PR branch includes subsequent documentation-only reconciliation commits; no implementation or fixture code changed after the validated code/test head.

Required workflow commands:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features`
- `cargo doc --workspace --no-deps`
- Windows CLI nested-output containment regression
- TypeScript 2.0.2 → Rust V2 artifact/signature verification
- Rust → TypeScript 2.0.2 V2 artifact/signature verification, including all supported ML-DSA/SLH-DSA and padded Falcon Round 3 vectors

Before merge:

1. Complete the remaining Stage 1 checklist above or explicitly agree on exclusions with a documented compatibility rationale.
2. Review the updated suite map and agree on language-specific exclusions; persistent SignRoom challenge consumption remains service-owned.
3. Confirm every required job is green on the final PR head and obtain final review.

## Explicitly deferred from this PR

- Experimental image stamping and `experimental/stamp`.
- Persistent one-time challenge storage/consumption; this belongs to the stateful SignRoom service.
- FN-DSA support. It is a separate algorithm and is intentionally not advertised under Falcon Round 3 identifiers.
- README and CLI_README rewrites, broad module documentation/comment updates, and general DevEx polish. These are Stage 2 work and are not a substitute for completing the Stage 1 acceptance checklist.
