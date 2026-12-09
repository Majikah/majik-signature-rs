# Stage 1 — TypeScript 2.0.1 / Rust parity completion

**Scope:** Complete stable, non-image-stamping API and behavioral parity between:

- TypeScript: `Majikah/majik-signature`, `main`, package `2.0.1`
- Rust: `Majikah/majik-signature-rs`, `master`, crate `2.0.0`

The experimental image-stamping package and `experimental/stamp` implementation are explicitly excluded. This file is the active Stage 1 work plan; the older `PARITY_AUDIT.md` contains a pre-V2 implementation snapshot and must not be used as current implementation evidence.

## Baselines

- TypeScript reference: `1631511868f3a1ebfc5a824c6142898863bb9910`
- Rust base: `96542b1812b5255099556f4a11a209cb85c5be08`

## This PR — implemented slices and remaining acceptance work

### Streaming signatures and protocol contracts

- [x] Add algorithm-agile reader hashing backed by the existing incremental `MajikHashWriter`.
- [x] Validate chunk bounds, expected/maximum byte lengths, checked byte counts, cancellation, and progress callbacks.
- [x] Add V2 reader signing using the selected `HashAlgorithmId`.
- [x] Add V2 reader verification using the hash algorithm recorded in the signature; verify the canonical commitment only after the streamed content hash matches.
- [x] Expose streaming sign/verify through the V1 and V2 Rust `ProtocolHandler` implementations.
- [x] Expose version-aware stream sign/verify through the crate-root `MajikSignature` facade.
- [x] Add cross-hash, fragmented-reader, tamper, length-limit, cancellation, and generic protocol/facade integration tests.

The Rust API is synchronous and reader-based (`Read`); it does not attempt to imitate TypeScript's Node/Web stream classes. Behavioral parity means the same bytes produce the same algorithm-tagged digest and canonical signature record, with bounded memory and equivalent failure decisions.

### Remaining Stage 1 acceptance work

#### Signature algorithms and cryptographic registry

- [ ] Merge TypeScript compatibility prerequisite PR [#18](https://github.com/Majikah/majik-signature/pull/18), which removes the broken variable-length Falcon handlers from the supported TS registry and adds fail-closed tests.
- [ ] Keep Falcon-512 and Falcon-1024 reserved/unsupported in both SDK registries until a vetted fixed-wire-format Round-3 implementation is available in Rust and passes known-answer, encoding, size, and bidirectional interop tests. FN-DSA/FIPS 206 is not a substitute for Falcon Round 3.
- [x] Audit the TypeScript adapter metadata: Noble's unpadded `falcon512` and `falcon1024` outputs are variable-length, while the prior adapter asserted exact fixed sizes; this was not a valid normative contract.
- [x] Keep unimplemented algorithms fail-closed; do not add a registry-only entry without an operational primitive.

#### Public API and protocol contracts

- [x] Expose V1/V2 handler conveniences for embedded and detached file signing, embedded and detached verification, seal, TSA issuance, and version-specific SignRoom session operations.
- [x] Add a shared `ProtocolFileHandler` trait alongside `ProtocolHandler`, with typed associated file, envelope, signer, sealer, TSA, and result models. Both V1 and V2 implement it.
- [x] Keep trusted signer inputs explicit in generic file verification; V1 takes its public-key set and V2 takes an algorithm-aware `ExpectedSignerV2`.
- [x] Add integration tests for V1/V2 handler facades and generic trait dispatch through signing, detached signing, verification, sealing, and TSA issuance.
- [x] Add public-facade cross-version trust rejection coverage and V1/V2 stream dispatch coverage.
- [ ] Finish any remaining TypeScript convenience overloads and static utility functions that do not map to the shared trait, including exact serialized/compact helper and inspection behavior where applicable.
- [ ] Add exhaustive table-driven parse/serialization failure vectors and confirm all V2 parse/verify failure paths remain fail-closed with no V1 downgrade.

#### CLI parity

- [x] Add real subprocess coverage for detached V2 sidecars, source-file immutability, sidecar no-overwrite/explicit-overwrite, tamper rejection, and V1 CLI selection.
- [x] Add a folder-output boundary test that rejects an output directory nested inside the input tree.
- [x] Keep the existing TypeScript 2.0.1 usage-validation regressions for `--strict`/`--order`, `--map`/`--detached`, V1/V2 hash selection, and TSA token scope.
- [ ] Expand the full parser/flag matrix, including selected algorithms and hash options, allowlists, all TSA modes, map construction/co-sign, folder/batch partial failures, output formats, and stable JSON result schemas.
- [ ] Add subprocess interruption, symlink-race limits, and atomic-output failure tests across overwrite modes.
- [ ] Compare exact validation diagnostics and exit codes against the pinned TypeScript 2.0.1 CLI for every command/option family.

#### Embedded handlers and archive hardening

- [x] Reject duplicate ZIP entry names before extraction or inflation, including duplicate names when local and central names agree.
- [x] Add Office package tests for duplicate entries, local/central name disagreement, reused local-header offsets, declared uncompressed-size overflow, generic ZIP rejection, canonical round trips, and trailing bytes.
- [x] Keep bounded allocation, decompression, file size, entry count, and path-validation limits in the shared ZIP helpers.
- [ ] Build the complete per-handler matrix for text, PDF, PNG, Office, and all other stable handlers: MIME recognition, actual format recognition, append/extract/verify, unsupported MIME, and malformed input behavior.
- [ ] Add Office fixtures for path traversal, unsupported compression, CRC/declared-size mismatch, overlapping payload data, and realistic high-ratio expansion bombs.
- [ ] Add text-handler cases for BOM, newline conventions, malformed markers, whitespace, invalid UTF-8, U+FFFD, and legacy append behavior.

#### V2 envelope, MJKSMAP, TSA, and SignRoom

- [x] Add SignRoom tests for distinct per-participant algorithm profiles under an issuer policy allowlist.
- [x] Add SignRoom negative coverage for an unsigned latest revision and duplicate challenge IDs across participants.
- [x] Add SignRoom signed revision-chain verification and authoritative session-context mismatch rejection.
- [x] Exercise V2 content/signature TSA scopes, independent TSA trust, self-consistency versus trust, and tampered attestations in the existing protocol suite.
- [ ] Complete issuer policy and append-authorization negative vectors, including exact signer key-set and algorithm allowlist semantics.
- [ ] Complete envelope seal, revision chain, anchor, CBOR, V1 migration, and file-sidecar behavior against the full TypeScript fixture set.
- [ ] Complete TSA nonce uniqueness/format, timestamp boundary, malformed-token, nested TSA, CBOR, and migration vectors.
- [ ] Add SignRoom cross-participant replay-state expectations and TSA orchestration vectors. Durable challenge consumption belongs to the SignRoom service; this stateless SDK only verifies uniqueness and authoritative context within the supplied envelope.
- [ ] Complete MJKSMAP builder and streaming-reader input matrices, path normalization/relocation, continue-on-error, and malformed/failure behavior.

#### Utilities and cross-language vectors

- [x] Add a discriminated `migrate_to_latest` Rust entry point for typed V1/V2 artifacts, JSON objects, JSON text, and binary MJKSIG/MJKSMAP containers.
- [x] Preserve V1 payloadVersion and signature bytes during logical migration; binary containers are re-encoded in the current format without claiming that migration verifies signatures or trust.
- [x] Add migration coverage for typed V1 signatures, V1/V2 JSON envelopes and manifests, binary MJKSIG/MJKSMAP, JSON text, and malformed inputs.
- [ ] Complete every TypeScript builder/inspection/utility precondition and failure vector, including snapshot and streaming behavior.
- [ ] Finish parameterized V1/V2 signature, envelope, hash, CBOR, container, migration, and inspection fixtures.
- [ ] Regenerate remaining fixtures from the pinned TypeScript 2.0.1 source and verify Rust-generated fixtures in TypeScript.
- [x] Keep structural inspection separate from trusted-key cryptographic verification.

## Falcon compatibility note

The TypeScript baseline at `1631511868f3a1ebfc5a824c6142898863bb9910` registered Noble's unpadded Falcon Round-3 primitives while asserting fixed signature lengths. Noble documents the unpadded primitives as variable-length, so that prior adapter was not a safe interoperability contract. Companion TypeScript PR [#18](https://github.com/Majikah/majik-signature/pull/18) removes those adapters from the supported handler registry and adds tests that Falcon IDs fail closed. This Rust PR's CLI interoperability workflow is pinned to the exact companion-PR commit `fc4e20134de1b22fedeebfbf8c67592f69a55dda` rather than floating `main`.

Falcon remains explicitly unsupported in both registries until a vetted implementation using one defined Falcon Round-3 encoding is available and passes known-answer tests, size/canonical-encoding validation, and bidirectional TypeScript↔Rust vectors. The Rust branch will not add the unmaintained `pqcrypto-falcon` dependency or substitute FN-DSA/FIPS 206, because those choices do not establish the required wire compatibility.

FN-DSA/FIPS 206 and Falcon Round 3 must remain distinct algorithm identifiers and must not be treated as wire-compatible.

## Merge gate

Stage 1 is complete only when:

1. Every remaining checklist item above is either implemented and tested or documented as an agreed TypeScript limitation with matching Rust behavior.
2. The TypeScript source baseline and Rust branch are tested against shared fixtures in both directions.
3. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-targets --all-features`, and `cargo doc --workspace --no-deps` pass.
4. The TypeScript 2.0.1 regression suite and CLI interoperability pipeline pass.
5. The parity mapping is refreshed from source and tests, not copied from the historical audit.

README, CLI_README, module documentation/comment rewrite, and general DevEx polish are Stage 2 and intentionally outside this PR.
