# Stage 1 — TypeScript 2.0.1 / Rust parity completion

**Scope:** Complete stable, non-image-stamping API and behavioral parity between:

- TypeScript: `Majikah/majik-signature`, `main`, package `2.0.1`
- Rust: `Majikah/majik-signature-rs`, `master`, crate `2.0.0`

The experimental image-stamping package and `experimental/stamp` implementation are explicitly excluded. This file is the active Stage 1 work plan; the older `PARITY_AUDIT.md` contains a pre-V2 implementation snapshot and must not be used as current implementation evidence.

## Baselines

- TypeScript reference: `1631511868f3a1ebfc5a824c6142898863bb9910`
- Rust base: `96542b1812b5255099556f4a11a209cb85c5be08`

## This PR — implementation in progress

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

- [ ] Reconcile Falcon-512 and Falcon-1024 with the TypeScript 2.0.1 registry and validate the actual TypeScript primitive behavior.
- [ ] Do not label Falcon as implemented in Rust until a compatible Round-3 implementation passes known-answer tests, signature-size/canonical-encoding validation, and TypeScript↔Rust sign/verify vectors. FN-DSA/FIPS 206 is not a substitute for Falcon Round 3.
- [ ] Audit the TS Falcon adapter's declared fixed signature-size metadata against the primitive's variable-length output before treating the TypeScript handler as the normative contract.
- [ ] Keep unimplemented or unverified algorithms fail-closed; do not add a registry-only entry without an operational primitive.

#### Public API and protocol contracts

- [ ] Complete the public operation mapping for V1/V2 handlers and the root facade: parse/serialize, compact record operations, TSA, embedded/detached file operations, seal, sessions, and utility methods.
- [ ] Add compile-time/public API tests covering the Rust crate root, `protocol::v1`, `protocol::v2`, and version-aware facade.
- [ ] Confirm that version-specific signer-trust inputs cannot be interchanged and that no failed V2 parse/verify path falls back to V1.
- [ ] Verify that the protocol trait's streaming and non-streaming behavior is consistent for both versions.

#### CLI parity

- [ ] Expand subprocess tests to mirror TypeScript 2.0.1 command parsing, V1/V2 selection, algorithms/hash flags, detached operations, TSA token restrictions, allowlists, maps, folder/batch workflows, overwrite/no-overwrite, JSON output, and failure/exit-code behavior.
- [ ] Test CLI file and folder boundaries, symlink handling, interruption, partial failures, and atomic output staging.
- [ ] Compare exact validation diagnostics where they are part of the observable CLI contract.

#### Embedded handlers and archive hardening

- [ ] Build a per-handler matrix for text, PDF, PNG, Office, and all other stable TypeScript handlers: supported MIME, actual format recognition, append/extract/verify round trips, unsupported MIME behavior, and malformed inputs.
- [ ] Add adversarial Office ZIP fixtures for local/central header disagreement, duplicate entries, overlapping offsets, path traversal, trailing data, unsupported compression, declared-size mismatch, and expansion bombs.
- [ ] Add text handler edge cases for BOM, newline conventions, malformed markers, whitespace, invalid UTF-8, U+FFFD, and legacy append behavior.
- [ ] Retain bounded allocation, decompression, file size, entry count, and path validation guarantees.

#### V2 envelope, MJKSMAP, TSA, and SignRoom

- [ ] Complete issuer policy and append-authorization negative vectors, including exact signer key-set and algorithm allowlist semantics.
- [ ] Complete envelope seal, revision chain, anchor, CBOR, V1 migration, and file-sidecar behavior against TypeScript fixtures.
- [ ] Complete TSA content/signature scope, trusted signer pinning, timestamp and nonce validation, malformed/tampered token, CBOR, and migration vectors.
- [ ] Complete V2 SignRoom multi-participant signing and verification, independent signer algorithm profiles, one-time challenge consumption, replay rejection, authoritative context mismatch, revisions, and TSA orchestration.
- [ ] Complete MJKSMAP builders, streaming reader inputs, path normalization/relocation, continue-on-error, and malformed/failure behavior.

#### Utilities and cross-language vectors

- [ ] Reconcile the TypeScript utility exports with the Rust public utility surface; provide an idiomatic discriminated migrate-to-latest entry point if required by the TypeScript observable contract.
- [ ] Finish V1/V2 signature, envelope, hash, CBOR, binary-container, migration, and inspection parameterized vectors.
- [ ] Regenerate any remaining interop fixtures from the pinned TypeScript 2.0.1 source and verify Rust-generated fixtures in TypeScript.
- [ ] Keep structural inspection separate from trusted-key cryptographic verification.

## Falcon compatibility note

The TypeScript 2.0.1 signature registry lists Falcon-512 and Falcon-1024 (Round 3), and its adapter currently declares exact signature lengths (666 and 1280 bytes). Falcon's compact signature encoding is variable-length. That adapter contract must be executed and checked against the pinned dependency before Rust copies it. The Rust branch currently rejects Falcon explicitly. This is intentional fail-closed behavior until a vetted, wire-compatible implementation and fixtures are available; it is not being counted as parity.

FN-DSA/FIPS 206 and Falcon Round 3 must remain distinct algorithm identifiers and must not be treated as wire-compatible.

## Merge gate

Stage 1 is complete only when:

1. Every remaining checklist item above is either implemented and tested or documented as an agreed TypeScript limitation with matching Rust behavior.
2. The TypeScript source baseline and Rust branch are tested against shared fixtures in both directions.
3. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-targets --all-features`, and `cargo doc --workspace --no-deps` pass.
4. The TypeScript 2.0.1 regression suite and CLI interoperability pipeline pass.
5. The parity mapping is refreshed from source and tests, not copied from the historical audit.

README, CLI_README, module documentation/comment rewrite, and general DevEx polish are Stage 2 and intentionally outside this PR.
