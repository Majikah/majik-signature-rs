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

- [ ] Merge TypeScript compatibility prerequisite PR [#18](https://github.com/Majikah/majik-signature/pull/18), which removes the broken variable-length Falcon handlers from the supported TS registry and adds fail-closed tests.
- [ ] Keep Falcon-512 and Falcon-1024 reserved/unsupported in both SDK registries until a vetted fixed-wire-format Round-3 implementation is available in Rust and passes known-answer, encoding, size, and bidirectional interop tests. FN-DSA/FIPS 206 is not a substitute for Falcon Round 3.
- [x] Audit the TypeScript adapter metadata: Noble's unpadded `falcon512` and `falcon1024` outputs are variable-length, while the prior adapter asserted exact fixed sizes; this was not a valid normative contract.
- [x] Keep unimplemented algorithms fail-closed; do not add a registry-only entry without an operational primitive.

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
- [ ] Complete V2 SignRoom multi-participant signing and verification, independent signer algorithm profiles, per-session challenge uniqueness/replay-policy vectors, authoritative context mismatch, revisions, and TSA orchestration. Durable challenge consumption belongs to the SignRoom service and is not provided by this stateless SDK.
- [ ] Complete MJKSMAP builders, streaming reader inputs, path normalization/relocation, continue-on-error, and malformed/failure behavior.

#### Utilities and cross-language vectors

- [ ] Reconcile the TypeScript utility exports with the Rust public utility surface; provide an idiomatic discriminated migrate-to-latest entry point if required by the TypeScript observable contract.
- [ ] Finish V1/V2 signature, envelope, hash, CBOR, binary-container, migration, and inspection parameterized vectors.
- [ ] Regenerate any remaining interop fixtures from the pinned TypeScript 2.0.1 source and verify Rust-generated fixtures in TypeScript.
- [ ] Keep structural inspection separate from trusted-key cryptographic verification.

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
