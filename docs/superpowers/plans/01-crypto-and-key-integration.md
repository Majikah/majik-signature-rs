# Cryptographic Primitives and Majik Key Integration Plan

> **For agentic workers:** Execute tasks in order. Keep each task independently testable and commit after its tests pass.

**Goal:** Make Rust signature primitives and Majik Key integration support the TypeScript 3.0.1 algorithm and RFC 10073 contracts.

**Architecture:** Extend the existing core signature registry and handler abstraction. Use Majik Key Rust 1.6.0 as the source of account-held key material; do not duplicate key derivation. Keep composite algorithms as single algorithm-level handlers with one composite signature.

**Tech Stack:** Rust 2021, majik-key 1.6.0, existing Ed25519/ML-DSA/SLH-DSA/Falcon crates, RustCrypto classical providers, zeroize.

**Spec:** docs/superpowers/specs/MAJIK_SIGNATURE_RUST_3.0.1_DESIGN.md

## Global Constraints

- MSRV 1.89 and majik-key 1.6.0.
- Keep all private key copies in zeroizing storage and wipe temporary buffers on every exit path.
- Preserve established V1/V2 algorithm identifiers, key encodings and signature behavior.
- Composite public/private encoding and signature component order must match TypeScript vectors exactly.
- Application context is 0–255 bytes for RFC 10073 composites; omitted context is empty. The fixed FIPS 204 context is a separate label.
- A non-composite handler must reject application context.
- RSA V2/V3 record operations use RSA-PSS/SHA-256 because the record schema has no per-record RSA options; raw-byte APIs may select explicit schemes.

## Review Focus

- A Majik Key account missing one selected private key must fail without substituting another algorithm.
- A composite key with reversed component material or signature ordering must fail independent vectors.
- Empty context and non-empty context must produce distinct reference representatives; a 256-byte context must fail.
- Malformed ECDSA DER, invalid compact r||s lengths, invalid RSA key material and invalid signature lengths must fail.
- Experimental Falcon Round 3 must never be described as FN-DSA or FIPS 206.

## Task 1 — Dependency and account-custody boundary

**Files:**
- Modify: Cargo.toml
- Inspect/use: Majik Key 1.6.0 public key, private key, KeyId and account-unlock APIs.
- Test: tests/majik_key_1_6_compatibility.rs

**Interfaces:**
- Input: an unlocked MajikKey account and a selected set of Majik Key KeyIds.
- Output: validated public key material and temporary zeroizing private material for the requested signing operation.
- The adapter must not persist a copied private key or broaden the account's enabled key set.

- [ ] Add failing tests that account for the three RFC 10073 composite KeyIds and new classical KeyIds in Majik Key Rust 1.6.0.
- [ ] Run the focused test and confirm the 1.4.0 dependency/API limitation is reproduced.
- [x] Upgrade majik-key to 1.6.0 and set rust-version to 1.89.
- [x] Implement the borrowed MajikKeySignatureAdapter boundary; private material is returned through Majik Key's zeroizing SecretBytes.
- [x] Verify missing, locked, unsupported and non-signature key entries fail closed; the 6-test Majik Key compatibility suite passes and confirms the account lock state is preserved.
- [x] The full workspace test and Clippy runs include the Majik Key compatibility test and all-feature targets; both passed.
- [ ] Run the full verification matrix specifically on the declared Rust 1.89 toolchain.
- [ ] Commit: chore(deps): upgrade Majik Key integration to 1.6.0.

## Task 2 — Standalone classical signature handlers

**Files:**
- Modify: src/core/signature/algorithms.rs
- Modify: src/core/signature/handler.rs
- Create if responsibilities warrant: src/core/signature/classical.rs
- Create: tests/classical_signature_primitives.rs

**Interfaces:**
- Extend the registry with the TypeScript 3.0.1 standalone classical set: Ed448, ECDSA P-256/P-384/P-521, secp256k1, Brainpool P-256/P-384/P-512, RSA-2048/3072/4096.
- Expose format-neutral byte APIs through a typed options struct. ECDSA conversion helpers use fixed-width compact r||s and strict DER.
- X448 remains key agreement and is not a signature handler.

- [ ] Add tests for each supported public/private key encoding, sign/verify round trip, wrong-key rejection and corrupted-signature rejection.
- [ ] Add ECDSA DER-to-compact and compact-to-DER round-trip tests and malformed/trailing/oversized DER rejection.
- [ ] Add RSA-PSS/SHA-256 and PKCS#1 v1.5 raw-byte tests with explicit options.
- [ ] Implement handler registration and typed sign/verify methods.
- [ ] Keep experimental statuses and warnings consistent with Majik Key; do not promote experimental registry entries to stable.
- [ ] Add root-level format-neutral sign_bytes, verify_bytes and public_key_from_majik_key functions with explicit scheme options and typed results.
- [ ] Run cargo test --test classical_signature_primitives, cargo test --test signature_registry and cargo clippy --all-targets --all-features -- -D warnings.
- [ ] Commit: feat(crypto): add classical signature primitives and raw-byte APIs.

## Task 3 — RFC 10073 composite handlers

**Files:**
- Create: src/core/signature/composite.rs
- Modify: src/core/signature/algorithms.rs
- Modify: src/core/signature/handler.rs
- Test: tests/composite_signature_vectors.rs
- Test: tests/fixtures/rfc10073/

**Interfaces:**
- Composite KeyIds: pq:composite-ml-dsa-44-ed25519, pq:composite-ml-dsa-65-ecdsa-p256, pq:composite-ml-dsa-65-ed25519.
- Implement a typed composite message-representative helper using Prefix || Label || len(ctx) || ctx || SHA-512(message).
- The composite handler signs and verifies one representative and serializes one composite signature per algorithm ID.

- [ ] Import TypeScript Appendix D message-representative golden vectors for empty and non-empty contexts.
- [x] Import TypeScript Appendix E independent Python reference fixtures for all three complete composite algorithms.
- [ ] Add exact public-key, component-order, signature-byte and representative tests before implementing.
- [x] Implement the RFC 10073 message representative with 0–255 byte application context and exact profile labels.
- [x] Register and implement sign/verify dispatch for ML-DSA-44 + Ed25519, ML-DSA-65 + Ed25519 and ML-DSA-65 + ECDSA P-256.
- [ ] Zeroize temporary component private bytes; reject incomplete, truncated, oversized, swapped or malformed component encodings.
- [ ] Add end-to-end composite account signing tests and cross-label/component-tamper/key-ordering/wrong-context/invalid-DER negative tests.
- [x] Verify independent TypeScript Appendix E reference signatures in Rust.
- [ ] Verify Rust-generated composite signatures using the TypeScript verifier.
- [ ] Remove any capability-based skips when the published Rust Majik Key dependency supports the corresponding composite KeyId.
- [x] The full workspace run passed the RFC 10073 independent verification tests (2/2) and representative/context vectors (3/3).
- [ ] Add and run the complete account-backed composite sign/verify test suite.
- [ ] Commit: feat(crypto): implement RFC 10073 composite signature handlers.

## Task 4 — Algorithm inventory and API parity gate

**Files:**
- Modify: src/core/signature/mod.rs
- Modify: README.md and API_REFERENCE.md
- Test: tests/signature_registry.rs
- Create/update: tests/fixtures/algorithm-registry.json

- [ ] Derive a fixture from the TypeScript 3.0.1 public algorithm registry, including IDs, lengths, maturity and composite metadata.
- [ ] Add a registry-to-documentation consistency test.
- [ ] Compare every declared TypeScript handler with a usable Rust key source and implementation.
- [ ] Document any key or algorithm that remains unsupported; never silently skip or substitute it.
- [ ] Confirm Falcon Round 3 and FN-DSA are distinct labels and standards status.
- [ ] Run the registry tests and all Rust signature primitive tests.
- [ ] Commit: test(crypto): enforce TypeScript 3.0.1 algorithm inventory parity.

## Completion gate

- [ ] All three composite algorithm reference fixtures verify independently.
- [ ] Classical raw-byte and encoding tests pass.
- [ ] Registry inventory and public docs are consistent.
- [ ] Secret handling passes review for success, error and cancellation paths.
- [ ] Bidirectional composite and classical interoperability passes on the final dependency graph.
