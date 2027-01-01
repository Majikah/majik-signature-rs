# Rust / TypeScript Compatibility

This document records the current feature and algorithm boundary between the Rust 3.0.1 crate and the TypeScript 3.0.1 SDK. “Compatible” means compatible protocol behavior or wire data for the named feature; it does not mean identical method signatures, runtime behavior, or complete feature parity.

## Version baseline

| Item | Rust | TypeScript |
| --- | --- | --- |
| Package | `majik-signature` | `@majikah/majik-signature` |
| Version target | 3.0.1 | 3.0.1 |
| New-operation default | Logical V3 | Logical V3 |
| Historical protocols | Explicit V1/V2 APIs | Explicit V1/V2 handlers and subpaths |
| Runtime model | Synchronous Rust `Result`, `std::io::Read` | Asynchronous JavaScript APIs |

The Rust V3 cross-language workflow pins TypeScript runtime commit [`35b17b8a2a92623b2baf76b219979d2adf82f27c`](https://github.com/Majikah/majik-signature/commit/35b17b8a2a92623b2baf76b219979d2adf82f27c). The subsequent TypeScript `main` commit is documentation/IETF material; it does not change the runtime fixture baseline used by this workflow.

## Protocol and workflow coverage

| Capability | Rust status | TypeScript status | Notes |
| --- | --- | --- | --- |
| V1 record/envelope compatibility | Supported | Supported | Historical wire behavior remains explicit. |
| V2 records and envelopes | Supported | Supported | Separate V2 modules and compatibility facade. |
| V3 record and envelope | Supported | Supported | Deterministic CBOR, policy commitments, trust-aware verification. |
| V3 predecessor chain | Supported | Supported | Immutable immediate-predecessor commitments. |
| V3 authenticated seal | Supported | Supported | Snapshot hash and signer signature; sealer trust remains separate. |
| V3 caller-trusted signer defaults | Supported | Supported | Embedded keys do not automatically establish identity. |
| V3 TSA request/attach/verify | Supported in SDK | Supported | Cross-language coverage is not exhaustive for every TSA policy case. |
| V3 SignRoom/session binding | Supported in SDK | Supported | Challenge issuance/consumption and service state remain application responsibilities. |
| V3 revisions and signing-order attestations | Supported in SDK | Supported | Adversarial cross-language coverage should continue to expand. |
| V3 MJKSMAP/batch | Supported in SDK | Supported | Authenticated V3 manifest root and per-file envelopes. |
| V3 single-file CLI | Supported | Supported | CLI flags and orchestration are not source-level identical. |
| V3 MJKSMAP/folder CLI | Not exposed in Rust CLI | Supported in TypeScript SDK/CLI | Rust CLI retains V2 folder/map/batch routes; Rust V3 SDK APIs are available. |
| V3 raw-byte primitive API | Supported | Supported | Rust exposes raw signing, verification, and context variants for registered Rust handlers. |

## Signature algorithm coverage

TypeScript 3.0.1 documents 29 standalone algorithms. The Rust 3.0.1 registry currently has 18 standalone handlers and three RFC 10073 composite handlers. Majik Key 1.6.0 recognizes additional classical KeyIds, but a key identifier or keypair alone does not mean the Rust signature crate has a sign/verify handler for it.

### Standalone handlers available in Rust

| Identifier | Algorithm | Notes |
| --- | --- | --- |
| `classic:ed25519` | Ed25519 | Stable. |
| `pq:ml-dsa-44` | ML-DSA-44 | FIPS 204. |
| `pq:ml-dsa-65` | ML-DSA-65 | FIPS 204. |
| `pq:ml-dsa-87` | ML-DSA-87 | FIPS 204; default hybrid profile component. |
| `pq:slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s | FIPS 205. |
| `pq:slh-dsa-sha2-128f` | SLH-DSA-SHA2-128f | FIPS 205. |
| `pq:slh-dsa-sha2-192s` | SLH-DSA-SHA2-192s | FIPS 205. |
| `pq:slh-dsa-sha2-192f` | SLH-DSA-SHA2-192f | FIPS 205. |
| `pq:slh-dsa-sha2-256s` | SLH-DSA-SHA2-256s | FIPS 205. |
| `pq:slh-dsa-sha2-256f` | SLH-DSA-SHA2-256f | FIPS 205. |
| `pq:slh-dsa-shake-128s` | SLH-DSA-SHAKE-128s | FIPS 205. |
| `pq:slh-dsa-shake-128f` | SLH-DSA-SHAKE-128f | FIPS 205. |
| `pq:slh-dsa-shake-192s` | SLH-DSA-SHAKE-192s | FIPS 205. |
| `pq:slh-dsa-shake-192f` | SLH-DSA-SHAKE-192f | FIPS 205. |
| `pq:slh-dsa-shake-256s` | SLH-DSA-SHAKE-256s | FIPS 205. |
| `pq:slh-dsa-shake-256f` | SLH-DSA-SHAKE-256f | FIPS 205. |
| `pq:falcon-512` | Falcon-512 Round 3 | Experimental compatibility handler; not FN-DSA/FIPS 206. |
| `pq:falcon-1024` | Falcon-1024 Round 3 | Experimental compatibility handler; not FN-DSA/FIPS 206. |

### RFC 10073 composite handlers available in Rust

| Identifier | Composite |
| --- | --- |
| `pq:composite-ml-dsa-44-ed25519` | ML-DSA-44 + Ed25519 |
| `pq:composite-ml-dsa-65-ed25519` | ML-DSA-65 + Ed25519 |
| `pq:composite-ml-dsa-65-ecdsa-p256` | ML-DSA-65 + ECDSA P-256 |

The composite entries are algorithm-level handlers and are counted separately from the standalone total.

### Standalone algorithms currently unavailable in the Rust signature registry

| Identifier | Algorithm | Majik Key 1.6.0 |
| --- | --- | --- |
| `classic:ed448` | Ed448 | KeyId/keypair support exists; Rust signature handler not registered. |
| `classic:ecdsa-p256` | ECDSA P-256 | KeyId/keypair support exists; standalone handler not registered. |
| `classic:ecdsa-p384` | ECDSA P-384 | KeyId/keypair support exists; standalone handler not registered. |
| `classic:ecdsa-p521` | ECDSA P-521 | KeyId/keypair support exists; standalone handler not registered. |
| `classic:ecdsa-secp256k1` | ECDSA secp256k1 | KeyId/keypair support exists; Rust signature handler not registered. |
| `classic:ecdsa-brainpool-p256r1` | ECDSA brainpoolP256r1 | KeyId/keypair support exists; Rust signature handler not registered. |
| `classic:ecdsa-brainpool-p384r1` | ECDSA brainpoolP384r1 | KeyId/keypair support exists; Rust signature handler not registered. |
| `classic:ecdsa-brainpool-p512r1` | ECDSA brainpoolP512r1 | KeyId/keypair support exists; Rust signature handler not registered. |
| `classic:rsa-2048` | RSA-2048 | KeyId/keypair support exists; Rust signature handler not registered. |
| `classic:rsa-3072` | RSA-3072 | KeyId/keypair support exists; Rust signature handler not registered. |
| `classic:rsa-4096` | RSA-4096 | KeyId/keypair support exists; Rust signature handler not registered. |

These identifiers are not accepted by `SignatureHandlerRegistry`, `MajikSignature::sign_bytes`, or V3/V2 record signing in this Rust release. The existence of a Majik Key keypair is not proof of a signature implementation. Do not substitute a different algorithm. Applications requiring one of these algorithms must use a TypeScript handler or another explicitly implemented Rust provider until Rust support is added.

## Interoperability evidence

The CI interoperability workflow generates a TypeScript V3 record and envelope using the default **Ed25519 + ML-DSA-87** profile, verifies the TypeScript fixtures in Rust, emits Rust CBOR/MJKSIG fixtures, and verifies those Rust fixtures in TypeScript. It also rejects an altered-content verification attempt.

Separate Rust RFC 10073 tests verify independent Appendix E reference fixtures and the composite message representative/context rules. These tests do not yet constitute a complete bidirectional TypeScript/Rust test for every composite profile.

The current shared CI fixtures do not prove exhaustive interoperability for every file format, every V3 MJKSMAP/SignRoom/TSA/revision/order workflow, or every supported algorithm combination. Those are additional integration coverage areas, not implied by the default-profile fixture.

## API and CLI adaptations

- Rust uses snake_case methods and synchronous `Result` values; TypeScript uses camelCase and asynchronous promises.
- Rust reader APIs use `std::io::Read`.
- The Rust root facade uses V3; `MajikSignatureV2Facade` preserves the previous V2-first root API.
- The Rust CLI exposes V3 single-file workflows. Its folder/MJKSMAP, batch, map co-sign, and signing-order CLI routes remain explicitly V2. The V3 SDK itself exposes V3 batch/MJKSMAP and order APIs.
- Raw-byte operations are primitive signatures, not MJKSIG records and not identity-trust decisions.

## Validation references

The CI workflow runs formatting, Clippy with warnings denied, all-feature workspace tests, Rustdoc, package dry-run, Rust 1.89 tests/docs, Windows/macOS filesystem regression jobs, and TypeScript 3.0.1 V3 interoperability. Consult the linked workflow run for the exact tested commit and outcome.
