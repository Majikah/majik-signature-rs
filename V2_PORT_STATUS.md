# Majik Signature Rust — V2 protocol resynchronization (historical snapshot)

> **Historical document, not the live Stage 1 status.** This file records the initial
> V2 resynchronization snapshot against the TypeScript 2.0.0 line. It predates the
> expanded API, streaming, CLI, policy, SignRoom, migration, MJKSMAP-builder, and
> archive-hardening work in Rust PR [#17](https://github.com/Majikah/majik-signature-rs/pull/17).
> Its original follow-up list below describes what was missing at that earlier
> snapshot; it must not be treated as the current list of missing implementation.

## Current status pointer

For the current TypeScript 2.0.2 parity scope, completed PR #17 slices, remaining
acceptance items, and merge gate, use:

- [STAGE_1_PARITY.md](STAGE_1_PARITY.md) — active Stage 1 checklist and merge gate.
- [TEST_PARITY.md](TEST_PARITY.md) — current TypeScript-suite-to-Rust-test mapping.

At the 11 December 2026 PR #18 continuation snapshot, PR #17 is merged and PR #18 remains Draft. The active workflow pins `@majikah/majik-signature@2.0.2` (release commit `f954bfbb1c3861b16fa78d3e15bccf70d005ccbf`). Latest code/test head `be5828f5f0fe4f29fefef97df6dacb33a0f85cca` passed interop-script syntax checks, workspace formatting, strict Clippy, all workspace tests, and docs in [CI run #883](https://github.com/Majikah/majik-signature-rs/actions/runs/48731179962); Windows, macOS, and published-package jobs were skipped on the PR event. The full four-job workflow passed earlier on head `72cf60c6eb039315d0edbbbf5fd72db1e18be8c3` in [run #849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565). The V1 signature and envelope JSON/CBOR/canonical-Base64 fixture paths are implemented in both directions and compile, but fixture-dependent tests skip without `MAJIK_TS_INTEROP_DIR`; live package execution remains pending a master-push interop run. The current PR branch includes subsequent documentation-only reconciliation commits; no implementation or fixture code changed after the validated code/test head. This does not declare Stage 1 complete; use `STAGE_1_PARITY_FOLLOW_UP.md` and `TEST_PARITY.md` for active work/evidence.

The sections below are retained as the historical V2 resynchronization record.

## TypeScript changes reviewed

The resynchronization baseline includes the merged TypeScript pull requests:

- [#8 — crypto-agile V2 as the default protocol](https://github.com/Majikah/majik-signature/pull/8)
- [#9 — V2 API compatibility and issuer algorithm policies](https://github.com/Majikah/majik-signature/pull/9)
- [#10 — core handlers and versioned protocol organization](https://github.com/Majikah/majik-signature/pull/10)
- [#11 — reusable hash and signature validators](https://github.com/Majikah/majik-signature/pull/11)
- [#12 — protocol compatibility and abuse-resistance hardening](https://github.com/Majikah/majik-signature/pull/12)
- [#13 — shared envelope contract and MJKSMAP V2 integrity hash](https://github.com/Majikah/majik-signature/pull/13)
- [#14 — migration and developer utility helpers](https://github.com/Majikah/majik-signature/pull/14)
- [#16 — final 2.0.0 API documentation and release checks](https://github.com/Majikah/majik-signature/pull/16)

## Implemented in this Rust increment

- Separate `protocol::v1` and `protocol::v2` module paths, with versioned submodules corresponding to the TypeScript protocol layout where Rust has an applicable implementation.
- `core/hash/` is organized into `handler`, `legacy`, `majik_hash`, `registry`, and `validator`, corresponding to the TypeScript hash subsystem.
- `core/signature/` contains the algorithm registry, handler adapter, and validator corresponding to the TypeScript signature subsystem.
- V2 canonical payload construction lives in `core/payload.rs`, alongside the frozen V1 payload builder.
- `protocol/v1/` exposes versioned compatibility facades over the existing Rust V1 implementation. The implementation and its wire behavior remain unchanged.
- `protocol/v2/` contains the V2 handler, signature record, wire types, errors, and validator modules currently implemented.
- Explicit protocol-version detection; missing and unsupported versions fail closed.
- Namespaced hash identifiers for SHA-256, SHA-384, SHA-512, SHA3-256, and SHA3-512.
- Immutable raw-byte hash values with canonical lowercase-hex JSON and explicit Base64 legacy parsing.
- Incremental hash writers with one-shot finalization semantics.
- V2 signer-key and signature-entry wire types.
- Canonical V2 signing payload construction with sorted algorithm and key lists.
- V2 sign and verify operations using the default Ed25519 + ML-DSA-87 profile.
- Signature registry and handler coverage for ML-DSA-44/65/87 and all twelve FIPS 205 SLH-DSA SHA2/SHAKE parameter sets.
- SLH-DSA uses the same `fips205` 0.5.0 dependency already used by `majik-key` for deterministic key derivation and byte-compatible key storage; the signing adapter uses hedged randomness to match the TypeScript Noble defaults.
- Verification requires a separately supplied expected signer and exact public-key-set matching.
- Unsupported Rust signature algorithms are rejected instead of being guessed or silently substituted.
- Existing V1 signing, serialization, envelope, MJKSMAP, and canonical payload behavior are preserved; the new V1 directory contains organization/compatibility facades only.

## Items not yet implemented at the original snapshot (historical only)

The TypeScript 2.0.0 surface is larger than this first Rust increment. Follow-up parity work is still required for:

1. Round-3 Falcon parity remains a separate compatibility decision. The TypeScript implementation's Falcon keys must not be confused with FIPS 206 FN-DSA; this Rust port remains fail-closed until a byte-compatible Rust key/signature implementation is available.
2. V2 envelope models, issuer-authenticated signer/algorithm policies, policy integrity, V2 seals, and envelope-handler dispatch.
3. V2 MJKSMAP manifest schema, SHA3-512 root commitment, CBOR wire mapping, and V1/V2 map dispatch.
4. V2 TSA payloads and tokens, including content/signature digest scopes and trusted-signer verification.
5. SignRoom V2 session-context, participant, revision-chain, and TSA integration.
6. V1-to-V2 migration helpers and artifact inspection with explicit structural-versus-cryptographic trust boundaries.
7. Complete CBOR-native V2 signature/envelope/map serialization and cross-language TypeScript fixtures.

## Rust-specific follow-up boundary

This PR avoids adding unrelated Rust-only optimization, ergonomic, performance, or hardening work. Rust-native reader streaming, CLI, and format handlers remain in their existing Rust-oriented modules. Rust-only improvements that do not represent TypeScript protocol behavior should be proposed separately after this parity pass.

## Compatibility and release policy

- The existing V1 implementation stays available and is not rewritten in place.
- A record's declared version is authoritative; no fallback parsing from V2 to V1 is allowed.
- Parsing, migration, and inspection are structural operations. They do not establish signer identity or trust.
- The Cargo package version is not changed in this work.
