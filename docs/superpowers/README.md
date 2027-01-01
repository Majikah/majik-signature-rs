# Majik Signature Rust — 3.0.1 Upgrade Workspace

This directory is the canonical planning workspace for the Rust port's consolidated Majik Signature 3.0.1 parity effort.

## Current state

- Target release: Rust crate 3.0.1.
- TypeScript reference: Majik Signature 3.0.1.
- Rust key dependency: Majik Key 1.6.0.
- Pre-PR Rust signature baseline: 2.3.0; this branch targets 3.0.1.
- Current implementation branch upgrades majik-key to 1.6.0 and declares Rust 1.89.
- Implemented foundations: Majik Key account adapter, RFC 10073 composite profiles, strict V3 deterministic CBOR, V3 signing payloads/records, canonical policy/quorum evaluation, immutable envelopes, predecessor chains, caller trust and algorithm lifecycle, authenticated seals, request-bound TSA/trusted time, signing-order attestations, revision chains, SignRoom contexts, MJKSMAP/batch and chain-anchor evidence adapters.
- Previous CI run [#53169805483](https://github.com/Majikah/majik-signature-rs/actions/runs/53169805483) passed Linux, Windows and macOS on an earlier foundation head.
- **Latest combined foundation batch:** implementation modules and focused regression tests are committed; CI has not yet been checked on the current head. Treat all new test outcomes as pending until that run is reviewed.
- TypeScript 3.0.1 byte-for-byte fixtures, complete facade/CLI migration, final V1/V2 immutability proof and Rust 1.89-specific MSRV validation remain open.

## Documents

- [Architecture and upgrade design](specs/MAJIK_SIGNATURE_RUST_3.0.1_DESIGN.md)
- [Consolidated master implementation plan and tracker](plans/2027-01-01-majik-signature-rust-3.0.1-parity.md)
- [01 — Cryptographic primitives and Majik Key integration](plans/01-crypto-and-key-integration.md)
- [02 — V3 core protocol and deterministic serialization](plans/02-v3-core-protocol.md)
- [03 — Trust, 3.0.1 security and V3 workflows](plans/03-trust-and-v3-workflows.md)
- [04 — Versioned architecture, facade, CLI and release](plans/04-architecture-facade-release.md)

## Source implementation history

The plan maps TypeScript PRs #28–#43 into Rust work. PR #44 is open and is used as an IETF/specification review reference only. See the design document's source PR mapping for the complete migration table and security invariants.

## Progress policy

- Runtime work is checked off only after its test and verification command pass.
- Cross-language results record the TypeScript source commit, Rust commit, fixture digest, exact command and result.
- Historical V1/V2 compatibility is a release blocker.
- No release tag or crates.io publication is part of the consolidated implementation PR.
