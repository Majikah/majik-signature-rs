# Majik Signature Rust 3.0.1 Parity Implementation Plan

> **For agentic workers:** Use the focused plans linked below as the implementation work units. Execute each task test-first, in dependency order, with a reviewable commit after each independently validated deliverable. Checkboxes are the authoritative progress tracker.

**Goal:** Upgrade the Rust crate from 2.3.0 to a release-ready 3.0.1 implementation of the TypeScript Majik Signature 3.0.1 protocol, cryptography, workflows, security model and public API.

**Architecture:** Preserve the Rust V1/V2 implementations as immutable compatibility surfaces. Add a separate V3 implementation, deterministic-CBOR codecs, versioned implementation contracts/registry, and a V3-default facade. Trust, policy, content verification, authenticated order, seals and trusted time remain distinct.

**Tech Stack:** Rust 2021, MSRV 1.89, majik-key 1.6.0, serde, ciborium plus a restrictive deterministic encoder/validator, existing crypto dependencies, zeroize, Jiff, Cargo, GitHub Actions.

**Spec:** docs/superpowers/specs/MAJIK_SIGNATURE_RUST_3.0.1_DESIGN.md

## Global Constraints

- Target crate version: 3.0.1; keep version 2.3.0 during implementation until release-preparation gates pass.
- Upgrade the majik-key dependency from 1.4.0 to 1.6.0.
- Raise the declared MSRV from Rust 1.88 to Rust 1.89.
- Preserve V1/V2 signed payloads, serialization and verification semantics exactly.
- V3 verification requires caller-trusted signers by default; embedded-key-only acceptance is explicit opt-in.
- Every new V3 co-signer commits to the immediately preceding immutable signature record using previousSignatureHash.
- Historical unlinked multi-signer V3 envelopes remain readable but cannot be extended.
- Keep format-specific X.509/CMS/PAdES policy outside this crate.
- No implicit network calls, blockchain RPC, transaction submission, global revocation monitoring or archival service.
- Do not publish, tag or create a GitHub Release during this PR.

## Review Focus

- Non-canonical CBOR, duplicate keys, malformed UTF-8, trailing items, excessive nesting, integer overflow and overlong lengths must be rejected before semantic use.
- A record claiming a trusted signer fingerprint while verifying with a different embedded public key must fail V3 verification.
- A valid V3 signature chain with a removed, reordered or replaced participant must fail; historical chainless envelopes retain only the documented legacy behavior.
- A missing seal must fail when requireSealed, requireTrustedSealer or expectedSealer is requested.
- Truncated/overlong streams, stale concurrent co-signatures, duplicate normalized paths and missing MJKSMAP entries must fail closed.

## Plan Index and Dependency Order

| Work unit | Plan | Depends on |
| --- | --- | --- |
| 1. Cryptographic primitives and key integration | [01-crypto-and-key-integration.md](01-crypto-and-key-integration.md) | Majik Key Rust 1.6.0 |
| 2. V3 records, canonical payloads, envelope and codecs | [02-v3-core-protocol.md](02-v3-core-protocol.md) | Work unit 1 |
| 3. Trust, workflow parity and 3.0.1 security | [03-trust-and-v3-workflows.md](03-trust-and-v3-workflows.md) | Work unit 2 |
| 4. Contracts, facade, CLI, docs and release | [04-architecture-facade-release.md](04-architecture-facade-release.md) | Work units 1–3 |

## Previously verified baseline — 2027-01-02

GitHub Actions run [#53169805483](https://github.com/Majikah/majik-signature-rs/actions/runs/53169805483) passed the then-current Linux, Windows and macOS jobs. Linux formatting, all-target Clippy, the locked workspace tests, Rustdoc and `cargo publish --dry-run --locked` passed. At that head, deterministic CBOR passed 10/10, V3 payload 4/4, V3 record 4/4, V3 policy 8/8, V3 envelope 5/5, RFC 10073 external verification 2/2, representative vectors 3/3 and Majik Key compatibility 6/6. Windows and macOS filesystem regressions also passed. This run predates the foundation commits listed below and is not evidence that the latest head passes.

## Current foundation batch — committed, latest CI pending

The following implementation modules and focused test files are now committed to this PR branch. They are recorded as implemented, but the combined latest head has not yet been validated by GitHub Actions:

| Foundation | Implementation now on branch | Regression coverage added |
| --- | --- | --- |
| Caller trust and lifecycle | Core identity/key lifecycle evaluator, trust provider and algorithm-policy provider wired into V3 envelope verification, including sealer purpose | Trust lifecycle and envelope-verification tests |
| V3 seals and serialization | Immutable authenticated snapshot seal, policy pinning/seal requirements, V3 envelope CBOR/MJKSIG adapters | Envelope seal and wire tests |
| Request-bound TSA | Request/nonce/digest-scope models, TSA policy and payload commitments, issue/attach/verify, freshness and trusted signature-time evaluation | TSA tests and envelope historical-time tests |
| Signing order | Issuer-authenticated order attestation bound to policy and ordered immutable record hashes | `tests/v3_order.rs` and signing-order coverage |
| Revision chains | Deterministic descriptor hashes, sequential revision numbering, predecessor links and signed `versionChainHash` checks | `tests/v3_revisions.rs` and revision-chain coverage |
| SignRoom | Session/policy binding, distinct per-participant challenges and signature context checks | `tests/v3_session.rs` and SignRoom coverage |
| MJKSMAP and batch | V3 manifest and buffered/streaming workflow foundations | MJKSMAP and batch suites |
| External anchors | Seal-bound chain-neutral requests and caller-owned evidence-verifier contract for network/finality checks | Anchor and chain-anchor suites |

The latest source tree also contains the earlier-verified deterministic-CBOR, V3 payload/record, policy, envelope, RFC 10073 and Majik Key foundations. The checklist below distinguishes implementation committed from validation passed; do not mark the new workflow foundations complete until the latest-head CI run and cross-language fixtures have been reviewed.

The crate version remains 2.3.0 while implementation continues. No package has been published and no release tag has been created.

## Finalization status — 2027-01-02

The latest implementation batch now includes V3-first facade and Rust CLI routing, explicit V1/V2 compatibility selectors, caller-trusted identity and algorithm lifecycle checks, authenticated seals and TSA/trusted-time, authenticated order and revision workflows, SignRoom, issuer-authenticated MJKSMAP root envelopes with deterministic CBOR/container adapters, bounded batch APIs, chain-anchor adapters, and exact-byte legacy migration evidence.

Cargo package metadata is set to 3.0.1 and Rust 1.89. No package has been published and no tag or GitHub Release has been created. The PR remains draft.

All commits after the previously documented green baseline still require one combined latest-head CI review. Cross-language golden-vector coverage, final V1/V2 byte-preservation review, Rust 1.89 MSRV, Rustdoc and package dry-run remain release gates. Do not describe these latest changes as CI-passing until that review is complete.

## Consolidated master checklist

### Phase 0 — Baseline and dependency readiness

- [ ] Record and pin the TypeScript 3.0.1 reference commit used for each interoperability run.
- [x] Upgrade Cargo dependency majik-key to 1.6.0.
- [x] Set the declared rust-version to 1.89; the locked dependency graph compiles in Linux CI.
- [ ] Run the full matrix specifically on Rust 1.89 (current CI uses stable).
- [ ] Inventory the exact TypeScript 3.0.1 signature registry, Majik Key availability and Rust handler coverage; document every mismatch.
- [ ] Generate and retain V1/V2 historical fixture hashes before modifying shared code.
- [ ] Establish a bidirectional fixture protocol for TypeScript and Rust CI.
- [ ] Confirm the existing Rust CI no-lock policy and retain reproducible per-run Cargo.lock artifacts.

### Phase 1 — Cryptographic primitives

- [ ] Port the complete standalone classical algorithm set and raw-byte signing/verification APIs.
- [x] Register all three native RFC 10073 composite KeyIds and implement their message representatives, context handling and sign/verify dispatch.
- [x] Verify independent TypeScript Appendix E signatures for all three composite profiles; message-representative and application-context tests pass.
- [x] Integrate the Majik Key 1.6.0 borrowed account adapter with zeroizing private-material access and fail-closed custody tests.
- [ ] Add account-backed composite sign/verify round trips, component-tamper/order tests, Rust-to-TypeScript verification and a registry-to-documentation test.

### Phase 2 — V3 deterministic core

- [x] Implement the restrictive RFC 8949 core deterministic-CBOR encoder/decoder, including canonical re-encoding and the TypeScript-compatible 100,000-node global budget.
- [x] Add the V3 canonical signing-payload builder, versioned wire contracts and initial record sign/verify/compact-rehydration runtime.
- [ ] Complete exact V3 record JSON/CBOR-native binary mapping and bidirectional TypeScript 3.0.1 record fixtures.
- [x] Implement canonical V3 policy schema and policyHash generation, issuer/signer/key/algorithm admission, required signers and distinct verified/trusted quorum evaluation (8/8 policy tests passed).
- [x] Implement immutable V3 envelope JSON models/import-export, issuer-first append, policy-integrity checks, aggregate algorithms and SHA-256 predecessor-chain checks (5/5 envelope tests passed).
- [ ] Implement authenticated seals, full record/envelope CBOR and MJKSIG serialization, and logical-version dispatch.
- [ ] Preserve V1/V2 wire and verification behavior with regression vectors.

### Phase 3 — Trust and workflow parity

- [ ] Validate on the latest head: caller-configured identity, authorization, key lifecycle and algorithm lifecycle providers are implemented and covered by trust lifecycle tests.
- [ ] Validate on the latest head: V3 caller-trusted signer defaults, trusted quorum/required-signer evaluation and sealer-purpose resolution are wired into envelope verification.
- [ ] Validate on the latest head: request-bound V3 TSA request/nonce/digest-scope, token issuance/attachment/verification, freshness and signature-scope trusted historical-time rules.
- [ ] Validate on the latest head: V3 MJKSMAP manifest and buffered/streaming batch implementations and their adversarial tests.
- [ ] Validate on the latest head: V3 SignRoom session/policy binding, participant challenge uniqueness and record-context checks.
- [ ] Validate on the latest head: V3 revision-chain descriptors, authenticated signing-order attestations and seal-bound chain-anchor evidence adapters.
- [x] Implement `previousSignatureHash` predecessor hashing with deterministic CBOR/SHA-256 and reject missing, incorrect and stale append commitments (covered by the V3 envelope tests).
- [ ] Add TypeScript chain-hash known-answer vectors, TSA-exclusion proof, historical unlinked-envelope extension tests, reorder/substitution/truncation cases and ordinary verifier chain enforcement.
- [ ] Validate on the latest head: requireSealed, expectedPolicyHash, trusted-sealer and V2 authenticated=false result semantics.

### Phase 4 — Architecture and public API migration

- [ ] Introduce shared protocol contracts and negative compile-time conformance fixtures.
- [ ] Add V1/V2/V3 implementation descriptors and typed capability registry.
- [ ] Refactor the root facade to registry-backed V3 defaults and explicit V1/V2 aliases.
- [ ] Update CLI defaults and protocol selectors; retain V2-only CLI workflows where TypeScript does.
- [ ] Add installed-crate consumer examples/tests and explicit public API compatibility matrix.

### Phase 5 — Security assurance and release preparation

- [ ] Add deterministic bounded parser mutation/property tests and security-sensitive coverage gates.
- [ ] Run dependency audit and SBOM generation; document any unresolved finding without claiming it is fixed.
- [ ] Expand CI to bidirectional TypeScript 3.0.1 and Rust V3 fixtures.
- [ ] Validate Windows and macOS filesystem regressions and all-feature builds.
- [ ] Consolidate README, API_REFERENCE, CLI_README, SECURITY, CHANGELOG, protocol specifications and compatibility matrix.
- [ ] Complete Rustdoc for every public struct, enum, trait, method, field and exported function.
- [ ] Audit relative Markdown links and public Cargo package contents.
- [ ] Bump Cargo package metadata to 3.0.1 only after all parity gates pass.
- [ ] Confirm cargo publish --dry-run --locked succeeds.
- [ ] Obtain explicit release authorization before tag creation or crates.io publication.

## Required validation commands

Run the focused test for each task first, then the complete repository gates:

~~~bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo doc --locked --workspace --no-deps
cargo publish --dry-run --locked
~~~

Cross-language CI must additionally generate TypeScript 3.0.1 artifacts, verify them in Rust, generate Rust artifacts, and verify them in TypeScript. Record the exact source commit, artifact digest, command and result. Never report a test as passed unless it ran on the relevant final commit.

## Release blockers

A release is blocked by any unexplained V1/V2 regression, V3 wire/vector mismatch, trust-boundary bypass, unlinked new co-signature, stale append acceptance, seal requirement bypass, incomplete MJKSMAP coverage, unverified historical-time claim, unresolved high/critical dependency finding, failing platform test, missing public API documentation, or failed package dry-run.

The consolidated PR began as a planning-only draft; runtime implementation is now underway. Checkboxes are marked only for implementation items whose relevant verification has passed. Cross-platform, Rust 1.89-specific MSRV, interoperability and release gates remain explicit.
