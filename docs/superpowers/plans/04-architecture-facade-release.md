# Versioned Architecture, Facade, CLI and Release Plan

> **For agentic workers:** Keep the public API idiomatic Rust and compatible with the crate's existing conventions. Do not force source-level signature equality with TypeScript.

**Goal:** Expose the completed V1/V2/V3 implementations through typed Rust contracts, a protocol implementation registry, V3-default facade and aligned CLI, then prepare the 3.0.1 crate release.

**Architecture:** Versioned records, envelopes, parsers and optional workflows implement shared structural contracts. A typed V1/V2/V3 registry owns dispatch and capability discovery. The root facade and CLI consume that registry without erasing version-specific types.

**Tech Stack:** Rust 2021, traits, associated types, Cargo, Clap, Rustdoc, GitHub Actions.

**Spec:** docs/superpowers/specs/MAJIK_SIGNATURE_RUST_3.0.1_DESIGN.md

## Global Constraints

- V1/V2 wire and API compatibility is preserved where documented.
- V3 is the default for new root operations where TypeScript 3.0.1 is V3-default.
- Explicit V1/V2 handlers and V2-suffixed compatibility methods remain available.
- Optional capabilities are represented as absent in the descriptor, not implemented as no-op placeholders.
- CLI workflows remain V2 where TypeScript 3.0.1 CLI does not expose V3 equivalents.
- Public Rustdoc must describe actual signatures, error behavior, bounds, trust sources and compatibility.
- Cargo version 3.0.1 is applied only in final release preparation.

## Review Focus

- A V1 descriptor must not claim V2/V3 batch, session or signing-order capability.
- Root parsing must use the declared logical version and never retry after a failed parse or verification.
- The CLI must reject incompatible selectors/options rather than silently route to another version.
- An installed crate consumer must be able to import every advertised public API and compile README examples.
- Cargo metadata and tag version checks must agree exactly before publication.

## Task 1 — Shared protocol contracts

**Files:**
- Create: src/core/implementations/mod.rs
- Create: src/core/implementations/contracts/mod.rs
- Create: src/core/implementations/contracts/protocol.rs
- Create: src/core/implementations/contracts/record.rs
- Create: src/core/implementations/contracts/envelope.rs
- Create: src/core/implementations/contracts/capabilities.rs
- Modify: src/core/mod.rs
- Test: tests/protocol_contract_conformance.rs
- Test: tests/fixtures/compile_fail/

- [ ] Define ProtocolVersion::{V1,V2,V3} and typed common handler/record/envelope/parser contracts.
- [ ] Define separate capability traits for Embed, Batch, Session, TSA, RevisionChain, SigningOrder and ChainAnchor.
- [ ] Keep V1 injected-crypto Embed semantics distinct from native V2/V3 operations.
- [ ] Add positive compile-time conformance tests for all implemented descriptors.
- [ ] Add intentional compile-fail fixtures for missing required methods and falsely claimed capabilities.
- [ ] Preserve existing protocol handler import paths as thin re-exports/compositions.
- [ ] Run cargo test --test protocol_contract_conformance and compile-fail suite.
- [ ] Commit: refactor(architecture): add versioned implementation contracts.

## Task 2 — Typed V1/V2/V3 implementation registry

**Files:**
- Create: src/core/implementations/registry/mod.rs
- Create: src/core/implementations/registry/v1.rs
- Create: src/core/implementations/registry/v2.rs
- Create: src/core/implementations/registry/v3.rs
- Modify: src/core/implementations/mod.rs
- Test: tests/protocol_implementation_registry.rs

- [ ] Define typed version descriptor with signature/envelope/map/embed/handler/parser references and optional workflow capability references.
- [ ] Register V1/V2/V3 descriptors only after each referenced handler is implemented.
- [ ] Add runtime registry capability tests, version matching tests and invalid version rejection.
- [ ] Confirm registry does not flatten version-specific record/envelope/result types.
- [ ] Run cargo test --test protocol_implementation_registry.
- [ ] Commit: refactor(architecture): add typed protocol implementation registry.

## Task 3 — Root facade V3 migration

**Files:**
- Modify: src/majik_signature.rs
- Modify: src/lib.rs
- Modify: src/protocol/mod.rs
- Modify: version-specific public module export files
- Test: tests/root_v301_facade.rs
- Test: tests/root_version_dispatch.rs

**Interfaces:**
- MajikSignature::CURRENT_PROTOCOL_VERSION becomes 3.
- MajikSignature::V1, V2 and V3 expose explicit versioned handlers.
- Version-tagged record, compact-record, digest-verification and result enums add V3 variants.
- Unsuffixed methods route according to TypeScript 3.0.1 defaults.
- Explicit V2 aliases preserve all current V2 root file, TSA, session, batch, map and verification paths where applicable.

- [ ] Add failing routing tests for raw, streaming, embedded/detached file signing, file verification, seal, TSA, session and batch SDK operations.
- [ ] Add version-aware parse/verify tests for V1/V2/V3 and unsupported/future version rejection.
- [ ] Add regression tests showing V2 aliases remain V2 and V3 failures never fall back.
- [ ] Refactor facade dispatch to consume the typed registry rather than duplicate version match logic.
- [ ] Preserve stable public Rust type aliases and document breaking 3.0.1 changes.
- [ ] Run root facade, version dispatch, V1/V2 historical tests and V3 root tests.
- [ ] Commit: feat(api): make Rust root facade V3-default with explicit compatibility routes.

## Task 4 — CLI V3 defaults and version selectors

**Files:**
- Modify: src/cli.rs
- Modify: src/cli_core/types.rs
- Modify: src/cli_core/operations.rs
- Create or modify: src/cli_core/operations_v3.rs
- Retain and adjust: src/cli_core/operations_v2.rs
- Tests: tests/cli.rs plus focused V3 CLI integration tests.

- [ ] Make single-file sign, verify, detached evidence, inspect/can-sign and authenticated seal V3-default.
- [ ] Add mutually exclusive --v1, --v2 and --v3 selectors; reject incompatible options.
- [ ] Add caller-trusted signer descriptor support and strict V3 trust defaults.
- [ ] Add --allow-embedded-signers as explicit compatibility mode.
- [ ] Add --require-sealed and --expected-policy-hash plus trusted sealer/TSA options.
- [ ] Add V3 tsa-request and tsa-attach commands.
- [ ] Keep folder/MJKSMAP/batch, SignRoom and signing-order CLI workflows routed to V2 where TypeScript 3.0.1 documents this CLI boundary.
- [ ] Add CLI adversarial tests for signer impersonation, untrusted quorum, stale order, missing required seal and protocol selector conflicts.
- [ ] Run cargo test --features cli --test cli and all CLI feature tests.
- [ ] Commit: feat(cli): migrate Rust CLI to 3.0.1 protocol defaults.

## Task 5 — Public documentation and Rustdoc

**Files:**
- Update: README.md
- Update: API_REFERENCE.md
- Update: CLI_README.md
- Update: SECURITY.md
- Update: CHANGELOG.md
- Update: MJKSIG_SPEC.md and MJKSMAP_SPEC.md
- Add/update: V1_V2_V3_COMPATIBILITY_MATRIX.md
- Add: docs/ and IETF workspace navigation as appropriate

- [ ] Document exact V1/V2/V3 compatibility boundaries, transport-vs-logical versioning and 3.0.1-only previousSignatureHash wire behavior.
- [ ] Document algorithm inventory, availability, maturity and composite OIDs/contexts without overclaiming certification.
- [ ] Document trust provider responsibilities, embedded-key opt-in, trusted quorum, parsing-vs-verification and evidence boundaries.
- [ ] Document V3 batch, SignRoom, TSA, revisions, order and chain-anchor SDK capabilities separately from CLI support.
- [ ] Add Rust installation, quick-start, migration, streaming, CLI and trusted verification examples.
- [ ] Add Rustdoc to every public struct, enum, trait, type alias, field, method, constructor, function and constant.
- [ ] Audit public examples against real APIs and test them as doctests.
- [ ] Audit relative links and published Cargo include/exclude contents.
- [ ] Keep IETF material under the canonical IETF workspace; PR #44 is an open review reference until merged.
- [ ] Run cargo doc --locked --workspace --no-deps and public example tests.
- [ ] Commit: docs: align Rust public API and specifications with 3.0.1.

## Task 6 — Security assurance and CI parity

**Files:**
- Modify: .github/workflows/ci.yml
- Modify: .github/workflows/publish.yml only where release checks need the new version/dependency.
- Add: cross-language V3 interop scripts and fixtures
- Add: bounded parser mutation/property tests and coverage job if consistent with existing CI tooling.

- [ ] Run Rust fmt, Clippy with warnings denied, all-feature tests, Rustdoc and cargo publish dry-run.
- [ ] Add TypeScript 3.0.1 -> Rust V1/V2/V3 artifact verification and Rust -> TypeScript 3.0.1 verification.
- [ ] Add independent RFC 10073 composite vectors and V3 CBOR/policy/seal/chain vectors to CI.
- [ ] Add Windows and macOS filesystem regressions to the new feature surface where relevant.
- [ ] Add deterministic bounded mutation tests for V3 CBOR, envelope and manifest parsers.
- [ ] Generate dependency audit output and CycloneDX SBOM; fail on high/critical findings, document any permitted unresolved moderate issues without calling them fixed.
- [ ] Verify the publishing job alone has the credentials it requires and release tag exactly matches Cargo package version.
- [ ] Record exact workflow run IDs, tested commit and artifacts in the PR.
- [ ] Commit: ci(security): add Rust 3.0.1 interoperability and assurance gates.

## Task 7 — Final release preparation

**Files:**
- Modify: Cargo.toml
- Update: CHANGELOG.md and compatibility docs
- Verify: .github/workflows/publish.yml

- [ ] Confirm every master checklist item and all focused plan gates are complete.
- [ ] Set package version to 3.0.1 and verify cargo metadata reports exactly 3.0.1.
- [ ] Run the complete final CI matrix on the exact release candidate commit.
- [ ] Run cargo publish --dry-run --locked and inspect package contents.
- [ ] Confirm README, Rustdoc, changelog and compatibility matrix all describe 3.0.1.
- [ ] Do not create a tag or publish. Request explicit release authorization separately.
- [ ] Commit: release: prepare majik-signature 3.0.1.

## Completion gate

- [ ] Root facade, explicit versioned APIs and CLI route as documented.
- [ ] Shared traits and registry accurately describe actual capabilities.
- [ ] Installed-crate consumers and doctests compile.
- [ ] Security assurance and cross-language CI pass on the release candidate commit.
- [ ] Cargo package dry-run succeeds with version 3.0.1 and Rust 1.89 MSRV.


## 3.0.1 finalization update

The root facade and Rust CLI now default to logical V3; explicit V1/V2 paths remain. Caller-trusted signers, seals, TSA, signing order, revisions, SignRoom, authenticated MJKSMAP root envelopes and bounded batch APIs are implemented in the PR branch. The V3 CLI exposes single-file embedded/detached workflows; MJKSMAP and batch operations are available through the library API rather than CLI folder commands.

Cargo metadata is set to 3.0.1 and Rust 1.89. No publication, tag or GitHub Release is part of this PR. Latest-head formatting, Clippy, tests, Rustdoc, package dry-run, platform matrix, MSRV and TypeScript interop remain pending the one final CI review.


## Post-foundation Clippy and Windows validation correction — 2027-01-02
- [x] Apply the exact rustfmt diffs reported for the corrective files; a full `cargo fmt --all -- --check` rerun is still required.

- [x] Move `VersionedEnvelopeContract for MajikSignatureEnvelopeV2` before the `#[cfg(test)]` module so Clippy no longer reports `items_after_test_module`.
- [x] Pass `key.fingerprint()` directly in the V1/V2/V3 contract test instead of allocating with `to_string()`.
- [x] Preserve signing-order inputs with explicit clones where the same values are also borrowed by verification arguments.
- [ ] Re-run `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` against the corrected commit.
- [ ] Re-run `cargo test --locked --workspace --all-features` against the corrected commit.

### Windows local build resource note

The reported `E0786` in `tests/majik_signature.rs` is caused by Windows error 1455 while mapping the generated `.rlib`: the system paging file is too small. It is not a Rust source diagnostic. The preceding Cargo lock waits also indicate another Cargo process held the package/build lock. Close concurrent Cargo processes, ensure Windows virtual memory has sufficient capacity, then rerun the test command (using `$env:CARGO_BUILD_JOBS=1` is a useful way to reduce peak parallel memory pressure). Keep this result marked pending until the command completes successfully; do not suppress the compiler error or change source to work around it.
