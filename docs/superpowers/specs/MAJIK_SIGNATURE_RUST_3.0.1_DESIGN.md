# Majik Signature Rust 3.0.1 — Architecture and Upgrade Design

**Status:** Approved design baseline for the consolidated Rust 3.0.1 parity effort.  
**Target crate release:** 3.0.1.  
**TypeScript source of truth:** Majikah/majik-signature 3.0.1.  
**Rust target:** Majikah/majik-signature-rs, currently 2.3.0 on master.

## 1. Purpose

Bring the Rust crate into protocol, cryptographic, serialization, verification, workflow, security, and public-API parity with the current TypeScript 3.0.1 implementation. Parity means equivalent wire behavior and security outcomes, not identical method signatures or runtime mechanics. Rust keeps idiomatic ownership, borrowing, typed errors, traits, zeroizing secret storage, and synchronous Read-based streaming APIs.

This design is the architecture contract for the implementation plans in docs/superpowers/plans/. The consolidated pull request is the single review and release-tracking umbrella. Its opening commit contained the plan only; subsequent commits now implement the initial Majik Key, RFC 10073, deterministic-CBOR and V3 record foundations. The master implementation checklist records the verified state and remaining gaps.

## 2. Verified baselines

| Component | Verified baseline | Source |
| --- | --- | --- |
| TypeScript Majik Signature | 3.0.1 | package.json on main |
| Rust Majik Signature | 2.3.0 | Cargo.toml on master |
| TypeScript Majik Key | 1.6.0 | package.json on main |
| Rust Majik Key | 1.6.0 | Cargo.toml on master |

Before this PR, the Rust signature crate depended on majik-key 1.4.0 and declared Rust 1.88. The implementation branch now declares majik-key 1.6.0 and Rust 1.89; its Linux CI dependency graph, tests and docs pass on stable. A dedicated run on the exact Rust 1.89 toolchain remains a verification task before declaring the MSRV fully proven. Majik Key 1.6.0 supplies the RFC 10073 composite KeyIds and the newer classical key families.

The TypeScript repository is at 3.0.1. PR #42 is merged and tightens default V3 signer trust. PR #43 is merged and adds authenticated predecessor chaining and seal/order hardening. PR #44 is still open and contains IETF/specification clarifications; it is a review reference, not an already-merged runtime requirement. PR #41 is merged IETF workspace and Internet-Draft documentation work.

## 2.1 Implemented Rust 3.0.1 foundation — 2027-01-02

The current implementation branch contains the Majik Key 1.6.0 custody adapter, all three RFC 10073 composite profiles, the restrictive V3 deterministic-CBOR codec, V3 signing payloads/records, canonical issuer policy/quorum evaluation, immutable V3 envelopes and predecessor chains. The latest committed foundation batch also includes caller-owned trust and algorithm-lifecycle providers, authenticated envelope seals and serialization adapters, request-bound TSA/trusted-time handling, issuer-authenticated signing-order attestations, revision chains, SignRoom context binding, MJKSMAP/batch and chain-neutral anchor-evidence adapters.

CI run [#53169805483](https://github.com/Majikah/majik-signature-rs/actions/runs/53169805483) passed the earlier foundation head across Linux, Windows and macOS. The additional workflow modules and their new regression tests are committed after that run; **the combined latest head has not yet been validated**. Do not infer that the newest order, revision, session, TSA, MJKSMAP, batch or anchor tests pass until the next full Actions review.

Remaining release gates include TypeScript 3.0.1 byte-for-byte vectors, complete interop, final V1/V2 byte-preservation proof, facade/CLI migration, full public API documentation and a dedicated Rust 1.89 MSRV run. The crate version remains 2.3.0 during implementation.

## 3. Goals

1. Implement the current TypeScript signature algorithm inventory and RFC 10073 composite handlers wherever the Rust Majik Key and Rust cryptographic dependencies support the required key material.
2. Preserve V1 and V2 wire formats, canonical payloads, signature bytes, parsing, and historical verification semantics.
3. Implement V3 deterministic CBOR, V3 signature records, issuer policies, co-signer commitments, authenticated seals, serialization, and non-destructive legacy evidence preservation.
4. Complete V3 trust lifecycle, request-bound TSA, MJKSMAP/batch, SignRoom, revision-chain, signing-order, and external chain-anchor SDK workflows.
5. Enforce the TypeScript 3.0.1 trust boundary and authenticated sequential co-signing behavior.
6. Add typed V1/V2/V3 implementation contracts and a versioned registry without flattening version-specific semantics.
7. Make the root Rust facade V3-default for new operations, while retaining explicit V1/V2 compatibility surfaces.
8. Prepare the Rust crate, documentation, CI and release controls for 3.0.1.

## 4. Non-goals and boundaries

- Do not implement X.509, CMS, PDF/PAdES or certificate policy inside Majik Signature. Those belong to their format-specific packages.
- Do not duplicate Majik Key derivation, account persistence, key registry, or native composite-key construction inside Majik Signature.
- Do not represent an ordered MJKC independent-key bundle as an RFC 10073 composite key.
- Do not claim that a timestamp string, embedded public key, transaction identifier, or provider status label alone proves identity, trusted time, or chain finality.
- Do not introduce implicit trust-provider network calls, blockchain RPC calls, transaction submission, distributed locking, archival storage, or legal-retention enforcement.
- Do not change historical V1/V2 signed preimages or reinterpret V2 hash-only seals as authenticated seals.
- Do not claim all TypeScript CLI workflows have V3 replacements. Preserve documented V2-only CLI routing where the TypeScript 3.0.1 CLI remains V2.
- Do not create a release tag, GitHub Release, or crates.io publication from the implementation PR.

## 5. Version and wire-format model

The crate release version is 3.0.1. Logical protocol versions remain explicit and independent:

- V1: historical fixed-profile protocol.
- V2: historical algorithm-agile protocol and its established compatibility workflows.
- V3: deterministic-CBOR signature records, issuer-authenticated policies, per-participant policy commitments, authenticated seals, and the completed V3 workflow extensions.

Do not conflate logical protocol versions with transport framing. The standard MJKSIG CBOR container header remains at its existing transport version where the TypeScript implementation uses it; the inner logical record/envelope selects V1, V2, or V3. MJKSMAP transport version and logical manifest schema version likewise remain distinct.

A 3.0.1 reader must understand the optional V3 previousSignatureHash commitment. TypeScript 3.0.0 readers reject records containing this field; newly linked envelopes must only be exchanged with 3.0.1-or-later readers. Historical V3 records without predecessor links remain parseable and retain their documented historical verification behavior, but legacy multi-signer V3 envelopes without a complete authenticated chain cannot be extended.

## 6. Target architecture

Keep the existing Rust separation between version-neutral core and protocol-specific modules. Extend it as follows:

- core/signature: one registry and handler contract for standalone and composite signature algorithms; add classical and RFC 10073 handlers without moving format policy into the core.
- core/cbor: retain existing V1/V2 codecs and add a restrictive V3 deterministic-CBOR profile with independent known-answer tests.
- core/trust: central typed trust evaluation for identity, authorization purpose, exact key-set matching, key lifecycle, authorization windows, trusted time, and algorithm lifecycle.
- core/implementations/contracts: common traits and descriptor contracts for records, envelopes, handlers, parsers and optional workflow capabilities.
- core/implementations/registry: typed V1/V2/V3 descriptors and capability references.
- protocol/v1, protocol/v2, protocol/v3: isolated version-specific schemas, canonical payloads, validation, serialization and workflow semantics.
- root MajikSignature facade: route unsuffixed 3.0.1 APIs to V3 where TypeScript does so; expose explicit V1/V2 routes and preserve stable compatibility exports.
- CLI: V3-default single-file operations and explicit --v1/--v2/--v3 selection; retain V2 routing for workflows that TypeScript documents as V2-only.
- docs and CI: protocol matrices, API guidance, vectors, cross-language fixtures, security gates and release readiness.

Shared contracts describe structural commonality only. Version-specific canonicalization, policy, TSA, seal, manifest and revision behavior stays in its own implementation. Optional capabilities must be represented explicitly rather than forcing V1 to pretend to implement V2/V3 workflows.

## 7. 3.0.1 security contract

### 7.1 Caller-trusted signer identity

V3 verification requires every signer to match caller-established trust by default. Public keys embedded in an envelope may be used only through the explicit compatibility option allowEmbeddedSigners. Embedded key verification never establishes signer identity or authorization.

Issuer-committed required signers and quorum, plus verifier-added requirements, are evaluated against caller-trusted signer identities. Cryptographic verification, issuer policy integrity, policy satisfaction, trusted policy satisfaction, signer identity trust, content verification, sealer trust and trusted-time evaluation remain distinct outputs.

### 7.2 Authenticated sequential co-signing

Every newly created V3 co-signature after the issuer commits to the immediately preceding immutable signature record through previousSignatureHash. The first issuer record has no predecessor. The predecessor hash uses SHA-256 over the V3 signature-record CBOR model, with TSA attachment excluded, under the exact domain separator majikah-signature-chain-v3:.

A record with predecessor commitments must verify as a complete valid chain. Reordering, substitution, broken links or missing links fail. A stale co-signature prepared against an earlier envelope head must be rejected and regenerated against the latest accepted envelope. Applications coordinating concurrent submissions must use atomic compare-and-append.

Historical multi-signer V3 envelopes without complete predecessor commitments remain readable, but cannot be extended. Preserve them as historical evidence and use a new envelope for further signing.

### 7.3 Seal and policy requirements

Support requireSealed and expectedPolicyHash. When requireSealed, requireTrustedSealer, or expectedSealer is supplied, a missing seal fails verification. Seal presence, seal cryptographic validity, and caller-trusted sealer identity remain separate.

Signing-order attestations must bind to the issuer policy and exact ordered immutable signature-record sequence. An authenticated order result requires original-content verification and caller-trusted descriptors for every participant.

V2 hash-only seal outcomes and metadata must expose authenticated=false. A matching digest does not make a V2 seal an authenticated signer statement.

### 7.4 Parsing is not verification

JSON/CBOR deserialization performs bounded structural validation only. It must not imply semantic validity, trusted identity, policy satisfaction or authenticated order. Applications must call the relevant versioned verifier with original content where required and caller-owned trust descriptors for identities they rely on.

## 8. Cryptographic algorithm scope

Implement the TypeScript 3.0.1 inventory with an explicit registry-to-documentation test. This includes the existing Ed25519, ML-DSA, SLH-DSA and padded Falcon Round 3 paths; the classical handlers introduced by TypeScript PR #32 (Ed448, ECDSA P-256/P-384/P-521, secp256k1, Brainpool P-256/P-384/P-512, and RSA-2048/3072/4096); and the three RFC 10073 composite KeyIds introduced in PR #31.

Composite handlers represent one algorithm-level composite key and one composite signature. Implement the RFC 10073 message representative exactly: prefix, algorithm label, one-octet application-context length, application-context bytes, and SHA-512(message). The application context range is 0–255 bytes; omitted context is the empty context. The fixed ML-DSA FIPS context remains separate from the RFC 10073 application context. Non-composite handlers reject an application context rather than ignoring it.

RSA record behavior must match the TypeScript limitation: the V3/V2 record schema does not carry per-record RSA padding/hash options, so record operations use the documented RSA-PSS/SHA-256 default. Raw-byte helpers may expose explicit RSA-PSS and PKCS#1 v1.5 settings. Do not call Falcon Round 3 FN-DSA or FIPS 206.

The implementation matrix must disclose any algorithm that is recognized by TypeScript but not actually implementable through the Rust Majik Key account API. Never silently substitute, reinterpret, or claim parity for an unavailable key.

## 9. V3 workflows

- MJKSMAP V3: deterministic-CBOR logical manifest, authenticated complete path/content-digest index, per-file V3 envelopes, unique normalized paths, complete manifest coverage, relocation behavior, bounded buffered/streaming operations.
- SignRoom V3: participant signatures commit to session ID, unique participant challenge ID and immutable session policy hash. The application service owns challenge issuance, expiry and one-time consumption.
- TSA V3: request-bound request ID and nonce, explicit digest scope, TSA identity/policy commitment, nested signature, freshness and expected-request verification. Trusted historical time requires trusted signature-scope timestamp evidence.
- Revisions V3: deterministic-CBOR revision-chain commitments, sequential revision numbers, predecessor hashes, metadata, signer identity and content digest binding.
- Signing order V3: separate issuer-authenticated attestation bound to the envelope policy and exact ordered signature-record hashes.
- Chain anchors V3: chain-neutral request bound to the exact authenticated seal snapshot. Verify inclusion, confirmation depth and finality only through an explicit caller-supplied evidence verifier; do not submit transactions or perform implicit RPC.

## 10. Facade and CLI compatibility

The root facade defaults new generic record, stream, supported single-file, seal, TSA, session, and batch SDK workflows to V3 where present in TypeScript 3.0.1. Historical operations remain available through explicit versioned namespaces and V2-suffixed aliases. Version-aware parsing and verification dispatch only from the declared logical version. There is no failed-version fallback.

The CLI defaults single-file signing, verification, detached evidence, inspect/can-sign dispatch, and authenticated sealing to V3. It supports mutually exclusive protocol selectors. V3 signer trust is fail-closed by default; --allow-embedded-signers is the explicit compatibility switch. V3 require-sealed, expected-policy-hash, trusted sealer and trusted TSA options must align with the SDK.

Folder/MJKSMAP/batch, SignRoom, and signing-order CLI workflows retain V2 routing where the TypeScript 3.0.1 CLI does not expose V3 commands. This CLI boundary does not reduce V3 SDK capability.

## 11. Dependencies and release controls

- Rust edition remains 2021.
- MSRV becomes Rust 1.89 to satisfy Majik Key Rust 1.6.0.
- Upgrade the majik-key dependency from 1.4.0 to 1.6.0.
- Re-resolve dependencies in CI; do not add a Cargo.lock solely for this library if the repository continues its existing no-lock policy.
- Keep the existing protected tag-to-Cargo-version check and cargo publish --dry-run CI gate.
- Set the Cargo package version to 3.0.1 during final release-preparation only, after parity and compatibility gates pass.
- No publish, tag or GitHub Release is part of this PR.

## 12. Source PR mapping

| TypeScript PR | Rust parity scope |
| --- | --- |
| #28 | Release safety, package consumer tests and API/export checks adapted to Cargo |
| #29–30 | V1/V2/V3 specifications, algorithm matrix and developer documentation |
| #31 | RFC 10073 composite handlers, vectors, context handling and Majik Key adapter |
| #32 | Classical handlers and format-neutral raw-byte APIs |
| #33 | Publishing hardening, duplicate embedded metadata rejection and V2 trust-aware verification |
| #34 | Policy evaluation, required signers and distinct-signer quorum |
| #35 | V3 deterministic CBOR, records, policy, co-signing and authenticated seals |
| #36 | 3.0.0 major API/default/CLI migration, adapted directly to target 3.0.1 |
| #37 | Trust lifecycle, V3 TSA, MJKSMAP, batch, SignRoom, revisions, order and anchors |
| #38 | V3 root facade and workflow routing |
| #39 | Shared implementation contracts and typed V1/V2/V3 registry |
| #40 | Public documentation consolidation and complete Rustdoc |
| #41 | MJKSIG Internet-Draft and IETF documentation workspace |
| #42 | 3.0.1 fail-closed signer trust and trusted required-signer/quorum semantics |
| #43 | Authenticated predecessor chain, order attestations, seal-presence and policy-pinning hardening |
| #44 | Open IETF/specification clarification PR; use as a review reference only until merged |

## 13. Acceptance criteria

The crate is release-ready only when all are true:

1. V1 and V2 historical fixtures, canonical payloads and signature bytes remain unchanged and pass in Rust.
2. V3 deterministic-CBOR outputs, signature records, envelope policies, seals and all workflow commitments match TypeScript 3.0.1 byte-for-byte.
3. All declared V3 signatures verify over their prescribed payloads; no algorithm/signature pair is silently dropped.
4. Every V3 signer is caller-trusted by default; embedded-key-only verification is explicit opt-in.
5. Required signers/quorum count trusted identities; stale co-signatures, broken predecessor chains and unauthenticated order claims fail.
6. Seal presence, cryptographic validity and sealer trust are correctly distinguished; expected policy hash pinning works.
7. Bidirectional TypeScript 3.0.1 ↔ Rust positive and negative fixtures pass.
8. Buffered and streaming workflows enforce declared lengths, byte/entry/path bounds, cancellation, complete manifest coverage and failure semantics.
9. Caller-owned trust, TSA and chain evidence providers are explicit; no implicit network or transaction behavior is introduced.
10. Cargo formatting, Clippy with warnings denied, full tests, docs, package dry-run, Windows/macOS filesystem regressions, security tests and cross-language CI pass on the final PR head.
11. Public documentation, compatibility matrices, Rustdoc, changelog and package metadata identify 3.0.1 accurately.
12. The crate is not published and no release tag is created until the owner separately authorizes release execution.


## 14. Post-foundation compile and lint corrections — 2027-01-02
The first CI attempt reported two rustfmt-only diffs in the corrected files. Those exact formatting changes are now applied; formatting, Clippy and test validation must be rerun on the amended commit.


The following source-level diagnostics were corrected in a focused follow-up commit:

- The V2 `VersionedEnvelopeContract` implementation is placed before the module's unit-test module, satisfying Clippy's item-order lint.
- The versioned protocol contract test now borrows the Majik Key fingerprint directly rather than allocating an owned string.
- The signing-order tests clone the values inserted into owned vectors when those same values are also passed as borrowed verification inputs.

The corrected source still requires a fresh all-target/all-feature Clippy run and a fresh locked workspace test run on the resulting commit.

The Windows `E0786` observed in a local test run was accompanied by OS error 1455 (insufficient paging-file capacity while mapping the generated Rust library metadata). This is an environment resource failure, not a Rust type/source diagnostic. Resolve the machine's paging-file/parallel-build resource constraint and rerun the command before recording a passing local result.
