# Trust, 3.0.1 Security and V3 Workflow Plan

> **For agentic workers:** Do not combine cryptographic validity, caller trust, policy satisfaction, content verification or external evidence into one boolean. Keep each result explicit and testable.

**Goal:** Complete TypeScript 3.0.1 trust lifecycle and V3 SDK workflow parity, including PR #42 and #43 security requirements.

**Architecture:** Build one caller-configured trust evaluation core and separate versioned V3 workflow implementations. Workflows consume V3 records/envelopes from plan 02 and never add hidden network or persistence services.

**Tech Stack:** Rust 2021, Jiff, MajikHash, deterministic CBOR, existing Read streaming abstractions, serde, zeroize.

**Spec:** docs/superpowers/specs/MAJIK_SIGNATURE_RUST_3.0.1_DESIGN.md

## Current implementation status — 2027-01-02

The current branch includes implementation and focused tests for the following work units; the combined latest head is awaiting CI validation:

| Work unit | Committed implementation |
| --- | --- |
| Trust lifecycle and PR #42 | Caller-owned trust provider, identity/purpose/key lifecycle evaluation, fail-closed V3 envelope trust and trusted quorum |
| PR #43 predecessor/order | Immediate-predecessor append enforcement, SHA-256 chain hash, issuer-signed order attestation and exact ordered-record sequence commitment |
| Seals | Authenticated envelope snapshot seal, caller-trusted sealer evaluation, expected policy hash and missing-seal requirements |
| TSA and trusted time | Request ID/nonce, explicit content/signature digest scope, nested token signature, freshness and signature-scope trusted-time evaluation |
| MJKSMAP/batch | V3 manifest and buffered/streaming workflow modules |
| SignRoom | Session and immutable policy binding, unique participant challenges and record context verification |
| Revisions | Deterministic revision descriptors, contiguous numbering, predecessor links and signed version-chain hashes |
| External anchors | Sealed-snapshot-bound requests and an application-supplied evidence-verification trait |

The checked boxes below are retained only for work that passed a prior run on an earlier head. The new modules and their tests are not marked complete until the current combined head is validated. Cross-language fixture parity remains required even after local Rust tests pass.

## Global Constraints

- V3 signers require caller trust by default; embedded-key verification is explicit opt-in only.
- Required signers/quorum count caller-trusted identities in V3.
- All new V3 co-signatures include previousSignatureHash, except the issuer's first signature.
- Predecessor hash uses SHA-256 and domain majikah-signature-chain-v3:, excluding optional TSA metadata.
- Historical unlinked multi-signer V3 envelopes are readable but cannot be extended.
- A missing seal fails whenever the verifier requires a seal or caller-trusted sealer.
- Trust and chain evidence providers are passed by the application; no implicit network access or transaction submission.
- Application services own one-time SignRoom challenge issuance/consumption, distributed concurrency controls and long-term evidence storage.

## Review Focus

- A signer may verify cryptographically while failing caller trust; final V3 validity must be false by default.
- A required signer present only through an embedded key cannot satisfy trusted policy.
- A co-signature prepared against a stale predecessor must not be appended after another signer advances the chain.
- A signature timestamp string alone cannot establish historical trust after expiry, retirement or revocation.
- Malformed provider evidence, path relocation, truncated readers and duplicate challenge IDs must fail closed.

## Task 1 — Trust contracts and evaluation

**Files:**
- Create: src/core/trust/mod.rs
- Create: src/core/trust/types.rs
- Create: src/core/trust/evaluate.rs
- Modify: src/core/mod.rs
- Test: tests/trust_lifecycle.rs
- Test: tests/v3_trust_defaults.rs

**Interfaces:**
- Define TrustProvider, TrustResolution, TrustIdentityStatus, TrustKeyStatus, AuthorizationPurpose and TrustEvaluationContext.
- Provider resolution includes exact signer fingerprint, complete KeyId/public-key set, authorized purposes, key validity windows and identity/key lifecycle state.
- Evaluator receives signedAt and caller verificationTime separately.

- [ ] Add failing tests for active, verify-only, retired, revoked and unknown identity/key states.
- [ ] Test authorization purpose mismatch and exact key-set missing/extra/duplicate/substituted keys.
- [ ] Test validFrom, validUntil, retiredAt, revokedAt and authorization validity bounds against signedAt and verificationTime.
- [ ] Require independent trusted-time evidence before accepting historical signatures beyond retirement/revocation/expiry boundaries.
- [ ] Implement pure trust evaluation without network lookup or hidden storage.
- [ ] Add algorithm lifecycle policy provider for active, verify-only, disabled and unknown algorithms.
- [ ] Run cargo test --test trust_lifecycle and commit: feat(trust): add caller-configured lifecycle evaluation.

## Task 2 — TypeScript 3.0.1 signer trust defaults and policy semantics

**Files:**
- Modify: src/protocol/v3/envelope.rs
- Modify: src/protocol/v3/types.rs
- Modify: root facade only through explicit options
- Test: tests/v3_trust_defaults.rs
- Test: tests/v3_required_signers_quorum.rs

**Interfaces:**
- VerifyEnvelopeOptionsV3 includes expected_signers/trust_provider, require_trusted_signers, allow_embedded_signers, runtime required_signers and quorum.
- V3 default is require_trusted_signers=true unless allow_embedded_signers is explicitly true and strict trust is not forced.
- policy_evaluation reports verified satisfaction and trusted satisfaction separately.

- [ ] Reproduce the TypeScript PR #42 signer-impersonation scenario: claimed trusted fingerprint, different embedded public key, signature made by attacker key.
- [ ] Add root-helper tests for embedded/detached file verification and MajikKey-pinned verification.
- [ ] Test required signer and quorum with only embedded-key signers; cryptographic verification may pass but trusted policy/final valid must fail.
- [ ] Test explicit allow_embedded_signers compatibility and require_trusted_signers override precedence.
- [ ] Implement fail-closed trust defaults and trusted required-signer/quorum evaluation.
- [ ] Run V3 trust and policy test suites and verify TypeScript #42 fixtures.
- [ ] Commit: fix(security): require trusted V3 signer identities by default.

## Task 3 — Authenticated predecessor-chain signing (TypeScript PR #43)

**Files:**
- Modify: src/protocol/v3/signature.rs
- Modify: src/protocol/v3/envelope.rs
- Modify: src/protocol/v3/validator.rs
- Test: tests/v3_signing_order_chain.rs
- Fixtures: tests/fixtures/v3/signing-order/

**Interfaces:**
- Add optional previous_signature_hash to MajikSignatureV3JSON and the canonical V3 preimage.
- Add MajikSignatureRecordV3::hash_for_chain using deterministic CBOR, SHA-256 and majikah-signature-chain-v3:.
- Add MajikSignatureEnvelopeV3::has_authenticated_signing_order.
- The first issuer record has no predecessor; each later record must reference the immutable immediately preceding record.

- [ ] Add fixed TypeScript 3.0.1 chain-hash known-answer vectors and a fixture proving TSA metadata exclusion.
- [x] Test issuer predecessor absence, correct next hash, wrong hash and missing link; the V3 envelope suite exercises issuer-first and valid/stale co-signer appends (5/5).
- [x] Test new multi-signer envelope signing generates predecessor commitments in strict append order.
- [ ] Test reordering, substitution, truncation of retained linked records and legacy multi-signer unlinked envelopes remaining readable but non-extendable.
- [x] Implement `MajikSignatureRecordV3::hash_for_chain` with deterministic CBOR, SHA-256 and `majikah-signature-chain-v3:`.
- [x] Implement `MajikSignatureEnvelopeV3::has_authenticated_signing_order` and current-head predecessor checks in immutable append.
- [ ] Make ordinary V3 envelope verification reject broken predecessor chains, and add Rust/TypeScript chain fixture interop.
- [x] Run the V3 envelope chain tests as part of `cargo test --locked --workspace --all-features`; the envelope suite passed 5/5.
- [ ] Commit/finalize cross-language order vectors and adversarial chain coverage.

## Task 4 — Stale concurrent append, signing-order attestation and seal requirements

**Files:**
- Modify: src/protocol/v3/envelope.rs
- Create/update: src/protocol/v3/order.rs
- Modify: V3 verification options
- Test: tests/v3_stale_cosign.rs
- Test: tests/v3_signing_order_attestation.rs
- Test: tests/v3_seal_requirements.rs

- [ ] Reproduce the concurrent stale-envelope scenario: two co-signers prepare against the same head; only the first append succeeds.
- [ ] Require the second signer to regenerate its signature against the updated envelope; reject stale previous_signature_hash.
- [ ] Bind order attestation to the issuer policy, required signer order and domain-separated hash of exact ordered immutable signature records.
- [ ] Require the attestation signer to be the policy issuer.
- [ ] Require every participant to pass caller-trusted signer verification and original-content verification before authenticated order reports valid.
- [ ] Test require_sealed, require_trusted_sealer and expected_sealer when seal is missing.
- [ ] Test expected_policy_hash correct/mismatch and seal integrity vs sealer trust as independent results.
- [ ] Keep application atomic compare-and-append responsibility explicit; SDK only detects stale commitments.
- [ ] Run stale append, order and seal suites.
- [ ] Commit: fix(v3): harden signing order and seal verification.

## Task 5 — V3 request-bound TSA and trusted-time evidence

**Files:**
- Create: src/protocol/v3/tsa.rs
- Create: src/protocol/v3/trust_time.rs
- Modify: src/protocol/v3/types.rs and envelope verifier
- Test: tests/v3_tsa_requests.rs
- Test: tests/v3_trusted_time.rs

- [ ] Define request ID, nonce, digest scope, TSA identity/policy commitment and request-bound token models matching TypeScript.
- [ ] Test request ID/nonce mismatch, stale/future timestamps, wrong TSA, wrong digest scope and nested signature failure.
- [ ] Require signature-scope trusted timestamps for historical trust decisions; content-scope tokens do not prove signature existence time.
- [ ] Keep signedAt distinct from verificationTime and timestamp accuracy claims.
- [ ] Implement V3 TSA request/attach/verify and trusted TSA policy evaluation.
- [ ] Run TSA fixtures against TypeScript 3.0.1.
- [ ] Commit: feat(v3): add request-bound TSA and trusted-time evaluation.

## Task 6 — V3 MJKSMAP and batch workflows

**Files:**
- Create: src/protocol/v3/mjksmap.rs
- Create: src/protocol/v3/batch.rs
- Modify: src/core/constants.rs only for shared documented bounds
- Test: tests/v3_mjksmap.rs
- Test: tests/v3_batch.rs
- Test: tests/v3_streaming_batch.rs

- [ ] Import TypeScript V3 MJKSMAP logical-schema and binary fixtures.
- [ ] Test deterministic-CBOR manifest and domain-separated root commitment over full normalized path/content-digest index.
- [ ] Test complete unique manifest path coverage, duplicate normalized paths, traversal/spoofing controls, relocation and exact-path tampering.
- [ ] Test per-file V3 envelopes, separate sidecars, buffered format-aware metadata stripping and streaming exact-byte semantics.
- [ ] Implement sequential buffered and Read-based streaming sign/verify with bounded chunks, length checks, cancellation, progress and per-file failure handling.
- [ ] Test truncated/overlong readers, oversized files, oversized maps, missing entries and duplicate content hashes at different paths.
- [ ] Run TypeScript-to-Rust and Rust-to-TypeScript manifest fixtures.
- [ ] Commit: feat(v3): add authenticated MJKSMAP and batch workflows.

## Task 7 — V3 SignRoom sessions

**Files:**
- Create: src/protocol/v3/session.rs
- Reuse typed session context only through additive versioned models
- Test: tests/v3_signroom.rs

- [ ] Add versioned V3 context with session ID, unique participant challenge ID and immutable policy hash.
- [ ] Test distinct challenge per participant, common session/policy, exact context hash and authoritative context map.
- [ ] Test missing/extra/mismatched context, reused challenge, wrong session and policy substitution.
- [ ] Implement V3 envelope and file-level session signing/verification.
- [ ] Document that global challenge expiry/single-use/atomic consumption remains the session service's responsibility.
- [ ] Run TypeScript/Rust V3 SignRoom fixtures.
- [ ] Commit: feat(v3): add session-bound SignRoom workflows.

## Task 8 — V3 revisions and authenticated chain anchoring

**Files:**
- Create: src/protocol/v3/revisions.rs
- Create: src/protocol/v3/anchor.rs
- Reuse or version-separate order code from Task 4
- Test: tests/v3_revision_chain.rs
- Test: tests/v3_chain_anchor.rs

- [ ] Add deterministic-CBOR revision descriptors, predecessor hash and signed version_chain_hash commitment.
- [ ] Test contiguous 1..N numbering, stable file ID, predecessor mismatch, signer/timestamp/content digest mismatch and mutation of historical descriptors.
- [ ] Add chain-neutral request bound to exact authenticated seal snapshot hash.
- [ ] Define explicit ChainEvidenceVerifier trait for provider evidence.
- [ ] Test malformed provider responses, wrong chain/network, mismatched request hash, insufficient confirmation and failed finality.
- [ ] Keep RPC and transaction submission out of the SDK.
- [ ] Run cross-language revision/order/anchor known-answer vectors.
- [ ] Commit: feat(v3): add revision chains and authenticated chain anchors.

## Task 9 — V2 seal disclosure and embedded metadata duplicate protection

**Files:**
- Modify: V2 seal result/metadata models and all result construction paths.
- Modify: supported embedded-format handlers.
- Tests: tests/v2_seal_authentication_label.rs
- Tests: format-specific duplicate metadata tests.

- [ ] Add tests requiring authenticated=false on all V2 hash-only seal results, including no-seal fallback, file, batch, session and inspection outputs.
- [ ] Add regression cases for duplicate Majik-owned metadata blocks in JPEG, PNG, FLAC, MP3, MP4 and WAV extraction and stripping.
- [ ] Implement additive V2 result metadata disclosure; do not change V2 seal bytes or historical signatures.
- [ ] Verify every result-construction path cannot omit the field.
- [ ] Run V2 format and seal compatibility fixtures.
- [ ] Commit: fix(security): disclose V2 hash-only seals and reject duplicate metadata.

## Completion gate

- [ ] TypeScript 3.0.1 trusted identity and predecessor-chain fixtures pass both directions.
- [ ] Stale append, missing seal, expected policy, and all order-attestation adversarial cases pass.
- [ ] TSA trusted-time lifecycle and explicit provider boundaries pass.
- [ ] V3 MJKSMAP, SignRoom, revision and chain-anchor fixtures pass.
- [ ] All historical V1/V2 compatibility tests remain green.
