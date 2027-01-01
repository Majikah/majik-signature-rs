# Security Policy

This policy describes the security model and reporting process for the Rust `majik-signature` crate. The repository currently targets version **3.0.1** and requires **Rust 1.89 or newer**. A manifest version does not by itself mean that a crate release has been published.

## Supported versions

Security fixes are intended for the latest published crate release. There is no long-term support branch or contractual patch window; maintenance and response are best-effort.

## Reporting a vulnerability

Please do not disclose exploitable security issues in public GitHub issues.

Report privately through [GitHub Private Vulnerability Reporting](https://github.com/Majikah/majik-signature-rs/security) or by email to [business@majikah.solutions](mailto:business@majikah.solutions) with `SECURITY` in the subject.

Include the affected release or commit, Rust toolchain and platform, impact, reproduction steps or a minimal proof of concept, and whether the issue concerns cryptographic verification, protocol parsing, file embedding, streaming, a dependency, or an application integration.

We aim to acknowledge reports within five business days and provide an initial assessment within ten business days where practical. These are response targets, not a service-level agreement.

## Security model

Majik Signature provides content-integrity commitments and cryptographic signature verification. It does not encrypt content, establish real-world signer identity by itself, provide key revocation, or replace application authorization.

### Protocol versions

- **V3** is the default for new crate-root operations. It uses deterministic-CBOR signing preimages, mandatory issuer-policy commitments, immutable predecessor links, caller-trusted signer verification by default, authenticated envelope seals, and request-bound TSA evidence.
- **V2** is a historical algorithm-tagged protocol with its own policy, file, batch, map, session, revision, order, TSA, and anchor behavior.
- **V1** is the historical fixed-profile protocol and remains available for compatibility.

The three layers must not be conflated: transport-container version, logical record/envelope version, and canonical signing-payload version are distinct. A failed parse or verification never falls back to another protocol.

### Signer identity and trust

A successful cryptographic check proves only that a signature verifies under the exact public keys used for that check. Applications must obtain expected signer descriptors from an independently authenticated source and compare the complete signer identity and key set.

Public keys and fingerprints embedded in an envelope are self-asserted until authenticated externally. Explicit embedded-key compatibility mode may permit cryptographic checking, but it must not mark the signer trusted or satisfy a trusted required-signer/quorum rule.

### Policies, quorum, and signing order

The V3 issuer policy is canonically committed by the issuer and included in every participant record. Required signers and quorum are evaluated over distinct caller-trusted identities, not signature components or embedded-key claims.

A V3 co-signature commits to its immediately preceding immutable record. Verifiers check the complete predecessor chain. Applications accepting concurrent co-signing requests should use an atomic compare-and-append or compare-and-swap operation so a signature is appended only to the exact envelope state against which it was created.

A signed signing-order attestation is required when an application needs an authenticated, pre-announced participant sequence. The order of entries in an array is not, on its own, proof of identity or an authenticated ordering instruction.

### Seals

V3 seals authenticate a canonical envelope snapshot using a signature. Seal presence, snapshot-hash integrity, sealer signature validity, and caller-trusted sealer identity are separate outcomes.

Historical V2 hash-only seals are not authenticated digital signatures. They must not be described as proof of signer identity or as cryptographic non-repudiation. Verify each underlying signer record independently.

### Timestamps

Ordinary signer timestamps are signed metadata, not trusted time. A V3 TSA token is request-bound and includes a nonce and digest scope. Historical trust decisions require a trusted TSA token attesting the signature record, not merely the original content digest. Applications must independently trust the TSA identity and enforce request issuance/consumption, replay prevention, and freshness policy.

The crate does not contact a TSA implicitly. Transport, authentication, trust-bundle distribution, and request lifecycle belong to the application or service.

### MJKSMAP and file resolution

V3 MJKSMAP manifests carry a canonical root digest and an issuer-authenticated root envelope. The root signature authenticates the manifest payload; per-file envelopes separately authenticate file content. The caller must still establish trust in the manifest issuer and each file signer.

Historical V1/V2 maps have different integrity semantics. An unkeyed digest or per-file signature does not automatically authenticate manifest membership, path strings, or batch completeness. Consult [MJKSMAP_SPEC.md](./MJKSMAP_SPEC.md) before accepting legacy maps as authoritative.

File resolution is not a filesystem sandbox. Applications extracting archives or writing untrusted paths must independently enforce root containment, symlink policy, aliases, and platform-specific filename restrictions. The Rust CLI includes path-containment and symlink defenses for its implemented workflows, but applications using SDK APIs remain responsible for their own storage boundaries.

### Parsing and resource limits

All artifact data is untrusted. The V3 deterministic-CBOR parser enforces canonical re-encoding and bounds inputs, collection sizes, nesting, and node counts. File and map APIs have explicit size, path, and entry limits. Applications should set operational limits appropriate to their deployment and should not assume that a valid signature makes an artifact safe to parse or store.

### Algorithm availability and maturity

The Rust registry currently implements 18 standalone signature handlers and three RFC 10073 composite handlers. TypeScript 3.0.1 exposes a wider standalone classical inventory. The missing Rust algorithms are documented as unavailable rather than silently substituted. Experimental Falcon Round 3 and other experimental profiles must not be represented as standardized or certified implementations.

No claim of FIPS 140 validation, NIST certification, independent cryptographic audit, or security certification is made by registry membership or passing the repository's test suite. See [docs/COMPATIBILITY.md](./docs/COMPATIBILITY.md) for the exact algorithm support table.

## Application responsibilities

Applications should:

- Authenticate signer and TSA identities independently.
- Configure required signers, trusted quorum, acceptable algorithms, and key lifecycle policies.
- Preserve original content and historic revisions when full historical byte verification is required.
- Use atomic storage controls for co-signature append operations.
- Protect private keys, recovery phrases, account backups, and passphrases.
- Enforce their own storage, access-control, and network policies.
- Keep software and cryptographic dependencies current.

## License and contact

This project is licensed under [Apache-2.0](./LICENSE). Security contact: [business@majikah.solutions](mailto:business@majikah.solutions).
