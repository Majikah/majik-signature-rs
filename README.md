## V3 Rust quickstart

The root facade signs with logical protocol V3. Verification should use signer descriptors resolved from an application-owned trust source rather than treating embedded keys as identity assertions.

```rust
use majik_signature::{
    CreateEnvelopeV3Options, MajikSignature, VerifyEnvelopeOptionsV3,
};

let content = b"document to sign";
let envelope = MajikSignature::create_issuer_envelope(
    content,
    &issuer_key,
    &CreateEnvelopeV3Options::default(),
)?;
let trusted_signer = MajikSignature::expected_signer_from_key(&issuer_key)?;
let verification = MajikSignature::verify_envelope(
    &envelope,
    &VerifyEnvelopeOptionsV3 {
        content: Some(content.to_vec()),
        expected_signers: vec![trusted_signer],
        require_trusted_signers: Some(true),
        ..Default::default()
    },
)?;
assert!(verification.valid);
```

Use `MajikSignatureV2Facade` for the historical V2-first static dispatcher. The explicit versioned modules remain the compatibility boundary for V1 and V2 artifacts.

# Majik Signature for Rust

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

[![Crates.io](https://img.shields.io/crates/v/majik-signature?logo=rust)](https://crates.io/crates/majik-signature) ![crates downloads](https://img.shields.io/crates/d/majik-signature?logo=rust&color=D34516&label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-signature)](https://badge.socket.dev/cargo/package/majik-signature) [![Documentation](https://docs.rs/majik-signature/badge.svg)](https://docs.rs/majik-signature) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](./LICENSE) ![Rust](https://img.shields.io/badge/Rust-1.89%2B-D34516)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature** is an algorithm-agile Rust SDK for signing and verifying content. The crate-root `MajikSignature` facade uses **protocol V3** for new signing operations. V1 and V2 remain available through explicit compatibility modules and `MajikSignatureV2Facade`. Its default profile combines **Ed25519** with **ML-DSA-87 (FIPS 204)**; applications can select other registered signature and hash algorithms when the required key material is available.

Sign byte slices or streams, embed signatures into supported file formats, or keep evidence in detached `.mjksig` containers. The SDK also provides multi-signer policies, envelope seals, file-revision chains, `.mjksmap` manifests, SignRoom session binding, and timestamp-authority (TSA) support.

[![Full API reference](https://img.shields.io/badge/Read_the_API_Reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

[![Majik Signature](https://github.com/user-attachments/assets/8b5df018-b42a-465c-919a-c72e3663a11f)](https://majikah.solutions/products/majik-signature)


---

## Overview

| Capability | What it provides |
| --- | --- |
| **Content signing** | Sign and verify raw bytes or reader-based streams. |
| **File signing** | Embed signature envelopes in supported files or create detached evidence. |
| **Multi-party workflows** | Signer allowlists, envelope policies, seals, signing-order checks, and revision chains. |
| **Batch workflows** | Build and verify portable `.mjksmap` manifests. |
| **Crypto agility** | Ed25519 + ML-DSA-87 by default, with registered signature and hash algorithms. |
| **Session binding** | Bind signatures to SignRoom session, challenge, and policy context. |
| **Trusted timestamps** | Create and verify TSA tokens, with optional independent TSA-key pinning. |
| **Portable evidence** | V3 logical signature/envelope records use deterministic CBOR inside MJKSIG transport containers; historical V1/V2 data remains available through explicit compatibility paths. |

The Rust API uses owned and borrowed Rust types, synchronous `std::io::Read` interfaces, and explicit protocol-version types. Public functions return `MajikSignatureResult<T>` for fallible operations.

**Verification trust matters:** verification should use signer public keys obtained from a source your application trusts. Public keys embedded in an envelope are not, by themselves, proof of signer identity.

The root facade also supports version-aware V1/V2 record parsing and verification. Use `MajikSignature::deserialize` for Base64 JSON, `MajikSignature::from_cbor` for CBOR, and `verify_commitment`, `verify_digest_versioned`, or `verify_with_key` when handling historical V1 records alongside current V2 records. The existing `verify_digest` remains available as a V2-only convenience for source compatibility. Version-aware methods dispatch from the declared schema and reject mismatched record, digest, and trusted-key versions.

## Installation

Add the SDK and Majik Key to your application:

```bash
cargo add majik-signature majik-key
```

The crate requires **Rust 1.88 or newer**. Add `majik-key` directly when your application creates, unlocks, or otherwise uses `MajikKey` values.

### Optional CLI

The `mjksig` command-line tool is behind the `cli` feature:

```bash
cargo install majik-signature --features cli
mjksig --help
```

See [CLI_README.md](./CLI_README.md) for commands, options, environment variables, output formats, and automation examples.

## Quick start

Create or load a Majik Key, sign some bytes, and verify the record with a caller-supplied trusted signer descriptor:

```rust
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_signature::MajikSignature;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Use a secure secret-management flow for real applications.
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())?;
    let key = MajikKey::create(
        &mnemonic,
        "<your-passphrase>",
        Some("example signer"),
        &MajikKeyCreateOptions::default(),
    )?;

    let content = b"This is the original content.";
    let signature = MajikSignature::sign(content, &key, None)?;

    // Treat this descriptor as trusted only when its source is trusted.
    let expected_signer = MajikSignature::expected_signer_from_key(&key)?;
    let verification = signature.verify(content, &expected_signer, None)?;

    assert!(verification.valid, "{:?}", verification.reason);
    Ok(())
}
```

### Sign and verify a file

The file facade embeds the V2 envelope into the selected format. Verification accepts expected signer keys through `VerifyFileV2Options`:

```rust
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_signature::{MajikSignature, VerifyFileV2Options};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())?;
    let key = MajikKey::create(
        &mnemonic,
        "<your-passphrase>",
        Some("example signer"),
        &MajikKeyCreateOptions::default(),
    )?;

    let file = std::fs::read("report.pdf")?;
    let signed = MajikSignature::sign_file(&file, &key, None)?;

    let expected_signer = MajikSignature::expected_signer_from_key(&key)?;
    let options = VerifyFileV2Options {
        expected_signers: Some(vec![expected_signer]),
        ..Default::default()
    };
    let result = MajikSignature::verify_file(&signed.blob, Some(&options))?;

    assert!(result.valid, "{:?}", result.reason);
    std::fs::write("report.signed.pdf", signed.blob)?;
    Ok(())
}
```

For detached signing, pass the returned envelope to `MajikSignature::verify_file_detached` or persist the serialized `.mjksig` bytes from `SignFileDetachedV2Result::mjksig`.

## Protocol versions

The root `MajikSignature` facade is **V2-first**. Unsuffixed signing methods create V2 records. Versioned parsing and verification dispatch from the record's declared version and require matching V1 or V2 trusted-key types; a failed V2 operation is not retried as V1.

Use `MajikSignature::sign_v1` or the explicit `protocol::v1` API only when a workflow needs legacy V1 behavior. See [API_REFERENCE.md](./API_REFERENCE.md) for the compatibility model and examples.

## V2 revision and multi-party verification

V2 supports more than sequential signatures. The SDK can validate the signer order recorded in an envelope, inspect expected/signed/pending signers, and verify documents that change between signing participants.

- **Signing order:** use `MajikSignature::verify_file_order` for embedded evidence or `verify_detached_order` for a detached envelope. Supply the expected signer order explicitly. Set `strict: true` to reject unexpected signers.
- **Revision chains:** `verify_file_chain` and `verify_detached_chain` verify the latest document bytes and check earlier signatures against their signed revision commitments. Earlier checks are marked `commitment_only`; they do not claim to re-verify historical bytes that were not supplied.
- **Archived revisions:** `verify_file_revisions` and `verify_detached_revisions` accept the retained earlier file bytes and verify each file against its matching revision and signer record.
- **Envelope inspection:** query the allowlist, issuer, signer state, policy/seal integrity, signature count, and chain-anchor metadata without treating structural inspection as cryptographic identity verification.
- **Manifest lookup:** V2 MJKSMAP helpers support exact-path lookup, content-hash lookup, and relocation detection after a file is moved.

Signing-order checks use a timestamp from a TSA only when its signer is supplied in `trusted_tsa_signers` and the token verifies. Otherwise the result identifies the timestamp as self-reported/unattested. Independently trusted signer public keys should still be supplied through `VerifyFileV2Options.expected_signers`.

See [API_REFERENCE.md](./API_REFERENCE.md) for Rust examples, result semantics, and the complete V2 API surface.

## Supported file formats

The built-in format handlers cover PNG, JPEG, PDF, WAV, MP3, FLAC, MP4, MKV, MSIX, Office/ODF documents, and text. A generic fallback handler is also available for formats without a dedicated handler; choose it explicitly where required. Format-specific behavior and limitations are described in the API reference and relevant tests.

## Documentation

| Document | Covers |
| --- | --- |
| [API_REFERENCE.md](./API_REFERENCE.md) | V2 and V1 APIs, examples, streaming, files, SignRoom, TSA, serialization, and security boundaries. |
| [V2_COMPATIBILITY_MATRIX.md](./V2_COMPATIBILITY_MATRIX.md) | TypeScript/Rust V2 feature coverage, Rust API adaptations, and verification semantics. |
| [CLI_README.md](./CLI_README.md) | Complete `mjksig` command reference and automation guidance. |
| [SECURITY.md](./SECURITY.md) | Security model, trust requirements, input hardening, and vulnerability reporting. |
| [MJKSIG_SPEC.md](./MJKSIG_SPEC.md) | Signature record, envelope, and `.mjksig` container specification. |
| [MJKSMAP_SPEC.md](./MJKSMAP_SPEC.md) | Batch manifest structure, serialization, lookup, and verification behavior. |
| [CHANGELOG.md](./CHANGELOG.md) | Release history and notable changes. |
| [BENCHMARK.md](./BENCHMARK.md) | Benchmark methodology and recorded measurements. |

Rustdoc comments are included throughout the public API. Browse the generated [docs.rs API documentation](https://docs.rs/majik-signature) for item-level type, method, and field details.

## Related projects

[![Majik Signature](https://github.com/user-attachments/assets/b52e1732-d5a5-41ce-bcc7-a74555899b90)](https://majikah.solutions/products/majik-signature/download)

### [Majik Signature TypeScript SDK](https://github.com/Majikah/majik-signature)

![npm](https://img.shields.io/npm/v/@majikah/majik-signature) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-signature) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-signature/2.0.1)](https://badge.socket.dev/npm/package/@majikah/majik-signature) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

The companion TypeScript SDK. The Rust SDK is designed to maintain parity with it in protocol behavior and core signing and verification capabilities, while providing an idiomatic Rust API.


### [Majik Key](https://crates.io/crates/majik-key)
Key creation and management used by this SDK.


## Contributing

Issues, bug reports, and contributions are welcome. Please include reproducible steps and relevant test coverage when reporting protocol, interoperability, or format-handler issues.

## License

[Apache-2.0](./LICENSE) — free for personal and commercial use.

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

[GitHub: Majikah](https://github.com/Majikah) · [Project repository](https://github.com/Majikah/majik-signature-rs) · [Business contact](mailto:business@majikah.solutions)
