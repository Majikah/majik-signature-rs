# Majik Signature for Rust

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

[![Crates.io](https://img.shields.io/crates/v/majik-signature?logo=rust)](https://crates.io/crates/majik-signature) ![Downloads](https://img.shields.io/crates/dv/majik-signature?label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-signature/1.6.0)](https://badge.socket.dev/cargo/package/majik-signature/1.6.0) [![Documentation](https://docs.rs/majik-signature/badge.svg)](https://docs.rs/majik-signature) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](./LICENSE) ![Rust](https://img.shields.io/badge/Rust-1.88%2B-D34516)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature** is an algorithm-agile Rust SDK for signing and verifying content. The crate-root `MajikSignature` facade uses **protocol V2** for new signing operations. Its default profile combines **Ed25519** with **ML-DSA-87 (FIPS 204)**; applications can select other registered signature and hash algorithms when the required key material is available.

Sign byte slices or streams, embed signatures into supported file formats, or keep evidence in detached `.mjksig` containers. The SDK also provides multi-signer policies, envelope seals, file-revision chains, `.mjksmap` manifests, SignRoom session binding, and timestamp-authority (TSA) support.

[![Full API reference](https://img.shields.io/badge/Read_the_API_Reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

<a href="https://majikah.solutions/products/majik-signature">
<img width="3840" height="2160" alt="MajikSignature_Store_Promo_v3Artboard-1" src="https://github.com/user-attachments/assets/8b5df018-b42a-465c-919a-c72e3663a11f" />
</a>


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
| **Portable evidence** | V2 `.mjksig` and `.mjksmap` containers use CBOR; legacy V1 data remains supported by compatibility paths. |

The Rust API uses owned and borrowed Rust types, synchronous `std::io::Read` interfaces, and explicit protocol-version types. Public functions return `MajikSignatureResult<T>` for fallible operations.

**Verification trust matters:** verification should use signer public keys obtained from a source your application trusts. Public keys embedded in an envelope are not, by themselves, proof of signer identity.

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

## Supported file formats

The built-in format handlers cover PNG, JPEG, PDF, WAV, MP3, FLAC, MP4, MKV, MSIX, Office/ODF documents, and text. A generic fallback handler is also available for formats without a dedicated handler; choose it explicitly where required. Format-specific behavior and limitations are described in the API reference and relevant tests.

## Documentation

| Document | Covers |
| --- | --- |
| [API_REFERENCE.md](./API_REFERENCE.md) | V2 and V1 APIs, examples, streaming, files, SignRoom, TSA, serialization, and security boundaries. |
| [CLI_README.md](./CLI_README.md) | Complete `mjksig` command reference and automation guidance. |
| [SECURITY.md](./SECURITY.md) | Security model, trust requirements, input hardening, and vulnerability reporting. |
| [MJKSIG_SPEC.md](./MJKSIG_SPEC.md) | Signature record, envelope, and `.mjksig` container specification. |
| [MJKSMAP_SPEC.md](./MJKSMAP_SPEC.md) | Batch manifest structure, serialization, lookup, and verification behavior. |
| [CHANGELOG.md](./CHANGELOG.md) | Release history and notable changes. |
| [BENCHMARK.md](./BENCHMARK.md) | Benchmark methodology and recorded measurements. |

Rustdoc comments are included throughout the public API. Browse the generated [docs.rs API documentation](https://docs.rs/majik-signature) for item-level type, method, and field details.

## Related projects

<a href="https://majikah.solutions/products/majik-signature/download">
<img width="3840" height="2160" alt="MajikSignature_Store_Promo_v3Artboard-10" src="https://github.com/user-attachments/assets/b52e1732-d5a5-41ce-bcc7-a74555899b90" />
</a>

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
