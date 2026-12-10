//! Port of `cli.ts` — the `mjksig` command-line tool (`cargo install majik-signature --features cli`).

use crate::cli_core::*;
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "mjksig",
    version,
    about = "Majik Signature CLI — hybrid Ed25519 + ML-DSA-87 file signing, verification, sealing, and MJKSMAP workflows."
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign a file or folder. Embedded signing is the default.
    Sign(SignArgs),
    /// Verify an embedded signature, detached .mjksig, or .mjksmap.
    Verify(VerifyArgs),
    /// Seal an embedded signature envelope or detached .mjksig.
    Seal(SealArgs),
    /// Check whether a Majik Key is permitted to sign a file.
    #[command(name = "can-sign")]
    CanSign(CanSignArgs),
    /// Inspect an embedded envelope or a detached .mjksig.
    Inspect(InspectArgs),
}

#[derive(Args)]
struct SignArgs {
    input: String,
    /// Majik Key JSON backup used for signing.
    #[arg(short, long)]
    key: String,
    /// Output file or output directory.
    #[arg(short, long)]
    output: Option<String>,
    /// Explicitly select the current V2 protocol (the default).
    #[arg(long, conflicts_with = "v1")]
    v2: bool,
    /// Write a legacy V1 signature or envelope.
    #[arg(long, conflicts_with = "v2")]
    v1: bool,
    /// Signature algorithm ID; may be repeated for hybrid or multi-algorithm profiles.
    #[arg(long = "algorithm", action = clap::ArgAction::Append)]
    algorithm: Vec<String>,
    /// Namespaced digest algorithm ID, e.g. hash:sha3-512.
    #[arg(long = "hash-algorithm")]
    hash_algorithm: Option<String>,
    #[arg(long)]
    detached: bool,
    #[arg(long, alias = "mjksmap", alias = "as-map")]
    map: bool,
    #[arg(long, alias = "cosign-map")]
    cosign: Option<String>,
    #[arg(long)]
    bundle: bool,
    #[arg(long)]
    seal: bool,
    #[arg(long)]
    content_type: Option<String>,
    #[arg(long)]
    timestamp: Option<String>,
    #[arg(long)]
    valid_until: Option<String>,
    /// Additional Majik Key JSON used for the signing allowlist (repeatable).
    #[arg(long = "allow-key")]
    allow_key: Vec<String>,
    #[arg(long)]
    tsa_token: Option<String>,
    #[arg(long)]
    continue_on_error: bool,
    #[arg(long)]
    overwrite: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerifyArgs {
    input: String,
    #[arg(short, long)]
    key: Option<String>,
    #[arg(long)]
    detached: Option<String>,
    #[arg(long)]
    map: Option<String>,
    /// Comma-separated signer fingerprints.
    #[arg(long, value_delimiter = ',')]
    order: Vec<String>,
    #[arg(long)]
    strict: bool,
    /// Explicitly select the current V2 verifier (the default).
    #[arg(long, conflicts_with = "v1")]
    v2: bool,
    /// Verify using the legacy V1 protocol.
    #[arg(long, conflicts_with = "v2")]
    v1: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct SealArgs {
    input: String,
    #[arg(short, long)]
    key: String,
    #[arg(short, long)]
    output: Option<String>,
    #[arg(long)]
    timestamp: Option<String>,
    /// Commitment hash algorithm; defaults to SHA3-512 for V2 seals.
    #[arg(long = "hash-algorithm")]
    hash_algorithm: Option<String>,
    /// Explicitly select the current V2 protocol (the default).
    #[arg(long, conflicts_with = "v1")]
    v2: bool,
    /// Seal a legacy V1 envelope.
    #[arg(long, conflicts_with = "v2")]
    v1: bool,
    #[arg(long)]
    overwrite: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct CanSignArgs {
    input: String,
    #[arg(short, long)]
    key: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct InspectArgs {
    input: String,
    #[arg(long)]
    json: bool,
}

fn normalize_order(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

fn selected_schema_version(v1: bool, v2: bool) -> u8 {
    if v1 && !v2 {
        1
    } else {
        2
    }
}

fn usage_fail(message: &str) -> ! {
    eprintln!("✘ {message}");
    std::process::exit(2);
}

fn normalize_sign(a: SignArgs) -> SignCliOptions {
    let cosign = a.cosign.clone();
    if a.v1 && (!a.algorithm.is_empty() || a.hash_algorithm.is_some()) {
        usage_fail("--algorithm and --hash-algorithm require the v2 protocol.");
    }
    let hash_algorithm = a.hash_algorithm.as_deref().map(|value| {
        crate::core::hash::HashAlgorithmId::parse(value)
            .unwrap_or_else(|error| usage_fail(&error.to_string()))
    });
    if a.map && a.detached {
        usage_fail("--map and --detached cannot be combined.");
    }
    if a.map && cosign.is_some() {
        usage_fail("--map and --cosign cannot be combined.");
    }
    if a.detached && cosign.is_some() {
        usage_fail("--detached and --cosign cannot be combined.");
    }
    if a.bundle && !a.map && cosign.is_none() {
        usage_fail("--bundle requires --map or --cosign.");
    }
    if a.tsa_token.is_some() && !a.detached && !(a.v1 && cosign.is_some()) {
        usage_fail(
            "--tsa-token requires single-file --detached signing for v2; legacy v1 cosign may still use it with --v1.",
        );
    }
    if !a.allow_key.is_empty() && cosign.is_some() {
        usage_fail("--allow-key cannot be used with --cosign.");
    }
    let mode = if cosign.is_some() {
        SignMode::CosignMap
    } else if a.map {
        SignMode::Map
    } else if a.detached {
        SignMode::Detached
    } else {
        SignMode::Embedded
    };
    SignCliOptions {
        schema_version: selected_schema_version(a.v1, a.v2),
        algorithms: (!a.algorithm.is_empty()).then_some(a.algorithm),
        hash_algorithm,
        input: a.input,
        key_path: a.key,
        mode,
        output: a.output,
        content_type: a.content_type,
        timestamp: a.timestamp,
        valid_until: a.valid_until,
        allow_key_paths: a.allow_key,
        continue_on_error: a.continue_on_error,
        bundle: a.bundle,
        seal: a.seal,
        tsa_token_path: a.tsa_token,
        overwrite: a.overwrite,
        json: a.json,
        cosign_map_path: cosign,
    }
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    #[test]
    fn verify_order_splits_trims_and_discards_empty_fingerprints() {
        let parsed = Cli::try_parse_from([
            "mjksig",
            "verify",
            "input.txt",
            "--order",
            "alice, bob,,carol, ",
        ])
        .unwrap();

        match parsed.command {
            Cmd::Verify(args) => {
                assert_eq!(normalize_order(args.order), ["alice", "bob", "carol"]);
            }
            _ => panic!("expected verify command"),
        }
    }

    #[test]
    fn verify_order_repeated_flags_append_in_order() {
        let parsed = Cli::try_parse_from([
            "mjksig",
            "verify",
            "input.txt",
            "--order",
            "alice, bob",
            "--order",
            "carol",
        ])
        .unwrap();

        match parsed.command {
            Cmd::Verify(args) => {
                assert_eq!(normalize_order(args.order), ["alice", "bob", "carol"]);
            }
            _ => panic!("expected verify command"),
        }
    }
}

fn finish(outcome: Result<CliResult, Box<dyn std::error::Error + Send + Sync>>, json: bool) -> i32 {
    match outcome {
        Ok(r) => {
            if json {
                print_json_result(&r);
            } else {
                print_result(&r);
            }
            if r.ok {
                0
            } else {
                1
            }
        }
        Err(e) => {
            print_failure(e.as_ref());
            1
        }
    }
}

fn with_schema_version(
    outcome: crate::cli_core::io::CliOutcome<CliResult>,
    schema_version: u8,
) -> crate::cli_core::io::CliOutcome<CliResult> {
    outcome.map(|mut result| {
        result.data.insert("schemaVersion".to_string(), serde_json::Value::from(schema_version));
        result
    })
}

/// Run the `mjksig` command-line interface using the current process arguments.
pub fn run() {
    let cli = Cli::parse();
    let code = match cli.command {
        Cmd::Sign(a) => {
            let o = normalize_sign(a);
            let json = o.json;
            let outcome = if o.schema_version == 1 {
                run_sign(&o)
            } else {
                crate::cli_core::operations_v2::run_sign(&o)
            };
            finish(with_schema_version(outcome, o.schema_version), json)
        }
        Cmd::Verify(a) => {
            if a.map.is_some() && a.detached.is_some() {
                usage_fail("--map and --detached cannot be combined.");
            }
            if a.strict && a.order.is_empty() {
                usage_fail("--strict requires --order.");
            }
            let o = VerifyCliOptions {
                schema_version: selected_schema_version(a.v1, a.v2),
                input: a.input,
                key_path: a.key,
                detached_path: a.detached,
                map_path: a.map,
                order: normalize_order(a.order),
                strict: a.strict,
                json: a.json,
            };
            let json = o.json;
            let outcome = if o.schema_version == 1 {
                run_verify(&o)
            } else {
                crate::cli_core::operations_v2::run_verify(&o)
            };
            finish(with_schema_version(outcome, o.schema_version), json)
        }
        Cmd::Seal(a) => {
            if a.v1 && a.hash_algorithm.is_some() {
                usage_fail("--hash-algorithm requires the v2 protocol.");
            }
            let hash_algorithm = a.hash_algorithm.as_deref().map(|value| {
                crate::core::hash::HashAlgorithmId::parse(value)
                    .unwrap_or_else(|error| usage_fail(&error.to_string()))
            });
            let o = SealCliOptions {
                schema_version: selected_schema_version(a.v1, a.v2),
                hash_algorithm,
                input: a.input,
                key_path: a.key,
                output: a.output,
                timestamp: a.timestamp,
                overwrite: a.overwrite,
                json: a.json,
            };
            let json = o.json;
            let outcome = if o.schema_version == 1 {
                run_seal(&o)
            } else {
                crate::cli_core::operations_v2::run_seal(&o)
            };
            finish(with_schema_version(outcome, o.schema_version), json)
        }
        Cmd::CanSign(a) => {
            let o = CanSignCliOptions { input: a.input, key_path: a.key, json: a.json };
            let json = o.json;
            finish(crate::cli_core::operations_v2::run_can_sign(&o), json)
        }
        Cmd::Inspect(a) => {
            let o = InspectCliOptions { input: a.input, json: a.json };
            let json = o.json;
            finish(crate::cli_core::operations_v2::run_inspect(&o), json)
        }
    };
    std::process::exit(code);
}
