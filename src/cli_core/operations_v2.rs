//! V2-first CLI workflows. V1 behavior remains in `operations.rs` and is
//! selected explicitly with `--v1`.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::Path;

use majik_key::MajikKey;
use serde_json::{json, Map, Value};

use crate::cli_core::io::*;
use crate::cli_core::key::{load_majik_key, load_signing_key, lock_key};
use crate::cli_core::types::*;
use crate::core::hash::MajikHash;
use crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS;
use crate::core::time::now_iso;
use crate::protocol::v2::embed::{
    EnvelopeInputV2, FileVerificationV2, MajikSignatureEmbedV2, SignFileV2Options, VerificationKeySourceV2,
    VerifyFileV2Options,
};
use crate::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use crate::protocol::v2::mjksmap::{MajikSignatureMapV2, MjksMapEntryV2};
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    EnvelopeAlgorithmRuleV2, EnvelopeSignerRuleV2, ExpectedSignerV2, MajikTimestampV2,
};

type R<T> = CliOutcome<T>;

fn effective_seal_timestamp(value: Option<&str>) -> String {
    value.map(str::to_string).unwrap_or_else(now_iso)
}

fn failures_value(failures: &[(String, String)]) -> Value {
    Value::Array(failures.iter().map(|(path, error)| json!({ "path": path, "error": error })).collect())
}

fn result(command: &str, data: Value, ok: bool, message: &str) -> CliResult {
    let data = match data {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    CliResult { ok, command: command.to_string(), message: message.to_string(), data }
}

fn path_s(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn algorithms(options: &SignCliOptions) -> Vec<String> {
    options
        .algorithms
        .clone()
        .unwrap_or_else(|| DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect())
}

fn expected_signer_from_key(key: &MajikKey, ids: &[String]) -> R<ExpectedSignerV2> {
    Ok(MajikSignatureEmbedV2::expected_signer_from_key(key, ids)?)
}

fn dedupe_signers(signers: Vec<ExpectedSignerV2>) -> Vec<ExpectedSignerV2> {
    let mut result: Vec<ExpectedSignerV2> = Vec::new();
    for signer in signers {
        if let Some(index) = result.iter().position(|existing| existing.signer_id == signer.signer_id) {
            result[index] = signer;
        } else {
            result.push(signer);
        }
    }
    result
}

fn build_expected_signers(
    primary: &MajikKey,
    additional_paths: &[String],
    ids: &[String],
) -> R<Vec<ExpectedSignerV2>> {
    let mut signers = vec![expected_signer_from_key(primary, ids)?];
    for path in additional_paths {
        let key = load_majik_key(path)?;
        signers.push(expected_signer_from_key(&key, ids)?);
    }
    Ok(dedupe_signers(signers))
}

fn load_tsa_token(path: Option<&str>) -> R<Option<MajikTimestampV2>> {
    let Some(path) = path else { return Ok(None) };
    let path = resolve_cli_path(path);
    let value: Value = read_json_file(&path)?;
    if value.get("version").and_then(Value::as_u64) == Some(1) {
        let legacy: crate::protocol::v1::types::MajikTimestamp = serde_json::from_value(value)
            .map_err(|error| err(format!("Invalid legacy TSA token: {error}")))?;
        return MajikSignatureRecordV2::from_legacy_tsa(&legacy)
            .map(Some)
            .map_err(|error| err(format!("Invalid legacy TSA token: {error}")));
    }
    serde_json::from_value::<MajikTimestampV2>(value)
        .map(Some)
        .map_err(|error| err(format!("Invalid V2 TSA token: {error}")))
}

fn attach_tsa(
    envelope: MajikSignatureEnvelopeV2,
    signature: &MajikSignatureRecordV2,
    timestamp: &MajikTimestampV2,
) -> R<(MajikSignatureEnvelopeV2, MajikSignatureRecordV2)> {
    let attested = signature.with_tsa(timestamp.clone(), None)?;
    let mut json = envelope.to_json();
    let Some(slot) = json.signatures.iter_mut().find(|record| record.signer_id == attested.signer_id())
    else {
        return Err(err("The signer record to receive the TSA token is missing from the envelope."));
    };
    *slot = attested.to_json();
    Ok((MajikSignatureEnvelopeV2::from_json(json)?, attested))
}

fn sign_options(
    options: &SignCliOptions,
    mime_type: &str,
    selected_algorithms: &[String],
    expected_signers: Option<Vec<ExpectedSignerV2>>,
) -> SignFileV2Options {
    SignFileV2Options {
        algorithms: Some(selected_algorithms.to_vec()),
        hash_algorithm: options.hash_algorithm,
        content_type: options.content_type.clone(),
        timestamp: options.timestamp.clone(),
        valid_until: options.valid_until.clone(),
        mime_type: Some(mime_type.to_string()),
        expected_signers,
        ..Default::default()
    }
}

fn sign_one_embedded(
    input: &Path,
    options: &SignCliOptions,
    key: &MajikKey,
    expected_signers: Option<Vec<ExpectedSignerV2>>,
) -> R<CliResult> {
    let bytes = read_bytes(input)?;
    let mime_type = mime_type_for_path(input);
    let selected = algorithms(options);
    let signing_options = sign_options(options, &mime_type, &selected, expected_signers);
    let signed = MajikSignatureEmbedV2::sign_file(&bytes, key, Some(&signing_options))?;

    let mut output = signed.blob;
    let mut envelope = signed.envelope;
    let mut seal = None;
    if options.seal {
        let sealed = MajikSignatureEmbedV2::seal_file(
            &output,
            key.fingerprint(),
            options.timestamp.as_deref(),
            Some(&mime_type),
            false,
            options.hash_algorithm,
        )?;
        output = sealed.0;
        envelope = sealed.1;
        seal = envelope.seal.as_ref().map(|value| {
            json!({
                "sealHash": value.hash,
                "sealTimestamp": value.timestamp,
                "sealedBy": value.sealed_by,
            })
        });
    }

    let output_path = options.output.as_deref().map(resolve_cli_path).unwrap_or_else(|| input.to_path_buf());
    write_bytes(&output_path, &output, options.overwrite || output_path == input)?;
    Ok(result(
        "sign",
        json!({
            "mode": "embedded",
            "schemaVersion": 2,
            "input": path_s(input),
            "output": path_s(&output_path),
            "signerId": key.fingerprint(),
            "algorithms": selected,
            "contentHash": signed.signature.content_hash()?.to_json(),
            "envelopeAlgorithms": envelope.alg,
            "sealed": options.seal,
            "seal": seal,
        }),
        true,
        "V2 embedded signature created successfully.",
    ))
}

fn sign_one_detached(
    input: &Path,
    options: &SignCliOptions,
    key: &MajikKey,
    expected_signers: Option<Vec<ExpectedSignerV2>>,
    tsa: Option<&MajikTimestampV2>,
) -> R<CliResult> {
    let bytes = read_bytes(input)?;
    let mime_type = mime_type_for_path(input);
    let selected = algorithms(options);
    let signing_options = sign_options(options, &mime_type, &selected, expected_signers);
    let signed = MajikSignatureEmbedV2::sign_file_detached(&bytes, key, Some(&signing_options))?;

    let mut envelope = MajikSignatureEnvelopeV2::from_json(signed.envelope)?;
    let mut signature = signed.signature;
    if let Some(timestamp) = tsa {
        let attached = attach_tsa(envelope, &signature, timestamp)?;
        envelope = attached.0;
        signature = attached.1;
    }
    if options.seal {
        envelope = envelope.with_seal(
            key.fingerprint(),
            &effective_seal_timestamp(options.timestamp.as_deref()),
            options.hash_algorithm,
        )?;
    }

    let output_path = options
        .output
        .as_deref()
        .map(resolve_cli_path)
        .unwrap_or_else(|| output_path_for_detached_file(input));
    let output_bytes = envelope.to_mjksig_bytes()?;
    write_bytes(&output_path, &output_bytes, options.overwrite)?;
    Ok(result(
        "sign",
        json!({
            "mode": "detached",
            "schemaVersion": 2,
            "input": path_s(input),
            "output": path_s(&output_path),
            "signerId": key.fingerprint(),
            "algorithms": signature.algorithms(),
            "contentHash": signature.content_hash()?.to_json(),
            "sealed": envelope.is_sealed(),
            "seal": envelope.to_json().seal,
            "tsa": tsa.is_some(),
        }),
        true,
        "V2 detached signature created successfully.",
    ))
}

fn sign_folder_embedded(
    input_dir: &Path,
    options: &SignCliOptions,
    key: &MajikKey,
    expected_signers: Option<Vec<ExpectedSignerV2>>,
) -> R<CliResult> {
    let files = read_folder_files(input_dir)?;
    let output_dir =
        options.output.as_deref().map(resolve_cli_path).unwrap_or_else(|| input_dir.to_path_buf());
    if output_dir != input_dir {
        super::operations::assert_not_inside_input(input_dir, &output_dir)?;
    }

    let mut failures: Vec<(String, String)> = Vec::new();
    for (index, file) in files.iter().enumerate() {
        eprintln!("[{}/{}] Signing {}", index + 1, files.len(), file.relative_path);
        let attempt = (|| -> R<()> {
            let selected = algorithms(options);
            let signing_options = sign_options(options, &file.mime_type, &selected, expected_signers.clone());
            let signed = MajikSignatureEmbedV2::sign_file(&file.bytes, key, Some(&signing_options))?;
            let mut output = signed.blob;
            if options.seal {
                output = MajikSignatureEmbedV2::seal_file(
                    &output,
                    key.fingerprint(),
                    options.timestamp.as_deref(),
                    Some(&file.mime_type),
                    false,
                    options.hash_algorithm,
                )?
                .0;
            }
            write_bytes(
                &output_dir.join(&file.relative_path),
                &output,
                options.overwrite || output_dir == input_dir,
            )
        })();
        if let Err(error) = attempt {
            eprintln!("    ✘ {error}");
            failures.push((file.relative_path.clone(), error.to_string()));
            if !options.continue_on_error {
                return Err(err(format!("Signing stopped at \"{}\": {error}", file.relative_path)));
            }
        }
    }

    let (count, bytes) = summarize_files(&files);
    Ok(result(
        "sign",
        json!({
            "mode": "embedded", "schemaVersion": 2, "input": path_s(input_dir),
            "output": path_s(&output_dir), "signerId": key.fingerprint(),
            "files": count, "bytes": bytes, "failures": failures_value(&failures),
            "sealed": options.seal, "algorithms": algorithms(options),
        }),
        failures.is_empty(),
        if failures.is_empty() {
            "V2 folder signing completed successfully."
        } else {
            "V2 folder signing completed with failures."
        },
    ))
}

fn sign_folder_detached(
    input_dir: &Path,
    options: &SignCliOptions,
    key: &MajikKey,
    expected_signers: Option<Vec<ExpectedSignerV2>>,
) -> R<CliResult> {
    let files = read_folder_files(input_dir)?;
    let output_dir =
        options.output.as_deref().map(resolve_cli_path).unwrap_or_else(|| input_dir.to_path_buf());
    if output_dir != input_dir {
        super::operations::assert_not_inside_input(input_dir, &output_dir)?;
    }

    let mut failures: Vec<(String, String)> = Vec::new();
    for (index, file) in files.iter().enumerate() {
        eprintln!("[{}/{}] Signing {}", index + 1, files.len(), file.relative_path);
        let attempt = (|| -> R<()> {
            let selected = algorithms(options);
            let signing_options = sign_options(options, &file.mime_type, &selected, expected_signers.clone());
            let signed = MajikSignatureEmbedV2::sign_file_detached(&file.bytes, key, Some(&signing_options))?;
            let mut envelope = MajikSignatureEnvelopeV2::from_json(signed.envelope)?;
            if options.seal {
                envelope = envelope.with_seal(
                    key.fingerprint(),
                    &effective_seal_timestamp(options.timestamp.as_deref()),
                    options.hash_algorithm,
                )?;
            }
            let output_path = output_dir.join(format!("{}.mjksig", file.relative_path));
            write_bytes(&output_path, &envelope.to_mjksig_bytes()?, options.overwrite)
        })();
        if let Err(error) = attempt {
            eprintln!("    ✘ {error}");
            failures.push((file.relative_path.clone(), error.to_string()));
            if !options.continue_on_error {
                return Err(err(format!("Detached signing stopped at \"{}\": {error}", file.relative_path)));
            }
        }
    }

    Ok(result(
        "sign",
        json!({
            "mode": "detached", "schemaVersion": 2, "input": path_s(input_dir),
            "output": path_s(&output_dir), "signerId": key.fingerprint(),
            "files": files.len(), "failures": failures_value(&failures), "sealed": options.seal,
            "algorithms": algorithms(options),
        }),
        failures.is_empty(),
        if failures.is_empty() {
            "V2 detached folder signing completed successfully."
        } else {
            "V2 detached folder signing completed with failures."
        },
    ))
}

fn write_map_bundle(
    files: &[FolderFile],
    map_path: &Path,
    map_bytes: &[u8],
    output: &Path,
    overwrite: bool,
) -> R<()> {
    if !overwrite && output.exists() {
        return Err(err(format!(
            "Output already exists: \"{}\". Use --overwrite to replace it.",
            output.display()
        )));
    }
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(6));
        for file in files {
            zip.start_file(file.relative_path.as_str(), opts).map_err(|error| err(error.to_string()))?;
            zip.write_all(&file.bytes)?;
        }
        let name = map_path.file_name().and_then(|value| value.to_str()).unwrap_or("signatures.mjksmap");
        zip.start_file(name, opts).map_err(|error| err(error.to_string()))?;
        zip.write_all(map_bytes)?;
        zip.finish().map_err(|error| err(error.to_string()))?;
    }
    write_bytes(output, &cursor.into_inner(), overwrite)
}

fn sign_folder_map(
    input_dir: &Path,
    options: &SignCliOptions,
    key: &MajikKey,
    expected_signers: Option<Vec<ExpectedSignerV2>>,
) -> R<CliResult> {
    if options.tsa_token_path.is_some() {
        return Err(err("--tsa-token is supported only for single-file V2 detached signing."));
    }
    let files = read_folder_files(input_dir)?;
    let mut map = MajikSignatureMapV2::empty(None)?;
    let mut failures: Vec<(String, String)> = Vec::new();
    let selected = algorithms(options);

    for (index, file) in files.iter().enumerate() {
        eprintln!("[{}/{}] Signing {}", index + 1, files.len(), file.relative_path);
        let attempt = (|| -> R<()> {
            let signing_options = sign_options(options, &file.mime_type, &selected, expected_signers.clone());
            let signed = MajikSignatureEmbedV2::sign_file_detached(&file.bytes, key, Some(&signing_options))?;
            let mut envelope = MajikSignatureEnvelopeV2::from_json(signed.envelope)?;
            if options.seal {
                envelope = envelope.with_seal(
                    key.fingerprint(),
                    &effective_seal_timestamp(options.timestamp.as_deref()),
                    options.hash_algorithm,
                )?;
            }
            let entry = crate::utils::create_mjks_map_entry_v2(
                &file.relative_path,
                &file.bytes,
                &envelope,
                Some(&file.mime_type),
            )?;
            map = map.with_entry(entry)?;
            Ok(())
        })();
        if let Err(error) = attempt {
            eprintln!("    ✘ {error}");
            failures.push((file.relative_path.clone(), error.to_string()));
            if !options.continue_on_error {
                return Err(err(format!("MJKSMAP signing stopped at \"{}\": {error}", file.relative_path)));
            }
        }
    }

    let map_bytes = map.to_mjksmap_bytes()?;
    let map_path =
        options.output.as_deref().map(resolve_cli_path).unwrap_or_else(|| output_path_for_map(input_dir));
    write_bytes(&map_path, &map_bytes, options.overwrite)?;
    let bundle_path = if options.bundle {
        let path = output_path_for_map_bundle(input_dir, &map_path);
        write_map_bundle(&files, &map_path, &map_bytes, &path, options.overwrite)?;
        Some(path)
    } else {
        None
    };

    Ok(result(
        "sign",
        json!({
            "mode": "map", "schemaVersion": 2, "input": path_s(input_dir),
            "map": path_s(&map_path), "bundle": bundle_path.as_deref().map(path_s),
            "signerId": key.fingerprint(), "algorithms": selected,
            "files": files.len(), "entries": map.size(), "failures": failures_value(&failures),
            "sealed": options.seal,
        }),
        failures.is_empty(),
        if failures.is_empty() {
            "V2 MJKSMAP created successfully."
        } else {
            "V2 MJKSMAP created with failures."
        },
    ))
}

fn cosign_folder_map(input_dir: &Path, options: &SignCliOptions, key: &MajikKey) -> R<CliResult> {
    let map_path = options
        .cosign_map_path
        .as_deref()
        .ok_or_else(|| err("An existing map path is required for cosign mode."))?;
    let map_path = resolve_cli_path(map_path);
    let files = read_folder_files(input_dir)?;
    let mut map = MajikSignatureMapV2::from_mjksmap(&read_bytes(&map_path)?)?;
    let mut failures: Vec<(String, String)> = Vec::new();
    let selected = algorithms(options);
    let mut updated = 0usize;

    for (index, file) in files.iter().enumerate() {
        eprintln!("[{}/{}] Cosigning {}", index + 1, files.len(), file.relative_path);
        let attempt = (|| -> R<()> {
            let resolved = map.resolve(&file.relative_path, &file.bytes)?;
            let entry =
                resolved.entry.ok_or_else(|| err("File is not present in the supplied V2 .mjksmap."))?;
            if resolved.hash_matches != Some(true) {
                return Err(err(
                    "File content does not match the hash recorded in the supplied V2 .mjksmap.",
                ));
            }
            let mime = entry.mime_type.clone().unwrap_or_else(|| file.mime_type.clone());
            let signing_options = SignFileV2Options {
                existing_envelope: Some(EnvelopeInputV2::Json(Box::new(entry.envelope.clone()))),
                ..sign_options(options, &mime, &selected, None)
            };
            let signed = MajikSignatureEmbedV2::sign_file_detached(&file.bytes, key, Some(&signing_options))?;
            let mut envelope = MajikSignatureEnvelopeV2::from_json(signed.envelope)?;
            if options.seal {
                envelope = envelope.with_seal(
                    key.fingerprint(),
                    &effective_seal_timestamp(options.timestamp.as_deref()),
                    options.hash_algorithm,
                )?;
            }
            let updated_entry = MjksMapEntryV2 { envelope: envelope.to_json(), ..entry };
            map = map.with_entry(updated_entry)?;
            updated += 1;
            Ok(())
        })();
        if let Err(error) = attempt {
            eprintln!("    ✘ {error}");
            failures.push((file.relative_path.clone(), error.to_string()));
            if !options.continue_on_error {
                return Err(err(format!("MJKSMAP cosigning stopped at \"{}\": {error}", file.relative_path)));
            }
        }
    }

    let output_map_path = options.output.as_deref().map(resolve_cli_path).unwrap_or_else(|| map_path.clone());
    let bytes = map.to_mjksmap_bytes()?;
    write_bytes(&output_map_path, &bytes, options.overwrite || output_map_path == map_path)?;
    let bundle_path = if options.bundle {
        let path = output_path_for_map_bundle(input_dir, &output_map_path);
        write_map_bundle(&files, &output_map_path, &bytes, &path, options.overwrite)?;
        Some(path)
    } else {
        None
    };
    Ok(result(
        "sign",
        json!({
            "mode": "cosign-map", "schemaVersion": 2, "input": path_s(input_dir),
            "map": path_s(&output_map_path), "bundle": bundle_path.as_deref().map(path_s),
            "signerId": key.fingerprint(), "algorithms": selected,
            "files": files.len(), "updatedEntries": updated, "failures": failures_value(&failures),
            "sealed": options.seal,
        }),
        failures.is_empty(),
        if failures.is_empty() {
            "V2 MJKSMAP cosigning completed successfully."
        } else {
            "V2 MJKSMAP cosigning completed with failures."
        },
    ))
}

pub fn run_sign(options: &SignCliOptions) -> R<CliResult> {
    let input = resolve_cli_path(&options.input);
    let kind = get_path_kind(&input)?;
    if matches!(options.mode, SignMode::Map | SignMode::CosignMap) && kind != PathKind::Directory {
        return Err(err("This signing mode requires a directory input."));
    }
    let mut key = load_signing_key(&options.key_path)?;
    let outcome = (|| -> R<CliResult> {
        let selected = algorithms(options);
        let expected = if options.allow_key_paths.is_empty() || options.mode == SignMode::CosignMap {
            None
        } else {
            Some(build_expected_signers(&key, &options.allow_key_paths, &selected)?)
        };
        if options.bundle && !matches!(options.mode, SignMode::Map | SignMode::CosignMap) {
            return Err(err("--bundle only applies to --map or --cosign-map."));
        }
        let tsa = if options.tsa_token_path.is_some() {
            if kind != PathKind::File || options.mode != SignMode::Detached {
                return Err(err("V2 --tsa-token is supported only for one detached file."));
            }
            load_tsa_token(options.tsa_token_path.as_deref())?
        } else {
            None
        };
        match (kind, options.mode) {
            (PathKind::File, SignMode::Embedded) => sign_one_embedded(&input, options, &key, expected),
            (PathKind::File, SignMode::Detached) => {
                sign_one_detached(&input, options, &key, expected, tsa.as_ref())
            }
            (PathKind::Directory, SignMode::Embedded) => {
                sign_folder_embedded(&input, options, &key, expected)
            }
            (PathKind::Directory, SignMode::Detached) => {
                sign_folder_detached(&input, options, &key, expected)
            }
            (PathKind::Directory, SignMode::Map) => sign_folder_map(&input, options, &key, expected),
            (PathKind::Directory, SignMode::CosignMap) => cosign_folder_map(&input, options, &key),
            _ => Err(err("Unsupported V2 input/mode combination.")),
        }
    })();
    lock_key(&mut key);
    outcome
}

fn order_result(envelope: &MajikSignatureEnvelopeV2, wanted: &[String], strict: bool) -> Option<Value> {
    if wanted.is_empty() {
        return None;
    }
    let mut chronology = envelope.to_json().signatures;
    chronology.sort_by(|left, right| {
        left.timestamp.cmp(&right.timestamp).then(left.signer_id.cmp(&right.signer_id))
    });
    let ids = chronology.into_iter().map(|record| record.signer_id).collect::<Vec<_>>();
    let actual =
        if strict { ids.clone() } else { ids.iter().filter(|id| wanted.contains(id)).cloned().collect() };
    let expected =
        if strict { wanted.to_vec() } else { wanted.iter().filter(|id| ids.contains(id)).cloned().collect() };
    let valid = expected == actual;
    Some(json!({ "valid": valid, "expected": expected, "actual": actual }))
}

fn trusted_signer_for_envelope(
    envelope: &MajikSignatureEnvelopeV2,
    key: &MajikKey,
) -> R<Option<ExpectedSignerV2>> {
    let json = envelope.to_json();
    let Some(record) = json.signatures.iter().find(|record| record.signer_id == key.fingerprint()) else {
        return Ok(None);
    };
    let ids = record.signatures.iter().map(|entry| entry.alg.clone()).collect::<Vec<_>>();
    Ok(Some(expected_signer_from_key(key, &ids)?))
}

fn verification_results_json(file: &FileVerificationV2) -> Vec<Value> {
    file.results.iter().map(|entry| json!({
        "verification": entry.verification,
        "keySource": match entry.key_source { VerificationKeySourceV2::Caller => "caller", VerificationKeySourceV2::Embedded => "embedded" },
        "handler": entry.handler,
    })).collect()
}

fn verify_one_file(
    input: &Path,
    detached: Option<&Path>,
    order: &[String],
    strict: bool,
    trusted: Option<&MajikKey>,
) -> R<CliResult> {
    let bytes = read_bytes(input)?;
    let mime = mime_type_for_path(input);
    let envelope = if let Some(path) = detached {
        MajikSignatureEnvelopeV2::from_mjksig(&read_bytes(path)?)?
    } else {
        let Some((json, _, _)) = MajikSignatureEmbedV2::extract_envelope(&bytes, Some(&mime), false)? else {
            return Ok(result(
                "verify",
                json!({
                    "input": path_s(input), "schemaVersion": 2, "verdict": "unsigned",
                    "signatures": [], "reason": "No embedded v2 or migrated signature envelope was found.",
                }),
                false,
                "File is unsigned.",
            ));
        };
        MajikSignatureEnvelopeV2::from_json(json)?
    };
    if envelope.signatures().is_empty() {
        return Ok(result(
            "verify",
            json!({
                "input": path_s(input), "schemaVersion": 2, "verdict": "unsigned",
                "signatures": [], "reason": "Envelope contains no signatures.",
            }),
            false,
            "Envelope contains no signatures.",
        ));
    }

    let expected = if let Some(key) = trusted {
        Some(vec![trusted_signer_for_envelope(&envelope, key)?
            .ok_or_else(|| err("The supplied trusted key does not identify a signer in the envelope."))?])
    } else {
        None
    };
    let opts = VerifyFileV2Options {
        expected_signers: expected,
        allow_embedded_signers: trusted.is_some(),
        mime_type: Some(mime),
        ..Default::default()
    };
    let verification = if detached.is_some() {
        MajikSignatureEmbedV2::verify_file_detached(
            &bytes,
            &EnvelopeInputV2::Envelope(Box::new(envelope.clone())),
            Some(&opts),
        )?
    } else {
        MajikSignatureEmbedV2::verify_file(&bytes, Some(&opts))?
    };
    let order = order_result(&envelope, order, strict);
    let order_ok =
        order.as_ref().and_then(|value| value.get("valid")).and_then(Value::as_bool).unwrap_or(true);
    let identity_trusted = !verification.results.is_empty()
        && verification.results.iter().all(|entry| entry.key_source == VerificationKeySourceV2::Caller);
    let valid = verification.valid && order_ok;
    let reason = if !verification.valid {
        verification.reason.clone()
    } else if !order_ok {
        Some("Signing order does not match the requested order.".to_string())
    } else {
        None
    };
    Ok(result(
        "verify",
        json!({
            "input": path_s(input),
            "detached": detached.map(path_s),
            "schemaVersion": 2,
            "verdict": if valid { "valid" } else { "invalid" },
            "valid": valid,
            "trusted": identity_trusted,
            "algorithms": envelope.algorithms(),
            "signatures": verification_results_json(&verification),
            "order": order,
            "policyIntegrity": verification.policy_integrity,
            "versionChainIntegrity": verification.version_chain_integrity,
            "sealIntegrity": verification.seal_integrity,
            "sealed": envelope.is_sealed(),
            "reason": reason,
        }),
        valid,
        if valid && identity_trusted {
            "V2 signature verification passed with trusted signer keys."
        } else if valid {
            "V2 cryptographic verification passed; signer identity relies on embedded keys."
        } else {
            "V2 signature verification failed."
        },
    ))
}

fn verify_map_folder(
    input_dir: &Path,
    map_path: &Path,
    order: &[String],
    strict: bool,
    trusted: Option<&MajikKey>,
) -> R<CliResult> {
    let files = read_folder_files(input_dir)?;
    let map = MajikSignatureMapV2::from_mjksmap(&read_bytes(map_path)?)?;
    let mut accounted = HashSet::new();
    let mut results = Vec::new();
    for file in &files {
        let direct = map.resolve(&file.relative_path, &file.bytes)?;
        let mut entry = direct.entry;
        let mut relocated_from: Option<String> = None;

        // Match the TypeScript CLI's relocation behavior: a file moved to a
        // different relative path can still be verified when its digest maps
        // to exactly one manifest entry. Ambiguous duplicate-content matches
        // deliberately remain unassigned rather than selecting arbitrarily.
        if entry.is_none() {
            let mut candidates = Vec::new();
            for candidate in map.entries() {
                let expected_hash = MajikHash::from_json(&candidate.content_hash)?;
                let actual_hash = MajikHash::digest(&file.bytes, expected_hash.alg());
                if expected_hash.equals(&actual_hash) {
                    candidates.push(candidate.clone());
                }
            }
            if candidates.len() == 1 {
                let candidate = candidates.remove(0);
                relocated_from = Some(candidate.path.clone());
                entry = Some(candidate);
            }
        }

        let Some(entry) = entry else {
            results.push(json!({"path": file.relative_path, "status": "not_in_map", "reason": "The file is not represented by the supplied .mjksmap."}));
            continue;
        };
        accounted.insert(entry.path.clone());
        if direct.found && direct.hash_matches != Some(true) {
            results.push(json!({"path": file.relative_path, "status": "tampered", "reason": "The file content does not match the content hash recorded in the map."}));
            continue;
        }

        let envelope = MajikSignatureEnvelopeV2::from_json(entry.envelope.clone())?;
        let expected = if let Some(key) = trusted {
            match trusted_signer_for_envelope(&envelope, key)? {
                Some(value) => Some(vec![value]),
                None => {
                    results.push(json!({"path": file.relative_path, "status": "invalid", "reason": "The trusted key does not identify a signer in this map entry.", "signatures": []}));
                    continue;
                }
            }
        } else {
            None
        };
        let opts = VerifyFileV2Options {
            expected_signers: expected,
            allow_embedded_signers: trusted.is_some(),
            mime_type: Some(entry.mime_type.clone().unwrap_or_else(|| file.mime_type.clone())),
            ..Default::default()
        };
        let verification = MajikSignatureEmbedV2::verify_file_detached(
            &file.bytes,
            &EnvelopeInputV2::Envelope(Box::new(envelope.clone())),
            Some(&opts),
        )?;
        let order = order_result(&envelope, order, strict);
        let order_ok = order.as_ref().and_then(|v| v.get("valid")).and_then(Value::as_bool).unwrap_or(true);
        let valid = verification.valid && order_ok;
        let identity_trusted = !verification.results.is_empty()
            && verification.results.iter().all(|entry| entry.key_source == VerificationKeySourceV2::Caller);
        let mut file_result = json!({
            "path": file.relative_path,
            "status": if valid { "verified" } else { "invalid" },
            "signatures": verification_results_json(&verification),
            "trusted": identity_trusted,
            "order": order,
            "reason": if valid { None } else { verification.reason.or_else(|| Some("V2 signing order or cryptographic verification failed.".into())) },
        });
        if let Some(original_path) = relocated_from {
            file_result["relocatedFrom"] = Value::String(original_path);
        }
        results.push(file_result);
    }
    let missing = map
        .entries()
        .iter()
        .map(|entry| entry.path.clone())
        .filter(|path| !accounted.contains(path))
        .collect::<Vec<_>>();
    for path in &missing {
        results.push(json!({"path": path, "status": "not_in_map", "reason": "The map contains this path, but the file was not supplied for verification."}));
    }
    let valid = results.iter().all(|value| value.get("status").and_then(Value::as_str) == Some("verified"));
    let trusted_all = !results.is_empty()
        && results.iter().all(|value| {
            value.get("status").and_then(Value::as_str) == Some("verified")
                && value.get("trusted").and_then(Value::as_bool) == Some(true)
        });
    Ok(result(
        "verify",
        json!({
            "input": path_s(input_dir), "map": path_s(map_path), "schemaVersion": 2,
            "verdict": if valid { "valid" } else { "invalid" }, "valid": valid,
            "trusted": trusted_all, "files": results, "missing": missing, "entries": map.size(),
        }),
        valid,
        if valid && trusted_all {
            "V2 MJKSMAP verification passed with trusted signer keys."
        } else if valid {
            "V2 MJKSMAP verification passed; one or more signer identities rely on embedded keys."
        } else {
            "V2 MJKSMAP verification failed."
        },
    ))
}

pub fn run_verify(options: &VerifyCliOptions) -> R<CliResult> {
    let input = resolve_cli_path(&options.input);
    let kind = get_path_kind(&input)?;
    let mut trusted = match options.key_path.as_deref() {
        Some(path) => Some(load_majik_key(path)?),
        None => None,
    };
    let outcome = (|| -> R<CliResult> {
        if let Some(map_path) = options.map_path.as_deref() {
            if kind != PathKind::Directory {
                return Err(err("--map verification requires a directory input."));
            }
            if options.detached_path.is_some() {
                return Err(err("--map and --detached cannot be combined."));
            }
            return verify_map_folder(
                &input,
                &resolve_cli_path(map_path),
                &options.order,
                options.strict,
                trusted.as_ref(),
            );
        }
        if kind != PathKind::File {
            return Err(err(
                "V2 embedded verification requires one file. Use --map for folder verification.",
            ));
        }
        let detached = options.detached_path.as_deref().map(resolve_cli_path);
        verify_one_file(&input, detached.as_deref(), &options.order, options.strict, trusted.as_ref())
    })();
    if let Some(key) = trusted.as_mut() {
        lock_key(key);
    }
    outcome
}

pub fn run_seal(options: &SealCliOptions) -> R<CliResult> {
    let input = resolve_cli_path(&options.input);
    if get_path_kind(&input)? != PathKind::File {
        return Err(err("Sealing requires a single file."));
    }
    let mut key = load_signing_key(&options.key_path)?;
    let outcome = (|| -> R<CliResult> {
        let output = options.output.as_deref().map(resolve_cli_path).unwrap_or_else(|| input.clone());
        let (bytes, envelope_json, detached) = if input
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("mjksig"))
        {
            let envelope = MajikSignatureEnvelopeV2::from_mjksig(&read_bytes(&input)?)?.with_seal(
                key.fingerprint(),
                &effective_seal_timestamp(options.timestamp.as_deref()),
                options.hash_algorithm,
            )?;
            (envelope.to_mjksig_bytes()?, envelope.to_json(), true)
        } else {
            let source = read_bytes(&input)?;
            let sealed = MajikSignatureEmbedV2::seal_file(
                &source,
                key.fingerprint(),
                options.timestamp.as_deref(),
                Some(&mime_type_for_path(&input)),
                false,
                options.hash_algorithm,
            )?;
            (sealed.0, sealed.1, false)
        };
        write_bytes(&output, &bytes, options.overwrite || output == input)?;
        let seal = envelope_json.seal.as_ref();
        Ok(result(
            "seal",
            json!({
                "input": path_s(&input), "output": path_s(&output), "schemaVersion": 2,
                "sealedBy": seal.map(|value| value.sealed_by.clone()),
                "sealTimestamp": seal.map(|value| value.timestamp.clone()),
                "sealHash": seal.map(|value| value.hash.clone()),
            }),
            true,
            if detached {
                "Detached V2 envelope sealed successfully."
            } else {
                "Embedded V2 envelope sealed successfully."
            },
        ))
    })();
    lock_key(&mut key);
    outcome
}

pub fn run_can_sign(options: &CanSignCliOptions) -> R<CliResult> {
    let input = resolve_cli_path(&options.input);
    if get_path_kind(&input)? != PathKind::File {
        return Err(err("can-sign requires a single file."));
    }
    let mut key = load_signing_key(&options.key_path)?;
    let outcome = (|| -> R<CliResult> {
        let bytes = read_bytes(&input)?;
        let mime = mime_type_for_path(&input);
        let extracted = MajikSignatureEmbedV2::extract_envelope(&bytes, Some(&mime), false)?;
        let Some((json_envelope, _, _)) = extracted else {
            let selected: Vec<String> =
                DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
            expected_signer_from_key(&key, &selected)?;
            return Ok(result(
                "can-sign",
                json!({"input": path_s(&input), "permitted": true}),
                true,
                "The unsigned file can be signed by this key.",
            ));
        };
        let envelope = MajikSignatureEnvelopeV2::from_json(json_envelope)?;
        let denied = |reason: &str| {
            Ok(result(
                "can-sign",
                json!({"input": path_s(&input), "permitted": false, "reason": reason}),
                false,
                reason,
            ))
        };
        if envelope.is_sealed() {
            return denied("The envelope is sealed.");
        }
        let data = envelope.to_json();
        let Some(policy) = data.policy else {
            let ids: Vec<String> =
                DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect();
            expected_signer_from_key(&key, &ids)?;
            return Ok(result(
                "can-sign",
                json!({"input": path_s(&input), "permitted": true}),
                true,
                "The file can be signed by this key.",
            ));
        };
        let ids = match &policy.algorithms {
            EnvelopeAlgorithmRuleV2::Allowlist { allowed_algorithms } => allowed_algorithms.clone(),
            EnvelopeAlgorithmRuleV2::Issuer => data
                .signatures
                .iter()
                .find(|signature| signature.signer_id == policy.issuer_signer_id)
                .map(|signature| signature.signatures.iter().map(|entry| entry.alg.clone()).collect())
                .unwrap_or_else(|| {
                    DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect()
                }),
            EnvelopeAlgorithmRuleV2::Open => {
                DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect()
            }
        };
        let actual = expected_signer_from_key(&key, &ids)?;
        if let EnvelopeSignerRuleV2::Allowlist { allowed_signers } = &policy.signers {
            let Some(allowed) = allowed_signers.iter().find(|entry| entry.signer_id == actual.signer_id)
            else {
                return denied("The key is not present in the signer allowlist.");
            };
            let mut expected = allowed.keys.clone();
            let mut actual_keys = actual.keys.clone();
            expected.sort_by(|a, b| a.id.cmp(&b.id));
            actual_keys.sort_by(|a, b| a.id.cmp(&b.id));
            if expected != actual_keys {
                return denied("The key's public key set does not match the allowlist.");
            }
        }
        if policy.algorithms == EnvelopeAlgorithmRuleV2::Issuer
            && !data.signatures.iter().any(|signature| signature.signer_id == policy.issuer_signer_id)
            && actual.signer_id != policy.issuer_signer_id
        {
            return denied("The envelope policy issuer must sign first.");
        }
        Ok(result(
            "can-sign",
            json!({"input": path_s(&input), "permitted": true}),
            true,
            "The file can be signed by this key.",
        ))
    })();
    lock_key(&mut key);
    outcome
}

pub fn run_inspect(options: &InspectCliOptions) -> R<CliResult> {
    let input = resolve_cli_path(&options.input);
    if get_path_kind(&input)? != PathKind::File {
        return Err(err("inspect requires a single file."));
    }
    let bytes = read_bytes(&input)?;
    let mime = mime_type_for_path(&input);
    let extension =
        input.extension().and_then(|value| value.to_str()).unwrap_or_default().to_ascii_lowercase();
    if extension == "mjksmap" {
        let map = MajikSignatureMapV2::from_mjksmap(&bytes)?;
        return Ok(result(
            "inspect",
            json!({"input": path_s(&input), "schemaVersion": 2, "kind": "mjksmap", "entries": map.size(), "hash": map.hash(), "validHash": map.verify_hash()?}),
            true,
            "V2 MJKSMAP inspected successfully.",
        ));
    }
    let envelope = if extension == "mjksig" {
        Some(MajikSignatureEnvelopeV2::from_mjksig(&bytes)?)
    } else {
        MajikSignatureEmbedV2::extract_envelope(&bytes, Some(&mime), false)?
            .map(|(json, _, _)| MajikSignatureEnvelopeV2::from_json(json))
            .transpose()?
    };
    let data = envelope.as_ref().map(MajikSignatureEnvelopeV2::to_json);
    Ok(result(
        "inspect",
        json!({
            "input": path_s(&input), "schemaVersion": envelope.as_ref().map(|env| env.to_json().version),
            "signed": envelope.as_ref().is_some_and(|env| !env.signatures().is_empty()),
            "envelope": data, "algorithms": envelope.as_ref().map(|env| env.algorithms()),
            "sealed": envelope.as_ref().is_some_and(|env| env.is_sealed()),
        }),
        true,
        if envelope.is_some() {
            "Signature envelope inspected successfully."
        } else {
            "The file does not contain a Majik Signature envelope."
        },
    ))
}
