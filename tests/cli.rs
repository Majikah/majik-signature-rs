#![cfg(feature = "cli")]
mod common;

use std::fs::File;
use std::path::Path;
use std::process::Command;

use majik_signature::{MajikSignatureMap, MajikSignatureMapV2};

fn mjksig_raw(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_mjksig"))
        .args(args)
        .env("MAJIK_KEY_PASSPHRASE", common::PASSPHRASE)
        .output()
        .expect("run mjksig");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn mjksig(args: &[&str]) -> (i32, String, String) {
    let has_protocol = args.iter().any(|value| matches!(*value, "--v1" | "--v2" | "--v3"));
    if !has_protocol && args.first().is_some_and(|value| matches!(*value, "sign" | "verify" | "seal")) {
        let mut explicit_v2 = Vec::with_capacity(args.len() + 1);
        explicit_v2.push(args[0]);
        explicit_v2.push("--v2");
        explicit_v2.extend_from_slice(&args[1..]);
        return mjksig_raw(&explicit_v2);
    }
    mjksig_raw(args)
}

fn write_key(dir: &Path, name: &str) -> String {
    let key = common::new_key(name);
    let p = dir.join(format!("{name}.json"));
    std::fs::write(&p, key.to_json_string(true).unwrap()).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn cli_help_and_version_advertise_the_complete_supported_command_surface() {
    let (code, stdout, stderr) = mjksig(&["--help"]);
    assert_eq!(code, 0, "help must exit successfully: {stdout} {stderr}");
    for command in ["sign", "verify", "seal", "can-sign", "inspect", "tsa-request", "tsa-attach"] {
        assert!(stdout.contains(command), "help output omitted {command}: {stdout}");
    }

    let (code, stdout, stderr) = mjksig(&["--version"]);
    assert_eq!(code, 0, "version must exit successfully: {stdout} {stderr}");
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "version output must match the crate version: {stdout}"
    );
}

#[test]
fn every_cli_command_rejects_unknown_options_and_conflicting_protocol_selectors() {
    let cases: &[&[&str]] = &[
        &["sign", "input.txt", "-k", "key.json", "--not-a-real-option"],
        &["verify", "input.txt", "--not-a-real-option"],
        &["seal", "input.txt", "-k", "key.json", "--not-a-real-option"],
        &["can-sign", "input.txt", "-k", "key.json", "--not-a-real-option"],
        &["inspect", "input.txt", "--not-a-real-option"],
    ];

    for args in cases {
        let (code, stdout, stderr) = mjksig(args);
        assert_eq!(code, 2, "unknown option must be a usage error for {args:?}: {stdout} {stderr}");
        assert!(stdout.is_empty(), "usage errors must not write JSON/stdout: {stdout}");
        assert!(
            stderr.contains("unexpected argument"),
            "unknown-option diagnostic changed for {args:?}: {stderr}"
        );
    }

    let conflicting_protocols: &[&[&str]] = &[
        &["sign", "input.txt", "-k", "key.json", "--v1", "--v2"],
        &["verify", "input.txt", "--v1", "--v2"],
        &["seal", "input.txt", "-k", "key.json", "--v1", "--v2"],
        &["sign", "input.txt", "-k", "key.json", "--v1", "--v3"],
        &["verify", "input.txt", "--v2", "--v3"],
        &["seal", "input.txt", "-k", "key.json", "--v1", "--v3"],
    ];
    for args in conflicting_protocols {
        let (code, stdout, stderr) = mjksig(args);
        assert_eq!(code, 2, "conflicting protocol flags must be a usage error: {args:?}: {stdout} {stderr}");
        assert!(stdout.is_empty(), "usage errors must not write stdout: {stdout}");
        assert!(!stderr.trim().is_empty(), "usage error must provide a diagnostic for {args:?}");
    }
}

#[test]
fn cli_accepts_and_loads_a_real_majik_key_json_backup() {
    let dir = tempdir("cli_key_backup_valid");
    let key_path = write_key(&dir, "json-backup-signer");
    let key_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&key_path).unwrap()).expect("Majik Key JSON backup");

    for field in ["id", "fingerprint", "encryptedPrivateKey", "edPublicKey", "mlDsaPublicKey"] {
        assert!(
            key_json.get(field).is_some_and(serde_json::Value::is_string),
            "Majik Key JSON backup must contain string field {field}: {key_json}"
        );
    }

    let input = dir.join("key-load.txt");
    std::fs::write(&input, b"CLI loads a valid exported Majik Key").unwrap();
    let (code, stdout, stderr) = mjksig(&["can-sign", input.to_str().unwrap(), "--key", &key_path, "--json"]);
    assert_eq!(code, 0, "valid JSON backup must load: {stdout} {stderr}");
    let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(result["permitted"], true);
}

#[test]
fn cli_rejects_malformed_majik_key_json_with_a_load_error() {
    let dir = tempdir("cli_key_backup_invalid");
    let key_path = dir.join("invalid-key.json");
    std::fs::write(&key_path, br#"{"not":"a MajikKey"}"#).unwrap();
    let input = dir.join("invalid-key-input.txt");
    std::fs::write(&input, b"input that must not be signed").unwrap();

    let (code, stdout, stderr) =
        mjksig(&["sign", input.to_str().unwrap(), "--key", key_path.to_str().unwrap()]);
    assert_eq!(code, 1, "malformed key backup must be an operation failure: {stdout} {stderr}");
    assert!(stdout.is_empty(), "failed key loading must not emit a JSON success result: {stdout}");
    assert!(
        stderr.contains("Failed to load Majik Key"),
        "malformed key must be reported by the key-import path: {stderr}"
    );
    assert_eq!(
        std::fs::read(&input).unwrap(),
        b"input that must not be signed",
        "key-load failure must not mutate the input file"
    );
}

#[test]
fn cli_rejects_png_majik_key_backups_with_the_documented_limitation() {
    let dir = tempdir("cli_png_key_backup");
    let key_path = dir.join("key.png");
    std::fs::write(&key_path, [0x89, 0x50, 0x4e, 0x47]).unwrap();
    let input = dir.join("png-key-input.txt");
    std::fs::write(&input, b"input that must not be signed").unwrap();

    let (code, stdout, stderr) =
        mjksig(&["sign", input.to_str().unwrap(), "--key", key_path.to_str().unwrap()]);
    assert_eq!(code, 1, "PNG backup must be an operation failure: {stdout} {stderr}");
    assert!(stdout.is_empty(), "unsupported key format must not emit JSON stdout: {stdout}");
    assert!(
        stderr.contains("PNG Majik Key backups are not supported"),
        "CLI must preserve the documented PNG key-backup limitation: {stderr}"
    );
    assert_eq!(std::fs::read(&input).unwrap(), b"input that must not be signed");
}

#[test]
fn embedded_sign_inspect_verify_seal() {
    let dir = tempdir("cli_embedded");
    let key = write_key(&dir, "alice");
    let file = dir.join("note.txt");
    std::fs::write(&file, "hello cli").unwrap();
    let f = file.to_str().unwrap();

    let (c, out, err) = mjksig(&["sign", f, "-k", &key, "--json"]);
    assert_eq!(c, 0, "sign failed: {out} {err}");
    assert!(out.contains("\"mode\": \"embedded\""));

    let (c, out, err) = mjksig(&["inspect", f, "--v2", "--json"]);
    assert_eq!(c, 0, "inspect failed: {out} {err}");
    assert!(out.contains("\"signed\": true"));

    let (c, out, err) = mjksig(&["verify", f, "--json"]);
    assert_eq!(c, 0, "verify failed: {out} {err}");
    assert!(out.contains("\"verdict\": \"valid\""));

    let (c, out, err) = mjksig(&["seal", f, "-k", &key, "--json"]);
    assert_eq!(c, 0, "seal failed: {out} {err}");
    let (c, out, _) = mjksig(&["can-sign", f, "-k", &key, "--json"]);
    assert_eq!(c, 1, "sealed file must not be signable: {out}");

    // tamper
    let mut b = std::fs::read(&file).unwrap();
    b[0] ^= 1;
    std::fs::write(&file, b).unwrap();
    let (c, out, _) = mjksig(&["verify", f, "--json"]);
    assert_eq!(c, 1);
    assert!(out.contains("\"verdict\": \"invalid\"") || out.contains("unsigned"), "{out}");
}

#[test]
fn map_sign_and_verify_folder() {
    let dir = tempdir("cli_map");
    let key = write_key(&dir, "bob");
    let docs = dir.join("docs");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::write(docs.join("a.txt"), "alpha").unwrap();
    std::fs::write(docs.join("sub/b.bin"), [1u8, 2, 3, 4]).unwrap();
    let d = docs.to_str().unwrap();

    let (c, out, err) = mjksig(&["sign", d, "-k", &key, "--map", "--json"]);
    assert_eq!(c, 0, "{out} {err}");
    let map = docs.join("signatures.mjksmap");
    assert!(map.exists());

    let (c, out, err) = mjksig(&["verify", d, "--map", map.to_str().unwrap(), "--json"]);
    assert_eq!(c, 0, "{out} {err}");
    assert!(out.contains("\"verdict\": \"valid\""));

    std::fs::write(docs.join("a.txt"), "ALPHA").unwrap();
    let (c, out, _) = mjksig(&["verify", d, "--map", map.to_str().unwrap(), "--json"]);
    assert_eq!(c, 1);
    assert!(out.contains("tampered"));
}

#[test]
fn usage_errors_exit_2() {
    let (c, _, err) = mjksig(&["sign", "x", "-k", "k.json", "--map", "--detached"]);
    assert_eq!(c, 2);
    assert!(err.contains("cannot be combined"));
}

#[test]
fn cli_usage_validation_matches_current_protocol_options() {
    let (code, _, stderr) = mjksig(&["verify", "missing.txt", "--strict"]);
    assert_eq!(code, 2, "--strict without --order must be a usage error: {stderr}");
    assert!(stderr.contains("--strict requires --order"));

    let (code, _, stderr) =
        mjksig(&["verify", "missing.txt", "--map", "signatures.mjksmap", "--detached", "missing.txt.mjksig"]);
    assert_eq!(code, 2, "--map + --detached must be a usage error: {stderr}");
    assert!(stderr.contains("--map and --detached cannot be combined"));

    let (code, _, stderr) = mjksig(&[
        "seal",
        "missing.mjksig",
        "-k",
        "missing.json",
        "--v1",
        "--hash-algorithm",
        "hash:sha3-512",
    ]);
    assert_eq!(code, 2, "V1 sealing must reject a V2 hash selector: {stderr}");
    assert!(stderr.contains("--hash-algorithm requires V2 or V3"));

    let (code, _, stderr) = mjksig(&[
        "sign",
        "missing.txt",
        "-k",
        "missing.json",
        "--v2",
        "--cosign",
        "signatures.mjksmap",
        "--tsa-token",
        "timestamp.json",
    ]);
    assert_eq!(code, 2, "V2 MJKSMAP co-sign must reject --tsa-token: {stderr}");
    assert!(stderr.contains("--tsa-token requires single-file --detached"));

    let (code, _, stderr) = mjksig(&["sign", "missing.txt"]);
    assert_eq!(code, 2, "sign must require a key: {stderr}");
    assert!(stderr.to_lowercase().contains("required"));

    let (code, _, stderr) = mjksig(&["sign", "missing.txt", "-k", "missing.json", "--bundle"]);
    assert_eq!(code, 2, "--bundle without map/cosign must be a usage error: {stderr}");
    assert!(stderr.contains("--bundle requires --map or --cosign"));

    let (code, _, stderr) = mjksig(&[
        "sign",
        "missing.txt",
        "-k",
        "missing.json",
        "--v2",
        "--map",
        "--cosign",
        "signatures.mjksmap",
    ]);
    assert_eq!(code, 2, "--map and --cosign must be rejected together: {stderr}");
    assert!(stderr.contains("--map and --cosign cannot be combined"));

    let (code, _, stderr) = mjksig(&[
        "sign",
        "missing.txt",
        "-k",
        "missing.json",
        "--v2",
        "--detached",
        "--cosign",
        "signatures.mjksmap",
    ]);
    assert_eq!(code, 2, "--detached and --cosign must be rejected together: {stderr}");
    assert!(stderr.contains("--detached and --cosign cannot be combined"));

    let (code, _, stderr) = mjksig(&[
        "sign",
        "missing.txt",
        "-k",
        "missing.json",
        "--v2",
        "--allow-key",
        "missing-allowlist.json",
        "--cosign",
        "signatures.mjksmap",
    ]);
    assert_eq!(code, 2, "--allow-key and --cosign must be rejected together: {stderr}");
    assert!(stderr.contains("--allow-key cannot be used with --cosign"));
}

fn tempdir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("mjksig-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn detached_v2_signing_verification_tamper_and_overwrite_contract() {
    let dir = tempdir("cli_detached_v2");
    let key = write_key(&dir, "detached-issuer");
    let file = dir.join("agreement.txt");
    let original = b"Detached V2 CLI evidence must not mutate source bytes.";
    std::fs::write(&file, original).unwrap();
    let input = file.to_str().unwrap();

    let (code, stdout, stderr) = mjksig(&["sign", input, "-k", &key, "--v2", "--detached", "--json"]);
    assert_eq!(code, 0, "detached sign failed: {stdout} {stderr}");
    assert!(stdout.contains("\"mode\":\"detached\"") || stdout.contains("\"mode\": \"detached\""));
    assert!(stdout.contains("\"schemaVersion\":2") || stdout.contains("\"schemaVersion\": 2"));
    assert_eq!(std::fs::read(&file).unwrap(), original);

    let result: serde_json::Value = serde_json::from_str(&stdout).expect("detached JSON result");
    assert_eq!(result["schemaVersion"].as_u64(), Some(2));
    let sidecar_path = result["output"].as_str().expect("JSON output sidecar path");
    assert!(Path::new(sidecar_path).exists(), "detached sidecar was not written: {sidecar_path}");

    let (code, stdout, stderr) = mjksig(&["verify", input, "--v2", "--detached", sidecar_path, "--json"]);
    assert_eq!(code, 0, "detached verify failed: {stdout} {stderr}");
    assert!(stdout.contains("\"verdict\":\"valid\"") || stdout.contains("\"verdict\": \"valid\""));

    let (code, stdout, stderr) = mjksig(&["sign", input, "-k", &key, "--v2", "--detached", "--json"]);
    assert_eq!(code, 1, "existing sidecar must not be silently overwritten: {stdout} {stderr}");
    assert!(stdout.contains("already exists") || stderr.contains("already exists"));

    let (code, stdout, stderr) =
        mjksig(&["sign", input, "-k", &key, "--v2", "--detached", "--overwrite", "--json"]);
    assert_eq!(code, 0, "explicit overwrite failed: {stdout} {stderr}");

    let mut tampered = original.to_vec();
    tampered[0] ^= 1;
    std::fs::write(&file, tampered).unwrap();
    let (code, stdout, stderr) = mjksig(&["verify", input, "--v2", "--detached", sidecar_path, "--json"]);
    assert_eq!(code, 1, "tampered detached file must fail verification: {stdout} {stderr}");
    assert!(stdout.contains("\"verdict\":\"invalid\"") || stdout.contains("\"verdict\": \"invalid\""));
}

#[test]
fn legacy_v1_cli_selection_signs_and_verifies_v1_evidence() {
    let dir = tempdir("cli_v1_roundtrip");
    let key = write_key(&dir, "legacy-signer");
    let file = dir.join("legacy.txt");
    std::fs::write(&file, "legacy V1 CLI compatibility").unwrap();
    let input = file.to_str().unwrap();

    let (code, stdout, stderr) = mjksig(&["sign", input, "-k", &key, "--v1", "--json"]);
    assert_eq!(code, 0, "V1 sign failed: {stdout} {stderr}");
    assert!(stdout.contains("\"schemaVersion\":1") || stdout.contains("\"schemaVersion\": 1"));

    let (code, stdout, stderr) = mjksig(&["verify", input, "--v1", "--json"]);
    assert_eq!(code, 0, "V1 verify failed: {stdout} {stderr}");
    assert!(stdout.contains("\"verdict\":\"valid\"") || stdout.contains("\"verdict\": \"valid\""));
}

#[test]
fn folder_output_cannot_be_nested_inside_the_input_tree() {
    let dir = tempdir("cli_output_boundary");
    let key = write_key(&dir, "folder-signer");
    let input_dir = dir.join("input");
    std::fs::create_dir_all(&input_dir).unwrap();
    std::fs::write(input_dir.join("a.txt"), "folder input").unwrap();
    let output_dir = input_dir.join("generated");
    let input = input_dir.to_str().unwrap();
    let output = output_dir.to_str().unwrap();

    let (code, stdout, stderr) = mjksig(&["sign", input, "-k", &key, "--v2", "--output", output, "--json"]);
    assert_eq!(code, 1, "nested output must be rejected: {stdout} {stderr}");
    let diagnostic = format!("{stdout}{stderr}");
    assert!(diagnostic.contains("cannot be inside input directory"), "{diagnostic}");
    assert!(!output_dir.exists(), "rejected nested output directory must not be created");
}

fn key_fingerprint(path: &str) -> String {
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    value["fingerprint"].as_str().unwrap().to_string()
}

#[test]
fn v2_cli_algorithm_and_hash_selection_roundtrip() {
    let dir = tempdir("cli_v2_algorithm_selection");
    let key = write_key(&dir, "selected-signer");
    let input = dir.join("selected.txt");
    std::fs::write(&input, b"V2 CLI algorithm and hash selection").unwrap();
    let input_path = input.to_str().unwrap();

    let (code, stdout, stderr) = mjksig(&[
        "sign",
        input_path,
        "-k",
        &key,
        "--v2",
        "--algorithm",
        "classic:ed25519",
        "--algorithm",
        "pq:ml-dsa-87",
        "--hash-algorithm",
        "hash:sha3-512",
        "--json",
    ]);
    assert_eq!(code, 0, "V2 selected-profile signing failed: {stdout} {stderr}");

    let signed: serde_json::Value = serde_json::from_str(&stdout).expect("sign JSON output");
    assert_eq!(signed["ok"].as_bool(), Some(true));
    assert_eq!(signed["schemaVersion"].as_u64(), Some(2));
    assert_eq!(signed["algorithms"], serde_json::json!(["classic:ed25519", "pq:ml-dsa-87"]));
    assert_eq!(signed["contentHash"]["alg"].as_str(), Some("hash:sha3-512"));

    let (code, stdout, stderr) = mjksig(&["verify", input_path, "--v2", "--key", &key, "--json"]);
    assert_eq!(code, 0, "V2 selected-profile verification failed: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).expect("verify JSON output");
    assert_eq!(verified["schemaVersion"].as_u64(), Some(2));
    assert_eq!(verified["verdict"].as_str(), Some("valid"));
    assert_eq!(verified["valid"].as_bool(), Some(true));
}

#[test]
fn v2_cli_allowlisted_map_bundle_and_cosigning_workflow() {
    let dir = tempdir("cli_v2_map_bundle_cosign");
    let issuer_key = write_key(&dir, "issuer");
    let allowed_key = write_key(&dir, "allowed");
    let unlisted_key = write_key(&dir, "unlisted");
    let issuer_fingerprint = key_fingerprint(&issuer_key);
    let allowed_fingerprint = key_fingerprint(&allowed_key);

    let docs = dir.join("docs");
    std::fs::create_dir_all(docs.join("nested")).unwrap();
    std::fs::write(docs.join("alpha.txt"), b"alpha evidence").unwrap();
    std::fs::write(docs.join("nested/beta.txt"), b"beta evidence").unwrap();

    // Keep the map and generated bundle outside the input tree so the second
    // pass sees precisely the same set of signed source files.
    let map_path = dir.join("issued.mjksmap");
    let docs_path = docs.to_str().unwrap();
    let map_arg = map_path.to_str().unwrap();
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs_path,
        "-k",
        &issuer_key,
        "--v2",
        "--map",
        "--allow-key",
        &allowed_key,
        "--bundle",
        "--output",
        map_arg,
        "--json",
    ]);
    assert_eq!(code, 0, "allowlisted map creation failed: {stdout} {stderr}");

    let created: serde_json::Value = serde_json::from_str(&stdout).expect("map creation JSON");
    assert_eq!(created["command"].as_str(), Some("sign"));
    assert_eq!(created["ok"].as_bool(), Some(true));
    assert_eq!(created["schemaVersion"].as_u64(), Some(2));
    assert_eq!(created["mode"].as_str(), Some("map"));
    assert!(created["failures"].as_array().is_some_and(|failures| failures.is_empty()));
    assert_eq!(created["entries"].as_u64(), Some(2));
    let bundle_path = created["bundle"].as_str().expect("bundle path");
    assert!(Path::new(bundle_path).exists(), "bundle was not created: {bundle_path}");

    let archive = zip::ZipArchive::new(File::open(bundle_path).unwrap()).unwrap();
    let names = archive.file_names().map(|name| name.unwrap().into_owned()).collect::<Vec<_>>();
    assert!(names.iter().any(|name| name == "alpha.txt"), "{names:?}");
    assert!(names.iter().any(|name| name == "nested/beta.txt"), "{names:?}");
    assert!(names.iter().any(|name| name == "issued.mjksmap"), "{names:?}");

    let original_map_bytes = std::fs::read(&map_path).unwrap();
    let (code, stdout, stderr) =
        mjksig(&["sign", docs_path, "-k", &unlisted_key, "--v2", "--cosign", map_arg, "--json"]);
    assert_eq!(code, 1, "an unlisted signer must not cosign the map: {stdout} {stderr}");
    assert_eq!(
        std::fs::read(&map_path).unwrap(),
        original_map_bytes,
        "a rejected cosign attempt must not modify the manifest"
    );

    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs_path,
        "-k",
        &allowed_key,
        "--v2",
        "--cosign",
        map_arg,
        "--overwrite",
        "--json",
    ]);
    assert_eq!(code, 0, "allowlisted map cosigning failed: {stdout} {stderr}");
    let cosigned: serde_json::Value = serde_json::from_str(&stdout).expect("cosign JSON output");
    assert_eq!(cosigned["command"].as_str(), Some("sign"));
    assert_eq!(cosigned["ok"].as_bool(), Some(true));
    assert_eq!(cosigned["schemaVersion"].as_u64(), Some(2));
    assert_eq!(cosigned["mode"].as_str(), Some("cosign-map"));
    assert!(cosigned["failures"].as_array().is_some_and(|failures| failures.is_empty()));
    assert_eq!(cosigned["updatedEntries"].as_u64(), Some(2));

    let manifest = MajikSignatureMapV2::from_mjksmap(&std::fs::read(&map_path).unwrap()).unwrap();
    assert_eq!(manifest.size(), 2);
    assert!(manifest.verify_hash().unwrap());
    for entry in manifest.entries() {
        let signer_ids =
            entry.envelope.signatures.iter().map(|record| record.signer_id.as_str()).collect::<Vec<_>>();
        assert!(signer_ids.contains(&issuer_fingerprint.as_str()), "{signer_ids:?}");
        assert!(signer_ids.contains(&allowed_fingerprint.as_str()), "{signer_ids:?}");
    }

    let (code, stdout, stderr) = mjksig(&["verify", docs_path, "--v2", "--map", map_arg, "--json"]);
    assert_eq!(code, 0, "verification of the cosigned map failed: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).expect("map verification JSON");
    assert_eq!(verified["command"].as_str(), Some("verify"));
    assert_eq!(verified["ok"].as_bool(), Some(true));
    assert_eq!(verified["schemaVersion"].as_u64(), Some(2));
    assert_eq!(verified["verdict"].as_str(), Some("valid"));
    assert_eq!(verified["valid"].as_bool(), Some(true));
    assert_eq!(verified["entries"].as_u64(), Some(2));
    assert!(verified["files"].as_array().is_some_and(|files| files.len() == 2));
}

#[test]
fn v2_cli_can_sign_respects_embedded_signer_allowlist() {
    let dir = tempdir("cli_v2_can_sign_allowlist");
    let issuer_key = write_key(&dir, "policy-issuer");
    let allowed_key = write_key(&dir, "policy-allowed");
    let unlisted_key = write_key(&dir, "policy-unlisted");
    let input = dir.join("policy.txt");
    std::fs::write(&input, b"Policy-constrained signing").unwrap();
    let input_path = input.to_str().unwrap();

    let (code, stdout, stderr) =
        mjksig(&["sign", input_path, "-k", &issuer_key, "--v2", "--allow-key", &allowed_key, "--json"]);
    assert_eq!(code, 0, "policy envelope creation failed: {stdout} {stderr}");

    let (code, stdout, stderr) = mjksig(&["can-sign", input_path, "-k", &allowed_key, "--json"]);
    assert_eq!(code, 0, "allowlisted key should be permitted: {stdout} {stderr}");
    let allowed: serde_json::Value = serde_json::from_str(&stdout).expect("allowed can-sign JSON");
    assert_eq!(allowed["permitted"].as_bool(), Some(true));

    let (code, stdout, stderr) = mjksig(&["can-sign", input_path, "-k", &unlisted_key, "--json"]);
    assert_eq!(code, 1, "unlisted key must be denied: {stdout} {stderr}");
    let denied: serde_json::Value = serde_json::from_str(&stdout).expect("denied can-sign JSON");
    assert_eq!(denied["permitted"].as_bool(), Some(false));
    assert!(denied["reason"].as_str().unwrap_or_default().to_lowercase().contains("allowlist"));
}

#[test]
fn v2_detached_folder_continue_on_error_returns_structured_failures() {
    let dir = tempdir("cli_v2_continue_on_error");
    let key = write_key(&dir, "batch-signer");
    let docs = dir.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    let first = docs.join("first.txt");
    let second = docs.join("second.txt");
    std::fs::write(&first, b"first batch file").unwrap();
    std::fs::write(&second, b"second batch file").unwrap();

    // Force one deterministic write failure while allowing the second file to finish.
    std::fs::write(format!("{}.mjksig", first.display()), b"existing sidecar").unwrap();

    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &key,
        "--v2",
        "--detached",
        "--continue-on-error",
        "--json",
    ]);
    assert_eq!(code, 1, "a batch with one failed file should exit 1: {stdout} {stderr}");
    let result: serde_json::Value = serde_json::from_str(&stdout).expect("batch result JSON");
    assert_eq!(result["command"].as_str(), Some("sign"));
    assert_eq!(result["schemaVersion"].as_u64(), Some(2));
    assert_eq!(result["mode"].as_str(), Some("detached"));
    assert_eq!(result["files"].as_u64(), Some(2));
    assert_eq!(result["ok"].as_bool(), Some(false));
    let failures = result["failures"].as_array().expect("structured failures array");
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["path"].as_str(), Some("first.txt"));
    assert!(failures[0]["error"].as_str().is_some_and(|value| !value.is_empty()));
    assert!(
        docs.join("second.txt.mjksig").exists(),
        "the second file must still be signed after the first file fails"
    );
}

#[test]
fn cli_json_result_schema_is_stable_for_every_command_and_operation_errors() {
    let dir = tempdir("cli_json_schema");
    let key = write_key(&dir, "schema-signer");
    let input = dir.join("schema.txt");
    std::fs::write(&input, b"Machine-readable CLI contract").unwrap();
    let input_path = input.to_str().unwrap();

    let (code, stdout, stderr) = mjksig(&["can-sign", input_path, "-k", &key, "--json"]);
    assert_eq!(code, 0, "can-sign failed: {stdout} {stderr}");
    let can_sign: serde_json::Value = serde_json::from_str(&stdout).expect("can-sign JSON");
    assert_eq!(can_sign["command"], "can-sign");
    assert_eq!(can_sign["ok"], true);
    assert!(can_sign["message"].as_str().is_some_and(|value| !value.is_empty()));
    assert_eq!(can_sign["permitted"], true);

    let (code, stdout, stderr) = mjksig(&["sign", input_path, "-k", &key, "--v2", "--json"]);
    assert_eq!(code, 0, "sign failed: {stdout} {stderr}");
    let signed: serde_json::Value = serde_json::from_str(&stdout).expect("sign JSON");
    assert_eq!(signed["command"], "sign");
    assert_eq!(signed["ok"], true);
    assert_eq!(signed["schemaVersion"], 2);
    assert_eq!(signed["mode"], "embedded");
    assert!(signed["message"].as_str().is_some_and(|value| !value.is_empty()));

    let (code, stdout, stderr) = mjksig(&["verify", input_path, "--v2", "--json"]);
    assert_eq!(code, 0, "verify failed: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).expect("verify JSON");
    assert_eq!(verified["command"], "verify");
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["schemaVersion"], 2);
    assert_eq!(verified["verdict"], "valid");
    assert!(verified["signatures"].is_array());

    let (code, stdout, stderr) = mjksig(&["inspect", input_path, "--v2", "--json"]);
    assert_eq!(code, 0, "inspect failed: {stdout} {stderr}");
    let inspected: serde_json::Value = serde_json::from_str(&stdout).expect("inspect JSON");
    assert_eq!(inspected["command"], "inspect");
    assert_eq!(inspected["ok"], true);
    assert_eq!(inspected["schemaVersion"], 2);
    assert_eq!(inspected["signed"], true);
    assert!(inspected["envelope"].is_object());

    let (code, stdout, stderr) = mjksig(&["seal", input_path, "-k", &key, "--v2", "--json"]);
    assert_eq!(code, 0, "seal failed: {stdout} {stderr}");
    let sealed: serde_json::Value = serde_json::from_str(&stdout).expect("seal JSON");
    assert_eq!(sealed["command"], "seal");
    assert_eq!(sealed["ok"], true);
    assert_eq!(sealed["schemaVersion"], 2);
    assert!(sealed["sealedBy"].as_str().is_some());
    assert!(sealed["sealHash"]["hash"].as_str().is_some());

    let (code, stdout, stderr) = mjksig(&["inspect", input_path, "--v2", "--json"]);
    assert_eq!(code, 0, "inspect sealed file failed: {stdout} {stderr}");
    let sealed_inspection: serde_json::Value = serde_json::from_str(&stdout).expect("sealed inspect JSON");
    assert_eq!(sealed_inspection["sealed"], true);

    let missing_key = dir.join("missing-key.json");
    let (code, stdout, stderr) =
        mjksig(&["verify", input_path, "--v2", "--key", missing_key.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "operation errors must remain verification failures: {stdout} {stderr}");
    assert!(stdout.is_empty(), "TypeScript CLI operation errors do not emit JSON: {stdout}");
    assert!(
        stderr.contains("missing-key.json")
            || stderr.contains("No such file")
            || stderr.contains("not found"),
        "operation errors must be reported through the CLI failure channel: {stderr}"
    );

    let (code, stdout, stderr) = mjksig(&["verify", input_path, "--v2", "--strict", "--json"]);
    assert_eq!(code, 2, "usage errors must retain exit code 2: {stdout} {stderr}");
    assert!(stdout.is_empty(), "usage errors do not emit a JSON operation result: {stdout}");
    assert!(stderr.contains("--strict requires --order"), "usage diagnostic changed: {stderr}");
}

#[test]
fn v2_cli_map_verification_reports_unexpected_and_missing_files() {
    let dir = tempdir("cli_map_missing_unexpected");
    let key = write_key(&dir, "map-matrix-signer");
    let docs = dir.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    let first = docs.join("first.txt");
    let removed = docs.join("removed.txt");
    std::fs::write(&first, b"first mapped file").unwrap();
    std::fs::write(&removed, b"file later removed from the folder").unwrap();

    let map_path = dir.join("fixture.mjksmap");
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &key,
        "--v2",
        "--map",
        "--output",
        map_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "map creation failed: {stdout} {stderr}");
    let created: serde_json::Value = serde_json::from_str(&stdout).expect("map JSON");
    assert_eq!(created["mode"].as_str(), Some("map"));
    assert_eq!(created["files"].as_u64(), Some(2));
    assert_eq!(created["entries"].as_u64(), Some(2));
    assert!(created["failures"].as_array().unwrap().is_empty());

    std::fs::remove_file(&removed).unwrap();
    std::fs::write(docs.join("unexpected.txt"), b"not present in the map").unwrap();

    let (code, stdout, stderr) =
        mjksig(&["verify", docs.to_str().unwrap(), "--v2", "--map", map_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "missing and unexpected files must invalidate the map result: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).expect("map verification JSON");
    assert_eq!(verified["command"].as_str(), Some("verify"));
    assert_eq!(verified["schemaVersion"].as_u64(), Some(2));
    assert_eq!(verified["verdict"].as_str(), Some("invalid"));
    assert_eq!(verified["valid"].as_bool(), Some(false));
    assert_eq!(verified["entries"].as_u64(), Some(2));
    assert_eq!(verified["missing"], serde_json::json!(["removed.txt"]));

    let files = verified["files"].as_array().expect("per-file map results");
    let status_for = |path: &str| {
        files
            .iter()
            .find(|entry| entry["path"].as_str() == Some(path))
            .and_then(|entry| entry["status"].as_str())
    };
    assert_eq!(status_for("first.txt"), Some("verified"));
    assert_eq!(status_for("unexpected.txt"), Some("not_in_map"));
    assert_eq!(status_for("removed.txt"), Some("not_in_map"));
}

#[test]
fn cli_json_schema_covers_v1_and_each_single_file_signing_mode() {
    let dir = tempdir("cli_complete_mode_schemas");
    let key = write_key(&dir, "schema-mode-signer");
    let input = dir.join("schema-mode.txt");
    let original = b"CLI schema contract across protocol versions and output modes";
    std::fs::write(&input, original).unwrap();
    let input_path = input.to_str().unwrap();

    // Embedded V1 schema and verification contract.
    let (code, stdout, stderr) = mjksig(&["sign", input_path, "-k", &key, "--v1", "--json"]);
    assert_eq!(code, 0, "V1 embedded sign failed: {stdout} {stderr}");
    let embedded: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(embedded["command"], "sign");
    assert_eq!(embedded["ok"], true);
    assert_eq!(embedded["schemaVersion"], 1);
    assert_eq!(embedded["mode"], "embedded");
    assert!(embedded["message"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(embedded["output"].is_string());

    let (code, stdout, stderr) = mjksig(&["verify", input_path, "--v1", "--json"]);
    assert_eq!(code, 0, "V1 verify failed: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["command"], "verify");
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["schemaVersion"], 1);
    assert_eq!(verified["verdict"], "valid");
    assert!(verified["signatures"].is_array());

    let (code, stdout, stderr) = mjksig(&["seal", input_path, "-k", &key, "--v1", "--json"]);
    assert_eq!(code, 0, "V1 embedded seal failed: {stdout} {stderr}");
    let v1_seal: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v1_seal["command"], "seal");
    assert_eq!(v1_seal["ok"], true);
    assert_eq!(v1_seal["schemaVersion"], 1);
    assert!(v1_seal["sealedBy"].as_str().is_some());

    // Detached V2 schema, with source bytes left untouched.
    std::fs::write(&input, original).unwrap();
    let (code, stdout, stderr) = mjksig(&["sign", input_path, "-k", &key, "--v2", "--detached", "--json"]);
    assert_eq!(code, 0, "V2 detached sign failed: {stdout} {stderr}");
    let detached: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(detached["command"], "sign");
    assert_eq!(detached["ok"], true);
    assert_eq!(detached["schemaVersion"], 2);
    assert_eq!(detached["mode"], "detached");
    assert!(detached["output"].as_str().is_some_and(|v| v.ends_with(".mjksig")));
    assert_eq!(std::fs::read(&input).unwrap(), original);

    let sidecar = format!("{input_path}.mjksig");
    let (code, stdout, stderr) = mjksig(&["verify", input_path, "--v2", "--detached", &sidecar, "--json"]);
    assert_eq!(code, 0, "V2 detached verify failed: {stdout} {stderr}");
    let detached_verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(detached_verified["command"], "verify");
    assert_eq!(detached_verified["schemaVersion"], 2);
    assert_eq!(detached_verified["verdict"], "valid");
    assert_eq!(detached_verified["valid"], true);

    let (code, stdout, stderr) = mjksig(&["inspect", &sidecar, "--v2", "--json"]);
    assert_eq!(code, 0, "detached inspect failed: {stdout} {stderr}");
    let inspected: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(inspected["command"], "inspect");
    assert_eq!(inspected["schemaVersion"], 2);
    assert_eq!(inspected["signed"], true);
    assert!(inspected["envelope"].is_object());

    let (code, stdout, stderr) = mjksig(&["seal", &sidecar, "-k", &key, "--v2", "--json"]);
    assert_eq!(code, 0, "detached V2 seal failed: {stdout} {stderr}");
    let detached_seal: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(detached_seal["command"], "seal");
    assert_eq!(detached_seal["ok"], true);
    assert_eq!(detached_seal["schemaVersion"], 2);
    assert!(detached_seal["sealedBy"].as_str().is_some());
    assert!(detached_seal["sealHash"]["hash"].as_str().is_some());

    let (code, stdout, stderr) = mjksig(&["inspect", &sidecar, "--v2", "--json"]);
    assert_eq!(code, 0, "sealed detached inspect failed: {stdout} {stderr}");
    let sealed_inspection: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(sealed_inspection["sealed"], true);

    let (code, stdout, stderr) = mjksig(&["verify", input_path, "--v2", "--detached", &sidecar, "--json"]);
    assert_eq!(code, 0, "sealed detached verify failed: {stdout} {stderr}");
    let sealed_verification: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(sealed_verification["verdict"], "valid");
    assert_eq!(sealed_verification["sealed"], true);
}

#[test]
fn cli_diagnostics_and_exit_codes_are_stable_for_remaining_usage_modes() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["sign", "input.txt", "-k", "key.json", "--v1", "--algorithm", "classic:ed25519"],
            "--algorithm, --hash-algorithm, --required-signer, and --quorum require V2 or V3.",
        ),
        (
            &["sign", "input.txt", "-k", "key.json", "--v1", "--hash-algorithm", "hash:sha256"],
            "--algorithm, --hash-algorithm, --required-signer, and --quorum require V2 or V3.",
        ),
        (
            &["sign", "input.txt", "-k", "key.json", "--tsa-token", "token.json"],
            "--tsa-token requires single-file --detached signing for v2; legacy v1 cosign may still use it with --v1.",
        ),
        (
            &[
                "sign",
                "input.txt",
                "-k",
                "key.json",
                "--allow-key",
                "allowed.json",
                "--cosign",
                "map.mjksmap",
            ],
            "--allow-key cannot be used with --cosign.",
        ),
        (
            &["verify", "input.txt", "--map", "map.mjksmap", "--detached", "input.mjksig"],
            "--map and --detached cannot be combined.",
        ),
        (
            &["seal", "input.txt", "-k", "key.json", "--v1", "--hash-algorithm", "hash:sha256"],
            "--hash-algorithm requires V2 or V3.",
        ),
    ];

    for (args, expected) in cases {
        let (code, stdout, stderr) = mjksig(args);
        assert_eq!(code, 2, "usage error must exit 2 for {args:?}: {stdout} {stderr}");
        assert!(stdout.is_empty(), "usage errors must not emit JSON/stdout for {args:?}: {stdout}");
        let diagnostic = stderr.trim();
        assert!(
            diagnostic.ends_with(expected),
            "diagnostic contract changed for {args:?}: expected suffix {expected:?}, got {diagnostic:?}"
        );
    }
}

#[test]
fn v2_cli_map_verification_remains_path_exact_for_unique_content_hashes() {
    let dir = tempdir("cli_map_unique_renamed_path");
    let key = write_key(&dir, "renamed-map-signer");
    let docs = dir.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("alpha.txt"), b"same bytes, but the V2 manifest binds this path").unwrap();
    std::fs::write(docs.join("nested-beta.txt"), b"another signed file remains at its path").unwrap();

    let map_path = dir.join("path-exact.mjksmap");
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &key,
        "--v2",
        "--map",
        "--output",
        map_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "map creation failed: {stdout} {stderr}");

    std::fs::rename(docs.join("alpha.txt"), docs.join("renamed-alpha.txt")).unwrap();
    let (code, stdout, stderr) =
        mjksig(&["verify", docs.to_str().unwrap(), "--v2", "--map", map_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "V2 map verification must not relocate by content hash: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["valid"], false);
    assert_eq!(verified["missing"], serde_json::json!(["alpha.txt"]));

    let files = verified["files"].as_array().unwrap();
    let renamed = files.iter().find(|item| item["path"] == "renamed-alpha.txt").unwrap();
    assert_eq!(renamed["status"], "not_in_map");
    assert!(renamed.get("relocatedFrom").is_none());
    let unchanged = files.iter().find(|item| item["path"] == "nested-beta.txt").unwrap();
    assert_eq!(unchanged["status"], "verified");
}

#[test]
fn v2_cli_map_verification_does_not_guess_between_duplicate_content_candidates() {
    let dir = tempdir("cli_map_ambiguous_renamed_path");
    let key = write_key(&dir, "ambiguous-map-signer");
    let docs = dir.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    let duplicate = b"identical bytes intentionally exist at two manifest paths";
    std::fs::write(docs.join("first.txt"), duplicate).unwrap();
    std::fs::write(docs.join("second.txt"), duplicate).unwrap();

    let map_path = dir.join("ambiguous.mjksmap");
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &key,
        "--v2",
        "--map",
        "--output",
        map_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "map creation failed: {stdout} {stderr}");

    std::fs::remove_file(docs.join("first.txt")).unwrap();
    std::fs::remove_file(docs.join("second.txt")).unwrap();
    std::fs::write(docs.join("renamed.txt"), duplicate).unwrap();

    let (code, stdout, stderr) =
        mjksig(&["verify", docs.to_str().unwrap(), "--v2", "--map", map_path.to_str().unwrap(), "--json"]);
    assert_eq!(
        code, 1,
        "duplicate-content renamed path must fail path-exact verification: {stdout} {stderr}"
    );
    let verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["valid"], false);
    let renamed =
        verified["files"].as_array().unwrap().iter().find(|item| item["path"] == "renamed.txt").unwrap();
    assert_eq!(renamed["status"], "not_in_map");
    assert!(renamed.get("relocatedFrom").is_none());
    assert_eq!(verified["missing"], serde_json::json!(["first.txt", "second.txt"]));
}

#[test]
fn v2_cli_map_cosigning_continues_after_a_tampered_entry_and_commits_successful_entries() {
    let dir = tempdir("cli_map_cosign_continue");
    let issuer = write_key(&dir, "map-continue-issuer");
    let cosigner = write_key(&dir, "map-continue-cosigner");
    let docs = dir.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    let first = docs.join("first.txt");
    let second = docs.join("second.txt");
    std::fs::write(&first, b"first entry before tampering").unwrap();
    std::fs::write(&second, b"second entry remains valid").unwrap();

    let map_path = dir.join("continue.mjksmap");
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &issuer,
        "--v2",
        "--map",
        "--output",
        map_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "initial map creation failed: {stdout} {stderr}");

    std::fs::write(&first, b"first entry was modified after map creation").unwrap();
    let original_map_bytes = std::fs::read(&map_path).unwrap();
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &cosigner,
        "--v2",
        "--cosign",
        map_path.to_str().unwrap(),
        "--overwrite",
        "--json",
    ]);
    assert_eq!(code, 1, "without continue-on-error, cosigning must stop at the first bad entry");
    assert!(stdout.is_empty(), "a stopped operation must not publish a partial JSON result");
    assert!(stderr.contains("MJKSMAP cosigning stopped"));
    assert_eq!(std::fs::read(&map_path).unwrap(), original_map_bytes);

    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &cosigner,
        "--v2",
        "--cosign",
        map_path.to_str().unwrap(),
        "--continue-on-error",
        "--overwrite",
        "--json",
    ]);
    assert_eq!(code, 1, "one tampered map entry should produce a partial-failure exit: {stdout} {stderr}");
    let cosigned: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(cosigned["command"], "sign");
    assert_eq!(cosigned["schemaVersion"], 2);
    assert_eq!(cosigned["mode"], "cosign-map");
    assert_eq!(cosigned["ok"], false);
    assert_eq!(cosigned["files"], 2);
    assert_eq!(cosigned["updatedEntries"], 1);
    let failures = cosigned["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["path"], "first.txt");
    assert!(failures[0]["error"].as_str().is_some_and(|value| value.contains("hash recorded")));

    let map = MajikSignatureMapV2::from_mjksmap(&std::fs::read(&map_path).unwrap()).unwrap();
    assert!(map.verify_hash().unwrap());
    let first_entry = map.get_by_path("first.txt").unwrap().unwrap();
    let second_entry = map.get_by_path("second.txt").unwrap().unwrap();
    assert_eq!(first_entry.envelope.signatures.len(), 1);
    assert_eq!(second_entry.envelope.signatures.len(), 2);

    let (code, stdout, stderr) =
        mjksig(&["verify", docs.to_str().unwrap(), "--v2", "--map", map_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "tampered entry should remain invalid after partial cosigning: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let files = verified["files"].as_array().unwrap();
    let first_status = files.iter().find(|value| value["path"] == "first.txt").unwrap();
    let second_status = files.iter().find(|value| value["path"] == "second.txt").unwrap();
    assert_eq!(first_status["status"], "tampered");
    assert_eq!(second_status["status"], "verified");
}

#[cfg(unix)]
#[test]
fn v2_cli_map_creation_fail_fast_is_atomic_and_continue_on_error_keeps_valid_entries() {
    let dir = tempdir("cli_map_create_continue");
    let key = write_key(&dir, "map-create-continue-signer");
    let docs = dir.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    use std::os::unix::ffi::OsStringExt;
    let invalid_name = std::ffi::OsString::from_vec(b"a-bad\x01name.txt".to_vec());
    std::fs::write(docs.join(invalid_name), b"this path contains a forbidden control character").unwrap();
    std::fs::write(docs.join("z-good.txt"), b"this file should still receive a V2 map entry").unwrap();

    let fail_fast_map = dir.join("fail-fast.mjksmap");
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &key,
        "--v2",
        "--map",
        "--output",
        fail_fast_map.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 1, "map creation without continue-on-error must stop: {stdout} {stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.contains("MJKSMAP signing stopped"));
    assert!(!fail_fast_map.exists(), "fail-fast map signing must not publish an incomplete manifest");

    let partial_map = dir.join("partial.mjksmap");
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &key,
        "--v2",
        "--map",
        "--continue-on-error",
        "--output",
        partial_map.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 1, "one invalid manifest path should return partial-success exit 1: {stdout} {stderr}");
    let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(result["command"], "sign");
    assert_eq!(result["mode"], "map");
    assert_eq!(result["schemaVersion"], 2);
    assert_eq!(result["ok"], false);
    assert_eq!(result["files"], 2);
    assert_eq!(result["entries"], 1);
    assert_eq!(result["failures"].as_array().unwrap().len(), 1);
    assert_eq!(result["failures"][0]["path"], "a-bad\u{0001}name.txt");

    let map = MajikSignatureMapV2::from_mjksmap(&std::fs::read(&partial_map).unwrap()).unwrap();
    assert_eq!(map.size(), 1);
    assert!(map.get_by_path("z-good.txt").unwrap().is_some());
    assert!(map.get_by_path("a-bad\u{0001}name.txt").is_err());
}

#[test]
fn v2_cli_embedded_folder_mode_returns_stable_summary_schema() {
    let dir = tempdir("cli_v2_embedded_folder_schema");
    let key = write_key(&dir, "embedded-folder-signer");
    let docs = dir.join("docs");
    let output = dir.join("signed");
    std::fs::create_dir_all(&docs).unwrap();
    let first = b"first embedded folder file";
    let second = b"second embedded folder file has a few more bytes";
    std::fs::write(docs.join("first.txt"), first).unwrap();
    std::fs::write(docs.join("second.txt"), second).unwrap();

    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &key,
        "--v2",
        "--output",
        output.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "V2 embedded folder signing failed: {stdout} {stderr}");
    let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(result["command"], "sign");
    assert_eq!(result["ok"], true);
    assert_eq!(result["schemaVersion"], 2);
    assert_eq!(result["mode"], "embedded");
    assert_eq!(result["files"], 2);
    assert_eq!(result["bytes"], (first.len() + second.len()) as u64);
    assert_eq!(result["sealed"], false);
    assert!(result["algorithms"].is_array());
    assert_eq!(result["failures"], serde_json::json!([]));
    assert!(output.join("first.txt").exists());
    assert!(output.join("second.txt").exists());
}

#[test]
fn v2_cli_detached_verify_fails_closed_for_missing_and_malformed_sidecars() {
    let dir = tempdir("cli_v2_detached_sidecar_io");
    let key = write_key(&dir, "sidecar-io-signer");
    let input = dir.join("source.txt");
    std::fs::write(&input, b"sidecar IO and framing failures must not verify").unwrap();
    let missing = dir.join("missing.mjksig");
    let input_path = input.to_str().unwrap();

    let (code, stdout, stderr) =
        mjksig(&["verify", input_path, "--v2", "--detached", missing.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "missing detached sidecar must fail: {stdout} {stderr}");
    assert!(stdout.is_empty(), "sidecar read errors must not emit a verification result");
    assert!(!stderr.trim().is_empty());

    let malformed = dir.join("malformed.mjksig");
    std::fs::write(&malformed, b"not a valid MJKSIG container").unwrap();
    let (code, stdout, stderr) =
        mjksig(&["verify", input_path, "--v2", "--detached", malformed.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "malformed detached sidecar must fail: {stdout} {stderr}");
    assert!(stdout.is_empty(), "malformed sidecar errors must not be reported as valid verification");
    assert!(!stderr.trim().is_empty());

    // An existing directory is not a readable sidecar file. This exercises an
    // I/O failure distinct from a missing path and malformed container bytes.
    let (code, stdout, stderr) =
        mjksig(&["verify", input_path, "--v2", "--detached", dir.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "directory sidecar must fail as an I/O error: {stdout} {stderr}");
    assert!(stdout.is_empty(), "sidecar I/O failures must not emit a verification result");
    assert!(!stderr.trim().is_empty());

    // A valid sidecar remains accepted to ensure the negative cases are not
    // merely caused by this input file lacking a signed detached envelope.
    let (code, stdout, stderr) = mjksig(&["sign", input_path, "-k", &key, "--v2", "--detached", "--json"]);
    assert_eq!(code, 0, "fixture detached signing failed: {stdout} {stderr}");
    let valid_sidecar = dir.join("source.txt.mjksig");
    let (code, stdout, stderr) =
        mjksig(&["verify", input_path, "--v2", "--detached", valid_sidecar.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "valid detached sidecar should still verify: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["verdict"], "valid");
    assert_eq!(verified["valid"], true);
}

#[test]
fn v1_cli_map_verification_recognizes_a_uniquely_relocated_file_by_content_hash() {
    let dir = tempdir("cli_v1_map_relocated");
    let key = write_key(&dir, "v1-relocated-map-signer");
    let docs = dir.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("alpha.txt"), b"V1 map relocation is part of the legacy CLI contract").unwrap();
    std::fs::write(docs.join("beta.txt"), b"another file remains at its original path").unwrap();

    let map_path = dir.join("legacy.mjksmap");
    let (code, stdout, stderr) = mjksig(&[
        "sign",
        docs.to_str().unwrap(),
        "-k",
        &key,
        "--v1",
        "--map",
        "--output",
        map_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "V1 map creation failed: {stdout} {stderr}");
    let map = MajikSignatureMap::from_mjksmap(&std::fs::read(&map_path).unwrap()).unwrap();
    assert_eq!(map.size(), 2);

    std::fs::rename(docs.join("alpha.txt"), docs.join("renamed-alpha.txt")).unwrap();
    let (code, stdout, stderr) =
        mjksig(&["verify", docs.to_str().unwrap(), "--v1", "--map", map_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "V1 map should recover a unique relocation: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["verdict"], "valid");
    assert_eq!(verified["missing"], serde_json::json!([]));
    let files = verified["files"].as_array().unwrap();
    let relocated = files.iter().find(|item| item["path"] == "renamed-alpha.txt").unwrap();
    assert_eq!(relocated["status"], "verified");
    assert_eq!(relocated["relocatedFrom"], "alpha.txt");
    let unchanged = files.iter().find(|item| item["path"] == "beta.txt").unwrap();
    assert_eq!(unchanged["status"], "verified");
}

#[test]
fn v2_cli_rejects_malformed_legacy_and_v2_tsa_tokens_before_writing_sidecars() {
    let dir = tempdir("cli_tsa_token_failures");
    let key = write_key(&dir, "tsa-cli-signer");
    let input = dir.join("tsa-input.txt");
    let original = b"Malformed timestamp tokens must not produce a signed sidecar.";
    std::fs::write(&input, original).unwrap();

    let cases = [
        ("invalid-v2.json", br#"{ "version": 2 }"#.as_slice(), "Invalid V2 TSA token"),
        ("invalid-v1.json", br#"{ "version": 1 }"#.as_slice(), "Invalid legacy TSA token"),
    ];

    for (token_name, token_bytes, expected_diagnostic) in cases {
        let token = dir.join(token_name);
        let sidecar = dir.join(format!("{}.mjksig", token_name));
        std::fs::write(&token, token_bytes).unwrap();

        let (code, stdout, stderr) = mjksig(&[
            "sign",
            input.to_str().unwrap(),
            "--key",
            &key,
            "--v2",
            "--detached",
            "--tsa-token",
            token.to_str().unwrap(),
            "--output",
            sidecar.to_str().unwrap(),
            "--json",
        ]);

        assert_eq!(code, 1, "invalid TSA token must be an operation failure: {stdout} {stderr}");
        assert!(stdout.is_empty(), "TSA parse failures must not emit a JSON success result: {stdout}");
        assert!(
            stderr.contains(expected_diagnostic),
            "expected `{expected_diagnostic}` in CLI error: {stderr}"
        );
        assert!(!sidecar.exists(), "invalid TSA tokens must fail before sidecar staging");
        assert_eq!(std::fs::read(&input).unwrap(), original, "the source file must remain unchanged");
    }
}

#[test]
fn cli_custom_usage_diagnostics_match_the_stable_typescript_messages_exactly() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["sign", "input.txt", "--key", "key.json", "--map", "--detached"],
            "--map and --detached cannot be combined.",
        ),
        (
            &["verify", "input.txt", "--strict"],
            "--strict requires --order.",
        ),
        (
            &["sign", "input.txt", "--key", "key.json", "--bundle"],
            "--bundle requires --map or --cosign.",
        ),
        (
            &["sign", "input.txt", "--key", "key.json", "--tsa-token", "token.json"],
            "--tsa-token requires single-file --detached signing for v2; legacy v1 cosign may still use it with --v1.",
        ),
        (
            &["seal", "input.mjksig", "--key", "key.json", "--v1", "--hash-algorithm", "hash:sha3-512"],
            "--hash-algorithm requires V2 or V3.",
        ),
    ];

    for (args, message) in cases {
        let (code, stdout, stderr) = mjksig(args);
        assert_eq!(code, 2, "usage case {args:?} must exit 2: {stdout} {stderr}");
        assert!(stdout.is_empty(), "usage errors must not write stdout: {stdout}");
        assert_eq!(stderr, format!("✘ {message}\n"), "custom usage diagnostic drifted for {args:?}");
    }
}

#[test]
fn v2_cli_detached_metadata_custom_output_and_seal_roundtrip() {
    use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;

    let dir = tempdir("cli_v2_detached_metadata");
    let key = write_key(&dir, "metadata");
    let input = dir.join("source.txt");
    let sidecar = dir.join("exports").join("custom-signature.mjksig");
    let sealed = dir.join("sealed").join("custom-signature-sealed.mjksig");
    std::fs::create_dir_all(sidecar.parent().unwrap()).unwrap();
    std::fs::create_dir_all(sealed.parent().unwrap()).unwrap();
    let original = b"V2 CLI detached metadata and sealing regression";
    std::fs::write(&input, original).unwrap();

    let (code, stdout, stderr) = mjksig(&[
        "sign",
        input.to_str().unwrap(),
        "-k",
        &key,
        "--v2",
        "--detached",
        "--output",
        sidecar.to_str().unwrap(),
        "--content-type",
        "text/plain",
        "--timestamp",
        "2026-12-10T00:00:00.000Z",
        "--valid-until",
        "2030-01-02T03:04:05.000Z",
        "--json",
    ]);
    assert_eq!(code, 0, "detached signing with metadata failed: {stdout} {stderr}");
    assert!(stdout.contains("\"mode\": \"detached\""));
    assert_eq!(std::fs::read(&input).unwrap(), original, "detached signing must not mutate the source");

    let signed_envelope = MajikSignatureEnvelopeV2::from_mjksig(&std::fs::read(&sidecar).unwrap()).unwrap();
    assert_eq!(signed_envelope.signatures().len(), 1);
    let record = signed_envelope.signatures()[0].to_json();
    assert_eq!(record.content_type.as_deref(), Some("text/plain"));
    assert_eq!(record.timestamp, "2026-12-10T00:00:00.000Z");
    assert_eq!(record.valid_until.as_deref(), Some("2030-01-02T03:04:05.000Z"));

    let (code, stdout, stderr) = mjksig(&[
        "verify",
        input.to_str().unwrap(),
        "--detached",
        sidecar.to_str().unwrap(),
        "--v2",
        "--json",
    ]);
    assert_eq!(code, 0, "detached verification failed: {stdout} {stderr}");
    assert!(stdout.contains("\"verdict\": \"valid\""));

    let (code, stdout, stderr) = mjksig(&[
        "seal",
        sidecar.to_str().unwrap(),
        "-k",
        &key,
        "--output",
        sealed.to_str().unwrap(),
        "--timestamp",
        "2026-12-10T00:01:00.000Z",
        "--json",
    ]);
    assert_eq!(code, 0, "sealing detached envelope to a custom path failed: {stdout} {stderr}");
    assert!(sealed.exists());
    assert!(sidecar.exists(), "sealing to a custom output path must preserve the source sidecar");

    let sealed_envelope = MajikSignatureEnvelopeV2::from_mjksig(&std::fs::read(&sealed).unwrap()).unwrap();
    assert!(sealed_envelope.is_sealed());
    assert!(sealed_envelope.verify_seal().valid);
}

#[test]
fn v3_default_cli_embedded_sign_verify_and_tsa_request_workflow() {
    let dir = tempdir("cli_v3_default");
    let input = dir.join("input.txt");
    std::fs::write(&input, b"V3 is the default CLI protocol.").unwrap();
    let key = write_key(&dir, "v3-issuer");
    let input_path = input.to_string_lossy().into_owned();

    let (code, stdout, stderr) = mjksig_raw(&["sign", &input_path, "-k", &key, "--json"]);
    assert_eq!(code, 0, "V3 default sign failed: {stdout} {stderr}");
    let signed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(signed["schemaVersion"].as_u64(), Some(3));

    let (code, stdout, stderr) = mjksig_raw(&["verify", &input_path, "--key", &key, "--json"]);
    assert_eq!(code, 0, "V3 default verify failed: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["schemaVersion"].as_u64(), Some(3));
    assert_eq!(verified["verdict"], "valid");

    let request_path = dir.join("input.txt.tsa-request.json");
    let request_path_string = request_path.to_string_lossy().into_owned();
    let (code, stdout, stderr) = mjksig_raw(&[
        "tsa-request",
        &input_path,
        "--scope",
        "signature",
        "--output",
        &request_path_string,
        "--json",
    ]);
    assert_eq!(code, 0, "V3 TSA request failed: {stdout} {stderr}");
    let request_result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(request_result["schemaVersion"].as_u64(), Some(3));
    let request: serde_json::Value = serde_json::from_slice(&std::fs::read(request_path).unwrap()).unwrap();
    assert_eq!(request["version"].as_u64(), Some(3));
    assert_eq!(request["digest"]["scope"], "signature");
}
