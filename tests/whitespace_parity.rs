//! Cross-language regressions for JavaScript String.prototype.trim() semantics.

use majik_signature::{
    build_session_context_hash, bytes_to_base64, hash_content, MajikSessionSigningContext,
    MajikSignatureMap, MjksMapEntry, MultiSigEnvelope,
};

fn empty_envelope() -> MultiSigEnvelope {
    MultiSigEnvelope {
        version: 1,
        allowlist: None,
        allowlist_signer_id: None,
        signatures: vec![],
        seal_hash: None,
        seal_timestamp: None,
        sealed_by: None,
        chain_anchors: None,
        file_versions: None,
    }
}

fn entry(path: &str) -> MjksMapEntry {
    MjksMapEntry {
        path: path.into(),
        content_hash: bytes_to_base64(&hash_content(b"whitespace parity fixture")),
        size: None,
        mime_type: Some("text/plain".into()),
        envelope: empty_envelope(),
    }
}

fn session_context(session_id: &str, challenge_id: &str) -> MajikSessionSigningContext {
    MajikSessionSigningContext {
        session_id: session_id.into(),
        challenge_id: challenge_id.into(),
        policy_hash: bytes_to_base64(&hash_content(b"whitespace parity policy")),
    }
}

#[test]
fn mjksmap_paths_trim_bom_but_preserve_next_line() {
    let with_bom = MajikSignatureMap::empty()
        .with_entry(entry("\u{feff}docs/report.txt\u{feff}"))
        .unwrap();
    assert!(with_bom.has_entry("docs/report.txt"));

    let with_next_line = MajikSignatureMap::empty()
        .with_entry(entry("\u{0085}docs/report.txt\u{0085}"))
        .unwrap();
    assert!(with_next_line.has_entry("\u{0085}docs/report.txt\u{0085}"));
    assert!(!with_next_line.has_entry("docs/report.txt"));
}

#[test]
fn signroom_identifiers_use_ecmascript_trim_semantics() {
    assert!(
        build_session_context_hash(&session_context("\u{0085}session-1\u{0085}", "challenge-1")).is_ok()
    );
    assert!(
        build_session_context_hash(&session_context("\u{feff}session-1", "challenge-1")).is_err()
    );
    assert!(
        build_session_context_hash(&session_context("session-1", "\u{feff}challenge-1")).is_err()
    );
}
