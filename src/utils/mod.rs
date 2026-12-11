//! Utility entry point, matching TypeScript `utils/index.ts`.

pub mod inspection;
pub mod migration;
pub mod mjksmap;

pub use inspection::{
    inspect_majik_artifact, inspect_majik_artifact_input, inspect_majik_artifact_json,
    inspect_majik_artifact_json_str, MajikArtifactEncoding, MajikArtifactInput, MajikArtifactInspection,
    MajikArtifactKind, MajikArtifactValidation,
};
pub use migration::{
    migrate_envelope_v1_to_v2, migrate_mjksig_v1_to_v2, migrate_mjksmap_json_v1_to_v2,
    migrate_mjksmap_v1_to_v2, migrate_signature_v1_to_v2, migrate_to_latest, migrate_to_latest_bytes,
    migrate_to_latest_json, normalize_signature_v2, reencode_mjksig_to_cbor, reencode_mjksmap_to_cbor,
    ContainerReencodeResult, MigratedMajikArtifact, MigrationInput,
};
pub use mjksmap::{
    create_majik_signature_map_entry_v2, create_majik_signature_map_entry_v2_from_reader,
    create_majik_signature_map_v2, create_mjks_map_entry_v1, create_mjks_map_entry_v2,
    create_mjks_map_entry_v2_from_reader, create_mjks_map_v1, create_mjks_map_v2,
};
