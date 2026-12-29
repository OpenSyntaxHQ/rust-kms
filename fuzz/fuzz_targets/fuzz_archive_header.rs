#![no_main]
use kms_store::BackupManifest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(init: {
    let manifest = BackupManifest::parse_unverified(include_bytes!(
        "../seeds/fuzz_archive_header/current"
    )).expect("current archive framing");
    assert_eq!(manifest.schema_version, kms_store::SCHEMA_VERSION);
    for invalid in [
        &include_bytes!("../seeds/fuzz_archive_header/obsolete")[..],
        &include_bytes!("../seeds/fuzz_archive_header/truncated")[..],
        &include_bytes!("../seeds/fuzz_archive_header/trailing")[..],
        &include_bytes!("../seeds/fuzz_archive_header/manifest-at-limit")[..],
        &include_bytes!("../seeds/fuzz_archive_header/manifest-over-limit")[..],
    ] {
        assert!(BackupManifest::parse_unverified(invalid).is_err());
    }
}, |data: &[u8]| {
    let _ = BackupManifest::parse_unverified(data);
});
