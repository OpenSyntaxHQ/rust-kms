#![no_main]
use kms_seal::{MAX_SEALED_MEK_BYTES, SealedMekFile};
use libfuzzer_sys::fuzz_target;

fuzz_target!(init: {
    let mut padded = include_bytes!("../seeds/fuzz_sealed_mek/current.json").to_vec();
    padded.resize(MAX_SEALED_MEK_BYTES, b' ');
    assert!(SealedMekFile::from_bytes(&padded).is_ok());
    padded.push(b' ');
    assert!(SealedMekFile::from_bytes(&padded).is_err());
    for invalid in [
        &include_bytes!("../seeds/fuzz_sealed_mek/obsolete.json")[..],
        &include_bytes!("../seeds/fuzz_sealed_mek/truncated.json")[..],
        &include_bytes!("../seeds/fuzz_sealed_mek/trailing.json")[..],
    ] {
        assert!(SealedMekFile::from_bytes(invalid).is_err());
    }
}, |data: &[u8]| {
    let _ = SealedMekFile::from_bytes(data);
});
