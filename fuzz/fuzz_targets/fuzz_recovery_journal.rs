#![no_main]
use kms_store::install::Journal;
use libfuzzer_sys::fuzz_target;

fuzz_target!(init: {
    let mut padded = include_bytes!("../seeds/fuzz_recovery_journal/current.json").to_vec();
    padded.resize(16 * 1024, b' ');
    assert!(Journal::from_bytes(&padded).is_ok());
    padded.push(b' ');
    assert!(Journal::from_bytes(&padded).is_err());
    for invalid in [
        &include_bytes!("../seeds/fuzz_recovery_journal/obsolete.json")[..],
        &include_bytes!("../seeds/fuzz_recovery_journal/truncated.json")[..],
        &include_bytes!("../seeds/fuzz_recovery_journal/trailing-field.json")[..],
    ] {
        assert!(Journal::from_bytes(invalid).is_err());
    }
}, |data: &[u8]| {
    let _ = Journal::from_bytes(data);
});
