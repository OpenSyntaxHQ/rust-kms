#![no_main]
use libfuzzer_sys::fuzz_target;
use std::cell::RefCell;
use tempfile::TempDir;
use uuid::Uuid;

thread_local! {
    static WORK_DIR: RefCell<Option<TempDir>> = const { RefCell::new(None) };
}

fn clear_dir(path: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let mode = data[0];
    let payload = &data[1..];

    WORK_DIR.with(|slot| {
        let mut guard = slot.borrow_mut();
        if guard.is_none() {
            *guard = tempfile::tempdir().ok();
        }
        let Some(dir) = guard.as_ref() else {
            return;
        };
        clear_dir(dir.path());

        let parts: Vec<&[u8]> = payload.splitn(4, |b| *b == 0x1e).collect();
        for (i, chunk) in parts.iter().enumerate() {
            let name = match (mode >> (i.min(3))) & 0x03 {
                0 => format!("audit-{:08}.ndjson", i), // starts at 00000000
                1 => format!("audit-{:08}.ndjson", i + 1), // canonical 1-based
                2 => format!("audit-{:08}.ndjson", i + 2), // gap / offset
                _ => format!("noncanon-{i}.log"),      // non-canonical filename
            };
            let _ = std::fs::write(dir.path().join(name), chunk);
        }

        let tip_str = parts
            .last()
            .and_then(|b| std::str::from_utf8(b).ok())
            .filter(|_| mode & 0x10 != 0);
        let mut hmac_key = [0u8; 48];
        if !payload.is_empty() {
            for (idx, b) in hmac_key.iter_mut().enumerate() {
                *b = payload[idx % payload.len()];
            }
        }
        let cp_seq = u64::from(mode);
        let cp_hash = tip_str.unwrap_or("00");

        match (mode >> 5) & 0x03 {
            0 => {
                let _ = kms_audit::verify_audit_dir(dir.path(), Uuid::nil(), tip_str);
            }
            1 => {
                let _ = kms_audit::verify_audit_dir_with_hmac_key(
                    dir.path(),
                    Uuid::nil(),
                    tip_str,
                    &hmac_key,
                );
            }
            2 => {
                let _ = kms_audit::verify_audit_dir_with_checkpoint(
                    dir.path(),
                    Uuid::nil(),
                    cp_seq,
                    cp_hash,
                );
            }
            _ => {
                let _ = kms_audit::verify_audit_dir_with_checkpoint_and_hmac_key(
                    dir.path(),
                    Uuid::nil(),
                    cp_seq,
                    cp_hash,
                    &hmac_key,
                );
            }
        }
    });
});
