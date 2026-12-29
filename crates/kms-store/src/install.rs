//! Restartable offline installation. A live journal excludes daemon startup.
//! All filenames are fixed here, never interpreted from untrusted journal paths.
use crate::BackupIdentity;
use kms_os::offline::{InstanceLock, JOURNAL, create_private, private_dir, sync_dir};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const FILES: [&str; 4] = [
    "state.redb",
    "sealed.mek",
    "sealed.mek.shamir-escrow",
    "sealed.mek.original",
];
const MAX_JOURNAL_BYTES: usize = 16 * 1024;
type Image = [Option<String>; FILES.len()];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Phase {
    Preparing,
    Prepared,
    Replacing,
    Published,
    Audited,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Kind {
    Init,
    Restore { backup: BackupIdentity },
    Extract { backup: BackupIdentity },
}

impl Kind {
    pub fn backup(&self) -> Option<&BackupIdentity> {
        match self {
            Self::Init => None,
            Self::Restore { backup } | Self::Extract { backup } => Some(backup),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    version: u8,
    pub id: Uuid,
    pub instance: Uuid,
    pub phase: Phase,
    pub kind: Kind,
    pub audit_dir: Option<PathBuf>,
    pub keyed: bool,
    old: Image,
    new: Image,
}

impl Journal {
    /// Decode the bounded on-disk journal. Installing it requires a verified instance lock.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(io::Error::other("oversized journal"));
        }
        let journal: Self = serde_json::from_slice(bytes)?;
        if journal.version != 1 {
            return Err(io::Error::other("unsupported journal version"));
        }
        Ok(journal)
    }
}

#[derive(Debug)]
pub struct Install {
    lock: InstanceLock,
    journal: Journal,
}

fn present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(io::Error::other("unexpected non-file state artifact")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn image(dir: &Path) -> io::Result<Image> {
    let mut out = Image::default();
    for (i, name) in FILES.iter().enumerate() {
        let p = dir.join(name);
        if present(&p)? {
            let file = kms_os::open_verified_private_file(&p).map_err(io::Error::other)?;
            out[i] = Some(hex::encode(kms_core::sha384_reader(file)?));
        }
    }
    Ok(out)
}

fn move_file(from: &Path, to: &Path, name: &str) -> io::Result<()> {
    if present(&to.join(name))? {
        return Err(io::Error::other("destination already occupied"));
    }
    kms_os::offline::rename(&from.join(name), &to.join(name), false)?;
    sync_dir(to)?;
    sync_dir(from)
}

impl Install {
    pub fn begin(
        lock: InstanceLock,
        instance: Uuid,
        kind: Kind,
        audit_dir: Option<&Path>,
        keyed: bool,
        force: bool,
    ) -> io::Result<Self> {
        lock.require_clean()?;
        let old = image(lock.dir())?;
        if !force && old.iter().any(Option::is_some) {
            return Err(io::Error::other("refusing to replace existing instance"));
        }
        let audit_dir = audit_dir.map(Path::canonicalize).transpose()?;
        if let Some(dir) = &audit_dir
            && (dir.starts_with(lock.dir()) || lock.dir().starts_with(dir))
        {
            return Err(io::Error::other(
                "audit and data directories must be disjoint",
            ));
        }
        let mut op = Self {
            lock,
            journal: Journal {
                version: 1,
                id: Uuid::new_v4(),
                instance,
                phase: Phase::Preparing,
                kind,
                audit_dir,
                keyed,
                old,
                new: Image::default(),
            },
        };
        op.record(Phase::Preparing)?;
        private_dir(&op.stage())?;
        private_dir(&op.previous())?;
        Ok(op)
    }

    pub fn load(lock: InstanceLock) -> io::Result<Self> {
        let mut bytes = Vec::new();
        kms_os::open_verified_private_file(&lock.dir().join(JOURNAL))
            .map_err(io::Error::other)?
            .take((MAX_JOURNAL_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        let journal = Journal::from_bytes(&bytes)?;
        Ok(Self { lock, journal })
    }

    pub fn journal(&self) -> &Journal {
        &self.journal
    }
    pub fn target(&self) -> &Path {
        self.lock.dir()
    }
    pub fn stage(&self) -> PathBuf {
        self.target()
            .join(format!(".kms-stage-{}", self.journal.id))
    }
    fn previous(&self) -> PathBuf {
        self.target()
            .join(format!(".kms-previous-{}", self.journal.id))
    }

    fn record(&mut self, phase: Phase) -> io::Result<()> {
        self.journal.phase = phase;
        let tmp = self
            .target()
            .join(format!(".kms-journal-{}", Uuid::new_v4()));
        let bytes = serde_json::to_vec(&self.journal)?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(io::Error::other("oversized operation state"));
        }
        create_private(&tmp, &bytes)?;
        kms_os::offline::rename(&tmp, &self.target().join(JOURNAL), true)?;
        sync_dir(self.target())
    }

    pub fn prepare(&mut self) -> io::Result<()> {
        if self.journal.phase != Phase::Preparing {
            return Err(io::Error::other("invalid preparation phase"));
        }
        self.journal.new = image(&self.stage())?;
        if self.journal.new[..2].contains(&None) {
            return Err(io::Error::other("incomplete staged state"));
        }
        let stage = self.stage();
        #[cfg(unix)]
        for (name, digest) in FILES.iter().zip(&self.journal.new) {
            if digest.is_some() {
                kms_os::open_verified_private_file(&stage.join(name))
                    .map_err(io::Error::other)?
                    .sync_all()?;
            }
        }
        sync_dir(&stage)?;
        self.record(Phase::Prepared)
    }

    /// The callback must finish verification and close database handles before returning.
    pub fn publish(&mut self, verify: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
        if self.journal.phase != Phase::Prepared
            || image(self.target())? != self.journal.old
            || image(&self.stage())? != self.journal.new
        {
            return Err(io::Error::other("state changed during preparation"));
        }
        self.record(Phase::Replacing)?;
        for (i, name) in FILES.iter().enumerate() {
            if self.journal.old[i].is_some() {
                move_file(self.target(), &self.previous(), name)?;
            }
            if self.journal.new[i].is_some() {
                move_file(&self.stage(), self.target(), name)?;
            }
        }
        verify(self.target())?;
        // Opening redb may update its private bookkeeping on close.
        self.journal.new = image(self.target())?;
        sync_dir(self.target())?;
        self.record(Phase::Published)
    }

    pub fn check_published(&self) -> io::Result<()> {
        if !matches!(self.journal.phase, Phase::Published | Phase::Audited)
            || image(self.target())? != self.journal.new
        {
            return Err(io::Error::other("published instance identity mismatch"));
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<InstanceLock> {
        self.check_published()?;
        self.record(Phase::Audited)?;
        self.cleanup()?;
        Ok(self.lock)
    }

    pub fn rollback(mut self) -> io::Result<()> {
        if matches!(self.journal.phase, Phase::Published | Phase::Audited) {
            return Err(io::Error::other(
                "already published, resume audit reconciliation",
            ));
        }
        if self.journal.phase == Phase::Replacing {
            for dir in [self.previous(), self.stage()] {
                kms_os::verify_private_directory(&dir).map_err(io::Error::other)?;
            }
            let previous = image(&self.previous())?;
            let live = image(self.target())?;
            for (i, name) in FILES.iter().enumerate() {
                if previous[i].is_some() && previous[i] != self.journal.old[i] {
                    return Err(io::Error::other("rollback artifact identity mismatch"));
                }
                if self.journal.old[i].is_some() && previous[i].is_none() {
                    if live[i] != self.journal.old[i] {
                        return Err(io::Error::other("missing rollback artifact"));
                    }
                    continue;
                }
                if live[i].is_some() {
                    if self.journal.new[i].is_none() {
                        return Err(io::Error::other("unexpected rollback conflict"));
                    }
                    move_file(self.target(), &self.stage(), name)?;
                }
                if previous[i].is_some() {
                    move_file(&self.previous(), self.target(), name)?;
                }
            }
        }
        if image(self.target())? != self.journal.old {
            return Err(io::Error::other("rollback verification failed"));
        }
        self.record(Phase::Preparing)?;
        self.cleanup()
    }

    fn cleanup(&self) -> io::Result<()> {
        for dir in [self.stage(), self.previous()] {
            match fs::symlink_metadata(&dir) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
                Ok(_) => kms_os::verify_private_directory(&dir).map_err(io::Error::other)?,
            }
            fs::remove_dir_all(dir)?;
        }
        sync_dir(self.target())?;
        fs::remove_file(self.target().join(JOURNAL))?;
        sync_dir(self.target())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backup_fixture(instance_uuid: Uuid) -> BackupIdentity {
        BackupIdentity {
            instance_uuid,
            archive_sha384: "aa".repeat(48),
            created_at_unix: 1,
            audit_seq: 1,
            audit_tip_hash: "bb".repeat(48),
        }
    }

    #[test]
    fn recovery_journal_interrupted_replacement() -> Result<(), Box<dyn std::error::Error>> {
        for moved in 0..=4 {
            let dir = tempfile::tempdir()?;
            kms_os::set_private_path_permissions(dir.path(), 0o700)?;
            for name in &FILES[..2] {
                create_private(&dir.path().join(name), b"old")?;
            }
            let other = dir.path().join("unrelated");
            create_private(&other, b"untouched")?;
            let uuid = Uuid::new_v4();
            let mut op = Install::begin(
                InstanceLock::acquire(dir.path())
                    .map_err(|error| format!("lock before replacement at move {moved}: {error}"))?,
                uuid,
                Kind::Extract {
                    backup: backup_fixture(uuid),
                },
                None,
                false,
                true,
            )?;
            assert_eq!(
                InstanceLock::acquire(dir.path())
                    .err()
                    .map(|error| error.kind()),
                Some(io::ErrorKind::WouldBlock)
            );
            for name in &FILES[..2] {
                create_private(&op.stage().join(name), b"new")?;
            }
            op.prepare()?;
            op.record(Phase::Replacing)?;
            let moves = [
                (dir.path().to_path_buf(), op.previous(), FILES[0]),
                (op.stage(), dir.path().to_path_buf(), FILES[0]),
                (dir.path().to_path_buf(), op.previous(), FILES[1]),
                (op.stage(), dir.path().to_path_buf(), FILES[1]),
            ];
            for (from, to, name) in &moves[..moved] {
                move_file(from, to, name)?;
            }
            drop(op);
            let lock = InstanceLock::acquire(dir.path())
                .map_err(|error| format!("lock after interruption at move {moved}: {error}"))?;
            assert!(lock.require_clean().is_err());
            Install::load(lock)?.rollback()?;
            InstanceLock::acquire(dir.path())
                .map_err(|error| format!("lock after rollback at move {moved}: {error}"))?
                .require_clean()?;
            for name in &FILES[..2] {
                assert_eq!(fs::read(dir.path().join(name))?, b"old");
            }
            assert_eq!(fs::read(other)?, b"untouched");
        }
        Ok(())
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn recovery_journal_process_interruption() -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        const CASE: &str = "KMS_TEST_OFFLINE_INSTALL";
        if let Some(dir) = std::env::var_os(CASE) {
            let dir = PathBuf::from(dir);
            let uuid = Uuid::new_v4();
            let mut op = Install::begin(
                InstanceLock::acquire(&dir)?,
                uuid,
                Kind::Restore {
                    backup: backup_fixture(uuid),
                },
                None,
                false,
                true,
            )?;
            for name in &FILES[..2] {
                create_private(&op.stage().join(name), b"new")?;
            }
            op.prepare()?;
            op.record(Phase::Replacing)?;
            move_file(&dir, &op.previous(), FILES[0])?;
            move_file(&op.stage(), &dir, FILES[0])?;
            println!("READY TO INTERRUPT");
            std::io::stdout().flush()?;
            std::thread::sleep(std::time::Duration::from_secs(10));
            return Err("parent did not terminate child".into());
        }
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        for name in &FILES[..2] {
            create_private(&dir.path().join(name), b"old")?;
        }
        let mut child = Command::new(std::env::current_exe()?)
            .arg("install::tests::recovery_journal_process_interruption")
            .args(["--exact", "--nocapture"])
            .env(CASE, dir.path())
            .stdout(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().ok_or("missing child stdout")?;
        let ready = BufReader::new(stdout)
            .lines()
            .any(|l| l.is_ok_and(|l| l == "READY TO INTERRUPT"));
        if ready {
            child.kill()?;
        }
        assert!(!child.wait()?.success());
        assert!(ready);
        let lock = InstanceLock::acquire(dir.path())?;
        assert!(lock.require_clean().is_err());
        Install::load(lock)?.rollback()?;
        assert_eq!(fs::read(dir.path().join(FILES[0]))?, b"old");
        assert_eq!(fs::read(dir.path().join(FILES[1]))?, b"old");
        Ok(())
    }

    #[test]
    fn recovery_journal_verification_failure_and_resume() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let new = || {
            Install::begin(
                InstanceLock::acquire(dir.path())?,
                Uuid::new_v4(),
                Kind::Init,
                None,
                false,
                false,
            )
        };
        let prepare = |op: &mut Install| {
            for name in &FILES[..2] {
                create_private(&op.stage().join(name), b"replacement")?;
            }
            op.prepare()
        };
        let mut op = new()?;
        prepare(&mut op)?;
        assert!(
            op.publish(|p| {
                // Model a verifier that changes on-disk bookkeeping then fails.
                fs::write(p.join(FILES[0]), b"changed")?;
                Err(io::Error::other("injected open failure"))
            })
            .is_err()
        );
        drop(op);
        Install::load(InstanceLock::acquire(dir.path())?)?.rollback()?;
        assert!(!dir.path().join(FILES[0]).exists());
        assert!(!dir.path().join(FILES[1]).exists());
        let mut op = new()?;
        prepare(&mut op)?;
        op.publish(|_| Ok(()))?;
        drop(op);
        let op = Install::load(InstanceLock::acquire(dir.path())?)?;
        assert_eq!(op.journal().phase, Phase::Published);
        op.finish()?;
        assert_eq!(fs::read(dir.path().join(FILES[0]))?, b"replacement");
        InstanceLock::acquire(dir.path())?.require_clean()?;
        Ok(())
    }
}
