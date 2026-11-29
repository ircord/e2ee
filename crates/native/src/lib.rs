//! The core for native clients such as the GPUI client: everything in
//! [`ircord_e2ee`], plus [`FileStorage`], which keeps a device's state in a
//! file.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

pub use ircord_e2ee::*;

/// Keeps a device's state blob in one file, replaced atomically: the new
/// blob is written to a sibling temporary file, flushed to disk, and renamed
/// over the old one. On Unix the file is readable by its owner only.
///
/// The blob holds secret keys. A client that has an OS keychain should
/// encrypt the file with a key kept there, or implement [`Storage`] over its
/// own encrypted database instead.
#[derive(Clone, Debug)]
pub struct FileStorage {
    path: PathBuf,
}

impl FileStorage {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn temp_path(&self) -> PathBuf {
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(".tmp");
        self.path.with_file_name(name)
    }
}

fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

impl Storage for FileStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", self.path.display())),
        }
    }

    fn save(&mut self, state: &[u8]) -> Result<(), String> {
        let tmp = self.temp_path();
        let err = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let mut file = create_private(&tmp).map_err(err)?;
        file.write_all(state).map_err(err)?;
        file.sync_all().map_err(err)?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(err)?;
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            // Make the rename itself durable. Not every platform can open a
            // directory, so a failure here is not an error.
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_survives_a_restart_through_a_file() {
        let dir = std::env::temp_dir().join(format!(
            "ircord-e2ee-test-{}-{}",
            std::process::id(),
            MessageId::random().unwrap().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("device.state");
        let mut alice = Device::create_account(MemoryStorage::new(), "alice").unwrap();
        let mut bob = Device::create_account(FileStorage::new(&path), "bob").unwrap();
        let own = AccountAnswer {
            identity_key: bob.identity_key().map(|k| k.to_vec()),
            certificates: vec![bob.certificate().unwrap().to_bytes()],
            ..AccountAnswer::default()
        };
        let ListStep::Publish { list, .. } = bob.next_device_list(&Some(own), 1).unwrap() else {
            panic!("bob signs his first list")
        };
        let claim = AccountAnswer {
            identity_key: bob.identity_key().map(|k| k.to_vec()),
            device_list: Some(list),
            key_packages: bob.key_packages(1).unwrap(),
            ..AccountAnswer::default()
        };
        let started = alice.start_dm("bob", &Some(claim), &None, 1).unwrap();
        bob.join_dm(&started.welcome).unwrap();
        drop(bob);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let mut bob = Device::open(FileStorage::new(&path)).unwrap();
        let tags = alice
            .encrypt(&started.group_id, &Payload::text("still here").unwrap())
            .unwrap();
        assert!(matches!(
            bob.receive(&tags[0], "alice").unwrap(),
            Received::Message { .. }
        ));
        assert!(!FileStorage::new(&path).temp_path().exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_file_is_no_state() {
        let s = FileStorage::new("/nonexistent/ircord-e2ee/device.state");
        assert_eq!(s.load().unwrap(), None);
        assert!(Device::open(s).is_err());
    }
}
