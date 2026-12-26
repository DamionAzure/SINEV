//! Encrypted storage for environment groups. No transport code lives here.
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    XChaCha20Poly1305, XNonce,
};
use std::{collections::BTreeMap, fs, io::{self, Write}, path::PathBuf};

pub mod ads;
pub mod broker;

pub type Env = BTreeMap<String, String>;

const MAGIC: &[u8] = b"SNV1";
const NONCE_LEN: usize = 24;
/// Previous versions kept per group.
const HISTORY: u8 = 3;

#[derive(Debug)]
pub enum Error {
    InvalidName,
    NotFound,
    /// Wrong key, damaged file, or a file moved from another group.
    Corrupt,
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub struct Store {
    dir: PathBuf,
    cipher: XChaCha20Poly1305,
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>, key: &[u8; 32]) -> Result<Self, Error> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Store { dir, cipher: XChaCha20Poly1305::new(key.into()) })
    }

    // Group names become file names, so reject anything that could escape the directory.
    fn path(&self, group: &str) -> Result<PathBuf, Error> {
        let ok = !group.is_empty()
            && group.len() <= 64
            && group.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !ok {
            return Err(Error::InvalidName);
        }
        Ok(self.dir.join(format!("{group}.env.enc")))
    }

    /// Creates or replaces a group. Readers see the old file or the new one.
    pub fn put(&self, group: &str, env: &Env) -> Result<(), Error> {
        let path = self.path(group)?;
        let plain = serde_json::to_vec(env).map_err(|_| Error::Corrupt)?;
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        // The group name is authenticated, so files cannot be swapped.
        let sealed = self
            .cipher
            .encrypt(&nonce, Payload { msg: &plain, aad: group.as_bytes() })
            .map_err(|_| Error::Corrupt)?;

        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        let mut file = private_file(&tmp)?;
        file.write_all(MAGIC)?;
        file.write_all(&nonce)?;
        file.write_all(&sealed)?;
        file.sync_all()?;
        // Keep the old version, unless it is damaged and would push out a good one.
        if self.get(group).is_ok() {
            for n in (1..HISTORY).rev() {
                let from = old_version(&path, n);
                if from.exists() {
                    fs::rename(&from, old_version(&path, n + 1))?;
                }
            }
            fs::copy(&path, old_version(&path, 1))?;
        }
        fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        fs::File::open(&self.dir)?.sync_all()?; // make the rename durable
        Ok(())
    }

    pub fn get(&self, group: &str) -> Result<Env, Error> {
        self.read(group, self.path(group)?)
    }

    /// Makes the previous version current again. Running it twice undoes it.
    pub fn restore(&self, group: &str) -> Result<(), Error> {
        let previous = self.read(group, old_version(&self.path(group)?, 1))?;
        self.put(group, &previous)
    }

    /// Removes a group and its history. This cannot be undone.
    pub fn delete(&self, group: &str) -> Result<(), Error> {
        let path = self.path(group)?;
        if !path.exists() {
            return Err(Error::NotFound);
        }
        // History first, so a partial failure leaves the group visible.
        for n in 1..=HISTORY {
            match fs::remove_file(old_version(&path, n)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(fs::remove_file(path)?)
    }

    /// Group names, without reserved ones.
    pub fn list(&self) -> Result<Vec<String>, Error> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let file = entry?.file_name();
            if let Some(name) = file.to_str().and_then(|f| f.strip_suffix(".env.enc")) {
                if !name.starts_with('_') {
                    names.push(name.to_string());
                }
            }
        }
        names.sort();
        Ok(names)
    }

    fn read(&self, group: &str, file: PathBuf) -> Result<Env, Error> {
        let data = fs::read(file).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::NotFound,
            _ => Error::Io(e),
        })?;
        let body = data.strip_prefix(MAGIC).ok_or(Error::Corrupt)?;
        if body.len() < NONCE_LEN {
            return Err(Error::Corrupt);
        }
        let (nonce, sealed) = body.split_at(NONCE_LEN);
        let plain = self
            .cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: group.as_bytes() })
            .map_err(|_| Error::Corrupt)?;
        serde_json::from_slice(&plain).map_err(|_| Error::Corrupt)
    }
}

fn old_version(path: &std::path::Path, n: u8) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    name.into()
}

/// Creates a new file. On Unix only the current user can read it; on Windows
/// it inherits the permissions of its folder.
pub fn private_file(path: &std::path::Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Writes dotenv text that `parse_dotenv` reads back unchanged.
pub fn to_dotenv(env: &Env) -> String {
    let mut out = String::new();
    for (name, value) in env {
        out.push_str(name);
        out.push_str("=\"");
        for c in value.chars() {
            match c {
                '\\' | '"' | '$' => out.extend(['\\', c]),
                '\n' => out.push_str("\\n"),
                _ => out.push(c),
            }
        }
        out.push_str("\"\n");
    }
    out
}

pub fn parse_dotenv(text: &[u8]) -> Result<Env, dotenvy::Error> {
    dotenvy::from_read_iter(text).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sinev-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn round_trip_and_encrypted_on_disk() {
        let d = dir("round");
        let store = Store::open(&d, &[1; 32]).unwrap();
        let env = parse_dotenv(b"DB_HOST=localhost\nDB_PASSWORD=\"s3cret value\"\n").unwrap();
        store.put("database", &env).unwrap();
        assert_eq!(store.get("database").unwrap(), env);
        let raw = fs::read(d.join("database.env.enc")).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"s3cret"));
    }

    #[test]
    fn rejects_tampering_wrong_key_and_swaps() {
        let d = dir("bad");
        let store = Store::open(&d, &[1; 32]).unwrap();
        store.put("a", &Env::from([("K".into(), "v".into())])).unwrap();

        let other = Store::open(&d, &[2; 32]).unwrap();
        assert!(matches!(other.get("a"), Err(Error::Corrupt)));

        fs::copy(d.join("a.env.enc"), d.join("b.env.enc")).unwrap();
        assert!(matches!(store.get("b"), Err(Error::Corrupt)));

        let mut raw = fs::read(d.join("a.env.enc")).unwrap();
        *raw.last_mut().unwrap() ^= 1;
        fs::write(d.join("a.env.enc"), raw).unwrap();
        assert!(matches!(store.get("a"), Err(Error::Corrupt)));
    }

    #[test]
    fn history_delete_and_list() {
        let store = Store::open(dir("hist"), &[1; 32]).unwrap();
        let v = |x: &str| Env::from([("K".into(), x.into())]);
        for x in ["1", "2", "3", "4", "5"] {
            store.put("a", &v(x)).unwrap();
        }
        store.restore("a").unwrap();
        assert_eq!(store.get("a").unwrap(), v("4"));
        store.restore("a").unwrap();
        assert_eq!(store.get("a").unwrap(), v("5"));
        assert_eq!(store.list().unwrap(), ["a"]);
        store.delete("a").unwrap();
        assert!(matches!(store.restore("a"), Err(Error::NotFound)));
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn export_round_trips_awkward_values() {
        let env: Env = [
            ("A", "plain"), ("B", "two\nlines"), ("C", "q\"uo'te $HOME ${X} #no"),
            ("D", "back\\slash\\n"), ("E", "  spaced  "), ("F", ""), ("G", "tab\there ünï"),
        ]
        .iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        assert_eq!(parse_dotenv(to_dotenv(&env).as_bytes()).unwrap(), env);
    }

    #[test]
    fn rejects_path_traversal_and_missing() {
        let store = Store::open(dir("names"), &[1; 32]).unwrap();
        assert!(matches!(store.get("../etc"), Err(Error::InvalidName)));
        assert!(matches!(store.get("nope"), Err(Error::NotFound)));
    }
}
