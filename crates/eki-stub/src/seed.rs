//seed gen
//author : tanvi medapati
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const SEED_LEN: usize = 32;
pub const SEED_FILE: &str = "eki.seed";
const SEED_MODE: u32 = 0o600;

pub fn load_or_create(dir: &Path) -> io::Result<Vec<u8>> {
    fs::create_dir_all(dir)?;
    let path = dir.join(SEED_FILE);
    let mut seed = vec![0u8; SEED_LEN];
    getrandom::getrandom(&mut seed)?;
    let made = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SEED_MODE)
        .open(&path);
    match made {
        Ok(mut f) => {
            f.write_all(&seed)?;
            Ok(seed)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => read(&path),
        Err(e) => Err(e),
    }
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    let seed = fs::read(path)?;
    if seed.len() == SEED_LEN {
        Ok(seed)
    } else {
        Err(io::Error::new(ErrorKind::InvalidData, "bad seed length"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("eki-seed-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn creates() {
        let d = dir("creates");
        assert_eq!(load_or_create(&d).unwrap().len(), SEED_LEN);
        assert!(d.join(SEED_FILE).exists());
    }

    #[test]
    fn reuses() {
        let d = dir("reuses");
        assert_eq!(load_or_create(&d).unwrap(), load_or_create(&d).unwrap());
    }

    #[test]
    fn random() {
        let a = load_or_create(&dir("random-a")).unwrap();
        let b = load_or_create(&dir("random-b")).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn private() {
        let d = dir("private");
        load_or_create(&d).unwrap();
        let mode = fs::metadata(d.join(SEED_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, SEED_MODE);
    }

    #[test]
    fn short() {
        let d = dir("short");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(SEED_FILE), b"abc").unwrap();
        let e = load_or_create(&d).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData);
    }
}
