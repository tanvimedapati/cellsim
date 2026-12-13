use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const FILE_MODE: u32 = 0o600;
const TMP_EXT: &str = "tmp";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Saved {
    pub ep_id: String,
    pub tenant: String,
    pub cert_pem: String,
    pub key_pem: String,
}

pub fn path_of(dir: &Path, n: usize) -> PathBuf {
    dir.join(format!("ep-{n:05}.json"))
}

pub fn load(dir: &Path, n: usize) -> Option<Saved> {
    let text = fs::read_to_string(path_of(dir, n)).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save(dir: &Path, n: usize, saved: &Saved) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let target = path_of(dir, n);
    let tmp = target.with_extension(TMP_EXT);
    let body = serde_json::to_vec(saved).map_err(io::Error::other)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .open(&tmp)?;
    f.write_all(&body)?;
    f.sync_all()?;
    fs::rename(tmp, target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample() -> Saved {
        Saved {
            ep_id: "ep-0001".into(),
            tenant: "T1".into(),
            cert_pem: "CERT".into(),
            key_pem: "KEY".into(),
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("simep-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn missing() {
        assert_eq!(load(&scratch("missing"), 1), None);
    }

    #[test]
    fn round() {
        let d = scratch("round");
        save(&d, 3, &sample()).unwrap();
        assert_eq!(load(&d, 3), Some(sample()));
        assert_eq!(load(&d, 4), None);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn private() {
        let d = scratch("private");
        save(&d, 1, &sample()).unwrap();
        let mode = fs::metadata(path_of(&d, 1)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, FILE_MODE);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn junk() {
        let d = scratch("junk");
        fs::create_dir_all(&d).unwrap();
        fs::write(path_of(&d, 1), "not json").unwrap();
        assert_eq!(load(&d, 1), None);
        fs::remove_dir_all(d).unwrap();
    }
}
