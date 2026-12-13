use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const SEED_MODE: u32 = 0o600;

pub const SEED_LEN: usize = 32;
const PUBLIC_LEN: usize = 32;
const SIG_LEN: usize = 64;

pub type Seed = [u8; SEED_LEN];

pub fn load_or_create(path: &Path) -> io::Result<Seed> {
    let mut seed = [0u8; SEED_LEN];
    getrandom::getrandom(&mut seed).map_err(io::Error::other)?;
    let made = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SEED_MODE)
        .open(path);
    match made {
        Ok(mut f) => {
            f.write_all(&seed)?;
            Ok(seed)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            Seed::try_from(fs::read(path)?.as_slice())
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "bad seed length"))
        }
        Err(e) => Err(e),
    }
}

pub fn public_hex(seed: &Seed) -> String {
    hex::encode(SigningKey::from_bytes(seed).verifying_key().to_bytes())
}

pub fn sign(seed: &Seed, body: &str) -> String {
    let sig = SigningKey::from_bytes(seed).sign(body.as_bytes());
    hex::encode(sig.to_bytes())
}

pub fn verify(public_hex: &str, body: &str, sig_hex: &str) -> bool {
    let Ok(public) = hex::decode(public_hex) else {
        return false;
    };
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    let (Ok(public), Ok(sig)) = (
        <[u8; PUBLIC_LEN]>::try_from(public.as_slice()),
        <[u8; SIG_LEN]>::try_from(sig.as_slice()),
    ) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&public) else {
        return false;
    };
    key.verify(body.as_bytes(), &Signature::from_bytes(&sig))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED_A: Seed = [1; SEED_LEN];
    const SEED_B: Seed = [2; SEED_LEN];
    const BODY: &str = r#"{"ver":2}"#;

    #[test]
    fn good() {
        let sig = sign(&SEED_A, BODY);
        assert!(verify(&public_hex(&SEED_A), BODY, &sig));
    }

    #[test]
    fn tampered() {
        let sig = sign(&SEED_A, BODY);
        assert!(!verify(&public_hex(&SEED_A), r#"{"ver":3}"#, &sig));
    }

    #[test]
    fn stranger() {
        let sig = sign(&SEED_B, BODY);
        assert!(!verify(&public_hex(&SEED_A), BODY, &sig));
    }

    #[test]
    fn junk() {
        let key = public_hex(&SEED_A);
        assert!(!verify(&key, BODY, "zz"));
        assert!(!verify(&key, BODY, "00"));
        assert!(!verify("zz", BODY, &sign(&SEED_A, BODY)));
        assert!(!verify("", BODY, ""));
    }

    #[test]
    fn kept() {
        let path = std::env::temp_dir().join(format!("sign-seed-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let first = load_or_create(&path).unwrap();
        assert_eq!(load_or_create(&path).unwrap(), first);
        fs::write(&path, b"short").unwrap();
        assert!(load_or_create(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn steady() {
        assert_eq!(sign(&SEED_A, BODY), sign(&SEED_A, BODY));
        assert_ne!(public_hex(&SEED_A), public_hex(&SEED_B));
    }
}
