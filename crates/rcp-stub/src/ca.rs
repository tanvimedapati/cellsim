use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    SerialNumber,
};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use time::OffsetDateTime;

pub const CA_PEM_FILE: &str = "endpoints-ca.pem";
pub const CA_KEY_FILE: &str = "endpoints-ca.key";
const KEY_MODE: u32 = 0o600;

pub const SERIAL_BYTES: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("certificate: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("random: {0}")]
    Random(#[from] getrandom::Error),
    #[error("time out of range")]
    Time,
    #[error("ca files: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Issued {
    pub cert_pem: String,
    pub serial: String,
    pub not_after: u64,
}

pub struct TestCa {
    cert: Certificate,
    key: KeyPair,
    pem: String,
    life_s: u64,
}

impl TestCa {
    pub fn new(name: &str, life_s: u64) -> Result<Self, CaError> {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::new(Vec::<String>::new())?;
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = p.self_signed(&key)?;
        let pem = cert.pem();
        Ok(Self {
            cert,
            key,
            pem,
            life_s,
        })
    }

    pub fn load_or_create(dir: &Path, name: &str, life_s: u64) -> Result<Self, CaError> {
        let (cert_path, key_path) = (dir.join(CA_PEM_FILE), dir.join(CA_KEY_FILE));
        if cert_path.exists() && key_path.exists() {
            let pem = std::fs::read_to_string(&cert_path)?;
            let key = KeyPair::from_pem(&std::fs::read_to_string(&key_path)?)?;
            let cert = CertificateParams::from_ca_cert_pem(&pem)?.self_signed(&key)?;
            return Ok(Self {
                cert,
                key,
                pem,
                life_s,
            });
        }
        let ca = Self::new(name, life_s)?;
        std::fs::write(&cert_path, &ca.pem)?;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(KEY_MODE)
            .open(&key_path)?
            .write_all(ca.key.serialize_pem().as_bytes())?;
        Ok(ca)
    }

    pub fn ca_pem(&self) -> String {
        self.pem.clone()
    }

    pub fn issue(&self, csr_pem: &str, ep_id: &str, now_s: u64) -> Result<Issued, CaError> {
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)?;
        let not_after = now_s + self.life_s;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, ep_id);
        let mut serial = [0u8; SERIAL_BYTES];
        getrandom::getrandom(&mut serial)?;
        serial[0] = (serial[0] & 0x7f) | 0x01;
        let p = &mut csr.params;
        p.distinguished_name = name;
        p.subject_alt_names.clear();
        p.is_ca = IsCa::NoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.not_before = stamp(now_s)?;
        p.not_after = stamp(not_after)?;
        p.serial_number = Some(SerialNumber::from_slice(&serial));
        let cert = csr.signed_by(&self.cert, &self.key)?;
        Ok(Issued {
            cert_pem: cert.pem(),
            serial: hex::encode(serial),
            not_after,
        })
    }
}

fn stamp(s: u64) -> Result<OffsetDateTime, CaError> {
    let secs = i64::try_from(s).map_err(|_| CaError::Time)?;
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| CaError::Time)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::pem::parse_x509_pem;

    const NOW: u64 = 1_800_000_000;
    const LIFE: u64 = 3600;
    const EP: &str = "ep-0001";

    fn ca() -> TestCa {
        TestCa::new("test ca", LIFE).unwrap()
    }

    fn csr(cn: &str, sans: Vec<String>) -> (KeyPair, String) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(sans).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        let pem = p.serialize_request(&key).unwrap().pem().unwrap();
        (key, pem)
    }

    fn issued(ca: &TestCa) -> (KeyPair, Issued) {
        let (key, pem) = csr("whatever", vec![]);
        (key, ca.issue(&pem, EP, NOW).unwrap())
    }

    fn pem_of(s: &str) -> x509_parser::pem::Pem {
        parse_x509_pem(s.as_bytes()).unwrap().1
    }

    #[test]
    fn name() {
        let (_, i) = issued(&ca());
        let p = pem_of(&i.cert_pem);
        let c = p.parse_x509().unwrap();
        let cn = c.subject().iter_common_name().next().unwrap();
        assert_eq!(cn.as_str().unwrap(), EP);
    }

    #[test]
    fn signed() {
        let a = ca();
        let (_, i) = issued(&a);
        let (cp, ap) = (pem_of(&i.cert_pem), pem_of(&a.ca_pem()));
        let c = cp.parse_x509().unwrap();
        let root = ap.parse_x509().unwrap();
        assert!(c.verify_signature(Some(root.public_key())).is_ok());
    }

    #[test]
    fn other_ca() {
        let (_, i) = issued(&ca());
        let (cp, op) = (pem_of(&i.cert_pem), pem_of(&ca().ca_pem()));
        let c = cp.parse_x509().unwrap();
        let other = op.parse_x509().unwrap();
        assert!(c.verify_signature(Some(other.public_key())).is_err());
    }

    #[test]
    fn window() {
        let (_, i) = issued(&ca());
        let p = pem_of(&i.cert_pem);
        let v = p.parse_x509().unwrap().validity().clone();
        assert_eq!(v.not_before.timestamp() as u64, NOW);
        assert_eq!(v.not_after.timestamp() as u64, NOW + LIFE);
        assert_eq!(i.not_after, NOW + LIFE);
    }

    #[test]
    fn client() {
        let (_, i) = issued(&ca());
        let p = pem_of(&i.cert_pem);
        let c = p.parse_x509().unwrap();
        let eku = c.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        assert!(!c.is_ca());
    }

    #[test]
    fn override_name() {
        let (_, pem) = csr("evil", vec!["evil.example".to_string()]);
        let i = ca().issue(&pem, EP, NOW).unwrap();
        let p = pem_of(&i.cert_pem);
        let c = p.parse_x509().unwrap();
        let cn = c.subject().iter_common_name().next().unwrap();
        assert_eq!(cn.as_str().unwrap(), EP);
        assert!(c.subject_alternative_name().unwrap().is_none());
    }

    #[test]
    fn key() {
        let (k, i) = issued(&ca());
        let p = pem_of(&i.cert_pem);
        let c = p.parse_x509().unwrap();
        assert_eq!(c.public_key().raw, k.public_key_der());
    }

    #[test]
    fn serial() {
        let a = ca();
        let (_, one) = issued(&a);
        let (_, two) = issued(&a);
        assert_ne!(one.serial, two.serial);
        let p = pem_of(&one.cert_pem);
        let c = p.parse_x509().unwrap();
        assert_eq!(hex::encode(c.raw_serial()), one.serial);
    }

    #[test]
    fn junk() {
        assert!(ca().issue("not a csr", EP, NOW).is_err());
    }

    #[test]
    fn kept() {
        let dir = std::env::temp_dir().join(format!("rcp-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = TestCa::load_or_create(&dir, "kept ca", LIFE).unwrap();
        let (_, i) = issued(&first);
        let again = TestCa::load_or_create(&dir, "kept ca", LIFE).unwrap();
        assert_eq!(first.ca_pem(), again.ca_pem());
        let (cp, ap) = (pem_of(&i.cert_pem), pem_of(&again.ca_pem()));
        let c = cp.parse_x509().unwrap();
        let root = ap.parse_x509().unwrap();
        assert!(c.verify_signature(Some(root.public_key())).is_ok());
        let (_, later) = issued(&again);
        let lp = pem_of(&later.cert_pem);
        assert!(lp
            .parse_x509()
            .unwrap()
            .verify_signature(Some(root.public_key()))
            .is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
