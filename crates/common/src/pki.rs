use crate::tls;
use std::error::Error;
use std::io;
use std::path::Path;
use tokio_rustls::TlsAcceptor;
use x509_parser::pem::parse_x509_pem;

pub const CA_CERT: &str = "ca.pem";
pub const CA_KEY: &str = "ca.key";
pub const EPM_CERT: &str = "epm.pem";
pub const EPM_KEY: &str = "epm.key";
pub const REGIONAL_CERT: &str = "regional.pem";
pub const REGIONAL_KEY: &str = "regional.key";
pub const CELL_CERT: &str = "cell.pem";
pub const CELL_KEY: &str = "cell.key";
pub const CLIENTS_CA: &str = "clients-ca.pem";
pub const POLICY_SEED: &str = "policy.seed";
pub const POLICY_PUB: &str = "policy.pub";
pub const EPM_NAME: &str = "epm.cell.lab";
pub const REGIONAL_NAME: &str = "regional.lab";

pub fn read(dir: &Path, name: &str) -> io::Result<Vec<u8>> {
    std::fs::read(dir.join(name))
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.join(name).display())))
}

pub fn acceptor(
    dir: &Path,
    ca: &str,
    cert: &str,
    key: &str,
    strict: bool,
) -> Result<TlsAcceptor, Box<dyn Error>> {
    let (ca, cert, key) = (read(dir, ca)?, read(dir, cert)?, read(dir, key)?);
    let cfg = if strict {
        tls::server_config_strict(&ca, &cert, &key)?
    } else {
        tls::server_config(&ca, &cert, &key)?
    };
    Ok(TlsAcceptor::from(cfg))
}

pub fn serial_of(cert_pem: &str) -> Option<String> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).ok()?;
    let cert = pem.parse_x509().ok()?;
    Some(hex::encode(cert.tbs_certificate.serial.to_bytes_be()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};

    #[test]
    fn serial() {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.serial_number = Some(rcgen::SerialNumber::from_slice(&[0x12, 0x34]));
        let pem = p.self_signed(&key).unwrap().pem();
        assert_eq!(serial_of(&pem).as_deref(), Some("1234"));
    }

    #[test]
    fn junk() {
        assert_eq!(serial_of("nope"), None);
    }

    #[test]
    fn missing() {
        let err = read(Path::new("/nonexistent-dir"), CA_CERT).unwrap_err();
        assert!(err.to_string().contains("ca.pem"));
    }
}
