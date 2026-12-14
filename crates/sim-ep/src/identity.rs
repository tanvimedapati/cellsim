use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

pub struct Identity {
    pub csr_pem: String,
    pub key_pem: String,
}

pub fn new_identity() -> Result<Identity, rcgen::Error> {
    let key = KeyPair::generate()?;
    let params = CertificateParams::new(Vec::<String>::new())?;
    let csr_pem = params.serialize_request(&key)?.pem()?;
    Ok(Identity {
        csr_pem,
        key_pem: key.serialize_pem(),
    })
}

pub fn new_identity_for(ep_id: &str) -> Result<Identity, rcgen::Error> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, ep_id);
    let csr_pem = params.serialize_request(&key)?.pem()?;
    Ok(Identity {
        csr_pem,
        key_pem: key.serialize_pem(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh() {
        let a = new_identity().unwrap();
        let b = new_identity().unwrap();
        assert!(a.csr_pem.contains("CERTIFICATE REQUEST"));
        assert!(a.key_pem.contains("PRIVATE KEY"));
        assert_ne!(a.key_pem, b.key_pem);
    }

    #[test]
    fn named() {
        let a = new_identity_for("ep-0007").unwrap();
        assert!(a.csr_pem.contains("CERTIFICATE REQUEST"));
        assert_ne!(a.csr_pem, new_identity_for("ep-0008").unwrap().csr_pem);
    }
}
