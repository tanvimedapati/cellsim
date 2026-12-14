use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;

pub fn names(csr_pem: &str, ep: &str) -> bool {
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(csr_pem.as_bytes()) else {
        return false;
    };
    let Ok((_, csr)) = X509CertificationRequest::from_der(&pem.contents) else {
        return false;
    };
    let cn = csr
        .certification_request_info
        .subject
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok().map(str::to_string));
    cn.as_deref() == Some(ep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, KeyPair};

    fn csr_for(cn: &str) -> String {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.serialize_request(&key).unwrap().pem().unwrap()
    }

    #[test]
    fn same() {
        assert!(names(&csr_for("ep-0001"), "ep-0001"));
    }

    #[test]
    fn other() {
        assert!(!names(&csr_for("ep-0002"), "ep-0001"));
    }

    #[test]
    fn junk() {
        assert!(!names("not a csr", "ep-0001"));
    }
}
