use common::sign::verify;
use proto::policy::{PolicyBundle, SignedBundle};

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    Signature,
    Body,
    Mismatch,
    Older,
}

pub struct BundleVerifier {
    public_hex: String,
}

impl BundleVerifier {
    pub fn new(public_hex: String) -> Self {
        Self { public_hex }
    }

    pub fn check(
        &self,
        tenant: &str,
        want: u64,
        signed: &SignedBundle,
    ) -> Result<PolicyBundle, VerifyError> {
        if !verify(&self.public_hex, &signed.body, &signed.sig) {
            return Err(VerifyError::Signature);
        }
        let bundle: PolicyBundle =
            serde_json::from_str(&signed.body).map_err(|_| VerifyError::Body)?;
        if bundle.tenant != tenant || bundle.ver != signed.ver {
            return Err(VerifyError::Mismatch);
        }
        if signed.ver < want {
            return Err(VerifyError::Older);
        }
        Ok(bundle)
    }
}
