use proto::ep::RegisterReply;
use proto::error::{ErrorCode, ErrorReply};
use proto::regional::{CertReply, CertReq, KeysetReply, KeysetReq, PeerInfo, PeerReq, RegisterReq};
use std::future::Future;

pub trait RegionalClient {
    fn register(
        &self,
        req: &RegisterReq,
    ) -> impl Future<Output = Result<RegisterReply, ErrorReply>> + Send;

    fn keyset(
        &self,
        req: &KeysetReq,
    ) -> impl Future<Output = Result<KeysetReply, ErrorReply>> + Send;

    fn peer(&self, _req: &PeerReq) -> impl Future<Output = Result<PeerInfo, ErrorReply>> + Send {
        async {
            Err(ErrorReply::new(
                ErrorCode::UpstreamUnavailable,
                "not supported",
            ))
        }
    }

    fn cert(&self, _req: &CertReq) -> impl Future<Output = Result<CertReply, ErrorReply>> + Send {
        async {
            Err(ErrorReply::new(
                ErrorCode::UpstreamUnavailable,
                "not supported",
            ))
        }
    }
}
