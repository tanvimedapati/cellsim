use proto::ep::RegisterReply;
use proto::error::ErrorReply;
use proto::regional::{KeysetReply, KeysetReq, RegisterReq};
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
}
