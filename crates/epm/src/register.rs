use crate::regional::RegionalClient;
use proto::ep::{RegisterReply, RegisterRequest};
use proto::error::ErrorReply;
use proto::regional::RegisterReq;

pub struct RegisterHandler<R> {
    regional: R,
    cell_id: String,
}

impl<R: RegionalClient> RegisterHandler<R> {
    pub fn new(regional: R, cell_id: impl Into<String>) -> Self {
        Self {
            regional,
            cell_id: cell_id.into(),
        }
    }

    pub async fn register(&self, req: RegisterRequest) -> Result<RegisterReply, ErrorReply> {
        let fwd = RegisterReq {
            cell: self.cell_id.clone(),
            token: req.token,
            csr: req.csr,
            device: req.device,
        };
        self.regional.register(&fwd).await
    }
}
