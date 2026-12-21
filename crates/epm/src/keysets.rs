use crate::ledger::KeyLedger;
use crate::regional::RegionalClient;
use crate::verify::KeyVerifier;
use eki_stub::source::KEY_LEN;
use eki_stub::wrap::KeyWrapper;
use proto::error::{ErrorCode, ErrorReply};
use proto::policy::PolicyBundle;
use proto::regional::KeysetReq;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub const MAX_SETS_IN_TTL_ON_RECOVERY: u32 = 4;
const KEYSET_RECOVERED: &str = "keyset.recovered";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub set_id: String,
    pub ttl_s: u64,
    pub generated_at: String,
    pub expires_at: String,
    pub keys_wrapped_ep: String,
}

pub struct KeysetService<R, V, L> {
    regional: R,
    verifier: V,
    ledger: L,
    cell_id: String,
    wrapper: KeyWrapper,
}

fn down(msg: &str) -> ErrorReply {
    ErrorReply::new(ErrorCode::UpstreamUnavailable, msg)
}

fn seconds_of(stamp: &str) -> Result<u64, ErrorReply> {
    let t = OffsetDateTime::parse(stamp, &Rfc3339).map_err(|_| down("bad key set time"))?;
    u64::try_from(t.unix_timestamp()).map_err(|_| down("bad key set time"))
}

impl<R, V, L> KeysetService<R, V, L>
where
    R: RegionalClient + Send + Sync,
    V: KeyVerifier + Send + Sync,
    L: KeyLedger + Send + Sync,
{
    pub async fn far_peer(
        &self,
        req: &proto::regional::PeerReq,
    ) -> Result<proto::regional::PeerInfo, ErrorReply> {
        self.regional.peer(req).await
    }

    pub async fn renew(
        &self,
        req: &proto::regional::CertReq,
    ) -> Result<proto::regional::CertReply, ErrorReply> {
        self.regional.cert(req).await
    }

    pub fn new(
        regional: R,
        verifier: V,
        ledger: L,
        cell_id: impl Into<String>,
        cell_kek: [u8; KEY_LEN],
    ) -> Self {
        Self {
            regional,
            verifier,
            ledger,
            cell_id: cell_id.into(),
            wrapper: KeyWrapper::new(cell_kek),
        }
    }

    pub async fn recover(&self, ep_id: &str, sets_in_ttl: u32) -> Result<u32, ErrorReply> {
        if sets_in_ttl >= MAX_SETS_IN_TTL_ON_RECOVERY {
            return Err(ErrorReply::new(
                ErrorCode::TooManyKeysets,
                "too many key sets lately, try again later",
            ));
        }
        let voided = self
            .ledger
            .lose_active(ep_id)
            .await
            .map_err(|e| down(&e.0))?;
        self.ledger
            .audit(ep_id, KEYSET_RECOVERED, &voided.to_string())
            .await
            .map_err(|e| down(&e.0))?;
        Ok(voided)
    }

    pub async fn standing(
        &self,
        ep_id: &str,
        bundle: &PolicyBundle,
        now_s: u64,
    ) -> Result<(u32, bool), ErrorReply> {
        let since = now_s.saturating_sub(bundle.keys.ttl_s);
        let sets = self
            .ledger
            .sets_since(ep_id, since)
            .await
            .map_err(|e| down(&e.0))?;
        let latest = self
            .ledger
            .latest_set(ep_id)
            .await
            .map_err(|e| down(&e.0))?;
        let Some(latest) = latest else {
            return Ok((sets, true));
        };
        if !latest.active || latest.expires_at_s <= now_s {
            return Ok((sets, true));
        }
        let left = self
            .ledger
            .keys_left(&latest.set_id)
            .await
            .map_err(|e| down(&e.0))?;
        Ok((sets, left <= bundle.keys.threshold))
    }

    pub async fn issue(
        &self,
        ep_id: &str,
        tenant: &str,
        bundle: &PolicyBundle,
    ) -> Result<Issued, ErrorReply> {
        let req = KeysetReq {
            cell: self.cell_id.clone(),
            tenant: tenant.to_string(),
            ep_id: ep_id.to_string(),
            count: bundle.keys.set_size,
            ttl_s: bundle.keys.ttl_s,
        };
        let reply = self.regional.keyset(&req).await?;
        let wrapped = hex::decode(&reply.keys_wrapped_cell).map_err(|_| down("bad key wrap"))?;
        let keys = self
            .wrapper
            .unwrap(&wrapped)
            .ok_or_else(|| down("key wrap did not open"))?;
        if keys.len() != bundle.keys.set_size as usize {
            return Err(down("wrong number of keys"));
        }
        let issued = seconds_of(&reply.generated_at)?;
        let expires = seconds_of(&reply.expires_at)?;
        if expires <= issued {
            return Err(down("key set already expired"));
        }
        self.ledger
            .store_set(ep_id, &reply.set_id, bundle.keys.set_size, issued, expires)
            .await
            .map_err(|e| down(&e.0))?;
        self.verifier.install(
            &reply.set_id,
            keys.iter().map(|k| k.to_vec()).collect(),
            reply.ttl_s,
        );
        if !self
            .verifier
            .publish(&reply.set_id, &wrapped, reply.ttl_s)
            .await
        {
            return Err(down("key share failed"));
        }
        self.ledger
            .audit(ep_id, "keyset.issued", &reply.set_id)
            .await
            .map_err(|e| down(&e.0))?;
        Ok(Issued {
            set_id: reply.set_id,
            ttl_s: reply.ttl_s,
            generated_at: reply.generated_at,
            expires_at: reply.expires_at,
            keys_wrapped_ep: reply.keys_wrapped_ep,
        })
    }
}
