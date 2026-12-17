use crate::notify::Notify;
use crate::store::{BundleStore, StoreError};
use crate::verify::{BundleVerifier, VerifyError};
use common::client::HttpClient;
use common::metrics::{Dir, Meter, ERROR, OK};
use proto::error::{ErrorCode, ErrorReply};
use proto::policy::SignedBundle;
use proto::regional::{PolicyNotice, BUNDLE_KEY_PREFIX, POLICY_CHANNEL_PREFIX, RCP_POLICY};
use std::sync::Arc;

const FETCH: &str = "policy.fetch";
const HTTP_OK: u16 = 200;

pub struct BundleSync<N> {
    rcp: HttpClient,
    verifier: BundleVerifier,
    store: Arc<BundleStore>,
    notify: N,
    meter: Meter,
}

fn refuse(code: ErrorCode, why: impl ToString) -> ErrorReply {
    ErrorReply::new(code, why.to_string())
}

impl<N: Notify> BundleSync<N> {
    pub fn new(
        rcp: HttpClient,
        verifier: BundleVerifier,
        store: Arc<BundleStore>,
        notify: N,
    ) -> Self {
        Self {
            rcp,
            verifier,
            store,
            notify,
            meter: Meter::new(crate::MODULE),
        }
    }

    async fn fetch(&self, tenant: &str) -> Result<SignedBundle, ErrorReply> {
        self.meter.request(FETCH, Dir::Fwd, OK);
        let raw = self
            .rcp
            .get(&format!("{RCP_POLICY}/{tenant}"))
            .await
            .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e))?;
        let ok = raw.status == HTTP_OK;
        self.meter
            .request(FETCH, Dir::FwdReply, if ok { OK } else { ERROR });
        if !ok {
            return Err(refuse(
                ErrorCode::UpstreamUnavailable,
                format!("policy fetch answered {}", raw.status),
            ));
        }
        serde_json::from_slice(&raw.body).map_err(|e| refuse(ErrorCode::PolicyStale, e))
    }

    pub async fn restore(&self) -> Result<usize, ErrorReply> {
        let mut restored = 0;
        for held in self.store.all() {
            let tenant = held.bundle.tenant.clone();
            let key = format!("{BUNDLE_KEY_PREFIX}{tenant}");
            let present = self
                .notify
                .has(&key)
                .await
                .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e.0))?;
            if present {
                continue;
            }
            let text = serde_json::to_string(&held.signed)
                .map_err(|e| refuse(ErrorCode::Overloaded, e))?;
            self.notify
                .store(&key, &text)
                .await
                .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e.0))?;
            let notice = serde_json::to_string(&PolicyNotice {
                ver: held.signed.ver,
            })
            .map_err(|e| refuse(ErrorCode::Overloaded, e))?;
            self.notify
                .publish(&format!("{POLICY_CHANNEL_PREFIX}{tenant}"), &notice)
                .await
                .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e.0))?;
            restored += 1;
        }
        Ok(restored)
    }

    pub async fn pull(&self, tenant: &str, want: u64) -> Result<u64, ErrorReply> {
        if self.store.ver(tenant).is_some_and(|v| v >= want) {
            return Ok(self.store.ver(tenant).unwrap_or(want));
        }
        let signed = self.fetch(tenant).await?;
        self.verifier
            .check(tenant, want, &signed)
            .map_err(|e: VerifyError| refuse(ErrorCode::PolicyStale, format!("{e:?}")))?;
        let ver = signed.ver;
        let text = serde_json::to_string(&signed).map_err(|e| refuse(ErrorCode::Overloaded, e))?;
        let fresh = self.store.put(signed).await.map_err(|e| match e {
            StoreError::Older => refuse(ErrorCode::PolicyStale, "older than stored"),
            other => refuse(ErrorCode::UpstreamUnavailable, format!("{other:?}")),
        })?;
        if fresh {
            self.notify
                .store(&format!("{BUNDLE_KEY_PREFIX}{tenant}"), &text)
                .await
                .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e.0))?;
            let notice = serde_json::to_string(&PolicyNotice { ver })
                .map_err(|e| refuse(ErrorCode::Overloaded, e))?;
            self.notify
                .publish(&format!("{POLICY_CHANNEL_PREFIX}{tenant}"), &notice)
                .await
                .map_err(|e| refuse(ErrorCode::UpstreamUnavailable, e.0))?;
        }
        Ok(ver)
    }
}
