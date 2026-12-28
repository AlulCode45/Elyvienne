use crate::db::CoreRepository;
use crate::metrics::CoreMetrics;
use crate::ratelimit::RateLimiter;
use crate::replay::ReplayCache;
use elyvienne_common::api::RevocationEvent;
use elyvienne_crypto::{MasterKey, SigningKeyPair};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

pub struct CoreState {
    pub repo: CoreRepository,
    pub master_key: MasterKey,
    pub core_signing_key: SigningKeyPair,
    pub admin_token: Zeroizing<String>,
    pub replay_cache: ReplayCache,
    pub rate_limiter: RateLimiter,
    pub auth_lease_secs: i64,
    pub require_mtls: bool,
    pub metrics: CoreMetrics,
    pub revocation_tx: broadcast::Sender<RevocationEvent>,
}

impl CoreState {
    pub fn new_revocation_channel() -> broadcast::Sender<RevocationEvent> {
        let (tx, _) = broadcast::channel(256);
        tx
    }
}
