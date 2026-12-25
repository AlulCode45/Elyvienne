use crate::db::CoreRepository;
use crate::metrics::CoreMetrics;
use crate::replay::ReplayCache;
use elyvienne_crypto::{MasterKey, SigningKeyPair};
use zeroize::Zeroizing;

pub struct CoreState {
    pub repo: CoreRepository,
    pub master_key: MasterKey,
    pub core_signing_key: SigningKeyPair,
    pub admin_token: Zeroizing<String>,
    pub replay_cache: ReplayCache,
    pub auth_lease_secs: i64,
    pub require_mtls: bool,
    pub metrics: CoreMetrics,
}
