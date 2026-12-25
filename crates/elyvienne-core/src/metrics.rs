use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct CoreMetrics {
    pub auth_allow_total: AtomicU64,
    pub auth_deny_total: AtomicU64,
    pub replay_rejected_total: AtomicU64,
    pub key_rotations_total: AtomicU64,
    pub client_revocations_total: AtomicU64,
}

impl CoreMetrics {
    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP elyvienne_core_auth_allow_total Total authorized decryption requests\n\
             # TYPE elyvienne_core_auth_allow_total counter\n\
             elyvienne_core_auth_allow_total {}\n\
             # HELP elyvienne_core_auth_deny_total Total denied decryption or authentication requests\n\
             # TYPE elyvienne_core_auth_deny_total counter\n\
             elyvienne_core_auth_deny_total {}\n\
             # HELP elyvienne_core_replay_rejected_total Total requests rejected by replay protection\n\
             # TYPE elyvienne_core_replay_rejected_total counter\n\
             elyvienne_core_replay_rejected_total {}\n\
             # HELP elyvienne_core_key_rotations_total Total client KEK rotations performed\n\
             # TYPE elyvienne_core_key_rotations_total counter\n\
             elyvienne_core_key_rotations_total {}\n\
             # HELP elyvienne_core_client_revocations_total Total permanent client revocations performed\n\
             # TYPE elyvienne_core_client_revocations_total counter\n\
             elyvienne_core_client_revocations_total {}\n",
            self.auth_allow_total.load(Ordering::Relaxed),
            self.auth_deny_total.load(Ordering::Relaxed),
            self.replay_rejected_total.load(Ordering::Relaxed),
            self.key_rotations_total.load(Ordering::Relaxed),
            self.client_revocations_total.load(Ordering::Relaxed),
        )
    }
}
