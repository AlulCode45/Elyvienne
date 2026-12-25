use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct AgentMetrics {
    pub requests_total: AtomicU64,
    pub cache_hits_total: AtomicU64,
    pub cache_misses_total: AtomicU64,
    pub fail_closed_total: AtomicU64,
    pub bytes_decrypted_total: AtomicU64,
}

impl AgentMetrics {
    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP elyvienne_agent_requests_total Total protected resource requests handled\n\
             # TYPE elyvienne_agent_requests_total counter\n\
             elyvienne_agent_requests_total {}\n\
             # HELP elyvienne_agent_cache_hits_total Total authorization cache hits\n\
             # TYPE elyvienne_agent_cache_hits_total counter\n\
             elyvienne_agent_cache_hits_total {}\n\
             # HELP elyvienne_agent_cache_misses_total Total authorization cache misses\n\
             # TYPE elyvienne_agent_cache_misses_total counter\n\
             elyvienne_agent_cache_misses_total {}\n\
             # HELP elyvienne_agent_fail_closed_total Total requests rejected fail-closed\n\
             # TYPE elyvienne_agent_fail_closed_total counter\n\
             elyvienne_agent_fail_closed_total {}\n\
             # HELP elyvienne_agent_bytes_decrypted_total Total plaintext bytes verified and decrypted in memory\n\
             # TYPE elyvienne_agent_bytes_decrypted_total counter\n\
             elyvienne_agent_bytes_decrypted_total {}\n",
            self.requests_total.load(Ordering::Relaxed),
            self.cache_hits_total.load(Ordering::Relaxed),
            self.cache_misses_total.load(Ordering::Relaxed),
            self.fail_closed_total.load(Ordering::Relaxed),
            self.bytes_decrypted_total.load(Ordering::Relaxed),
        )
    }
}
