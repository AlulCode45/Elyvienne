use crate::error::CoreError;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Mutex;

pub const DEFAULT_RATE_LIMIT_PER_MIN: u64 = 1_000;
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: i64 = 60;
pub const DEFAULT_RATE_LIMIT_MAX_BUCKETS: usize = 50_000;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    window_start: i64,
    count: u64,
}

#[derive(Debug)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
    limit: u64,
    window_secs: i64,
    max_buckets: usize,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_RATE_LIMIT_PER_MIN, DEFAULT_RATE_LIMIT_WINDOW_SECS)
    }
}

impl RateLimiter {
    pub fn new(limit: u64, window_secs: i64) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            limit,
            window_secs: window_secs.max(1),
            max_buckets: DEFAULT_RATE_LIMIT_MAX_BUCKETS,
        }
    }

    pub fn check(&self, key: &str) -> Result<(), CoreError> {
        if self.limit == 0 {
            return Ok(());
        }
        let now = Utc::now().timestamp();
        let mut guard = self
            .buckets
            .lock()
            .map_err(|_| CoreError::Internal("rate limiter mutex poisoned".to_string()))?;

        if guard.len() >= self.max_buckets {
            guard.retain(|_, b| now - b.window_start < self.window_secs);
        }

        let entry = guard.entry(key.to_string()).or_insert(Bucket {
            window_start: now,
            count: 0,
        });

        if now - entry.window_start >= self.window_secs {
            entry.window_start = now;
            entry.count = 0;
        }

        if entry.count >= self.limit {
            return Err(CoreError::too_many_requests(
                "RATE_LIMIT_EXCEEDED",
                "client request rate limit exceeded",
            ));
        }

        entry.count += 1;
        Ok(())
    }
}
