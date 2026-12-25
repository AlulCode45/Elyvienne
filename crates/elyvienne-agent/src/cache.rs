use chrono::{DateTime, Duration, Utc};
use elyvienne_common::domain::KeyVersion;
use elyvienne_crypto::DataEncryptionKey;
use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub client_id: String,
    pub resource_id: String,
    pub key_version: KeyVersion,
    pub wrapped_dek_hash: [u8; 32],
}

#[derive(Clone)]
pub struct CachedAuth {
    pub dek: DataEncryptionKey,
    pub authorization_id: String,
    pub expires_at: DateTime<Utc>,
}

pub struct AuthCache {
    inner: Mutex<LruCache<CacheKey, CachedAuth>>,
    max_ttl: Duration,
}

impl AuthCache {
    pub fn new(capacity: usize, max_ttl_secs: i64) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).expect("capacity >= 1");
        Self {
            inner: Mutex::new(LruCache::new(cap)),
            max_ttl: Duration::seconds(max_ttl_secs.max(0)),
        }
    }

    pub fn get(&self, key: &CacheKey) -> Option<CachedAuth> {
        if self.max_ttl.num_seconds() <= 0 {
            return None;
        }
        let mut guard = self.inner.lock().ok()?;
        let now = Utc::now();
        if let Some(entry) = guard.get(key) {
            if entry.expires_at > now {
                return Some(entry.clone());
            }
            guard.pop(key);
        }
        None
    }

    pub fn insert(
        &self,
        key: CacheKey,
        dek: DataEncryptionKey,
        authorization_id: String,
        core_expires_at: DateTime<Utc>,
    ) {
        if self.max_ttl.num_seconds() <= 0 {
            return;
        }
        let cap_expires = Utc::now() + self.max_ttl;
        let effective_expires = core_expires_at.min(cap_expires);
        if effective_expires <= Utc::now() {
            return;
        }
        if let Ok(mut guard) = self.inner.lock() {
            guard.put(
                key,
                CachedAuth {
                    dek,
                    authorization_id,
                    expires_at: effective_expires,
                },
            );
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.clear();
        }
    }
}
