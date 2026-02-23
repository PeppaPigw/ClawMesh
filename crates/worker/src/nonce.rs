// SPDX-License-Identifier: MIT

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;

#[derive(Debug)]
pub struct NonceStore {
    ttl: Duration,
    seen: DashMap<String, Instant>,
}

impl NonceStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            seen: DashMap::new(),
        }
    }

    pub fn check_and_store(&self, fingerprint: &str, nonce: &str) -> Result<(), String> {
        use dashmap::mapref::entry::Entry;

        let key = format!("{fingerprint}:{nonce}");
        let now = Instant::now();

        if self.seen.len() > 200_000 {
            self.purge_expired(now);
        }

        match self.seen.entry(key) {
            Entry::Occupied(mut entry) => {
                let first_seen = *entry.get();
                if now.duration_since(first_seen) <= self.ttl {
                    return Err("nonce reuse detected (possible replay attack)".to_string());
                }
                *entry.get_mut() = now;
            }
            Entry::Vacant(v) => {
                v.insert(now);
            }
        }
        Ok(())
    }

    pub fn spawn_cleanup(store: Arc<Self>, interval: Duration) {
        if interval.is_zero() {
            return;
        }
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                store.purge_expired(Instant::now());
            }
        });
    }

    fn purge_expired(&self, now: Instant) {
        let ttl = self.ttl;
        self.seen.retain(|_, v| now.duration_since(*v) <= ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_reuse_is_rejected() {
        let store = NonceStore::new(Duration::from_secs(60));
        store.check_and_store("FP", "N1").unwrap();
        assert!(store.check_and_store("FP", "N1").is_err());
        store.check_and_store("FP", "N2").unwrap();
        store.check_and_store("FP2", "N1").unwrap();
    }

    #[test]
    fn expired_nonce_can_be_reused_after_purge() {
        let store = NonceStore::new(Duration::from_millis(10));
        store.check_and_store("FP", "EXPIRED").unwrap();
        std::thread::sleep(Duration::from_millis(30));
        store.purge_expired(Instant::now());
        assert!(store.check_and_store("FP", "EXPIRED").is_ok());
    }
}
