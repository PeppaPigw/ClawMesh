// SPDX-License-Identifier: MIT

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use dashmap::DashMap;
use tokio::sync::Mutex;

#[derive(Debug)]
pub struct PairRateLimiter {
    window_ms: AtomicU64,
    capacity: AtomicUsize,
    buckets: DashMap<IpAddr, Arc<Mutex<VecDeque<Instant>>>>,
}

impl PairRateLimiter {
    pub fn new(capacity: usize, window: Duration) -> Self {
        Self {
            window_ms: AtomicU64::new(window.as_millis().min(u64::MAX as u128) as u64),
            capacity: AtomicUsize::new(capacity.max(1)),
            buckets: DashMap::new(),
        }
    }

    pub fn update_limits(&self, capacity: usize, window: Duration) {
        self.capacity.store(capacity.max(1), Ordering::Relaxed);
        self.window_ms.store(
            window.as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }

    pub fn spawn_cleanup(limiter: Arc<Self>, interval: Duration) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                limiter.purge_expired_buckets();
            }
        });
    }

    fn purge_expired_buckets(&self) {
        let now = Instant::now();
        let window = Duration::from_millis(self.window_ms.load(Ordering::Relaxed));
        let mut remove: Vec<IpAddr> = Vec::new();

        for ent in self.buckets.iter() {
            let ip = *ent.key();
            let bucket = ent.value();

            // Only remove buckets that are not currently referenced by any in-flight
            // request handler. This prevents detaching a bucket that a concurrent
            // `try_acquire` has already cloned.
            if Arc::strong_count(bucket) != 1 {
                continue;
            }

            let Ok(mut guard) = bucket.try_lock() else {
                continue;
            };
            purge_expired(&mut guard, window, now);
            if guard.is_empty() && Arc::strong_count(bucket) == 1 {
                remove.push(ip);
            }
        }

        for ip in remove {
            let _ = self.buckets.remove(&ip);
        }
    }

    /// Attempts to consume one slot in the sliding window.
    /// Returns `true` when the request is allowed.
    pub async fn try_acquire(&self, ip: Option<IpAddr>) -> bool {
        use dashmap::mapref::entry::Entry;

        let ip = ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let bucket = match self.buckets.entry(ip) {
            Entry::Occupied(entry) => Arc::clone(entry.get()),
            Entry::Vacant(entry) => {
                let bucket = Arc::new(Mutex::new(VecDeque::new()));
                entry.insert(Arc::clone(&bucket));
                bucket
            }
        };

        let mut guard = bucket.lock().await;
        let now = Instant::now();
        let window = Duration::from_millis(self.window_ms.load(Ordering::Relaxed));
        purge_expired(&mut guard, window, now);

        let capacity = self.capacity.load(Ordering::Relaxed);
        if guard.len() >= capacity {
            return false;
        }

        guard.push_back(now);
        true
    }
}

fn purge_expired(bucket: &mut VecDeque<Instant>, window: Duration, now: Instant) {
    while let Some(&front) = bucket.front() {
        if now.duration_since(front) > window {
            bucket.pop_front();
        } else {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use super::PairRateLimiter;
    use tokio::time::sleep;

    #[tokio::test]
    async fn limiter_blocks_when_capacity_reached() {
        let limiter = PairRateLimiter::new(2, Duration::from_millis(100));
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(limiter.try_acquire(Some(ip)).await);
        assert!(limiter.try_acquire(Some(ip)).await);
        assert!(!limiter.try_acquire(Some(ip)).await);
        sleep(Duration::from_millis(150)).await;
        assert!(limiter.try_acquire(Some(ip)).await);
    }

    #[tokio::test]
    async fn limiter_is_per_ip() {
        let limiter = PairRateLimiter::new(1, Duration::from_millis(100));
        let ip1 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        assert!(limiter.try_acquire(Some(ip1)).await);
        assert!(!limiter.try_acquire(Some(ip1)).await);
        assert!(limiter.try_acquire(Some(ip2)).await);
    }

    #[tokio::test]
    async fn limiter_cleanup_removes_idle_buckets() {
        let limiter = std::sync::Arc::new(PairRateLimiter::new(1, Duration::from_millis(50)));
        let ip1 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        assert!(limiter.try_acquire(Some(ip1)).await);
        assert!(limiter.try_acquire(Some(ip2)).await);
        assert_eq!(limiter.buckets.len(), 2);

        sleep(Duration::from_millis(80)).await;
        limiter.purge_expired_buckets();
        assert_eq!(limiter.buckets.len(), 0);
    }
}
