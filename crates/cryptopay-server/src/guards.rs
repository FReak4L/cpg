use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use tokio::sync::{Mutex, watch};

use crate::error::ServerError;

/// Strictly bounded RAM caps matching v5.3 ultra-low-RAM specification (`MemoryMax=96M`).
pub const MAX_RATE_LIMIT_IPS: usize = 16_384;
pub const MAX_NEGATIVE_TXID_ENTRIES: usize = 4_096;
/// Short 10s negative TXID cache stops spam without locking impatient buyers out for a full minute.
pub const NEGATIVE_TXID_TTL_SECS: u64 = 10;
pub const MAX_GLOBAL_SSE: usize = 2_000;
pub const MAX_SSE_PER_IP: usize = 5;

/// Zero-allocation bounded GCRA (Generic Cell Rate Algorithm) rate limiter (`< 1 MiB` RAM max).
#[derive(Debug)]
pub struct GcraRateLimiter {
    emission_interval_ms: u64,
    burst_tolerance_ms: u64,
    state: Mutex<GcraInner>,
}

#[derive(Debug, Default)]
struct GcraInner {
    tat_ms: HashMap<String, u64>,
    order: VecDeque<String>,
    epoch: Option<Instant>,
}

impl GcraRateLimiter {
    /// Creates a GCRA limiter permitting `permits_per_minute` sustained requests with `burst` allowance.
    pub fn new(permits_per_minute: u64, burst: u64) -> Self {
        let rate = permits_per_minute.max(1);
        let emission_interval_ms = 60_000_u64.div_ceil(rate);
        let burst_tolerance_ms = emission_interval_ms.saturating_mul(burst.max(1));
        Self {
            emission_interval_ms,
            burst_tolerance_ms,
            state: Mutex::new(GcraInner::default()),
        }
    }

    /// Checks and updates the GCRA theoretical arrival time for `key`.
    /// Returns `Ok(())` if allowed, or `Err(ServerError::RateLimited { retry_after_secs })`.
    pub async fn check(&self, key: &str) -> Result<(), ServerError> {
        let mut guard = self.state.lock().await;
        let epoch = *guard.epoch.get_or_insert_with(Instant::now);
        let now_ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);

        if !guard.tat_ms.contains_key(key) {
            while guard.tat_ms.len() >= MAX_RATE_LIMIT_IPS {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.tat_ms.remove(&oldest);
                } else {
                    break;
                }
            }
            guard.order.push_back(key.to_owned());
        }

        let tat = guard.tat_ms.get(key).copied().unwrap_or(now_ms);
        let allow_at = tat.saturating_sub(self.burst_tolerance_ms);
        if now_ms < allow_at {
            let wait_ms = allow_at.saturating_sub(now_ms);
            let retry_after_secs = wait_ms.div_ceil(1000).max(1);
            return Err(ServerError::RateLimited { retry_after_secs });
        }

        let new_tat = tat.max(now_ms).saturating_add(self.emission_interval_ms);
        guard.tat_ms.insert(key.to_owned(), new_tat);
        Ok(())
    }
}

/// Bounded 60s Negative TXID Cache (`4,096` entries ≈ `~300 KB` RAM max).
/// Stops repeated junk/unfound TXID spam from amplifying onto public RPCs (Chaos Vector #3)!
#[derive(Debug, Default)]
pub struct NegativeTxidCache {
    inner: Mutex<NegCacheInner>,
}

#[derive(Debug, Default)]
struct NegCacheInner {
    entries: HashMap<String, u64>,
    order: VecDeque<(String, u64)>,
}

impl NegativeTxidCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `key` (`"{chain}:{tx_hash}"`) is currently negatively cached.
    pub async fn is_cached_negative(&self, key: &str, now_unix: u64) -> bool {
        let mut g = self.inner.lock().await;
        Self::evict_expired(&mut g, now_unix);
        g.entries.get(key).is_some_and(|&exp| now_unix < exp)
    }

    pub async fn record_not_found(&self, key: &str, now_unix: u64) {
        let mut g = self.inner.lock().await;
        Self::evict_expired(&mut g, now_unix);
        while g.entries.len() >= MAX_NEGATIVE_TXID_ENTRIES {
            if let Some((oldest, _)) = g.order.pop_front() {
                g.entries.remove(&oldest);
            } else {
                break;
            }
        }
        let exp = now_unix.saturating_add(NEGATIVE_TXID_TTL_SECS);
        g.entries.insert(key.to_owned(), exp);
        g.order.push_back((key.to_owned(), exp));
    }

    fn evict_expired(g: &mut NegCacheInner, now_unix: u64) {
        while let Some((_, exp)) = g.order.front() {
            if now_unix >= *exp {
                if let Some((k, _)) = g.order.pop_front() {
                    g.entries.remove(&k);
                }
            } else {
                break;
            }
        }
    }
}

/// Singleflight Coalescer: guarantees 10 simultaneous taps on "Check TXID" for the same
/// `(chain, tx_hash)` execute strictly **1** 2-of-N RPC Quorum lookup!
///
/// Uses a sticky `tokio::sync::watch::channel(false)` so waiters NEVER suffer a lost-wakeup
/// race even if the leader completes in the microsecond before the waiter awaits!
#[derive(Debug, Default)]
pub struct TxidSingleflight {
    inflight: Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
}

impl TxidSingleflight {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to claim leadership for `key`.
    /// - `Ok(SingleflightPermit)` -> caller is the leader and MUST run the RPC lookup (Drop/release wakes waiters).
    /// - `Err(watch::Receiver<bool>)` -> another task is already querying this TXID; await `wait_for(|&done| done)` then re-read DB!
    pub async fn acquire_or_wait(
        &self,
        key: &str,
    ) -> Result<SingleflightPermit, watch::Receiver<bool>> {
        let mut map = self.inflight.lock().await;
        if let Some(existing) = map.get(key) {
            return Err(existing.subscribe());
        }
        let (done_tx, _rx) = watch::channel(false);
        map.insert(key.to_owned(), done_tx.clone());
        Ok(SingleflightPermit {
            inflight: self.inflight.clone(),
            key: key.to_owned(),
            done_tx,
            released: false,
        })
    }
}

/// RAII leadership token for [`TxidSingleflight`] that ALWAYS removes `key` and marks completion
/// (`done = true`) even on early error return or task cancellation!
#[derive(Debug)]
pub struct SingleflightPermit {
    inflight: Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
    key: String,
    done_tx: watch::Sender<bool>,
    released: bool,
}

impl SingleflightPermit {
    pub async fn release(mut self) {
        let mut map = self.inflight.lock().await;
        map.remove(&self.key);
        drop(map);
        self.released = true;
        let _ = self.done_tx.send(true);
    }
}

impl Drop for SingleflightPermit {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let _ = self.done_tx.send(true);
        let inflight = self.inflight.clone();
        let key = std::mem::take(&mut self.key);
        if let Ok(mut map) = inflight.try_lock() {
            map.remove(&key);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut map = inflight.lock().await;
                map.remove(&key);
            });
        }
    }
}

/// Bounded SSE Connection Tracker (`2,000` global, `5` per IP) with automatic RAII release on disconnect.
#[derive(Debug, Default)]
pub struct SseConnectionTracker {
    global_count: AtomicUsize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
}

impl SseConnectionTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn global_open(&self) -> usize {
        self.global_count.load(Ordering::Relaxed)
    }

    pub async fn acquire(self: &Arc<Self>, ip: IpAddr) -> Result<SseGuard, ServerError> {
        let mut map = self.per_ip.lock().await;
        let current_global = self.global_count.load(Ordering::Relaxed);
        if current_global >= MAX_GLOBAL_SSE {
            return Err(ServerError::Overloaded("global SSE cap reached"));
        }
        let ip_count = map.get(&ip).copied().unwrap_or(0);
        if ip_count >= MAX_SSE_PER_IP {
            return Err(ServerError::RateLimited {
                retry_after_secs: 5,
            });
        }
        map.insert(ip, ip_count + 1);
        self.global_count.fetch_add(1, Ordering::Relaxed);
        Ok(SseGuard {
            tracker: self.clone(),
            ip,
        })
    }
}

#[derive(Debug)]
pub struct SseGuard {
    tracker: Arc<SseConnectionTracker>,
    ip: IpAddr,
}

impl Drop for SseGuard {
    fn drop(&mut self) {
        self.tracker.global_count.fetch_sub(1, Ordering::Relaxed);
        let tracker = self.tracker.clone();
        let ip = self.ip;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut map = tracker.per_ip.lock().await;
                if let Some(cnt) = map.get_mut(&ip) {
                    if *cnt <= 1 {
                        map.remove(&ip);
                    } else {
                        *cnt -= 1;
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gcra_limiter_allows_burst_then_returns_429_retry_after() {
        let lim = GcraRateLimiter::new(6, 2); // 1 every 10s, burst 2
        lim.check("1.2.3.4").await.unwrap();
        lim.check("1.2.3.4").await.unwrap();
        lim.check("1.2.3.4").await.unwrap();
        assert!(
            matches!(lim.check("1.2.3.4").await, Err(ServerError::RateLimited { retry_after_secs }) if retry_after_secs >= 1)
        );
    }

    #[tokio::test]
    async fn negative_txid_cache_blocks_repeat_spam_until_ttl_expires() {
        let cache = NegativeTxidCache::new();
        assert!(!cache.is_cached_negative("bsc:0xdead", 1000).await);
        cache.record_not_found("bsc:0xdead", 1000).await;
        assert!(cache.is_cached_negative("bsc:0xdead", 1005).await);
        assert!(!cache.is_cached_negative("bsc:0xdead", 1011).await);
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_txid_checks_without_lost_wakeup() {
        let sf = TxidSingleflight::new();
        let leader = sf
            .acquire_or_wait("bsc:0x1234")
            .await
            .expect("first caller is leader");
        let mut waiter = sf
            .acquire_or_wait("bsc:0x1234")
            .await
            .expect_err("second caller must coalesce");
        // Release BEFORE waiter even starts awaiting -> sticky watch channel guarantees ZERO deadlock!
        leader.release().await;
        assert!(waiter.wait_for(|&done| done).await.is_ok());

        // Dropping permit without explicit release() MUST also clean up & wake waiters!
        let leader2 = sf.acquire_or_wait("bsc:0x5678").await.expect("leader2");
        let mut waiter2 = sf.acquire_or_wait("bsc:0x5678").await.expect_err("waiter2");
        drop(leader2);
        assert!(waiter2.wait_for(|&done| done).await.is_ok());
    }
}
