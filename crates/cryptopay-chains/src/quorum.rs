use std::collections::{HashMap, HashSet};
use std::future::Future;

use cryptopay_types::Chain;
use tokio::task::JoinSet;

use crate::error::ChainError;
use crate::ssrf::validate_public_url;

/// A single independent RPC / indexer endpoint belonging to a distinct infrastructure operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderEndpoint {
    pub name: String,
    pub url: String,
}

impl ProviderEndpoint {
    /// Creates an endpoint after enforcing strict pre-DNS HTTPS/WSS SSRF validation.
    pub fn new_public(name: impl Into<String>, url: impl Into<String>) -> Result<Self, ChainError> {
        let u = url.into();
        validate_public_url(&u)?;
        Ok(Self {
            name: name.into(),
            url: u,
        })
    }

    /// Creates an endpoint without URL scheme restriction — strictly for loopback mock servers in tests!
    #[cfg(test)]
    pub(crate) fn new_test_loopback(name: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            url: url.into(),
        }
    }
}

/// Independent RPC pool for one blockchain (`providers.len() >= 2` required for 2-of-N Quorum).
#[derive(Debug, Clone)]
pub struct ChainRpcPool {
    pub chain: Chain,
    pub providers: Vec<ProviderEndpoint>,
}

/// Normalizes a provider URL's hostname to lowercase without trailing DNS root dots
/// so `eth.drpc.org` and `ETH.DRPC.ORG.` collapse to the same operator identity.
fn normalized_provider_host(raw_url: &str) -> Result<String, ChainError> {
    let parsed =
        url::Url::parse(raw_url).map_err(|_| ChainError::InvalidUrl("malformed provider URL"))?;
    let host = parsed
        .host_str()
        .ok_or(ChainError::InvalidUrl("provider URL missing host"))?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(ChainError::InvalidUrl("provider URL missing host"));
    }
    Ok(host)
}

/// Computes the quorum vote deduplication key for an endpoint.
///
/// For all production (`https://`, `wss://`, or any non-loopback) endpoints, the vote key is
/// strictly the normalized hostname (ignoring port, path, case, and trailing root dot) so two
/// aliases on the same host can never forge a 2-of-N quorum. For local `http://` loopback IP
/// test mocks (`127.0.0.1:<port>`, `[::1]:<port>`), includes the port so distinct local mock
/// listeners on ephemeral ports remain distinguishable while duplicate paths on the same mock
/// server still deduplicate.
fn quorum_vote_key(raw_url: &str) -> Result<String, ChainError> {
    let parsed =
        url::Url::parse(raw_url).map_err(|_| ChainError::InvalidUrl("malformed provider URL"))?;
    let host = parsed
        .host_str()
        .ok_or(ChainError::InvalidUrl("provider URL missing host"))?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(ChainError::InvalidUrl("provider URL missing host"));
    }
    let is_loopback_ip = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        _ => false,
    };
    if parsed.scheme() == "http" && is_loopback_ip {
        let port = parsed.port_or_known_default().unwrap_or(80);
        return Ok(format!("{host}:{port}"));
    }
    Ok(host)
}

impl ChainRpcPool {
    /// Constructs a quorum pool requiring `>= 2` providers with unique names AND **distinct
    /// normalized hostnames** (`distinct_hosts.len() == providers.len()`) so a misconfiguration
    /// can never collapse 2-of-N quorum onto 1 single RPC operator.
    pub fn new(chain: Chain, providers: Vec<ProviderEndpoint>) -> Result<Self, ChainError> {
        if providers.len() < 2 {
            return Err(ChainError::CircuitOpen {
                chain,
                healthy: providers.len(),
            });
        }
        let mut distinct_names = HashSet::with_capacity(providers.len());
        let mut distinct_hosts = HashSet::with_capacity(providers.len());
        for p in &providers {
            if p.name.trim().is_empty() {
                return Err(ChainError::InvalidUrl("provider name must not be empty"));
            }
            if !distinct_names.insert(p.name.as_str()) {
                return Err(ChainError::InvalidUrl(
                    "duplicate provider name in RPC pool",
                ));
            }
            let host = normalized_provider_host(&p.url)?;
            distinct_hosts.insert(host);
        }
        if distinct_hosts.len() < 2 {
            return Err(ChainError::CircuitOpen {
                chain,
                healthy: distinct_hosts.len(),
            });
        }
        if distinct_hosts.len() != providers.len() {
            return Err(ChainError::InvalidUrl(
                "duplicate provider hostname in RPC pool",
            ));
        }
        Ok(Self { chain, providers })
    }
}

/// Returns the live-verified (`2026-11-29`) zero-API-key independent mainnet RPC pools for all 7 chains.
/// Excludes public endpoints observed broken/rate-broken during live probes (`llamarpc`, `bsc.drpc.org`, `polygon-rpc.com`).
pub fn default_mainnet_pools() -> HashMap<Chain, ChainRpcPool> {
    let entries: &[(Chain, &[(&str, &str)])] = &[
        (
            Chain::Ethereum,
            &[
                ("publicnode", "https://ethereum-rpc.publicnode.com"),
                ("onerpc", "https://1rpc.io/eth"),
                ("drpc", "https://eth.drpc.org"),
            ],
        ),
        (
            Chain::Arbitrum,
            &[
                ("arb_official", "https://arb1.arbitrum.io/rpc"),
                ("onerpc", "https://1rpc.io/arb"),
                ("publicnode", "https://arbitrum-one-rpc.publicnode.com"),
                ("drpc", "https://arbitrum.drpc.org"),
            ],
        ),
        (
            Chain::Base,
            &[
                ("publicnode", "https://base-rpc.publicnode.com"),
                ("onerpc", "https://1rpc.io/base"),
                ("base_official", "https://mainnet.base.org"),
                ("drpc", "https://base.drpc.org"),
            ],
        ),
        (
            Chain::Bsc,
            &[
                ("publicnode", "https://bsc-rpc.publicnode.com"),
                ("binance_defibit", "https://bsc-dataseed1.defibit.io"),
                ("binance_dataseed", "https://bsc-dataseed.binance.org"),
            ],
        ),
        (
            Chain::Polygon,
            &[
                ("publicnode", "https://polygon-bor-rpc.publicnode.com"),
                ("quiknode", "https://rpc-mainnet.matic.quiknode.pro"),
                ("drpc", "https://polygon.drpc.org"),
            ],
        ),
        (
            Chain::Tron,
            &[
                ("publicnode", "https://tron-rpc.publicnode.com"),
                ("tronstack", "https://api.tronstack.io"),
                ("trongrid", "https://api.trongrid.io"),
            ],
        ),
        (
            Chain::Ton,
            &[
                ("tonapi", "https://tonapi.io/v2"),
                ("toncenter_v3", "https://toncenter.com/api/v3"),
            ],
        ),
    ];

    let mut map = HashMap::with_capacity(entries.len());
    for &(chain, list) in entries {
        let providers: Vec<ProviderEndpoint> = list
            .iter()
            .filter_map(|&(n, u)| ProviderEndpoint::new_public(n, u).ok())
            .collect();
        if let Ok(pool) = ChainRpcPool::new(chain, providers) {
            map.insert(chain, pool);
        }
    }
    map
}

/// Verified consensus output returned ONLY when `>= 2` independent providers agree bit-for-bit on `value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumResult<T> {
    pub value: T,
    pub agreed_providers: Vec<String>,
}

fn finalize_quorum_failure<T>(
    buckets: &[(T, Vec<String>, HashSet<String>)],
    not_found_keys: &HashSet<String>,
    pre_invoice_keys: &HashSet<String>,
    reverted_keys: &HashSet<String>,
    fake_contract_keys: &HashSet<String>,
    error_count: usize,
) -> ChainError {
    if buckets.len() >= 2 {
        return ChainError::QuorumDisagreement;
    }
    if buckets.is_empty() {
        if not_found_keys.len() >= 2 {
            return ChainError::TxNotFound;
        }
        if pre_invoice_keys.len() >= 2 {
            return ChainError::PreInvoiceTx;
        }
        if reverted_keys.len() >= 2 {
            return ChainError::TxReverted("quorum confirmed reverted transaction".to_owned());
        }
        if fake_contract_keys.len() >= 2 {
            return ChainError::FakeContract;
        }
    }
    let max_agreed = buckets.iter().map(|(_, _, k)| k.len()).max().unwrap_or(0);
    ChainError::QuorumNotReached {
        agreed: max_agreed,
        errors: error_count,
    }
}

/// Executes `query_fn` in parallel across all independent `providers` and enforces **2-of-N Quorum**:
/// - Returns `Ok(QuorumResult)` ONLY when at least **2 distinct hosts** return equal (`Eq`) values.
/// - If `>= 2` providers succeed with **conflicting** values and no value reaches 2 agreements ->
///   returns `Err(ChainError::QuorumDisagreement)` (rogue/compromised RPC caught!).
/// - Otherwise returns `Err(ChainError::QuorumNotReached)`.
pub async fn run_quorum_2_of_n<T, F, Fut>(
    providers: &[ProviderEndpoint],
    query_fn: F,
) -> Result<QuorumResult<T>, ChainError>
where
    T: Eq + Send + 'static,
    F: Fn(ProviderEndpoint) -> Fut,
    Fut: Future<Output = Result<T, ChainError>> + Send + 'static,
{
    if providers.len() < 2 {
        return Err(ChainError::QuorumNotReached {
            agreed: 0,
            errors: 0,
        });
    }

    let mut set: JoinSet<(String, String, Result<T, ChainError>)> = JoinSet::new();
    let mut error_count = 0_usize;
    for p in providers {
        let Ok(vote_key) = quorum_vote_key(&p.url) else {
            error_count += 1;
            continue;
        };
        let ep = p.clone();
        let name = ep.name.clone();
        let fut = query_fn(ep);
        set.spawn(async move { (name, vote_key, fut.await) });
    }

    let mut buckets: Vec<(T, Vec<String>, HashSet<String>)> = Vec::new();
    let mut not_found_keys: HashSet<String> = HashSet::new();
    let mut pre_invoice_keys: HashSet<String> = HashSet::new();
    let mut reverted_keys: HashSet<String> = HashSet::new();
    let mut fake_contract_keys: HashSet<String> = HashSet::new();

    while let Some(joined) = set.join_next().await {
        let Ok((provider_name, vote_key, outcome)) = joined else {
            error_count += 1;
            continue;
        };
        match outcome {
            Ok(val) => {
                if let Some((_, names, keys)) =
                    buckets.iter_mut().find(|(existing, _, _)| *existing == val)
                {
                    if !names.contains(&provider_name) && keys.insert(vote_key) {
                        names.push(provider_name);
                    }
                    if keys.len() >= 2 {
                        set.abort_all();
                        let idx = buckets
                            .iter()
                            .position(|(_, _, k)| k.len() >= 2)
                            .unwrap_or(0);
                        let (agreed_val, mut agreed_providers, _) = buckets.swap_remove(idx);
                        agreed_providers.sort();
                        return Ok(QuorumResult {
                            value: agreed_val,
                            agreed_providers,
                        });
                    }
                } else {
                    let mut keys = HashSet::with_capacity(2);
                    keys.insert(vote_key);
                    buckets.push((val, vec![provider_name], keys));
                }
            }
            Err(ChainError::TxNotFound) => {
                error_count += 1;
                not_found_keys.insert(vote_key);
            }
            Err(ChainError::PreInvoiceTx) => {
                error_count += 1;
                pre_invoice_keys.insert(vote_key);
            }
            Err(ChainError::TxReverted(_)) => {
                error_count += 1;
                reverted_keys.insert(vote_key);
            }
            Err(ChainError::FakeContract) => {
                error_count += 1;
                fake_contract_keys.insert(vote_key);
            }
            Err(_) => {
                error_count += 1;
            }
        }
    }

    Err(finalize_quorum_failure(
        &buckets,
        &not_found_keys,
        &pre_invoice_keys,
        &reverted_keys,
        &fake_contract_keys,
        error_count,
    ))
}

/// Fail-closed per-chain circuit breaker tracking provider failures & cooldowns.
/// Automatically opens the circuit (hiding the rail for new checkouts) whenever `< 2` independent
/// providers remain healthy, while keeping existing open invoices able to retry!
#[derive(Debug, Clone)]
pub struct ChainCircuitBreaker {
    chain: Chain,
    failure_threshold: u32,
    cooldown_secs: u64,
    provider_states: HashMap<String, ProviderHealth>,
}

#[derive(Debug, Clone, Default)]
struct ProviderHealth {
    consecutive_failures: u32,
    open_until_unix: u64,
    last_latency_ms: Option<u64>,
}

impl ChainCircuitBreaker {
    pub fn new(
        chain: Chain,
        providers: &[ProviderEndpoint],
        failure_threshold: u32,
        cooldown_secs: u64,
    ) -> Self {
        let mut provider_states = HashMap::with_capacity(providers.len());
        for p in providers {
            provider_states.insert(p.name.clone(), ProviderHealth::default());
        }
        Self {
            chain,
            failure_threshold: failure_threshold.max(1),
            cooldown_secs: cooldown_secs.max(5),
            provider_states,
        }
    }

    pub fn record_success(&mut self, provider: &str) {
        self.record_success_with_latency(provider, 0);
    }

    pub fn record_success_with_latency(&mut self, provider: &str, latency_ms: u64) {
        if let Some(st) = self.provider_states.get_mut(provider) {
            st.consecutive_failures = 0;
            st.open_until_unix = 0;
            st.last_latency_ms = Some(latency_ms);
        }
    }

    /// Best observed latency (ms) across currently healthy providers on this chain.
    pub fn best_healthy_latency_ms(&self, now_unix: u64) -> Option<u64> {
        self.provider_states
            .values()
            .filter(|st| now_unix >= st.open_until_unix)
            .filter_map(|st| st.last_latency_ms)
            .min()
    }

    pub fn record_failure(&mut self, provider: &str, now_unix: u64) {
        if let Some(st) = self.provider_states.get_mut(provider) {
            st.consecutive_failures = st.consecutive_failures.saturating_add(1);
            if st.consecutive_failures >= self.failure_threshold {
                st.open_until_unix = now_unix.saturating_add(self.cooldown_secs);
            }
        }
    }

    pub fn healthy_provider_count(&self, now_unix: u64) -> usize {
        self.provider_states
            .values()
            .filter(|st| now_unix >= st.open_until_unix)
            .count()
    }

    /// Returns `Ok(())` ONLY when at least 2 independent providers are healthy (`fail-closed`).
    pub fn ensure_quorum_available(&self, now_unix: u64) -> Result<(), ChainError> {
        let healthy = self.healthy_provider_count(now_unix);
        if healthy < 2 {
            return Err(ChainError::CircuitOpen {
                chain: self.chain,
                healthy,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mainnet_pools_cover_all_7_chains_with_at_least_2_providers() {
        let pools = default_mainnet_pools();
        for chain in [
            Chain::Ethereum,
            Chain::Arbitrum,
            Chain::Base,
            Chain::Bsc,
            Chain::Polygon,
            Chain::Tron,
            Chain::Ton,
        ] {
            let pool = pools.get(&chain).expect("missing mainnet pool");
            assert!(
                pool.providers.len() >= 2,
                "{chain:?} must have >= 2 independent providers"
            );
        }

        // Duplicate hostnames collapsing quorum onto 1 operator MUST be rejected!
        let dup_host = vec![
            ProviderEndpoint::new_public("a", "https://eth.drpc.org").unwrap(),
            ProviderEndpoint::new_public("b", "https://eth.drpc.org/v2").unwrap(),
        ];
        assert!(matches!(
            ChainRpcPool::new(Chain::Ethereum, dup_host),
            Err(ChainError::CircuitOpen { healthy: 1, .. })
        ));
    }

    #[tokio::test]
    async fn quorum_rejects_rogue_rpc_disagreement_and_accepts_2_of_3_match() {
        let providers = vec![
            ProviderEndpoint::new_test_loopback("rpc_a", "http://127.0.0.1:1"),
            ProviderEndpoint::new_test_loopback("rpc_b", "http://127.0.0.1:2"),
            ProviderEndpoint::new_test_loopback("rpc_c", "http://127.0.0.1:3"),
        ];

        // 2 honest vs 1 rogue -> 2-of-3 quorum succeeds with honest value!
        let ok_res = run_quorum_2_of_n(&providers, |ep| async move {
            match ep.name.as_str() {
                "rpc_a" | "rpc_c" => Ok(10_010_000_u128),
                _ => Ok(999_999_999_u128), // Rogue RPC lies!
            }
        })
        .await
        .unwrap();
        assert_eq!(ok_res.value, 10_010_000);
        assert_eq!(ok_res.agreed_providers, vec!["rpc_a", "rpc_c"]);

        // 2 providers return conflicting values (no majority) -> QuorumDisagreement!
        let split_res = run_quorum_2_of_n(&providers[..2], |ep| async move {
            if ep.name == "rpc_a" {
                Ok(10_010_000_u128)
            } else {
                Ok(0_u128)
            }
        })
        .await;
        assert!(matches!(split_res, Err(ChainError::QuorumDisagreement)));
    }

    #[test]
    fn circuit_breaker_fails_closed_when_healthy_providers_drop_below_2() {
        let providers = vec![
            ProviderEndpoint::new_test_loopback("a", "http://127.0.0.1:1"),
            ProviderEndpoint::new_test_loopback("b", "http://127.0.0.1:2"),
        ];
        let mut cb = ChainCircuitBreaker::new(Chain::Bsc, &providers, 2, 60);
        cb.ensure_quorum_available(1000).unwrap();

        cb.record_failure("a", 1000);
        cb.ensure_quorum_available(1001).unwrap();
        cb.record_failure("a", 1002); // Threshold 2 reached -> open until 1062
        assert!(matches!(
            cb.ensure_quorum_available(1010),
            Err(ChainError::CircuitOpen { healthy: 1, .. })
        ));
        // After cooldown expires -> healthy again!
        cb.ensure_quorum_available(1062).unwrap();
    }

    #[test]
    fn pool_rejects_trailing_dot_duplicate_hosts_and_duplicate_names() {
        // 3 providers where 2 share the same host via trailing-dot / uppercase normalization -> rejected!
        let trailing_dot_pool = vec![
            ProviderEndpoint::new_public("drpc_a", "https://eth.drpc.org").unwrap(),
            ProviderEndpoint::new_public("drpc_b", "https://ETH.DRPC.ORG./v2").unwrap(),
            ProviderEndpoint::new_public("onerpc", "https://1rpc.io/eth").unwrap(),
        ];
        assert!(matches!(
            ChainRpcPool::new(Chain::Ethereum, trailing_dot_pool),
            Err(ChainError::InvalidUrl(_))
        ));

        // 2 providers with distinct hosts but duplicate provider names -> rejected!
        let dup_name_pool = vec![
            ProviderEndpoint::new_public("same_name", "https://eth.drpc.org").unwrap(),
            ProviderEndpoint::new_public("same_name", "https://1rpc.io/eth").unwrap(),
        ];
        assert!(matches!(
            ChainRpcPool::new(Chain::Ethereum, dup_name_pool),
            Err(ChainError::InvalidUrl(_))
        ));
    }

    #[tokio::test]
    async fn run_quorum_deduplicates_votes_by_normalized_host_even_with_trailing_dot_or_port() {
        // Two endpoints on the same normalized host cannot forge a 2-of-N quorum!
        let same_host_aliases = vec![
            ProviderEndpoint::new_public("alias_1", "https://eth.drpc.org").unwrap(),
            ProviderEndpoint::new_public("alias_2", "https://ETH.DRPC.ORG.:8443/v2").unwrap(),
        ];
        let res = run_quorum_2_of_n(&same_host_aliases, |_| async { Ok(42_u128) }).await;
        assert!(matches!(
            res,
            Err(ChainError::QuorumNotReached {
                agreed: 1,
                errors: 0
            })
        ));

        // Two rogue aliases on one host cannot outvote 1 honest host (must return QuorumDisagreement!)
        let sybil_pool = vec![
            ProviderEndpoint::new_public("rogue_1", "https://eth.drpc.org").unwrap(),
            ProviderEndpoint::new_public("rogue_2", "https://eth.drpc.org./alt").unwrap(),
            ProviderEndpoint::new_public("honest", "https://1rpc.io/eth").unwrap(),
        ];
        let split = run_quorum_2_of_n(&sybil_pool, |ep| async move {
            if ep.name == "honest" {
                Ok(100_u128)
            } else {
                Ok(999_u128)
            }
        })
        .await;
        assert!(matches!(split, Err(ChainError::QuorumDisagreement)));
    }
}
