//! v5.4 / v0.1.4 Background Financial & Security Automation Loops:
//! 1. **Expiry Sweeper (`15s`):** expires stale invoices so unique-amount slots release immediately.
//! 2. **Demand-Only Address-Cursor On-Chain Poller (`12s`):** polls ONLY addresses with active
//!    unpaid/underpaid/grace invoices (`0` RPC traffic when idle!), grouped by `(chain, deposit_address)`
//!    with persisted `chain_scan_cursors`, safe `<=1000`-block EVM log chunking, TRON TRC-20 + TRX
//!    auto-discovery, and TON Jetton + native TON (`limit=50`) auto-discovery. Verifies every candidate
//!    via strict 2-of-N Quorum and settles via the exact same Post-Deposit AML Risk Gate.
//! 3. **Post-Confirmation Reorg Monitor (`60s`):** re-checks confirmed high-value (`>= $500`, `< 15m`)
//!    blocks via 2-of-N Quorum; on confirmed reorg transitions to `reorged_hold` + `reorg_suspense` ledger reversal.
//! 4. **Permissive Threat-Feed Syncer (`6h`):** streams strictly MIT/Unlicense/Public feeds (`<= 5 MiB`),
//!    upserts to PG16, and atomically swaps the `256 KiB` `ArcSwap<ThreatBloom>`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use cryptopay_chains::{
    ERC20_TRANSFER_TOPIC0, EvmInvoiceTarget, MAX_RPC_RESPONSE_BYTES, canonicalize_ton_hash,
    fetch_and_verify_evm_tx, fetch_and_verify_ton_jetton_tx, fetch_and_verify_ton_native_tx,
    fetch_and_verify_tron_tx, read_bounded_json, verify_block_still_canonical,
};
use cryptopay_risk::{
    DEFAULT_PERMISSIVE_FEEDS, FeedFetchOutcome, MAX_FEED_BYTES, fetch_bounded_bytes_with_etag,
    parse_feed_bytes,
};
use cryptopay_types::{Asset, Chain, EvmAddress, PaymentRail, TonAddress, TronAddress};
use serde_json::json;
use time::OffsetDateTime;

use crate::error::ServerError;
use crate::repo::{self, ChainScanCursor, IncomingSettlement, InvoiceRow};
use crate::risk_gate::screen_and_settle_transfer;
use crate::routes::{
    CLOCK_SKEW_GRACE_SECS, broadcast_settled_parent_if_any, broadcast_snapshot,
    build_checkout_snapshot, parse_asset_str, parse_chain_str,
};
use crate::state::AppState;

/// Minimum invoice value (`$500` = `50_000` cents) monitored by the 60s post-confirmation reorg loop.
pub const REORG_MONITOR_MIN_USD_CENTS: i64 = 50_000;

/// Maximum EVM blocks per single `eth_getLogs` call (safe across public RPCs like `publicnode` & `arb1`).
const EVM_LOG_CHUNK_BLOCKS: u64 = 1_000;
/// Maximum total EVM blocks scanned per address in a single poller tick (bounds RPC time).
const EVM_MAX_BLOCKS_PER_TICK: u64 = 6_000;
/// Overlap blocks re-scanned on cursor resume so 1-2 block RPC propagation lag never drops a tx.
const EVM_CURSOR_OVERLAP_BLOCKS: u64 = 20;

/// 1. Expires stale `created`/`awaiting_payment` invoices so active slots release promptly,
///    and prunes expired `replay_nonces` older than 2 hours so the table stays bounded.
pub async fn run_expiry_sweeper_once(state: &AppState) -> Result<u64, ServerError> {
    let _ = repo::prune_expired_replay_nonces(&state.pool).await;
    repo::expire_stale_invoices_tx(&state.pool).await
}

/// Re-verifies confirmed high-value (`>= $500`, `< 15m`) blocks across 2-of-N independent RPCs.
/// Returns the number of invoices moved to `reorged_hold` on confirmed 2-of-N chain reorganization.
pub async fn run_reorg_monitor_once(state: &AppState) -> Result<usize, ServerError> {
    run_reorg_monitor_with_floor(state, REORG_MONITOR_MIN_USD_CENTS).await
}

/// Parameterized reorg monitor helper (callable directly in live PG16 E2E tests).
pub async fn run_reorg_monitor_with_floor(
    state: &AppState,
    min_usd_cents: i64,
) -> Result<usize, ServerError> {
    let targets =
        repo::list_recent_high_value_confirmed_for_reorg(&state.pool, min_usd_cents).await?;
    let mut reorged_count = 0_usize;
    for target in &targets {
        let Ok(chain) = parse_chain_str(&target.chain) else {
            continue;
        };
        let Some(pool) = state.rpc_pools.get(&chain) else {
            continue;
        };
        let Ok(block_u64) = u64::try_from(target.block_number) else {
            continue;
        };

        // ONLY trigger reorg_hold when >= 2 independent RPCs AGREE canonical hash changed (`Ok(false)`)!
        if let Ok(false) = verify_block_still_canonical(
            &state.http_client,
            &pool.providers,
            chain,
            block_u64,
            &target.block_hash,
        )
        .await
        {
            repo::mark_invoice_reorged_tx(&state.pool, &state.keys, target).await?;
            if let Ok(Some(updated)) =
                repo::get_invoice_by_id(&state.pool, &target.invoice_id).await
                && let Ok(snap) = build_checkout_snapshot(state, updated).await
            {
                broadcast_snapshot(state, &snap, true);
            }
            reorged_count += 1;
        }
    }
    Ok(reorged_count)
}

/// Streams strictly permissive MIT/Unlicense/Public threat-intel feeds (`<= 5 MiB` cap per feed)
/// using conditional `ETag` (`If-None-Match`), upserts changed feeds into PG16, and atomically
/// swaps the `256 KiB` `ArcSwap<ThreatBloom>`.
pub async fn run_threat_feed_sync_once(state: &AppState) -> Result<usize, ServerError> {
    let mut total_records = 0_usize;
    let mut any_updated = false;
    for spec in DEFAULT_PERMISSIVE_FEEDS {
        let prev_etag = repo::get_threat_feed_etag(&state.pool, spec.name)
            .await
            .ok()
            .flatten();
        let Ok(outcome) = fetch_bounded_bytes_with_etag(
            &state.http_client,
            spec.url,
            MAX_FEED_BYTES,
            prev_etag.as_deref(),
        )
        .await
        else {
            continue;
        };
        if let FeedFetchOutcome::Updated { bytes, etag } = outcome {
            let parsed = parse_feed_bytes(spec.kind, &bytes);
            if let Ok(n) =
                repo::upsert_threat_feed_with_etag_tx(&state.pool, spec, &parsed, etag.as_deref())
                    .await
            {
                total_records = total_records.saturating_add(n);
                any_updated = true;
            }
        }
    }
    if any_updated || state.threat_bloom.load().inserted_count() == 0 {
        let fresh_bloom = repo::rebuild_bloom_from_pg(&state.pool).await?;
        state.threat_bloom.store(Arc::new(fresh_bloom));
    }
    Ok(total_records)
}

type AddressWatchGroup = Vec<(Chain, Asset, InvoiceRow)>;

#[allow(clippy::too_many_lines)]
pub async fn run_demand_poller_once(state: &AppState) -> Result<usize, ServerError> {
    let tick_started_at = OffsetDateTime::now_utc();
    let mut active = repo::list_active_watch_invoices(&state.pool).await?;
    if active.is_empty() {
        return Ok(0);
    }
    // If more than 1000 active invoices exist, do not advance shared address cursors past omitted rows.
    let truncated = active.len() > 1_000;
    if truncated {
        active.truncate(1_000);
    }

    let mut groups: BTreeMap<(String, String), AddressWatchGroup> = BTreeMap::new();
    for inv in active {
        let (Some(chain_s), Some(asset_s), Some(addr_s)) = (
            inv.chain.as_deref(),
            inv.asset.as_deref(),
            inv.deposit_address.as_deref(),
        ) else {
            continue;
        };
        let (Ok(chain), Ok(asset)) = (parse_chain_str(chain_s), parse_asset_str(asset_s)) else {
            continue;
        };
        groups
            .entry((chain_s.to_owned(), addr_s.to_owned()))
            .or_default()
            .push((chain, asset, inv));
    }

    let mut settled_count = 0_usize;

    for ((_, deposit_addr), mut items) in groups {
        let Some(&(chain, _, _)) = items.first() else {
            continue;
        };
        let seen_ids: Vec<String> = items.iter().map(|(_, _, inv)| inv.id.clone()).collect();
        let active_assets: HashSet<Asset> = items.iter().map(|(_, a, _)| *a).collect();
        let cursor = repo::get_chain_scan_cursor(&state.pool, chain, &deposit_addr)
            .await
            .ok()
            .flatten();
        let ton_jetton_cursor_key = format!("{deposit_addr}#usdt");
        let ton_jetton_cursor = if chain == Chain::Ton && active_assets.contains(&Asset::Usdt) {
            repo::get_chain_scan_cursor(&state.pool, chain, &ton_jetton_cursor_key)
                .await
                .ok()
                .flatten()
        } else {
            None
        };

        let (candidates, next_cursor, next_ton_jetton_cursor) = discover_address_candidates(
            state,
            chain,
            &deposit_addr,
            &active_assets,
            cursor.as_ref(),
            ton_jetton_cursor.as_ref(),
        )
        .await;

        // Track whether every candidate either already settled, was permanently non-matching,
        // or verified & settled cleanly. Transient verification, finality, or settlement errors
        // hold the cursor back so the next tick retries instead of stranding the deposit.
        let mut all_candidates_verified = true;
        for (asset, tx_hash) in candidates {
            let (n, ok) = settle_discovered_candidate(
                state,
                chain,
                asset,
                &deposit_addr,
                &tx_hash,
                &mut items,
            )
            .await;
            settled_count += n;
            if !ok {
                all_candidates_verified = false;
            }
        }

        if !truncated
            && all_candidates_verified
            && matches!(
                repo::has_unseen_active_invoices_for_address(
                    &state.pool,
                    chain,
                    &deposit_addr,
                    &seen_ids,
                    tick_started_at,
                )
                .await,
                Ok(false)
            )
        {
            if let Some(new_cur) = next_cursor {
                let _ = repo::advance_chain_scan_cursor(&state.pool, chain, &deposit_addr, new_cur)
                    .await;
            }
            if let Some(new_jcur) = next_ton_jetton_cursor {
                let _ = repo::advance_chain_scan_cursor(
                    &state.pool,
                    chain,
                    &ton_jetton_cursor_key,
                    new_jcur,
                )
                .await;
            }
        }
    }
    Ok(settled_count)
}

/// Returns `true` for permanent transfer rejections that will never succeed on retry
/// (e.g. historical pre-invoice transactions or reverted/scam contracts), so they never
/// pin the address scan cursor forever.
fn is_terminal_verify_error(err: &ServerError) -> bool {
    matches!(
        err,
        ServerError::Chain(
            cryptopay_chains::ChainError::PreInvoiceTx
                | cryptopay_chains::ChainError::FakeContract
                | cryptopay_chains::ChainError::TxReverted(_)
                | cryptopay_chains::ChainError::WrongRecipient
                | cryptopay_chains::ChainError::InvalidAbiData(_)
        )
    )
}

#[allow(clippy::too_many_arguments)]
async fn verify_higher_tier_evm_transfer(
    state: &AppState,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
    tx_hash: &str,
    inv_usd_cents: u64,
    min_created_unix: u64,
    base_transfer: &IncomingSettlement,
) -> Result<IncomingSettlement, bool> {
    match verify_discovered_tx(
        state,
        chain,
        asset,
        deposit_addr,
        tx_hash,
        inv_usd_cents,
        min_created_unix,
    )
    .await
    {
        Ok(high_list) => high_list
            .into_iter()
            .map(|(ht, _)| ht)
            .find(|ht| {
                ht.log_index == base_transfer.log_index
                    && ht.amount_atomic == base_transfer.amount_atomic
            })
            .ok_or(false),
        Err(err) => Err(is_terminal_verify_error(&err)),
    }
}

/// Returns `(settled_count, safe_to_advance_cursor)`.
#[allow(clippy::too_many_lines)]
async fn settle_discovered_candidate(
    state: &AppState,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
    tx_hash: &str,
    items: &mut AddressWatchGroup,
) -> (usize, bool) {
    let matching_indices: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, (_, a, inv))| {
            *a == asset
                && inv.parsed_state().is_ok_and(|s| {
                    (!s.is_settled() && s != cryptopay_types::InvoiceState::QuarantinedAmlHold)
                        || (s.is_settled()
                            && inv.airlock_mode == "hd_per_invoice"
                            && inv.airlock_status == "clean_ready_to_sweep"
                            && inv.sweep_tx_hash.is_none())
                })
        })
        .map(|(idx, _)| idx)
        .collect();
    if matching_indices.is_empty() {
        return (0, true);
    }

    // Verify initially with minimum USD floor across matching invoices so a $500 invoice does not
    // block a $10 invoice's faster confirmation; if the matched invoice has a higher tier, re-verify
    // finality strictly at that invoice's quoted_usd_cents before settling.
    let min_created_unix = matching_indices
        .iter()
        .map(|&i| u64::try_from(items[i].2.created_at.unix_timestamp().max(0)).unwrap_or(0))
        .min()
        .unwrap_or(0)
        .saturating_sub(CLOCK_SKEW_GRACE_SECS);
    let min_usd_cents = matching_indices
        .iter()
        .map(|&i| u64::try_from(items[i].2.quoted_usd_cents.max(0)).unwrap_or(0))
        .min()
        .unwrap_or(0);

    let transfers = match verify_discovered_tx(
        state,
        chain,
        asset,
        deposit_addr,
        tx_hash,
        min_usd_cents,
        min_created_unix,
    )
    .await
    {
        Ok(list) => list,
        Err(err) => return (0, is_terminal_verify_error(&err)),
    };

    let mut settled = 0_usize;
    let mut all_ok = true;
    let skew_i64 = i64::try_from(CLOCK_SKEW_GRACE_SECS).unwrap_or(30);
    for (t, ton_memo_opt) in &transfers {
        // Per-transfer dedup preserves CEX batch sibling logs while skipping already-settled logs before KYT.
        if matches!(
            repo::chain_tx_transfer_exists(
                &state.pool,
                chain,
                &t.tx_hash,
                t.log_index,
                t.ton_lt,
                t.ton_msg_hash.as_deref(),
            )
            .await,
            Ok(true)
        ) {
            continue;
        }
        let eligible_invs: Vec<usize> = matching_indices
            .iter()
            .copied()
            .filter(|&idx| {
                let inv = &items[idx].2;
                let Ok(s) = inv.parsed_state() else {
                    return false;
                };
                if s == cryptopay_types::InvoiceState::QuarantinedAmlHold
                    || s == cryptopay_types::InvoiceState::ReorgedHold
                    || inv.airlock_status == "quarantined_burned"
                {
                    return false;
                }
                let allow_settled_unswept_airlock = s.is_settled()
                    && inv.airlock_mode == "hd_per_invoice"
                    && inv.airlock_status == "clean_ready_to_sweep"
                    && inv.sweep_tx_hash.is_none();
                if s.is_settled() && !allow_settled_unswept_airlock {
                    return false;
                }
                if t.block_timestamp.unix_timestamp()
                    < inv.created_at.unix_timestamp().saturating_sub(skew_i64)
                {
                    return false;
                }
                inv.airlock_mode == "hd_per_invoice"
                    || matches_shared_pool_invoice(
                        inv,
                        chain,
                        asset,
                        t.amount_atomic.raw(),
                        ton_memo_opt.as_deref(),
                    )
            })
            .collect();
        // If multiple shared-pool invoices overlap the same transfer, refuse blind first-match settlement.
        if eligible_invs.len() > 1
            && eligible_invs
                .iter()
                .all(|&i| items[i].2.airlock_mode != "hd_per_invoice")
        {
            continue;
        }
        for idx in eligible_invs {
            let inv = &items[idx].2;
            // Enforce per-invoice finality tier if this invoice is in a higher USD band than min_usd_cents,
            // and settle using the transfer returned by that higher-tier verification.
            let inv_usd_cents = u64::try_from(inv.quoted_usd_cents.max(0)).unwrap_or(0);
            let verified_high: Option<IncomingSettlement> =
                if chain.is_evm() && inv_usd_cents > min_usd_cents {
                    match verify_higher_tier_evm_transfer(
                        state,
                        chain,
                        asset,
                        deposit_addr,
                        tx_hash,
                        inv_usd_cents,
                        min_created_unix,
                        t,
                    )
                    .await
                    {
                        Ok(ht) => Some(ht),
                        Err(is_terminal) => {
                            if !is_terminal {
                                all_ok = false;
                            }
                            continue;
                        }
                    }
                } else {
                    None
                };
            let settle_transfer = verified_high.as_ref().unwrap_or(t);

            match screen_and_settle_transfer(state, inv, settle_transfer, None).await {
                Ok(outcome) => {
                    items[idx].2 = outcome.invoice.clone();
                    if !outcome.duplicate_tx_ignored {
                        settled += 1;
                        broadcast_poller_settlement(state, outcome.invoice).await;
                        break;
                    }
                }
                Err(_) => {
                    all_ok = false;
                }
            }
        }
    }
    (settled, all_ok)
}

async fn broadcast_poller_settlement(state: &AppState, invoice: InvoiceRow) {
    let is_term = invoice
        .parsed_state()
        .is_ok_and(|s| s.is_settled() || s == cryptopay_types::InvoiceState::QuarantinedAmlHold);
    if let Ok(snap) = build_checkout_snapshot(state, invoice).await {
        broadcast_snapshot(state, &snap, is_term);
        if matches!(snap.status.as_str(), "confirmed" | "overpaid") {
            broadcast_settled_parent_if_any(state, &snap.id).await;
        }
    }
}

async fn discover_address_candidates(
    state: &AppState,
    chain: Chain,
    deposit_addr: &str,
    active_assets: &HashSet<Asset>,
    cursor: Option<&ChainScanCursor>,
    ton_jetton_cursor: Option<&ChainScanCursor>,
) -> (
    Vec<(Asset, String)>,
    Option<ChainScanCursor>,
    Option<ChainScanCursor>,
) {
    if chain.is_evm() {
        let evm_assets: Vec<Asset> = active_assets.iter().copied().collect();
        if evm_assets.is_empty() {
            return (Vec::new(), None, None);
        }
        let (cands, scanned_block) = discover_evm_erc20_tx_hashes(
            state,
            chain,
            &evm_assets,
            deposit_addr,
            cursor.map(|c| c.last_block),
        )
        .await;
        let next_cur = scanned_block.map(|blk| ChainScanCursor {
            last_block: blk,
            last_ton_lt: cursor.map_or(0, |c| c.last_ton_lt),
            last_tron_ts_ms: cursor.map_or(0, |c| c.last_tron_ts_ms),
        });
        return (cands, next_cur, None);
    }

    if chain == Chain::Tron {
        let prev_ts = cursor.map_or(0, |c| c.last_tron_ts_ms);
        let (cands, max_ts, all_ok) =
            discover_tron_tx_hashes(state, active_assets, deposit_addr, prev_ts).await;
        let next_cur = (all_ok && max_ts > prev_ts).then(|| ChainScanCursor {
            last_block: cursor.map_or(0, |c| c.last_block),
            last_ton_lt: cursor.map_or(0, |c| c.last_ton_lt),
            last_tron_ts_ms: max_ts,
        });
        return (cands, next_cur, None);
    }

    if chain == Chain::Ton {
        let prev_native_lt = cursor.map_or(0, |c| c.last_ton_lt);
        let prev_jetton_lt = ton_jetton_cursor.map_or(prev_native_lt, |c| c.last_ton_lt);
        let (cands, max_native_lt, native_ok, max_jetton_lt, jetton_ok) = discover_ton_tx_hashes(
            state,
            active_assets,
            deposit_addr,
            prev_native_lt,
            prev_jetton_lt,
        )
        .await;
        let next_native = (native_ok && max_native_lt > prev_native_lt).then(|| ChainScanCursor {
            last_block: cursor.map_or(0, |c| c.last_block),
            last_ton_lt: max_native_lt,
            last_tron_ts_ms: cursor.map_or(0, |c| c.last_tron_ts_ms),
        });
        let next_jetton =
            (jetton_ok && max_jetton_lt > prev_jetton_lt).then_some(ChainScanCursor {
                last_block: 0,
                last_ton_lt: max_jetton_lt,
                last_tron_ts_ms: 0,
            });
        return (cands, next_native, next_jetton);
    }

    (Vec::new(), None, None)
}

const fn evm_cold_start_lookback(chain: Chain) -> u64 {
    match chain {
        // Base (~0.20s/blk), Arbitrum (~0.36s/blk), BSC (~0.44s/blk) need ~3,000 blocks to cover 10-20 min!
        Chain::Base | Chain::Bsc | Chain::Arbitrum => 3_000,
        Chain::Polygon => 500,
        _ => 150,
    }
}

#[allow(clippy::too_many_lines)]
async fn discover_evm_erc20_tx_hashes(
    state: &AppState,
    chain: Chain,
    assets: &[Asset],
    deposit_addr: &str,
    cursor_last_block: Option<u64>,
) -> (Vec<(Asset, String)>, Option<u64>) {
    let Some(pool) = state.rpc_pools.get(&chain) else {
        return (Vec::new(), None);
    };
    let Ok(recipient) = EvmAddress::parse(deposit_addr) else {
        return (Vec::new(), None);
    };
    let required_ok = pool.providers.len().min(2);
    if required_ok == 0 {
        return (Vec::new(), None);
    }

    // Collect heights across the pool so a single lagging/incomplete RPC cannot cause the
    // scan cursor to skip blocks; pick the `required_ok`-th highest head so at least
    // `required_ok` providers have indexed up to `head_num`.
    let mut heads: Vec<(usize, u64)> = Vec::with_capacity(pool.providers.len());
    for (idx, ep) in pool.providers.iter().enumerate() {
        let head_req =
            json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": [] });
        let Ok(resp) = state.http_client.post(&ep.url).json(&head_req).send().await else {
            continue;
        };
        let Ok(resp_ok) = resp.error_for_status() else {
            continue;
        };
        let Ok(head_val) = read_bounded_json(resp_ok, &ep.name, MAX_RPC_RESPONSE_BYTES).await
        else {
            continue;
        };
        if let Some(head_num) = head_val
            .get("result")
            .and_then(serde_json::Value::as_str)
            .and_then(|h| h.strip_prefix("0x"))
            .and_then(|h| u64::from_str_radix(h, 16).ok())
        {
            heads.push((idx, head_num));
        }
    }
    if heads.is_empty() {
        return (Vec::new(), None);
    }
    let provider_heads: std::collections::HashMap<usize, u64> = heads.iter().copied().collect();
    heads.sort_by_key(|a| std::cmp::Reverse(a.1));
    let head_quorum_ok = heads.len() >= required_ok;
    let head_num = if head_quorum_ok {
        heads[required_ok - 1].1
    } else {
        heads[0].1
    };

    let cold_lookback = evm_cold_start_lookback(chain);
    let has_native_asset = assets.iter().any(|a| !a.is_stablecoin());
    let max_span = if has_native_asset {
        16
    } else {
        EVM_MAX_BLOCKS_PER_TICK
    };
    let start_block = match cursor_last_block {
        // Clamp to head_num when an RPC temporarily lags behind the persisted cursor so we never rewind 3,000 blocks.
        Some(prev) if prev > 0 => prev.min(head_num).saturating_sub(EVM_CURSOR_OVERLAP_BLOCKS),
        _ => head_num.saturating_sub(if has_native_asset {
            cold_lookback.min(16)
        } else {
            cold_lookback
        }),
    };
    let end_block = head_num.min(start_block.saturating_add(max_span));

    // Prefer providers whose reported head covers `end_block` first, falling back to any other
    // provider in the pool for best-effort discovery (without counting under-head RPCs toward
    // cursor advancement).
    let mut ordered_indices: Vec<usize> = heads.iter().map(|&(idx, _)| idx).collect();
    for idx in 0..pool.providers.len() {
        if !ordered_indices.contains(&idx) {
            ordered_indices.push(idx);
        }
    }

    let topic0 = format!("0x{}", hex::encode(ERC20_TRANSFER_TOPIC0));
    let topic2_to = format!("0x{:0>64}", hex::encode(recipient.as_bytes()));

    let mut seen: HashSet<(Asset, String)> = HashSet::new();
    let mut all_chunks_ok = head_quorum_ok;

    for &asset in assets {
        let Ok(spec) = (PaymentRail { chain, asset }).spec() else {
            continue;
        };
        let Some(contract) = spec.contract else {
            // Bounded native ETH/BNB discovery via eth_getBlockByNumber(block, true) across [start_block..=end_block].
            let mut blk = start_block;
            while blk <= end_block {
                let blk_req = json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "eth_getBlockByNumber",
                    "params": [format!("0x{blk:x}"), true]
                });
                let mut blk_ok = false;
                for &idx in &ordered_indices {
                    let ep = &pool.providers[idx];
                    let Ok(b_resp) = state.http_client.post(&ep.url).json(&blk_req).send().await
                    else {
                        continue;
                    };
                    let Ok(b_ok) = b_resp.error_for_status() else {
                        continue;
                    };
                    let Ok(b_val) = read_bounded_json(b_ok, &ep.name, MAX_RPC_RESPONSE_BYTES).await
                    else {
                        continue;
                    };
                    if b_val.get("error").is_some() {
                        continue;
                    }
                    if let Some(txs) = b_val
                        .pointer("/result/transactions")
                        .and_then(serde_json::Value::as_array)
                    {
                        for tx in txs {
                            let to_match = tx
                                .get("to")
                                .and_then(serde_json::Value::as_str)
                                .and_then(|s| EvmAddress::parse(s).ok())
                                .is_some_and(|to| to == recipient);
                            let has_val = tx
                                .get("value")
                                .and_then(serde_json::Value::as_str)
                                .and_then(|s| s.strip_prefix("0x"))
                                .and_then(|h| u128::from_str_radix(h, 16).ok())
                                .is_some_and(|v| v > 0);
                            if to_match
                                && has_val
                                && let Some(txh) =
                                    tx.get("hash").and_then(serde_json::Value::as_str)
                            {
                                seen.insert((asset, txh.to_ascii_lowercase()));
                            }
                        }
                        blk_ok = true;
                        break;
                    }
                }
                if !blk_ok {
                    all_chunks_ok = false;
                }
                blk = blk.saturating_add(1);
            }
            continue;
        };

        let mut chunk_from = start_block;
        while chunk_from <= end_block {
            let chunk_to = end_block.min(chunk_from.saturating_add(EVM_LOG_CHUNK_BLOCKS - 1));
            let logs_req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "eth_getLogs",
                "params": [{
                    "address": contract.address,
                    "topics": [topic0, serde_json::Value::Null, topic2_to],
                    "fromBlock": format!("0x{chunk_from:x}"),
                    "toBlock": format!("0x{chunk_to:x}")
                }]
            });

            let mut chunk_ok_count = 0usize;
            let mut any_provider_responded = false;
            for &idx in &ordered_indices {
                let ep = &pool.providers[idx];
                let Ok(l_resp) = state.http_client.post(&ep.url).json(&logs_req).send().await
                else {
                    continue;
                };
                let Ok(l_ok) = l_resp.error_for_status() else {
                    continue;
                };
                let Ok(l_val) = read_bounded_json(l_ok, &ep.name, MAX_RPC_RESPONSE_BYTES).await
                else {
                    continue;
                };
                if l_val.get("error").is_some() {
                    continue;
                }
                if let Some(arr) = l_val.get("result").and_then(serde_json::Value::as_array) {
                    any_provider_responded = true;
                    for item in arr {
                        if let Some(txh) = item
                            .get("transactionHash")
                            .and_then(serde_json::Value::as_str)
                        {
                            seen.insert((asset, txh.to_ascii_lowercase()));
                        }
                    }
                    // Count this provider toward cursor advancement ONLY if its reported head
                    // covers the entire requested chunk `[chunk_from..=chunk_to]`.
                    if provider_heads
                        .get(&idx)
                        .copied()
                        .is_some_and(|h| h >= chunk_to)
                    {
                        chunk_ok_count += 1;
                        if chunk_ok_count >= required_ok {
                            break;
                        }
                    }
                }
            }
            if chunk_ok_count < required_ok {
                all_chunks_ok = false;
                if !any_provider_responded {
                    break;
                }
            }
            chunk_from = chunk_to.saturating_add(1);
        }
    }

    (
        seen.into_iter().collect(),
        all_chunks_ok.then_some(end_block),
    )
}

async fn discover_tron_tx_hashes(
    state: &AppState,
    active_assets: &HashSet<Asset>,
    deposit_addr: &str,
    prev_ts_ms: i64,
) -> (Vec<(Asset, String)>, i64, bool) {
    let Some(pool) = state.rpc_pools.get(&Chain::Tron) else {
        return (Vec::new(), prev_ts_ms, false);
    };
    if TronAddress::parse_base58(deposit_addr).is_err() {
        return (Vec::new(), prev_ts_ms, false);
    }
    let Some(tg) = pool
        .providers
        .iter()
        .find(|p| p.name.contains("trongrid") || p.url.contains("trongrid"))
        .or_else(|| pool.providers.first())
    else {
        return (Vec::new(), prev_ts_ms, false);
    };

    let base = tg.url.trim_end_matches('/');
    let min_ts_q = if prev_ts_ms > 60_000 {
        format!("&min_timestamp={}", prev_ts_ms.saturating_sub(60_000))
    } else {
        String::new()
    };

    let mut seen: HashSet<(Asset, String)> = HashSet::new();
    let mut max_ts = prev_ts_ms;
    let mut all_ok = true;

    for (asset, endpoint, id_field) in [
        (Asset::Usdt, "transactions/trc20", "transaction_id"),
        (Asset::Trx, "transactions", "txID"),
    ] {
        if !active_assets.contains(&asset) {
            continue;
        }
        let mut fingerprint: Option<String> = None;
        let mut asset_complete = false;
        for _page in 0..4_u8 {
            let fp_q = fingerprint
                .as_deref()
                .map(|fp| format!("&fingerprint={fp}"))
                .unwrap_or_default();
            let url = format!(
                "{base}/v1/accounts/{deposit_addr}/{endpoint}?only_to=true&only_confirmed=true&limit=50{min_ts_q}{fp_q}"
            );
            let Ok(resp) = state.http_client.get(&url).send().await else {
                break;
            };
            let Ok(ok) = resp.error_for_status() else {
                break;
            };
            let Ok(val) = read_bounded_json(ok, &tg.name, MAX_RPC_RESPONSE_BYTES).await else {
                break;
            };
            let Some(arr) = val.get("data").and_then(serde_json::Value::as_array) else {
                break;
            };
            for item in arr {
                if let Some(ts) = item
                    .get("block_timestamp")
                    .and_then(serde_json::Value::as_i64)
                {
                    max_ts = max_ts.max(ts);
                }
                if let Some(txid) = item.get(id_field).and_then(serde_json::Value::as_str) {
                    seen.insert((asset, txid.to_ascii_lowercase()));
                }
            }
            let next_fp = val
                .get("meta")
                .and_then(|m| m.get("fingerprint"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if next_fp.is_none() || arr.len() < 50 {
                asset_complete = true;
                break;
            }
            fingerprint = next_fp;
        }
        if !asset_complete {
            all_ok = false;
        }
    }

    (seen.into_iter().collect(), max_ts, all_ok)
}

#[allow(clippy::too_many_lines)]
async fn discover_ton_tx_hashes(
    state: &AppState,
    active_assets: &HashSet<Asset>,
    deposit_addr: &str,
    prev_native_lt: i64,
    prev_jetton_lt: i64,
) -> (Vec<(Asset, String)>, i64, bool, i64, bool) {
    let Some(pool) = state.rpc_pools.get(&Chain::Ton) else {
        return (Vec::new(), prev_native_lt, false, prev_jetton_lt, false);
    };
    let Ok(recipient) = TonAddress::parse(deposit_addr) else {
        return (Vec::new(), prev_native_lt, false, prev_jetton_lt, false);
    };
    let Some(tc) = pool.providers.iter().find(|p| p.name.contains("toncenter")) else {
        return (Vec::new(), prev_native_lt, false, prev_jetton_lt, false);
    };
    let uq = recipient.to_non_bounceable_uq();
    let base = tc.url.trim_end_matches('/');

    let mut seen: HashSet<(Asset, String)> = HashSet::new();
    let mut max_native_lt = prev_native_lt;
    let mut max_jetton_lt = prev_jetton_lt;
    let mut native_ok = false;
    let mut jetton_ok = false;

    if active_assets.contains(&Asset::Usdt) {
        let start_lt_q = if prev_jetton_lt > 0 {
            format!("&start_lt={prev_jetton_lt}")
        } else {
            String::new()
        };
        if let Ok(spec) = (PaymentRail {
            chain: Chain::Ton,
            asset: Asset::Usdt,
        })
        .spec()
            && let Some(master) = spec.contract.map(|c| c.address)
        {
            for page in 0..4_usize {
                let offset = page * 50;
                let url = format!(
                    "{base}/jetton/transfers?owner_address={uq}&jetton_master={master}&direction=in&limit=50&offset={offset}{start_lt_q}"
                );
                let Ok(mut resp) = state.http_client.get(&url).send().await else {
                    break;
                };
                if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    tokio::time::sleep(std::time::Duration::from_millis(1_150)).await;
                    let Ok(retry) = state.http_client.get(&url).send().await else {
                        break;
                    };
                    resp = retry;
                }
                let Ok(ok) = resp.error_for_status() else {
                    break;
                };
                let Ok(val) = read_bounded_json(ok, &tc.name, MAX_RPC_RESPONSE_BYTES).await else {
                    break;
                };
                let Some(arr) = val
                    .get("jetton_transfers")
                    .and_then(serde_json::Value::as_array)
                else {
                    break;
                };
                for item in arr {
                    if let Some(lt) = item.get("transaction_lt").and_then(|v| {
                        v.as_i64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    }) {
                        max_jetton_lt = max_jetton_lt.max(lt);
                    }
                    if let Some(h) = item
                        .get("transaction_hash")
                        .and_then(serde_json::Value::as_str)
                        && let Ok(ch) = canonicalize_ton_hash(h)
                    {
                        seen.insert((Asset::Usdt, ch));
                    }
                }
                if arr.len() < 50 {
                    jetton_ok = true;
                    break;
                }
            }
        }
    }

    if active_assets.contains(&Asset::Ton) {
        let start_lt_q = if prev_native_lt > 0 {
            format!("&start_lt={prev_native_lt}")
        } else {
            String::new()
        };
        for page in 0..4_usize {
            let offset = page * 50;
            let url =
                format!("{base}/transactions?account={uq}&limit=50&offset={offset}{start_lt_q}");
            let Ok(mut resp) = state.http_client.get(&url).send().await else {
                break;
            };
            if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                tokio::time::sleep(std::time::Duration::from_millis(1_150)).await;
                let Ok(retry) = state.http_client.get(&url).send().await else {
                    break;
                };
                resp = retry;
            }
            let Ok(ok) = resp.error_for_status() else {
                break;
            };
            let Ok(val) = read_bounded_json(ok, &tc.name, MAX_RPC_RESPONSE_BYTES).await else {
                break;
            };
            let Some(arr) = val
                .get("transactions")
                .and_then(serde_json::Value::as_array)
            else {
                break;
            };
            for item in arr {
                if let Some(lt) = item.get("lt").and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                }) {
                    max_native_lt = max_native_lt.max(lt);
                }
                let has_incoming_value = item
                    .get("in_msg")
                    .and_then(|m| m.get("value"))
                    .and_then(|v| {
                        v.as_str()
                            .and_then(|s| s.parse::<u128>().ok())
                            .or_else(|| v.as_u64().map(u128::from))
                    })
                    .is_some_and(|v| v > 0);
                if has_incoming_value
                    && let Some(h) = item.get("hash").and_then(serde_json::Value::as_str)
                    && let Ok(ch) = canonicalize_ton_hash(h)
                {
                    seen.insert((Asset::Ton, ch));
                }
            }
            if arr.len() < 50 {
                native_ok = true;
                break;
            }
        }
    }

    (
        seen.into_iter().collect(),
        max_native_lt,
        native_ok,
        max_jetton_lt,
        jetton_ok,
    )
}

pub(crate) fn matches_shared_pool_invoice(
    inv: &InvoiceRow,
    chain: Chain,
    asset: Asset,
    received_atomic: u128,
    ton_memo: Option<&str>,
) -> bool {
    let Some(expected_atomic) = inv
        .expected_atomic
        .as_deref()
        .and_then(|s| s.parse::<u128>().ok())
    else {
        return false;
    };
    if chain == Chain::Ton
        && let Some(expected_memo) = inv.ton_memo.as_deref()
        && let Some(actual_memo) = ton_memo.map(str::trim).filter(|m| !m.is_empty())
    {
        // Reject dust griefing (e.g., 1 nanoton with stolen memo forcing invoice into underpaid):
        // require at least 5% of expected_atomic (or 0.01 USDT / 0.01 TON minimum floor).
        let asset_min_floor: u128 = if asset == Asset::Usdt {
            10_000
        } else {
            10_000_000
        };
        let min_credit = (expected_atomic / 20)
            .max(asset_min_floor)
            .min(expected_atomic);
        return actual_memo.eq_ignore_ascii_case(expected_memo) && received_atomic >= min_credit;
    }
    let Ok(spec) = (PaymentRail { chain, asset }).spec() else {
        return false;
    };
    let price = if asset.is_stablecoin() {
        1_000_000_u128
    } else {
        u128::try_from(inv.oracle_price_usd_micros.unwrap_or(1_000_000).max(1)).unwrap_or(1_000_000)
    };
    let tol_cents = u64::try_from(inv.tolerance_cents.max(0)).unwrap_or(0);
    let Ok(tol) = repo::compute_invoice_tolerance_atomic(asset, spec.decimals, tol_cents, price)
    else {
        return false;
    };
    received_atomic.abs_diff(expected_atomic) <= tol.raw()
}

async fn verify_discovered_tx(
    state: &AppState,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
    tx_hash: &str,
    invoice_usd_cents: u64,
    created_unix_with_grace: u64,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let pool = state
        .rpc_pools
        .get(&chain)
        .ok_or(ServerError::Overloaded("missing chain pool"))?;

    if chain.is_evm() {
        return verify_discovered_evm_tx(
            state,
            pool,
            chain,
            asset,
            deposit_addr,
            tx_hash,
            invoice_usd_cents,
            created_unix_with_grace,
        )
        .await;
    }
    if chain == Chain::Tron {
        return verify_discovered_tron_tx(
            state,
            pool,
            asset,
            deposit_addr,
            tx_hash,
            created_unix_with_grace,
        )
        .await;
    }
    if chain == Chain::Ton {
        return verify_discovered_ton_tx(
            state,
            pool,
            asset,
            deposit_addr,
            tx_hash,
            created_unix_with_grace,
        )
        .await;
    }
    Ok(Vec::new())
}

#[allow(clippy::too_many_arguments)]
async fn verify_discovered_evm_tx(
    state: &AppState,
    pool: &cryptopay_chains::ChainRpcPool,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
    tx_hash: &str,
    invoice_usd_cents: u64,
    created_unix_with_grace: u64,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let recipient = EvmAddress::parse(deposit_addr)?;
    let target = EvmInvoiceTarget {
        chain,
        asset,
        recipient,
        invoice_usd_cents,
        invoice_created_unix: created_unix_with_grace,
    };
    let q = fetch_and_verify_evm_tx(&state.http_client, &pool.providers, target, tx_hash).await?;
    let provs = q.agreed_providers;
    Ok(q.value
        .into_iter()
        .map(|t| {
            (
                IncomingSettlement {
                    chain: t.chain,
                    asset: t.asset,
                    tx_hash: t.tx_hash,
                    log_index: t.log_index,
                    ton_lt: None,
                    ton_msg_hash: None,
                    block_number: t.block_number,
                    block_hash: t.block_hash,
                    block_timestamp: OffsetDateTime::from_unix_timestamp(
                        i64::try_from(t.block_timestamp_unix).unwrap_or(0),
                    )
                    .unwrap_or_else(|_| OffsetDateTime::now_utc()),
                    from_address: Some(t.from.to_eip55()),
                    to_address: t.to.to_eip55(),
                    contract_address: t.contract.as_ref().map(EvmAddress::to_eip55),
                    amount_atomic: t.amount,
                    quorum_providers: provs.clone(),
                },
                None,
            )
        })
        .collect())
}

async fn verify_discovered_tron_tx(
    state: &AppState,
    pool: &cryptopay_chains::ChainRpcPool,
    asset: Asset,
    deposit_addr: &str,
    tx_hash: &str,
    created_unix_with_grace: u64,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let recipient = TronAddress::parse_base58(deposit_addr)?;
    let q = fetch_and_verify_tron_tx(
        &state.http_client,
        &pool.providers,
        asset,
        tx_hash,
        recipient,
        created_unix_with_grace,
    )
    .await?;
    let provs = q.agreed_providers;
    Ok(q.value
        .into_iter()
        .map(|t| {
            (
                IncomingSettlement {
                    chain: Chain::Tron,
                    asset: t.asset,
                    tx_hash: t.tx_hash,
                    log_index: t.log_index,
                    ton_lt: None,
                    ton_msg_hash: None,
                    block_number: t.block_number,
                    block_hash: t.block_hash,
                    block_timestamp: OffsetDateTime::from_unix_timestamp(
                        i64::try_from(t.block_timestamp_unix).unwrap_or(0),
                    )
                    .unwrap_or_else(|_| OffsetDateTime::now_utc()),
                    from_address: Some(t.from.to_base58()),
                    to_address: t.to.to_base58(),
                    contract_address: t.contract.as_ref().map(TronAddress::to_base58),
                    amount_atomic: t.amount,
                    quorum_providers: provs.clone(),
                },
                None,
            )
        })
        .collect())
}

async fn verify_discovered_ton_tx(
    state: &AppState,
    pool: &cryptopay_chains::ChainRpcPool,
    asset: Asset,
    deposit_addr: &str,
    tx_hash: &str,
    created_unix_with_grace: u64,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let recipient = TonAddress::parse(deposit_addr)?;
    let tc = pool
        .providers
        .iter()
        .find(|p| p.name.contains("toncenter"))
        .ok_or(ServerError::Overloaded("missing toncenter"))?;
    let ta = pool
        .providers
        .iter()
        .find(|p| p.name.contains("tonapi"))
        .ok_or(ServerError::Overloaded("missing tonapi"))?;
    let q = if asset == Asset::Usdt {
        fetch_and_verify_ton_jetton_tx(
            &state.http_client,
            &tc.url,
            &ta.url,
            tx_hash,
            recipient,
            created_unix_with_grace,
        )
        .await?
    } else if asset == Asset::Ton {
        fetch_and_verify_ton_native_tx(
            &state.http_client,
            &tc.url,
            &ta.url,
            tx_hash,
            recipient,
            created_unix_with_grace,
        )
        .await?
    } else {
        return Ok(Vec::new());
    };
    let t = q.value;
    Ok(vec![(
        IncomingSettlement {
            chain: Chain::Ton,
            asset: t.asset,
            tx_hash: t.tx_hash,
            log_index: 0,
            ton_lt: Some(t.ton_lt),
            ton_msg_hash: Some(t.ton_msg_hash),
            block_number: 0,
            block_hash: String::new(),
            block_timestamp: OffsetDateTime::from_unix_timestamp(
                i64::try_from(t.block_timestamp_unix).unwrap_or(0),
            )
            .unwrap_or_else(|_| OffsetDateTime::now_utc()),
            from_address: Some(t.from.to_non_bounceable_uq()),
            to_address: t.to.to_non_bounceable_uq(),
            contract_address: t
                .jetton_master
                .as_ref()
                .map(TonAddress::to_non_bounceable_uq),
            amount_atomic: t.amount,
            quorum_providers: q.agreed_providers,
        },
        t.memo,
    )])
}
