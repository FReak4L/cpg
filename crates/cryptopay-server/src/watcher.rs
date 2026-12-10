//! v5.4 Background Financial & Security Automation Loops:
//! 1. **Expiry Sweeper (`15s`):** expires stale invoices so unique-amount slots release immediately.
//! 2. **Demand-Only On-Chain Poller (`12s`):** polls ONLY addresses with active unpaid/underpaid/grace
//!    invoices (`0` RPC traffic when idle!), verifies via 2-of-N Quorum, and settles via the exact
//!    same Post-Deposit AML Risk Gate (`screen_and_settle_transfer`).
//! 3. **Post-Confirmation Reorg Monitor (`60s`):** re-checks confirmed high-value (`>= $500`, `< 15m`)
//!    blocks via 2-of-N Quorum; on confirmed reorg transitions to `reorged_hold` + `reorg_suspense` ledger reversal.
//! 4. **Permissive Threat-Feed Syncer (`6h`):** streams strictly MIT/Unlicense/Public feeds (`<= 5 MiB`),
//!    upserts to PG16, and atomically swaps the `256 KiB` `ArcSwap<ThreatBloom>`.

use std::sync::Arc;

use cryptopay_chains::{
    ERC20_TRANSFER_TOPIC0, EvmInvoiceTarget, MAX_RPC_RESPONSE_BYTES, canonicalize_ton_hash,
    fetch_and_verify_evm_tx, fetch_and_verify_ton_jetton_tx, read_bounded_json,
    verify_block_still_canonical,
};
use cryptopay_risk::{
    DEFAULT_PERMISSIVE_FEEDS, MAX_FEED_BYTES, fetch_bounded_bytes, parse_feed_bytes,
};
use cryptopay_types::{Asset, Chain, EvmAddress, PaymentRail, TonAddress};
use serde_json::json;
use time::OffsetDateTime;

use crate::error::ServerError;
use crate::repo::{self, IncomingSettlement, InvoiceRow};
use crate::risk_gate::screen_and_settle_transfer;
use crate::routes::{
    broadcast_settled_parent_if_any, broadcast_snapshot, build_checkout_snapshot, parse_asset_str,
    parse_chain_str,
};
use crate::state::AppState;

/// Minimum invoice value (`$500` = `50_000` cents) monitored by the 60s post-confirmation reorg loop.
pub const REORG_MONITOR_MIN_USD_CENTS: i64 = 50_000;

/// 1. Expires stale `created`/`awaiting_payment` invoices so active slots release promptly.
pub async fn run_expiry_sweeper_once(state: &AppState) -> Result<u64, ServerError> {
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

/// Streams strictly permissive MIT/Unlicense/Public threat-intel feeds (`<= 5 MiB` cap per feed),
/// upserts into PG16, and atomically swaps the `256 KiB` `ArcSwap<ThreatBloom>`.
pub async fn run_threat_feed_sync_once(state: &AppState) -> Result<usize, ServerError> {
    let mut total_records = 0_usize;
    for spec in DEFAULT_PERMISSIVE_FEEDS {
        let Ok(raw) = fetch_bounded_bytes(&state.http_client, spec.url, MAX_FEED_BYTES).await
        else {
            continue;
        };
        let parsed = parse_feed_bytes(spec.kind, &raw);
        if let Ok(n) = repo::upsert_threat_feed_tx(&state.pool, spec, &parsed).await {
            total_records = total_records.saturating_add(n);
        }
    }
    let fresh_bloom = repo::rebuild_bloom_from_pg(&state.pool).await?;
    state.threat_bloom.store(Arc::new(fresh_bloom));
    Ok(total_records)
}

/// Demand-Only On-Chain Poller: inspects ONLY active unpaid/underpaid/grace invoices (`0` RPC
/// calls when no invoices are active!), verifies discovered candidates via strict 2-of-N Quorum,
/// and settles through the exact same Post-Deposit AML Gate (`screen_and_settle_transfer`).
pub async fn run_demand_poller_once(state: &AppState) -> Result<usize, ServerError> {
    let active = repo::list_active_watch_invoices(&state.pool).await?;
    let mut settled_count = 0_usize;

    for inv in active.into_iter().take(25) {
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

        let candidates = if chain.is_evm() && asset.is_stablecoin() {
            discover_evm_erc20_tx_hashes(state, chain, asset, addr_s).await
        } else if chain == Chain::Ton && asset == Asset::Usdt {
            discover_ton_jetton_tx_hashes(state, addr_s).await
        } else {
            Vec::new()
        };

        'cand: for tx_hash in candidates {
            if let Ok(transfers) =
                verify_discovered_tx(state, &inv, chain, asset, addr_s, &tx_hash).await
            {
                for (t, ton_memo_opt) in &transfers {
                    // On shared pool addresses (non-HD), require TON memo match OR exact tolerance amount match
                    // so the background poller NEVER misattributes invoice B's deposit onto invoice A!
                    if inv.airlock_mode != "hd_per_invoice"
                        && !matches_shared_pool_invoice(
                            &inv,
                            chain,
                            asset,
                            t.amount_atomic.raw(),
                            ton_memo_opt.as_deref(),
                        )
                    {
                        continue;
                    }
                    if let Ok(outcome) = screen_and_settle_transfer(state, &inv, t, None).await
                        && !outcome.duplicate_tx_ignored
                    {
                        settled_count += 1;
                        let is_term = outcome.invoice.parsed_state().is_ok_and(|s| {
                            s.is_settled() || s == cryptopay_types::InvoiceState::QuarantinedAmlHold
                        });
                        if let Ok(snap) = build_checkout_snapshot(state, outcome.invoice).await {
                            broadcast_snapshot(state, &snap, is_term);
                            if matches!(snap.status.as_str(), "confirmed" | "overpaid") {
                                broadcast_settled_parent_if_any(state, &snap.id).await;
                            }
                        }
                        if is_term {
                            break 'cand;
                        }
                    }
                }
            }
        }
    }
    Ok(settled_count)
}

async fn discover_evm_erc20_tx_hashes(
    state: &AppState,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
) -> Vec<String> {
    let Some(pool) = state.rpc_pools.get(&chain) else {
        return Vec::new();
    };
    let Ok(spec) = (PaymentRail { chain, asset }).spec() else {
        return Vec::new();
    };
    let Some(contract) = spec.contract else {
        return Vec::new();
    };
    let Ok(recipient) = EvmAddress::parse(deposit_addr) else {
        return Vec::new();
    };

    let topic0 = format!("0x{}", hex::encode(ERC20_TRANSFER_TOPIC0));
    let topic2_to = format!("0x{:0>64}", hex::encode(recipient.as_bytes()));

    for ep in &pool.providers {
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
        let Some(head_hex) = head_val.get("result").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(head_num) = head_hex
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
        else {
            continue;
        };
        let lookback = match chain {
            Chain::Arbitrum => 1_000_u64,
            Chain::Bsc | Chain::Base | Chain::Polygon => 500_u64,
            _ => 128_u64,
        };
        let from_blk = format!("0x{:x}", head_num.saturating_sub(lookback));
        let logs_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "eth_getLogs",
            "params": [{
                "address": contract.address,
                "topics": [topic0, serde_json::Value::Null, topic2_to],
                "fromBlock": from_blk,
                "toBlock": "latest"
            }]
        });
        let Ok(l_resp) = state.http_client.post(&ep.url).json(&logs_req).send().await else {
            continue;
        };
        let Ok(l_ok) = l_resp.error_for_status() else {
            continue;
        };
        let Ok(l_val) = read_bounded_json(l_ok, &ep.name, MAX_RPC_RESPONSE_BYTES).await else {
            continue;
        };
        if let Some(arr) = l_val.get("result").and_then(serde_json::Value::as_array) {
            let mut hashes: Vec<String> = arr
                .iter()
                .filter_map(|item| {
                    item.get("transactionHash")
                        .and_then(serde_json::Value::as_str)
                })
                .map(str::to_ascii_lowercase)
                .collect();
            hashes.sort();
            hashes.dedup();
            return hashes;
        }
    }
    Vec::new()
}

async fn discover_ton_jetton_tx_hashes(state: &AppState, deposit_addr: &str) -> Vec<String> {
    let Some(pool) = state.rpc_pools.get(&Chain::Ton) else {
        return Vec::new();
    };
    let Ok(recipient) = TonAddress::parse(deposit_addr) else {
        return Vec::new();
    };
    let Some(tc) = pool.providers.iter().find(|p| p.name.contains("toncenter")) else {
        return Vec::new();
    };
    let Ok(spec) = (PaymentRail {
        chain: Chain::Ton,
        asset: Asset::Usdt,
    })
    .spec() else {
        return Vec::new();
    };
    let Some(master) = spec.contract.map(|c| c.address) else {
        return Vec::new();
    };
    let url = format!(
        "{}/jetton/transfers?address={}&jetton_master={master}&direction=in&limit=5",
        tc.url.trim_end_matches('/'),
        recipient.to_non_bounceable_uq()
    );
    let Ok(resp) = state.http_client.get(&url).send().await else {
        return Vec::new();
    };
    let Ok(ok) = resp.error_for_status() else {
        return Vec::new();
    };
    let Ok(val) = read_bounded_json(ok, &tc.name, MAX_RPC_RESPONSE_BYTES).await else {
        return Vec::new();
    };
    let Some(arr) = val
        .get("jetton_transfers")
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|i| {
            i.get("transaction_hash")
                .and_then(serde_json::Value::as_str)
        })
        .filter_map(|h| canonicalize_ton_hash(h).ok())
        .collect()
}

fn matches_shared_pool_invoice(
    inv: &InvoiceRow,
    chain: Chain,
    asset: Asset,
    received_atomic: u128,
    ton_memo: Option<&str>,
) -> bool {
    if chain == Chain::Ton
        && let Some(expected_memo) = inv.ton_memo.as_deref()
        && let Some(actual_memo) = ton_memo
    {
        return actual_memo.eq_ignore_ascii_case(expected_memo);
    }
    let Some(expected_atomic) = inv
        .expected_atomic
        .as_deref()
        .and_then(|s| s.parse::<u128>().ok())
    else {
        return false;
    };
    let Ok(spec) = (PaymentRail { chain, asset }).spec() else {
        return false;
    };
    let price = if asset.is_stablecoin() {
        1_000_000_u128
    } else {
        u128::try_from(inv.oracle_price_usd_micros.unwrap_or(1_000_000).max(1)).unwrap_or(1_000_000)
    };
    let tol_cents = u64::try_from(inv.tolerance_cents.max(0)).unwrap_or(2);
    let Ok(tol) = cryptopay_types::usd_cents_to_tolerance_atomic(tol_cents, price, spec.decimals)
    else {
        return false;
    };
    received_atomic.abs_diff(expected_atomic) <= tol.raw()
}

async fn verify_discovered_tx(
    state: &AppState,
    inv: &InvoiceRow,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
    tx_hash: &str,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let pool = state
        .rpc_pools
        .get(&chain)
        .ok_or(ServerError::Overloaded("missing chain pool"))?;
    let created_unix = u64::try_from(inv.created_at.unix_timestamp().max(0)).unwrap_or(0);

    if chain.is_evm() {
        let recipient = EvmAddress::parse(deposit_addr)?;
        let target = EvmInvoiceTarget {
            chain,
            asset,
            recipient,
            invoice_usd_cents: u64::try_from(inv.quoted_usd_cents.max(0)).unwrap_or(0),
            invoice_created_unix: created_unix,
        };
        let q =
            fetch_and_verify_evm_tx(&state.http_client, &pool.providers, target, tx_hash).await?;
        let provs = q.agreed_providers;
        return Ok(q
            .value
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
            .collect());
    }

    if chain == Chain::Ton && asset == Asset::Usdt {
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
        let q = fetch_and_verify_ton_jetton_tx(
            &state.http_client,
            &tc.url,
            &ta.url,
            tx_hash,
            recipient,
            created_unix,
        )
        .await?;
        let t = q.value;
        return Ok(vec![(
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
        )]);
    }
    Ok(Vec::new())
}
