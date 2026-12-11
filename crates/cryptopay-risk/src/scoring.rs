use serde::{Deserialize, Serialize};

/// Deterministic action band mapped from integer risk score `0..=100`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskBand {
    /// `0..=29`: Clean — auto-settle, deliver order, mark Airlock address `CleanReadyToSweep`.
    Green,
    /// `30..=59`: Step-Up — require stricter finality / buyer verification before delivery.
    Yellow,
    /// `60..=79`: Quarantine Review — hold in `quarantined_aml_hold`, alert Admin, DO NOT auto-deliver.
    Orange,
    /// `80..=100`: Hard Reject / Permanent Airlock Burn — block pre-screen or permanently burn Airlock child.
    Red,
}

impl RiskBand {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Yellow => "yellow",
            Self::Orange => "orange",
            Self::Red => "red",
        }
    }

    pub const fn requires_quarantine(self) -> bool {
        matches!(self, Self::Orange | Self::Red)
    }

    /// Returns `true` ONLY for `Green` (`0..=29`); `Yellow` (`30..=59`) must NEVER silently
    /// enter `clean_ready_to_sweep` without explicit clearance!
    pub const fn is_clean_for_sweep(self) -> bool {
        matches!(self, Self::Green)
    }
}

/// Complete observable signal vector fed into the integer `0..=100` risk engine.
/// Split into explicit sub-structs to stay clean and auditable.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainRiskSignals {
    /// Positive hit on Chainalysis Sanctions Oracle or OFAC SDN local list.
    pub sanctioned: bool,
    /// Positive hit on USDT `isBlackListed`/`getBlackListStatus`/`get_status!=0` or USDC `isBlacklisted`.
    pub stablecoin_frozen: bool,
    /// Positive hit on local scam/drainer/hack/ransomware darklist (`MEW`, `GraphSense`, `ScamSniffer`).
    pub local_threat_hit: bool,
    /// Positive `is_scam` flag on `TONAPI v2`.
    pub ton_scam_flag: bool,
    /// Count of severe `GoPlus` flags (`sanctioned`, `stealing_attack`, `mixer`, `money_laundering`, `darkweb_transactions`, `cybercrime`).
    pub goplus_severe_flags: u8,
    /// Count of medium `GoPlus` flags (`phishing_activities`, `blacklist_doubt`, `gas_abuse`, `honeypot_related_address`).
    pub goplus_medium_flags: u8,
    /// Optional commercial KYT provider risk score (`0..=100` from `AMLBot` / `MistTrack`).
    pub commercial_kyt_score: Option<u8>,
    /// Sender is on our verified CEX hot-wallet allowlist (Binance/OKX/Nobitex/etc.).
    pub verified_cex_sender: bool,
    /// Sender wallet is brand-new (`< 24h` / `nonce <= 3`) AND funded by a no-KYC bridge/swap on high-value order (`>= $150`).
    pub fresh_bridge_funded_high_value: bool,
    /// Fail-safe signal: ALL critical on-chain screening RPCs failed (`checked_sources.is_empty()`),
    /// preventing silent fail-open `Green/0` settlement during an RPC outage or attack.
    pub onchain_screening_degraded: bool,
}

/// Behavioral, network-layer & anti-triangle-scam signals observed at HTTP checkout time.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehavioralRiskSignals {
    /// Payer IP matched `IPsum` L3 or `Spamhaus DROP`.
    pub ip_malicious_list: bool,
    /// Payer IP is on official `Tor` exit list or `FireHOL` proxy set.
    pub ip_tor_or_proxy: bool,
    /// Checkout opener IP hash differs from the Accsell order creator IP hash (Triangle Scam trigger!).
    pub creator_payer_ip_mismatch: bool,
    /// Number of abandoned unpaid invoices created by this IP in the last 10 minutes.
    pub rapid_abandoned_invoices: u8,
    /// Number of invalid/wrong-chain TXID probes submitted on this invoice.
    pub failed_txid_probes: u8,
    /// First-time account placing an order `>= $200`.
    pub first_order_high_value: bool,
    /// Incoming payment exceeded `120%` of expected invoice amount (overpay laundering anomaly).
    pub overpay_gt_120_pct: bool,
}

/// Deterministic, auditable risk verdict persisted to immutable `risk_assessments`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskVerdict {
    pub score: u8,
    pub band: RiskBand,
    pub hard_veto: bool,
    pub reasons: Vec<String>,
}

/// Evaluates `0..=100` risk score using pure checked integer arithmetic (`ZERO` floating-point math!).
///
/// Key safety invariants:
/// 1. **Hard Veto (`+100`, `Red`)**: `sanctioned`, `stablecoin_frozen`, or `ton_scam_flag` ALWAYS
///    produce `score = 100, hard_veto = true, band = Red` — **NEVER** overridden by `verified_cex_sender`!
/// 2. **CEX False-Positive Shield**: When `verified_cex_sender` is `true` and NO hard veto fired,
///    noisy fresh-wallet/bridge heuristics are suppressed so honest Binance/OKX/Nobitex buyers are
///    never falsely blocked, while behavioral anti-triangle-scam checks still apply!
pub fn evaluate_risk(
    onchain: &OnChainRiskSignals,
    behavioral: &BehavioralRiskSignals,
) -> RiskVerdict {
    let mut score: u16 = 0;
    let mut hard_veto = false;
    let mut reasons: Vec<String> = Vec::new();

    // --- 1. Unconditional Hard Vetoes (+100; cannot be attenuated by CEX allowlist!) ---
    if onchain.sanctioned {
        score = score.saturating_add(100);
        hard_veto = true;
        reasons.push("sanctioned_ofac_or_oracle".to_owned());
    }
    if onchain.stablecoin_frozen {
        score = score.saturating_add(100);
        hard_veto = true;
        reasons.push("stablecoin_issuer_blacklisted".to_owned());
    }
    if onchain.ton_scam_flag {
        score = score.saturating_add(100);
        hard_veto = true;
        reasons.push("ton_scam_flagged".to_owned());
    }

    // --- 2. High-Confidence On-Chain & KYT Threat Signals ---
    if onchain.local_threat_hit {
        score = score.saturating_add(80);
        reasons.push("local_scam_or_drainer_darklist".to_owned());
    }
    if onchain.goplus_severe_flags > 0 {
        score = score.saturating_add(80);
        reasons.push("goplus_severe_threat_flag".to_owned());
    } else if onchain.goplus_medium_flags > 0 {
        score = score.saturating_add(35);
        reasons.push("goplus_medium_threat_flag".to_owned());
    }
    if let Some(kyt) = onchain.commercial_kyt_score {
        if kyt >= 70 {
            score = score.saturating_add(80);
            reasons.push("commercial_kyt_high_risk".to_owned());
        } else if kyt >= 30 {
            score = score.saturating_add(35);
            reasons.push("commercial_kyt_medium_risk".to_owned());
        }
    }

    // --- 2b. Fail-Closed Guard when required live on-chain or commercial KYT screening failed ---
    // Weight +65 maps directly to RiskBand::Orange (requires_quarantine() == true) so outages
    // NEVER clear silently into clean_ready_to_sweep / Cold Vault!
    if onchain.onchain_screening_degraded {
        score = score.saturating_add(65);
        reasons.push("onchain_screening_unavailable_fail_safe".to_owned());
    }

    // --- 3. CEX-Attenuated On-Chain Heuristics ---
    if onchain.fresh_bridge_funded_high_value && !onchain.verified_cex_sender {
        score = score.saturating_add(45);
        reasons.push("fresh_wallet_bridge_funded_high_value".to_owned());
    }

    // --- 4. Behavioral, Network & Anti-Triangle-Scam Signals ---
    if behavioral.ip_malicious_list {
        score = score.saturating_add(30);
        reasons.push("ip_malicious_blocklist".to_owned());
    }
    if behavioral.ip_tor_or_proxy {
        score = score.saturating_add(20);
        reasons.push("ip_tor_or_anonymous_proxy".to_owned());
    }
    if behavioral.creator_payer_ip_mismatch {
        score = score.saturating_add(25);
        reasons.push("triangle_scam_creator_payer_ip_mismatch".to_owned());
    }
    if behavioral.rapid_abandoned_invoices >= 3 {
        score = score.saturating_add(25);
        reasons.push("rapid_abandoned_invoice_spam".to_owned());
    }
    if behavioral.failed_txid_probes >= 3 {
        score = score.saturating_add(20);
        reasons.push("repeated_failed_txid_probes".to_owned());
    }
    if behavioral.first_order_high_value {
        score = score.saturating_add(15);
        reasons.push("first_order_high_value".to_owned());
    }
    if behavioral.overpay_gt_120_pct {
        score = score.saturating_add(30);
        reasons.push("overpayment_anomaly_gt_120pct".to_owned());
    }

    if hard_veto {
        score = 100;
    }
    let capped = u8::try_from(score.min(100)).unwrap_or(100);
    let band = match capped {
        0..=29 => RiskBand::Green,
        30..=59 => RiskBand::Yellow,
        60..=79 => RiskBand::Orange,
        _ => RiskBand::Red,
    };

    RiskVerdict {
        score: capped,
        band,
        hard_veto,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_engine_hard_veto_overrides_cex_allowlist_and_cex_attenuates_noisy_signals() {
        // 1. Clean self-custody buyer -> Green (score 0)
        let clean = evaluate_risk(
            &OnChainRiskSignals::default(),
            &BehavioralRiskSignals::default(),
        );
        assert_eq!(clean.score, 0);
        assert_eq!(clean.band, RiskBand::Green);
        assert!(!clean.band.requires_quarantine());

        // 2. Verified CEX hot wallet suppresses noisy fresh-wallet/bridge heuristic -> stays Green!
        let cex_ok = evaluate_risk(
            &OnChainRiskSignals {
                verified_cex_sender: true,
                fresh_bridge_funded_high_value: true,
                ..Default::default()
            },
            &BehavioralRiskSignals::default(),
        );
        assert_eq!(cex_ok.score, 0);
        assert_eq!(cex_ok.band, RiskBand::Green);

        // 3. Hard veto (OFAC sanctioned / Tether frozen) ALWAYS hits Red +100 EVEN IF verified_cex_sender=true!
        let sanctioned_even_if_cex = evaluate_risk(
            &OnChainRiskSignals {
                sanctioned: true,
                verified_cex_sender: true,
                ..Default::default()
            },
            &BehavioralRiskSignals::default(),
        );
        assert_eq!(sanctioned_even_if_cex.score, 100);
        assert!(sanctioned_even_if_cex.hard_veto);
        assert_eq!(sanctioned_even_if_cex.band, RiskBand::Red);
        assert!(sanctioned_even_if_cex.band.requires_quarantine());

        // 4. Triangle-scam combination (IP mismatch + Tor + high first order) -> Orange Quarantine (60)!
        let triangle = evaluate_risk(
            &OnChainRiskSignals::default(),
            &BehavioralRiskSignals {
                creator_payer_ip_mismatch: true,
                ip_tor_or_proxy: true,
                first_order_high_value: true,
                ..Default::default()
            },
        );
        assert_eq!(triangle.score, 60);
        assert_eq!(triangle.band, RiskBand::Orange);
        assert!(triangle.band.requires_quarantine());
    }
}
