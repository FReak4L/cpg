use serde::{Deserialize, Serialize};

use crate::error::TypesError;

/// Supported blockchain networks (all live-verified 2-of-N RPC reachable on 2026-11-29).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Chain {
    Tron,
    Ton,
    Bsc,
    Arbitrum,
    Base,
    Polygon,
    Ethereum,
}

impl Chain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tron => "tron",
            Self::Ton => "ton",
            Self::Bsc => "bsc",
            Self::Arbitrum => "arbitrum",
            Self::Base => "base",
            Self::Polygon => "polygon",
            Self::Ethereum => "ethereum",
        }
    }

    pub const fn is_evm(self) -> bool {
        matches!(
            self,
            Self::Bsc | Self::Arbitrum | Self::Base | Self::Polygon | Self::Ethereum
        )
    }

    /// EVM chain ID (EIP-155) for EIP-681 payment URIs & RPC verification.
    pub const fn evm_chain_id(self) -> Option<u64> {
        match self {
            Self::Ethereum => Some(1),
            Self::Bsc => Some(56),
            Self::Polygon => Some(137),
            Self::Base => Some(8453),
            Self::Arbitrum => Some(42161),
            Self::Tron | Self::Ton => None,
        }
    }

    /// Tiered finality rule calibrated directly against live mainnet lag measurements (v4.1).
    /// Threshold: retail `< $500` (`50_000` cents), high-value `>= $500`, whale `>= $5_000`.
    pub const fn finality_for_usd_cents(self, usd_cents: u64) -> FinalityPolicy {
        match self {
            // BSC (BEP-126 ~1s) & Polygon (Heimdall v2 ~4s; `safe` returns -32000 UNSUPPORTED).
            Self::Bsc | Self::Polygon => FinalityPolicy::EvmFinalizedTag,
            // OP Stack: live measured `safe` ~43s, `finalized` ~879s.
            Self::Base => {
                if usd_cents < 50_000 {
                    FinalityPolicy::EvmQuorumSoftBlocks(2)
                } else {
                    FinalityPolicy::EvmSafeTag
                }
            }
            // Arbitrum Nitro: live measured `safe` ~520s, `finalized` ~883s.
            Self::Arbitrum => {
                if usd_cents < 50_000 {
                    FinalityPolicy::EvmQuorumSoftBlocks(8)
                } else {
                    FinalityPolicy::EvmSafeTag
                }
            }
            // Ethereum L1: live measured `safe` ~446s, `finalized` ~830s.
            Self::Ethereum => {
                if usd_cents < 50_000 {
                    FinalityPolicy::EvmBlockConfirmations(12)
                } else if usd_cents < 500_000 {
                    FinalityPolicy::EvmSafeTag
                } else {
                    FinalityPolicy::EvmFinalizedTag
                }
            }
            // TRON Solidity finalized block (~19 blocks / ~57s).
            Self::Tron => FinalityPolicy::TronSolidity,
            // TON deterministic masterchain finality (~5s).
            Self::Ton => FinalityPolicy::TonMasterchain,
        }
    }
}

/// Supported payment assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Asset {
    Usdt,
    Usdc,
    Trx,
    Ton,
    Bnb,
    Eth,
}

impl Asset {
    pub const fn is_stablecoin(self) -> bool {
        matches!(self, Self::Usdt | Self::Usdc)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Usdt => "USDT",
            Self::Usdc => "USDC",
            Self::Trx => "TRX",
            Self::Ton => "TON",
            Self::Bnb => "BNB",
            Self::Eth => "ETH",
        }
    }
}

/// Finality confirmation strategy enforced per chain & invoice value tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalityPolicy {
    /// Deterministic `finalized` RPC tag (BSC ~1–3s, Polygon ~4–5s, ETH whale ~13.8m).
    EvmFinalizedTag,
    /// `safe` RPC tag (Base high-value ~43s, Arbitrum high-value ~8.6m, ETH mid ~7.4m).
    EvmSafeTag,
    /// Fixed confirmation depth on `latest` (ETH retail 12 blocks).
    EvmBlockConfirmations(u64),
    /// Soft L2 confirmations cross-verified by 2-of-N independent RPCs (Arbitrum/Base retail).
    EvmQuorumSoftBlocks(u64),
    /// TRON `/walletsolidity/*` consensus confirmation (~19 blocks / ~57s).
    TronSolidity,
    /// TON masterchain inclusion (~5s).
    TonMasterchain,
}

/// On-chain verified token contract metadata (never dynamically fetched from untrusted input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenContract {
    pub address: &'static str,
    pub standard: &'static str,
}

impl TokenContract {
    /// Last 6 characters of the official contract address for anti-phishing checkout UI display.
    pub fn tail_6(self) -> &'static str {
        let len = self.address.len();
        if len <= 6 {
            self.address
        } else {
            &self.address[len - 6..]
        }
    }
}

/// Canonical `(Chain, Asset)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PaymentRail {
    pub chain: Chain,
    pub asset: Asset,
}

/// Full immutable specification for an allowlisted payment rail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RailSpec {
    pub rail: PaymentRail,
    pub decimals: u8,
    pub contract: Option<TokenContract>,
    /// Minimum invoice amount in atomic units (e.g., 5 TRX floor on TRON unactivated sub-wallets).
    pub min_atomic_on_fresh_subwallet: u128,
    /// Whether this rail is enabled in the default 4-USDT / 3-USDC / 4-native recommended set.
    pub enabled_by_default: bool,
    /// Typical user-visible confirmation ETA in seconds (for smart rail ranking).
    pub typical_eta_secs: u16,
}

/// Hardcoded allowlist of all supported rails — every token contract & `decimals()`
/// was live-verified on mainnet RPCs on 2026-11-29 (ONLY BSC USDT/USDC = 18 decimals).
pub const ALLOWED_RAILS: &[RailSpec] = &[
    // --- USDT (4 default low-fee networks + optional ETH L1) ---
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Tron,
            asset: Asset::Usdt,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
            standard: "TRC-20",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000,
        enabled_by_default: true,
        typical_eta_secs: 60,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Ton,
            asset: Asset::Usdt,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
            standard: "Jetton",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000,
        enabled_by_default: true,
        typical_eta_secs: 6,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Bsc,
            asset: Asset::Usdt,
        },
        decimals: 18,
        contract: Some(TokenContract {
            address: "0x55d398326f99059ff775485246999027b3197955",
            standard: "BEP-20",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000_000_000_000_000,
        enabled_by_default: true,
        typical_eta_secs: 4,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Arbitrum,
            asset: Asset::Usdt,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
            standard: "ERC-20",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000,
        enabled_by_default: true,
        typical_eta_secs: 3,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Polygon,
            asset: Asset::Usdt,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
            standard: "ERC-20",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000,
        enabled_by_default: false,
        typical_eta_secs: 5,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Ethereum,
            asset: Asset::Usdt,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
            standard: "ERC-20",
        }),
        min_atomic_on_fresh_subwallet: 10_000_000,
        enabled_by_default: false,
        typical_eta_secs: 150,
    },
    // --- USDC (3 default Native Circle L2/PoS networks + optional ETH L1 & BSC) ---
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Base,
            asset: Asset::Usdc,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            standard: "ERC-20",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000,
        enabled_by_default: true,
        typical_eta_secs: 4,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Arbitrum,
            asset: Asset::Usdc,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
            standard: "ERC-20",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000,
        enabled_by_default: true,
        typical_eta_secs: 3,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Polygon,
            asset: Asset::Usdc,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
            standard: "ERC-20",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000,
        enabled_by_default: true,
        typical_eta_secs: 5,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Ethereum,
            asset: Asset::Usdc,
        },
        decimals: 6,
        contract: Some(TokenContract {
            address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            standard: "ERC-20",
        }),
        min_atomic_on_fresh_subwallet: 10_000_000,
        enabled_by_default: false,
        typical_eta_secs: 150,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Bsc,
            asset: Asset::Usdc,
        },
        decimals: 18,
        contract: Some(TokenContract {
            address: "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d",
            standard: "BEP-20",
        }),
        min_atomic_on_fresh_subwallet: 1_000_000_000_000_000_000,
        enabled_by_default: false,
        typical_eta_secs: 4,
    },
    // --- Native Coins (TRX, TON, BNB, ETH) ---
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Tron,
            asset: Asset::Trx,
        },
        decimals: 6,
        contract: None,
        // Guard against 1 TRX unactivated account burn on fresh HD sub-wallets.
        min_atomic_on_fresh_subwallet: 5_000_000,
        enabled_by_default: true,
        typical_eta_secs: 60,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Ton,
            asset: Asset::Ton,
        },
        decimals: 9,
        contract: None,
        min_atomic_on_fresh_subwallet: 500_000_000,
        enabled_by_default: true,
        typical_eta_secs: 6,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Bsc,
            asset: Asset::Bnb,
        },
        decimals: 18,
        contract: None,
        min_atomic_on_fresh_subwallet: 2_000_000_000_000_000,
        enabled_by_default: true,
        typical_eta_secs: 4,
    },
    RailSpec {
        rail: PaymentRail {
            chain: Chain::Ethereum,
            asset: Asset::Eth,
        },
        decimals: 18,
        contract: None,
        min_atomic_on_fresh_subwallet: 1_000_000_000_000_000,
        enabled_by_default: true,
        typical_eta_secs: 150,
    },
];

impl PaymentRail {
    pub fn spec(self) -> Result<&'static RailSpec, TypesError> {
        ALLOWED_RAILS
            .iter()
            .find(|s| s.rail == self)
            .ok_or(TypesError::UnsupportedRail {
                chain: self.chain,
                asset: self.asset,
            })
    }
}

/// Returns `true` if `candidate` canonically matches ANY official allowlisted token contract address.
/// Used by `cryptopay-offline-keygen` to block merchants from accidentally setting a token contract
/// (e.g., `TR7NHqje...` or `0x55d398...`) as their deposit wallet!
pub fn is_official_token_contract(candidate: &str) -> bool {
    let evm_candidate = crate::EvmAddress::parse(candidate).ok();
    let trc_candidate = crate::TronAddress::parse(candidate).ok();
    let jetton_candidate = crate::TonAddress::parse(candidate).ok();

    for spec in ALLOWED_RAILS {
        let Some(contract) = spec.contract else {
            continue;
        };
        if spec.rail.chain.is_evm() {
            if let (Some(c), Ok(off)) = (evm_candidate, crate::EvmAddress::parse(contract.address))
                && c == off
            {
                return true;
            }
        } else if spec.rail.chain == Chain::Tron {
            if let (Some(c), Ok(off)) = (trc_candidate, crate::TronAddress::parse(contract.address))
                && c == off
            {
                return true;
            }
        } else if spec.rail.chain == Chain::Ton
            && let (Some(c), Ok(off)) =
                (jetton_candidate, crate::TonAddress::parse(contract.address))
            && c == off
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_bsc_18_decimals_and_all_other_tokens_6_decimals() {
        for spec in ALLOWED_RAILS {
            if spec.contract.is_some() {
                if spec.rail.chain == Chain::Bsc {
                    assert_eq!(spec.decimals, 18, "BSC token must be 18 decimals");
                } else {
                    assert_eq!(spec.decimals, 6, "{:?} must be 6 decimals", spec.rail);
                }
            }
        }
    }

    #[test]
    fn polygon_never_uses_unsupported_safe_tag() {
        for cents in [100_u64, 50_000, 1_000_000] {
            assert_eq!(
                Chain::Polygon.finality_for_usd_cents(cents),
                FinalityPolicy::EvmFinalizedTag
            );
        }
    }

    #[test]
    fn trc20_usdc_is_explicitly_rejected() {
        let rail = PaymentRail {
            chain: Chain::Tron,
            asset: Asset::Usdc,
        };
        assert!(rail.spec().is_err());
    }

    #[test]
    fn contract_tails_match_official_contracts() {
        let trc20_usdt = PaymentRail {
            chain: Chain::Tron,
            asset: Asset::Usdt,
        }
        .spec()
        .unwrap();
        assert_eq!(trc20_usdt.contract.unwrap().tail_6(), "gjLj6t");
        let jetton_usdt = PaymentRail {
            chain: Chain::Ton,
            asset: Asset::Usdt,
        }
        .spec()
        .unwrap();
        assert_eq!(jetton_usdt.contract.unwrap().tail_6(), "Id_sDs");
        let bep20_usdt = PaymentRail {
            chain: Chain::Bsc,
            asset: Asset::Usdt,
        }
        .spec()
        .unwrap();
        assert_eq!(bep20_usdt.contract.unwrap().tail_6(), "197955");
    }

    #[test]
    fn every_hardcoded_contract_address_passes_strict_checksum_parse() {
        use crate::{EvmAddress, TonAddress, TronAddress};

        let mut token_count = 0_usize;
        for spec in ALLOWED_RAILS {
            if let Some(contract) = spec.contract {
                token_count += 1;
                if spec.rail.chain.is_evm() {
                    EvmAddress::parse(contract.address).unwrap();
                } else if spec.rail.chain == Chain::Tron {
                    TronAddress::parse(contract.address).unwrap();
                } else if spec.rail.chain == Chain::Ton {
                    TonAddress::parse(contract.address).unwrap();
                }
            }
        }
        assert_eq!(token_count, 11);
    }
}
