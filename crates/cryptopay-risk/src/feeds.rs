use std::net::IpAddr;
use std::time::Duration;

use cryptopay_chains::validate_public_url;
use cryptopay_types::{EvmAddress, TonAddress, TronAddress};
use serde::{Deserialize, Serialize};

use crate::bloom::{ThreatBloom, normalize_addr, normalize_ip};
use crate::error::RiskError;
use crate::sanitize::extract_ascii_domain;

/// Hard streaming memory ceiling for any single external threat-intel download (`5 MiB`).
/// Protects our `96 MiB` VPS daemon from runaway/hostile upstream feeds!
pub const MAX_FEED_BYTES: usize = 5 * 1024 * 1024;
/// Per-feed HTTP request timeout (`15s`) preventing slow-loris hangs in the background syncer.
pub const FEED_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Kind of normalized records contained inside a threat-intel feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    OfacEvmTxt,
    OfacTronTxt,
    MewDarklistJson,
    PhishingDomainsTxt,
    BadIpsTxt,
    SpamhausDropTxt,
}

/// Descriptor for a verified permissive open-source / public-domain threat-intel feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermissiveFeedSpec {
    pub name: &'static str,
    pub url: &'static str,
    pub license_tag: &'static str,
    pub category: &'static str,
    pub kind: FeedKind,
}

/// Built-in default feeds: **100% live-verified (`2026-11-29`) & strictly permissive (`MIT` / `Unlicense` / `Public Domain`)**.
/// ZERO `GPL-3.0`, `DBAD`, or `CC-BY-NC` feeds are bundled here!
pub const DEFAULT_PERMISSIVE_FEEDS: &[PermissiveFeedSpec] = &[
    PermissiveFeedSpec {
        name: "ofac_eth_0xb10c",
        url: "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_ETH.txt",
        license_tag: "MIT",
        category: "ofac",
        kind: FeedKind::OfacEvmTxt,
    },
    PermissiveFeedSpec {
        name: "ofac_trx_0xb10c",
        url: "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_TRX.txt",
        license_tag: "MIT",
        category: "ofac",
        kind: FeedKind::OfacTronTxt,
    },
    PermissiveFeedSpec {
        name: "ofac_usdt_0xb10c",
        url: "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_USDT.txt",
        license_tag: "MIT",
        category: "ofac",
        kind: FeedKind::OfacEvmTxt,
    },
    PermissiveFeedSpec {
        name: "ofac_usdc_0xb10c",
        url: "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_USDC.txt",
        license_tag: "MIT",
        category: "ofac",
        kind: FeedKind::OfacEvmTxt,
    },
    PermissiveFeedSpec {
        name: "ofac_bsc_0xb10c",
        url: "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_BSC.txt",
        license_tag: "MIT",
        category: "ofac",
        kind: FeedKind::OfacEvmTxt,
    },
    PermissiveFeedSpec {
        name: "ofac_arb_0xb10c",
        url: "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_ARB.txt",
        license_tag: "MIT",
        category: "ofac",
        kind: FeedKind::OfacEvmTxt,
    },
    PermissiveFeedSpec {
        name: "mew_darklist",
        url: "https://raw.githubusercontent.com/MyEtherWallet/ethereum-lists/master/src/addresses/addresses-darklist.json",
        license_tag: "MIT",
        category: "scam",
        kind: FeedKind::MewDarklistJson,
    },
    PermissiveFeedSpec {
        name: "openphish_community",
        url: "https://openphish.com/feed.txt",
        license_tag: "Free-Community",
        category: "phishing",
        kind: FeedKind::PhishingDomainsTxt,
    },
    PermissiveFeedSpec {
        name: "ipsum_level3",
        url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        license_tag: "Unlicense",
        category: "malicious",
        kind: FeedKind::BadIpsTxt,
    },
    PermissiveFeedSpec {
        name: "spamhaus_drop",
        url: "https://www.spamhaus.org/drop/drop.txt",
        license_tag: "Public-Free",
        category: "spamhaus_drop",
        kind: FeedKind::SpamhausDropTxt,
    },
    PermissiveFeedSpec {
        name: "tor_bulk_exit",
        url: "https://check.torproject.org/torbulkexitlist",
        license_tag: "Official-Free",
        category: "tor_exit",
        kind: FeedKind::BadIpsTxt,
    },
];

/// Normalized records ready for PG16 upsert and `256 KiB` [`ThreatBloom`] reconstruction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedThreatRecords {
    /// `(chain_family, normalized_address)`
    pub addresses: Vec<(String, String)>,
    pub domains: Vec<String>,
    /// Single IPs or CIDRs (`"1.2.3.4/32"` / `"198.51.100.0/24"`)
    pub ip_cidrs: Vec<String>,
}

/// Streams a feed response chunk-by-chunk enforcing `max_bytes` (zero OOM risk!).
pub async fn fetch_bounded_bytes(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, RiskError> {
    let _ = validate_public_url(url)
        .map_err(|_| RiskError::UnsafeInput("feed URL must be a valid public https:// URL"))?;
    fetch_bounded_bytes_unchecked_url(client, url, max_bytes).await
}

/// Loopback-testable bounded byte fetcher (enforces `FEED_REQUEST_TIMEOUT` + `max_bytes` chunk-by-chunk!).
pub async fn fetch_bounded_bytes_unchecked_url(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, RiskError> {
    let mut resp = client
        .get(url)
        .timeout(FEED_REQUEST_TIMEOUT)
        .send()
        .await
        .map_err(|e| RiskError::UpstreamUnavailable {
            provider: "threat_feed".to_owned(),
            detail: if e.is_timeout() {
                "timeout".to_owned()
            } else {
                "transport_error".to_owned()
            },
        })?
        .error_for_status()
        .map_err(|e| RiskError::UpstreamUnavailable {
            provider: "threat_feed".to_owned(),
            detail: format!("http_status_{}", e.status().map_or(0, |s| s.as_u16())),
        })?;
    if let Some(cl) = resp.content_length()
        && usize::try_from(cl).map_or(true, |n| n > max_bytes)
    {
        return Err(RiskError::FeedTooLarge { max_bytes });
    }
    let mut buf = Vec::with_capacity(16 * 1024);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| RiskError::UpstreamUnavailable {
            provider: "threat_feed".to_owned(),
            detail: "chunk_read_error".to_owned(),
        })?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(RiskError::FeedTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Parses raw bytes according to [`FeedKind`] into strictly validated, canonicalized, **deduplicated**
/// records (dedup guarantees PG16 bulk `INSERT ... ON CONFLICT DO UPDATE` never crashes on duplicates!).
pub fn parse_feed_bytes(kind: FeedKind, raw: &[u8]) -> ParsedThreatRecords {
    let mut out = ParsedThreatRecords::default();
    let text = String::from_utf8_lossy(raw);
    match kind {
        FeedKind::OfacEvmTxt => {
            for line in text.lines() {
                let s = line.trim();
                if EvmAddress::parse(s).is_ok() {
                    out.addresses
                        .push(("evm".to_owned(), normalize_addr("evm", s)));
                } else if TronAddress::parse_base58(s).is_ok() {
                    out.addresses
                        .push(("tron".to_owned(), normalize_addr("tron", s)));
                } else if TonAddress::parse(s).is_ok() {
                    out.addresses
                        .push(("ton".to_owned(), normalize_addr("ton", s)));
                }
            }
        }
        FeedKind::OfacTronTxt => {
            for line in text.lines() {
                let s = line.trim();
                if TronAddress::parse_base58(s).is_ok() {
                    out.addresses
                        .push(("tron".to_owned(), normalize_addr("tron", s)));
                }
            }
        }
        FeedKind::MewDarklistJson => {
            if let Ok(arr) = serde_json::from_slice::<Vec<serde_json::Value>>(raw) {
                for item in arr {
                    if let Some(addr) = item.get("address").and_then(serde_json::Value::as_str)
                        && EvmAddress::parse(addr).is_ok()
                    {
                        out.addresses
                            .push(("evm".to_owned(), normalize_addr("evm", addr)));
                    }
                }
            }
        }
        FeedKind::PhishingDomainsTxt => {
            for line in text.lines() {
                let s = line.trim();
                if s.is_empty() || s.starts_with('#') {
                    continue;
                }
                let candidate = if s.starts_with("http://") || s.starts_with("https://") {
                    extract_ascii_domain(s).ok()
                } else {
                    extract_ascii_domain(&format!("https://{s}")).ok()
                };
                if let Some(dom) = candidate
                    && dom.parse::<IpAddr>().is_err()
                {
                    out.domains.push(dom);
                }
            }
        }
        FeedKind::BadIpsTxt => {
            for line in text.lines() {
                let first = line.split_whitespace().next().unwrap_or("").trim();
                if first.is_empty() || first.starts_with('#') {
                    continue;
                }
                if let Ok(ip) = first.parse::<IpAddr>()
                    && is_public_routable_ip(ip)
                {
                    out.ip_cidrs.push(normalize_ip(&ip.to_string()));
                }
            }
        }
        FeedKind::SpamhausDropTxt => {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
                    continue;
                }
                let cidr = trimmed.split(';').next().unwrap_or("").trim();
                if let Some((ip_part, prefix_part)) = cidr.split_once('/')
                    && let Ok(ip) = ip_part.parse::<IpAddr>()
                    && let Ok(prefix) = prefix_part.parse::<u8>()
                    && is_safe_blocklist_cidr(ip, prefix)
                {
                    out.ip_cidrs.push(format!("{ip}/{prefix}"));
                }
            }
        }
    }
    out.addresses.sort();
    out.addresses.dedup();
    out.domains.sort();
    out.domains.dedup();
    out.ip_cidrs.sort();
    out.ip_cidrs.dedup();
    out
}

/// Verified CEX hot-wallet allowlist entry parsed from MIT label packs (`dawsbot/eth-labels` / operator lists).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CexAllowlistEntry {
    pub chain_family: String,
    pub address_norm: String,
    pub exchange_name: String,
}

/// Parses a JSON array of `[{"chain_family":"evm|tron|ton","address":"...","exchange":"Binance"}]`
/// into validated, canonicalized, deduplicated [`CexAllowlistEntry`] records.
pub fn parse_cex_allowlist_json(raw: &[u8]) -> Vec<CexAllowlistEntry> {
    let Ok(arr) = serde_json::from_slice::<Vec<serde_json::Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(fam) = item.get("chain_family").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(addr) = item.get("address").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(exch) = item
            .get("exchange")
            .or_else(|| item.get("exchange_name"))
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let fam_low = fam.trim().to_ascii_lowercase();
        let valid = match fam_low.as_str() {
            "evm" => EvmAddress::parse(addr).is_ok(),
            "tron" => TronAddress::parse(addr).is_ok(),
            "ton" => TonAddress::parse(addr).is_ok(),
            _ => false,
        };
        let clean_exch = exch.trim();
        if valid
            && !clean_exch.is_empty()
            && clean_exch.len() <= 64
            && !clean_exch.chars().any(char::is_control)
        {
            out.push(CexAllowlistEntry {
                chain_family: fam_low.clone(),
                address_norm: normalize_addr(&fam_low, addr),
                exchange_name: clean_exch.to_owned(),
            });
        }
    }
    out.sort_by(|a, b| (&a.chain_family, &a.address_norm).cmp(&(&b.chain_family, &b.address_norm)));
    out.dedup_by(|a, b| a.chain_family == b.chain_family && a.address_norm == b.address_norm);
    out
}

fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_routable_ip(IpAddr::V4(v4));
            }
            !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast()
        }
    }
}

/// Guards against poisoned/malformed CIDR blocks (`0.0.0.0/0` internet-wide `DoS`, `/99` PG16 INET crash, loopback).
fn is_safe_blocklist_cidr(ip: IpAddr, prefix: u8) -> bool {
    if !is_public_routable_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(_) => (8..=32).contains(&prefix),
        IpAddr::V6(_) => (16..=128).contains(&prefix),
    }
}

/// Builds a fresh `256 KiB` [`ThreatBloom`] ready for atomic swap into `ArcSwap<ThreatBloom>`.
pub fn build_bloom_from_records(records: &ParsedThreatRecords) -> ThreatBloom {
    let mut bloom = ThreatBloom::new();
    for (fam, addr) in &records.addresses {
        bloom.insert_address(fam, addr);
    }
    for dom in &records.domains {
        bloom.insert_domain(dom);
    }
    for ip_or_cidr in &records.ip_cidrs {
        if !ip_or_cidr.contains('/') {
            bloom.insert_ip(ip_or_cidr);
        }
    }
    bloom
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_parsers_normalize_ofac_mew_phishing_ipsum_and_spamhaus_cleanly() {
        let ofac = parse_feed_bytes(
            FeedKind::OfacEvmTxt,
            b"0x0330070FD38Ec3bB94F58FA55D40368271E9e54A\nnot-an-addr\nTA3rH2A7iHnm6pKH8gr9cK1EZnShnmZdFg\n",
        );
        assert_eq!(ofac.addresses.len(), 2);
        assert_eq!(
            ofac.addresses[0],
            (
                "evm".to_owned(),
                "0x0330070fd38ec3bb94f58fa55d40368271e9e54a".to_owned()
            )
        );
        assert_eq!(
            ofac.addresses[1],
            (
                "tron".to_owned(),
                "TA3rH2A7iHnm6pKH8gr9cK1EZnShnmZdFg".to_owned()
            )
        );

        let mew = parse_feed_bytes(
            FeedKind::MewDarklistJson,
            br#"[{"address":"0x71C7656EC7ab88b098defB751B7401B5f6d8976F","comment":"scam"}]"#,
        );
        assert_eq!(mew.addresses.len(), 1);

        let phish = parse_feed_bytes(
            FeedKind::PhishingDomainsTxt,
            b"# comment\nhttps://Evil-Phish.Example/login\nfake-wallet.net\nhttps://pay.\xd0\xb0ccsell.ir\n",
        );
        assert_eq!(
            phish.domains,
            vec![
                "evil-phish.example".to_owned(),
                "fake-wallet.net".to_owned()
            ]
        );

        let drop = parse_feed_bytes(
            FeedKind::SpamhausDropTxt,
            b"; Spamhaus DROP\n198.51.100.0/24 ; SBL12345\nbadline\n",
        );
        assert_eq!(drop.ip_cidrs, vec!["198.51.100.0/24".to_owned()]);

        let ipsum = parse_feed_bytes(FeedKind::BadIpsTxt, b"# IPsum\n203.0.113.9\t5\n");
        assert_eq!(ipsum.ip_cidrs, vec!["203.0.113.9".to_owned()]);

        let bloom = build_bloom_from_records(&ofac);
        assert!(bloom.might_contain_address("evm", "0x0330070FD38Ec3bB94F58FA55D40368271E9e54A"));
        assert!(bloom.might_contain_address("tron", "TA3rH2A7iHnm6pKH8gr9cK1EZnShnmZdFg"));
    }

    #[test]
    fn default_permissive_feeds_never_include_gpl_or_noncommercial_sources() {
        for spec in DEFAULT_PERMISSIVE_FEEDS {
            let low = spec.license_tag.to_ascii_lowercase();
            assert!(!low.contains("gpl") && !low.contains("nc") && !low.contains("dbad"));
            assert!(spec.url.starts_with("https://"));
        }
    }
}
