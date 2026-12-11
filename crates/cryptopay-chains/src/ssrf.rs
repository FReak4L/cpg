use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use url::Url;

use crate::error::ChainError;

/// Returns `true` if `ip` belongs to ANY non-public / internal / metadata / loopback / reserved range.
/// Explicitly handles IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) to defeat dual-stack SSRF!
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if is_forbidden_v6(v6) {
                return true;
            }
            if let Some(compat_v4) = v6.to_ipv4()
                && !v6.is_loopback()
            {
                return is_forbidden_v4(compat_v4);
            }
            false
        }
    }
}

const fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()                                    // 127.0.0.0/8
        || v4.is_private()                              // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local()                           // 169.254.0.0/16 (AWS/GCP/Azure metadata!)
        || v4.is_unspecified()                          // 0.0.0.0/8
        || o[0] == 0                                    // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)  // 100.64.0.0/10 (CGNAT / Tailscale)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)      // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)      // TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))  // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)   // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)    // TEST-NET-3
        || v4.is_multicast()                            // 224.0.0.0/4
        || v4.is_broadcast()                            // 255.255.255.255
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

const fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback()                                    // ::1
        || v6.is_unspecified()                          // ::
        || v6.is_multicast()                            // ff00::/8
        || (segs[0] & 0xfe00) == 0xfc00                 // fc00::/7 Unique Local (ULA)
        || (segs[0] & 0xffc0) == 0xfe80                 // fe80::/10 link-local
        || (segs[0] & 0xffc0) == 0xfec0                 // fec0::/10 deprecated site-local
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // 100::/64 discard-only (RFC 6666)
        || (segs[0] == 0x2001 && segs[1] == 0x0000)     // 2001::/32 Teredo tunneling (RFC 4380)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)     // 2001:db8::/32 documentation
        || segs[0] == 0x2002                            // 2002::/16 6to4 tunneling (RFC 3056)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b)     // 64:ff9b::/96 NAT64 well-known prefix
        || (segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0xffff) // ::ffff:0:0/96 IPv4-mapped IPv6
}

/// Validates an admin-configured RPC or webhook URL **pre-DNS**:
/// - Strictly `https://` or `wss://` (zero cleartext `http://`, `file://`, `gopher://`).
/// - Zero embedded credentials (`user:pass@host`).
/// - Rejects raw forbidden IP literals and internal hostnames (`localhost`, `*.local`, `*.internal`, `*.localhost`).
pub fn validate_public_url(url_str: &str) -> Result<Url, ChainError> {
    let url = Url::parse(url_str.trim()).map_err(|_| ChainError::InvalidUrl("malformed URL"))?;
    match url.scheme() {
        "https" | "wss" => {}
        _ => {
            return Err(ChainError::InvalidUrl(
                "only https:// and wss:// schemes are allowed",
            ));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ChainError::InvalidUrl(
            "embedded URL credentials are forbidden",
        ));
    }
    let Some(host_str) = url.host_str() else {
        return Err(ChainError::InvalidUrl("URL missing host"));
    };
    let lower = host_str.trim_end_matches('.').to_ascii_lowercase();
    let tld = lower.rsplit('.').next().unwrap_or("");
    if lower.is_empty()
        || lower == "localhost"
        || tld == "localhost"
        || tld == "local"
        || tld == "internal"
        || lower.ends_with(".home.arpa")
    {
        return Err(ChainError::SsrfBlocked(format!(
            "forbidden internal hostname '{host_str}'"
        )));
    }

    // Check IPv4 & IPv6 literals directly (strip brackets on IPv6 literals)
    let stripped = host_str.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped.parse::<IpAddr>()
        && is_forbidden_ip(ip)
    {
        return Err(ChainError::SsrfBlocked(format!(
            "forbidden IP literal '{ip}'"
        )));
    }
    Ok(url)
}

/// Custom `reqwest` DNS resolver that enforces **post-DNS SSRF blocking** on EVERY resolved IP!
/// Defeats DNS rebinding & dual-A-record tricks where a public domain resolves to `127.0.0.1` or `169.254.169.254`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SsrfSafeDnsResolver;

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            type BoxErr = Box<dyn std::error::Error + Send + Sync>;
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> BoxErr { Box::new(e) })?
                .collect();

            if addrs.is_empty() {
                let err: BoxErr = Box::new(ChainError::SsrfBlocked(format!(
                    "DNS lookup returned zero addresses for '{host}'"
                )));
                return Err(err);
            }
            for sa in &addrs {
                if is_forbidden_ip(sa.ip()) {
                    let err: BoxErr = Box::new(ChainError::SsrfBlocked(format!(
                        "DNS for '{host}' resolved to forbidden IP {}",
                        sa.ip()
                    )));
                    return Err(err);
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Maximum safe byte size for any single RPC / oracle JSON response (`512 KiB`).
/// Prevents a malicious or compromised RPC from streaming 500 MB and OOM-killing our 96 MiB daemon!
pub const MAX_RPC_RESPONSE_BYTES: usize = 512 * 1024;

/// Reads an HTTP response body into JSON while strictly enforcing a hard streaming byte cap.
pub async fn read_bounded_json(
    mut resp: reqwest::Response,
    provider: &str,
    max_bytes: usize,
) -> Result<serde_json::Value, ChainError> {
    if let Some(cl) = resp.content_length()
        && usize::try_from(cl).map_or(true, |n| n > max_bytes)
    {
        return Err(ChainError::ResponseTooLarge { max_bytes });
    }
    let mut buf = Vec::with_capacity(4096);
    while let Some(chunk) = resp.chunk().await.map_err(|e| ChainError::RpcTransport {
        provider: provider.to_owned(),
        detail: e.to_string(),
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ChainError::ResponseTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| ChainError::RpcTransport {
        provider: provider.to_owned(),
        detail: format!("invalid JSON: {e}"),
    })
}

/// Builds a hardened HTTPS-only `reqwest::Client` with:
/// - Post-DNS SSRF blocking (`SsrfSafeDnsResolver`)
/// - Zero HTTP redirects (`Policy::none()` — blocks 302-to-metadata SSRF)
/// - `https_only(true)` and `no_proxy()` (immune to env proxy hijacking)
/// - Strict connect & request timeouts + bounded idle connection pool (low RAM)
pub fn build_safe_http_client(timeout: Duration) -> Result<reqwest::Client, ChainError> {
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .dns_resolver(Arc::new(SsrfSafeDnsResolver))
        .connect_timeout(Duration::from_secs(4))
        .timeout(timeout)
        .pool_max_idle_per_host(4)
        .user_agent("cryptopay-gateway/0.1")
        .build()
        .map_err(|e| ChainError::RpcTransport {
            provider: "http_client".to_owned(),
            detail: e.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_internal_ipv4_ipv6_mapped_and_metadata_targets() {
        let bad_urls = [
            "http://eth.drpc.org",
            "file:///etc/passwd",
            "https://127.0.0.1/rpc",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1:8545",
            "https://172.16.0.1:8545",
            "https://192.168.1.1/rpc",
            "https://100.64.0.1/rpc",
            "https://[::1]:8545",
            "https://[::ffff:127.0.0.1]:8545",
            "https://[::ffff:169.254.169.254]/",
            "https://[fe80::1]/",
            "https://[fc00::1]/",
            "https://localhost/rpc",
            "https://metadata.google.internal/",
            "https://user:pass@eth.drpc.org",
        ];
        for bad in bad_urls {
            assert!(
                validate_public_url(bad).is_err(),
                "MUST block SSRF URL: {bad}"
            );
        }

        assert!(validate_public_url("https://eth.drpc.org").is_ok());
        assert!(validate_public_url("wss://ethereum-rpc.publicnode.com").is_ok());
        assert!(!is_forbidden_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_forbidden_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn post_dns_resolver_blocks_localhost_resolution_to_loopback() {
        let resolver = SsrfSafeDnsResolver;
        let name: Name = "localhost".parse().unwrap();
        let res = resolver.resolve(name).await;
        assert!(
            res.is_err(),
            "post-DNS resolver MUST reject localhost resolving to 127.0.0.1/::1"
        );
    }

    #[test]
    fn blocks_ipv6_transition_and_special_ranges() {
        let blocked = [
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                is_forbidden_ip(ip),
                "IPv6 transition/special range MUST be blocked: {raw}"
            );
            let url = format!("https://[{raw}]/rpc");
            assert!(
                validate_public_url(&url).is_err(),
                "validate_public_url MUST block {url}"
            );
        }
        // Legitimate public IPv6 outside transition ranges stays allowed
        assert!(!is_forbidden_ip("2001:4860:4860::8888".parse().unwrap()));
        assert!(!is_forbidden_ip("2606:4700:4700::1111".parse().unwrap()));
    }
}
