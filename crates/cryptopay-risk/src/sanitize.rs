use crate::error::RiskError;

/// Rejects invisible Unicode `BiDi` override characters (`U+202A..=U+202E`, `U+2066..=U+2069`,
/// `U+200E..=U+200F`, `U+061C`) and ASCII control characters (`< 0x20`, `0x7F`) that attackers
/// use to spoof visual amounts or domains inside payment link titles and order descriptions!
pub fn sanitize_merchant_text(raw: &str, max_chars: usize) -> Result<String, RiskError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return Err(RiskError::UnsafeInput(
            "text is empty or exceeds max length",
        ));
    }
    for ch in trimmed.chars() {
        if is_forbidden_bidi_or_control(ch) {
            return Err(RiskError::UnsafeInput(
                "forbidden BiDi or control character detected",
            ));
        }
    }
    Ok(trimmed.to_owned())
}

/// Enforces strict canonical HTTP `Host` allowlisting & blocks Unicode homograph / reverse-proxy mirrors.
pub fn validate_allowed_host(raw_host: &str, allowed_hosts: &[String]) -> Result<(), RiskError> {
    let clean = strip_port_and_validate_ascii_host(raw_host)?;
    if allowed_hosts.is_empty() {
        return Ok(());
    }
    if allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&clean)) {
        return Ok(());
    }
    Err(RiskError::OriginMismatch(
        "HTTP Host header does not match configured canonical host",
    ))
}

/// Validates that a URL's hostname is pure ASCII (zero Cyrillic/Greek/Punycode homographs!),
/// restricted strictly to `http`/`https`, and returns its normalized lowercase hostname.
pub fn extract_ascii_domain(raw_url: &str) -> Result<String, RiskError> {
    let trimmed = raw_url.trim();
    if trimmed.chars().any(is_forbidden_bidi_or_control) {
        return Err(RiskError::UnsafeInput(
            "URL contains forbidden BiDi/control characters",
        ));
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| RiskError::UnsafeInput("malformed URL"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(RiskError::UnsafeInput("URL scheme must be http or https"));
    }
    let host = parsed
        .host_str()
        .ok_or(RiskError::UnsafeInput("URL missing hostname"))?;
    // Reject mixed-script / raw IDN lookalikes (`xn--` punycode is flagged too if unexpected homograph)
    if !host.is_ascii() || host.to_ascii_lowercase().starts_with("xn--") || host.contains(".xn--") {
        return Err(RiskError::UnsafeInput(
            "internationalized/homograph domain rejected",
        ));
    }
    Ok(host.trim_end_matches('.').to_ascii_lowercase())
}

/// Strictly validates a customer-facing `return_url` against phishing, open-redirect userinfo spoofing
/// (`https://pay.accsell.ir@evil.xyz`), non-HTTPS schemes (`javascript:`, `http:`), `BiDi`, and homographs.
/// Returns the normalized ASCII lowercase hostname so callers can check `threat_domains`.
pub fn validate_safe_return_url(raw_url: &str) -> Result<String, RiskError> {
    let trimmed = raw_url.trim();
    if trimmed.len() > 2048 || trimmed.chars().any(is_forbidden_bidi_or_control) {
        return Err(RiskError::UnsafeInput(
            "return_url too long or contains BiDi/control chars",
        ));
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|_| RiskError::UnsafeInput("malformed return_url"))?;
    if parsed.scheme() != "https" {
        return Err(RiskError::UnsafeInput("return_url must use https://"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RiskError::UnsafeInput(
            "return_url userinfo credentials forbidden (phishing vector)",
        ));
    }
    extract_ascii_domain(trimmed)
}

fn strip_port_and_validate_ascii_host(raw_host: &str) -> Result<String, RiskError> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.is_ascii() {
        return Err(RiskError::OriginMismatch(
            "invalid or non-ASCII Host header",
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b','))
    {
        return Err(RiskError::OriginMismatch(
            "malformed characters in Host header",
        ));
    }
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        // Strict IPv6 literal `[::1]` or `[::1]:8090` — nothing else allowed after `]`!
        let (addr_part, after_bracket) = rest
            .split_once(']')
            .ok_or(RiskError::OriginMismatch("unclosed IPv6 Host bracket"))?;
        if !after_bracket.is_empty() {
            let port_str = after_bracket
                .strip_prefix(':')
                .ok_or(RiskError::OriginMismatch(
                    "unexpected trailing data after IPv6 Host",
                ))?;
            parse_valid_port(port_str)?;
        }
        addr_part
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| RiskError::OriginMismatch("invalid IPv6 Host literal"))?;
        addr_part
    } else if let Some((host_part, port_part)) = trimmed.split_once(':') {
        // Reject multiple colons or non-u16 ports (`pay.accsell.ir:@evil.com`, `pay.accsell.ir:abc`)!
        if port_part.contains(':') {
            return Err(RiskError::OriginMismatch(
                "multiple colons in non-IPv6 Host header",
            ));
        }
        parse_valid_port(port_part)?;
        host_part
    } else {
        trimmed
    };

    let clean = host_only.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.starts_with("xn--") || clean.contains(".xn--") {
        return Err(RiskError::OriginMismatch(
            "empty or punycode homograph Host rejected",
        ));
    }
    Ok(clean)
}

fn parse_valid_port(port_str: &str) -> Result<u16, RiskError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RiskError::OriginMismatch("invalid port in Host header"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| RiskError::OriginMismatch("port out of range in Host header"))?;
    if port == 0 {
        return Err(RiskError::OriginMismatch(
            "zero port forbidden in Host header",
        ));
    }
    Ok(port)
}

/// Blocks C0/C1 control chars (including `\n`, `\r`, `\t`), Unicode `BiDi` overrides/isolates,
/// and invisible zero-width spoofing chars (`U+200B`, `U+2060`, `U+00AD`, `U+FEFF`),
/// while explicitly **preserving Persian ZWNJ `U+200C` (نیم‌فاصله)**.
const fn is_forbidden_bidi_or_control(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || (cp >= 0x80 && cp <= 0x9F)
        || cp == 0x00AD
        || cp == 0x061C
        || cp == 0x200B
        || (cp >= 0x200E && cp <= 0x200F)
        || (cp >= 0x202A && cp <= 0x202E)
        || cp == 0x2060
        || (cp >= 0x2066 && cp <= 0x2069)
        || cp == 0xFEFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_blocks_rtl_override_u202e_and_cyrillic_homograph_domains() {
        // Normal Persian & English titles pass cleanly
        assert_eq!(
            sanitize_merchant_text("اشتراک ویژه Accsell — $15.00", 140).unwrap(),
            "اشتراک ویژه Accsell — $15.00"
        );
        // BiDi RTL override U+202E MUST be rejected!
        assert!(sanitize_merchant_text("Pay \u{202E}00.01$", 140).is_err());
        assert!(sanitize_merchant_text("Evil\u{2067}link", 140).is_err());

        // Cyrillic homograph domain (`а` = U+0430 instead of Latin `a`!) -> URL parser converts to xn-- -> REJECTED!
        assert!(extract_ascii_domain("https://pay.\u{0430}ccsell.ir/pay").is_err());
        assert_eq!(
            extract_ascii_domain("https://pay.Accsell.IR/pay").unwrap(),
            "pay.accsell.ir"
        );

        // Host header lock
        let allowed = vec!["pay.accsell.ir".to_owned(), "127.0.0.1".to_owned()];
        assert!(validate_allowed_host("pay.accsell.ir:443", &allowed).is_ok());
        assert!(validate_allowed_host("127.0.0.1:8090", &allowed).is_ok());
        assert!(validate_allowed_host("evil-accsell.xyz", &allowed).is_err());
    }
}
