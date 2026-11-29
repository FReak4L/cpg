use crate::error::RiskError;

/// Rejects invisible Unicode `BiDi` override characters (`U+202A..=U+202E`, `U+2066..=U+2069`,
/// `U+200E..=U+200F`, `U+061C`) and ASCII control characters (`< 0x20`, `0x7F`) that attackers
/// use to spoof visual amounts or domains inside payment link titles and order descriptions!
pub fn sanitize_merchant_text(raw: &str, max_chars: usize) -> Result<String, RiskError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return Err(RiskError::UnsafeInput("text is empty or exceeds max length"));
    }
    for ch in trimmed.chars() {
        if is_forbidden_bidi_or_control(ch) {
            return Err(RiskError::UnsafeInput("forbidden BiDi or control character detected"));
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
    Err(RiskError::OriginMismatch("HTTP Host header does not match configured canonical host"))
}

/// Validates that a URL's hostname is pure ASCII/Punycode (zero Cyrillic/Greek homograph characters!)
/// and returns its normalized lowercase hostname for `threat_domains` screening.
pub fn extract_ascii_domain(raw_url: &str) -> Result<String, RiskError> {
    let trimmed = raw_url.trim();
    if trimmed.chars().any(is_forbidden_bidi_or_control) {
        return Err(RiskError::UnsafeInput("URL contains forbidden BiDi/control characters"));
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| RiskError::UnsafeInput("malformed URL"))?;
    let host = parsed
        .host_str()
        .ok_or(RiskError::UnsafeInput("URL missing hostname"))?;
    // Reject mixed-script / raw IDN lookalikes (`xn--` punycode is flagged too if unexpected homograph)
    if !host.is_ascii() || host.to_ascii_lowercase().starts_with("xn--") || host.contains(".xn--") {
        return Err(RiskError::UnsafeInput("internationalized/homograph domain rejected"));
    }
    Ok(host.trim_end_matches('.').to_ascii_lowercase())
}

fn strip_port_and_validate_ascii_host(raw_host: &str) -> Result<String, RiskError> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.is_ascii() {
        return Err(RiskError::OriginMismatch("invalid or non-ASCII Host header"));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\') {
        return Err(RiskError::OriginMismatch("malformed characters in Host header"));
    }
    let host_only = if trimmed.starts_with('[') {
        // IPv6 literal `[::1]:8090`
        trimmed
            .split(']')
            .next()
            .map_or(trimmed, |s| s.trim_start_matches('['))
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    };
    Ok(host_only.trim_end_matches('.').to_ascii_lowercase())
}

const fn is_forbidden_bidi_or_control(ch: char) -> bool {
    let cp = ch as u32;
    (cp < 0x20 && ch != '\n' && ch != '\t')
        || cp == 0x7F
        || (cp >= 0x80 && cp <= 0x9F)
        || cp == 0x061C
        || (cp >= 0x200E && cp <= 0x200F)
        || (cp >= 0x202A && cp <= 0x202E)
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
        assert_eq!(extract_ascii_domain("https://pay.Accsell.IR/pay").unwrap(), "pay.accsell.ir");

        // Host header lock
        let allowed = vec!["pay.accsell.ir".to_owned(), "127.0.0.1".to_owned()];
        assert!(validate_allowed_host("pay.accsell.ir:443", &allowed).is_ok());
        assert!(validate_allowed_host("127.0.0.1:8090", &allowed).is_ok());
        assert!(validate_allowed_host("evil-accsell.xyz", &allowed).is_err());
    }
}
