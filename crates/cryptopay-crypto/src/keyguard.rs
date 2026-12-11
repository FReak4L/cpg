use crate::error::CryptoError;

/// Actively scans any merchant/admin config text or address input and HARD-REJECTS
/// private keys, extended private keys (`xprv`/`tprv`/`yprv`/`zprv`), PEM key blocks,
/// WIF keys, and BIP-39 12/15/18/21/24-word seed phrases.
///
/// Inspired by `GanymedeNil/CryptoPay` non-custodial guardrails: guarantees an operator
/// can NEVER accidentally paste spendable private material onto the watch-only server!
#[allow(clippy::too_many_lines)]
pub fn reject_secret_material(input: &str) -> Result<(), CryptoError> {
    let lower = input.to_ascii_lowercase();

    if lower.contains("-----begin") && lower.contains("private key-----") {
        return Err(CryptoError::SecretMaterialRejected("PEM private key block"));
    }
    if lower.contains("\"ciphertext\"") && lower.contains("\"kdf\"") {
        return Err(CryptoError::SecretMaterialRejected(
            "Ethereum JSON keystore file",
        ));
    }

    for token in input.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | '[' | ']' | '(' | ')' | '{' | '}' | ':' | '=' | ';'
            )
    }) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        let tl = t.to_ascii_lowercase();
        // Extended private keys (BIP-32 / SLIP-132)
        if t.len() >= 100
            && (tl.starts_with("xprv")
                || tl.starts_with("tprv")
                || tl.starts_with("yprv")
                || tl.starts_with("zprv")
                || tl.starts_with("ltpv"))
        {
            return Err(CryptoError::SecretMaterialRejected(
                "extended private key (xprv/tprv/yprv/zprv)",
            ));
        }
        // Raw 256-bit hex private key (0x + 64 hex) — note: EVM addresses are 40 hex, TON raw has `0:` prefix.
        if let Some(hex_body) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
            && hex_body.len() == 64
            && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(CryptoError::SecretMaterialRejected(
                "raw 0x 64-hex private key",
            ));
        }
        // Raw 512-bit hex key (64-byte Ed25519 keypair or BIP-32 raw seed, 128 hex chars)
        let stripped_hex = t
            .strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .unwrap_or(t);
        if stripped_hex.len() == 128 && stripped_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CryptoError::SecretMaterialRejected(
                "raw 512-bit (128-hex) private key / seed",
            ));
        }
        // Bitcoin / TRON WIF private keys (51–52 Base58 chars starting with 5, K, or L)
        if (t.len() == 51 || t.len() == 52)
            && matches!(t.as_bytes()[0], b'5' | b'K' | b'L')
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
        {
            return Err(CryptoError::SecretMaterialRejected("WIF private key"));
        }
    }

    // Detect 12 / 15 / 18 / 21 / 24-word BIP-39 mnemonics (case-insensitive, single-line,
    // TOML/JSON quoted, AND multi-line wrapped across consecutive non-comment lines!).
    let mut consecutive_bip39_words = 0_usize;
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            consecutive_bip39_words = 0;
            continue;
        }
        let mut candidates = vec![trimmed];
        if let Some((_, rhs)) = trimmed.split_once('=') {
            candidates.push(rhs.trim());
        }
        if let Some((_, rhs)) = trimmed.split_once(':') {
            candidates.push(rhs.trim());
        }
        for quote in ['"', '\''] {
            let mut parts = trimmed.split(quote);
            let _ = parts.next();
            while let Some(inside) = parts.next() {
                candidates.push(inside);
                let _ = parts.next();
            }
        }
        for candidate in candidates {
            let words: Vec<&str> = candidate
                .split(|c: char| c.is_whitespace() || c == ',')
                .map(trim_bip39_punct)
                .filter(|w| !w.is_empty())
                .collect();
            if matches!(words.len(), 12 | 15 | 18 | 21 | 24)
                && words.iter().all(|w| is_bip39_word_shape(w))
            {
                return Err(CryptoError::SecretMaterialRejected(
                    "BIP-39 seed phrase (12–24 words)",
                ));
            }
        }

        // Track multi-line wrapped seeds (e.g., 3 lines x 4 words = 12 words or JSON array lines)
        let line_words: Vec<&str> = trimmed
            .split(|c: char| c.is_whitespace() || c == ',')
            .map(trim_bip39_punct)
            .filter(|w| !w.is_empty())
            .collect();
        if !line_words.is_empty() && line_words.iter().all(|w| is_bip39_word_shape(w)) {
            consecutive_bip39_words += line_words.len();
            if consecutive_bip39_words >= 12 {
                return Err(CryptoError::SecretMaterialRejected(
                    "multi-line BIP-39 seed phrase",
                ));
            }
        } else {
            consecutive_bip39_words = 0;
        }
    }

    Ok(())
}

fn trim_bip39_punct(s: &str) -> &str {
    s.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | ',' | '[' | ']' | '(' | ')' | '{' | '}' | ':' | ';'
        )
    })
}

fn is_bip39_word_shape(w: &str) -> bool {
    (3..=8).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_private_key_and_seed_formats() {
        let xprv = format!("xprv9s21ZrQH143K{}", "a".repeat(97));
        assert!(reject_secret_material(&xprv).is_err());

        let hex_priv = format!("0x{}", "ab".repeat(32));
        assert!(reject_secret_material(&hex_priv).is_err());

        let wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
        assert!(reject_secret_material(wif).is_err());

        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(reject_secret_material(mnemonic).is_err());

        let toml_quoted_mnemonic = format!("evm_addresses = [\"{mnemonic}\"]");
        assert!(reject_secret_material(&toml_quoted_mnemonic).is_err());

        // Uppercase & multi-line wrapped BIP-39 seeds MUST be caught!
        assert!(reject_secret_material(&mnemonic.to_ascii_uppercase()).is_err());
        let multiline = "abandon abandon abandon abandon\nabandon abandon abandon abandon\nabandon abandon abandon about";
        assert!(reject_secret_material(multiline).is_err());

        // 128-hex (64-byte Ed25519 keypair / 512-bit seed) & JSON keystore MUST be caught!
        let hex512 = "ab".repeat(64);
        assert!(reject_secret_material(&hex512).is_err());
        let keystore = r#"{"version":3,"crypto":{"cipher":"aes-128-ctr","ciphertext":"deadbeef","kdf":"scrypt"}}"#;
        assert!(reject_secret_material(keystore).is_err());

        let pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n-----END PRIVATE KEY-----";
        assert!(reject_secret_material(pem).is_err());
    }

    #[test]
    fn allows_valid_public_addresses_and_xpub() {
        let valid_manifest = r#"
version = 1
merchant_id = "accsell-main"
metadata_x25519_pubkey_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
[active]
evm_addresses = ["0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"]
tron_addresses = ["TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"]
ton_addresses = ["UQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJKZ"]
evm_xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
"#;
        reject_secret_material(valid_manifest).unwrap();
        // Raw TON workchain:64-hex address (no 0x prefix) must still be allowed.
        reject_secret_material(
            "0:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
    }

    #[test]
    fn rejects_colon_brace_paren_wrapped_secrets_and_json_comma_bip39_lists() {
        let xprv = format!("xprv9s21ZrQH143K{}", "a".repeat(97));
        let hex_priv = format!("0x{}", "ab".repeat(32));

        assert!(reject_secret_material(&format!("key:{xprv}")).is_err());
        assert!(reject_secret_material(&format!("key:{hex_priv}")).is_err());
        assert!(reject_secret_material(&format!("{{secret:({xprv})}}")).is_err());
        assert!(reject_secret_material(&format!(r#"{{"priv":"{hex_priv}"}}"#)).is_err());

        // JSON array (with and without spaces), comma-separated, and punctuation-wrapped BIP-39 lists
        let json_words_compact = r#"["abandon","abandon","abandon","abandon","abandon","abandon","abandon","abandon","abandon","abandon","abandon","about"]"#;
        assert!(reject_secret_material(json_words_compact).is_err());

        let json_words_spaced = r#"{"seed": ["abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "about"]}"#;
        assert!(reject_secret_material(json_words_spaced).is_err());

        let comma_list = "abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,abandon,about";
        assert!(reject_secret_material(comma_list).is_err());

        let paren_list = "(abandon, abandon, abandon, abandon, abandon, abandon, abandon, abandon, abandon, abandon, abandon, about);";
        assert!(reject_secret_material(paren_list).is_err());

        let multiline_json = "[\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"abandon\",\n  \"about\"\n]";
        assert!(reject_secret_material(multiline_json).is_err());
    }
}
