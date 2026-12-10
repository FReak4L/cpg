//! Modular zero-CDN embedded i18n catalog ordered by global speaker reach:
//! `en`, `zh`, `hi`, `es`, `bn`, `ru`, `ur`, `id`, `fa`, `vi`, `tl`, `th`, `bal`.
//!
//! Each locale lives in its own JSON file under `crates/cryptopay-server/i18n/locales/`
//! so adding future languages requires only one JSON file plus one [`Locale`] variant.
//! Bundles are compiled into the binary and minified once via [`LazyLock`] for zero-allocation,
//! low-RAM HTTP serving on `/v1/i18n/{lang}`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::error::ServerError;
use crate::guards::GcraRateLimiter;

/// Dedicated bounded GCRA rate limiter for static `/v1/i18n/{lang}` requests so locale
/// traffic can never evict checkout/link rate-limit buckets from `AppState::public_limiter`.
static I18N_LIMITER: LazyLock<GcraRateLimiter> = LazyLock::new(|| GcraRateLimiter::new(240, 60));

/// Enforces the isolated per-IP GCRA budget for `/v1/i18n/{lang}`.
pub async fn check_i18n_rate_limit(ip: IpAddr) -> Result<(), ServerError> {
    I18N_LIMITER.check(&ip.to_string()).await
}

/// Supported checkout locales ordered by global usage / total speakers (Ethnologue).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Locale {
    En,
    Zh,
    Hi,
    Es,
    Bn,
    Ru,
    Ur,
    Id,
    Fa,
    Vi,
    Tl,
    Th,
    Bal,
}

/// Public metadata for a supported locale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocaleMeta {
    pub code: &'static str,
    pub native_name: &'static str,
    pub dir: &'static str,
    pub flag_id: &'static str,
}

/// Ordered list of all 13 supported locales prioritized by total global speakers.
pub const SUPPORTED_LOCALES: [Locale; 13] = [
    Locale::En,
    Locale::Zh,
    Locale::Hi,
    Locale::Es,
    Locale::Bn,
    Locale::Ru,
    Locale::Ur,
    Locale::Id,
    Locale::Fa,
    Locale::Vi,
    Locale::Tl,
    Locale::Th,
    Locale::Bal,
];

const RAW_EN: &str = include_str!("../i18n/locales/en.json");
const RAW_ZH: &str = include_str!("../i18n/locales/zh.json");
const RAW_HI: &str = include_str!("../i18n/locales/hi.json");
const RAW_ES: &str = include_str!("../i18n/locales/es.json");
const RAW_BN: &str = include_str!("../i18n/locales/bn.json");
const RAW_RU: &str = include_str!("../i18n/locales/ru.json");
const RAW_UR: &str = include_str!("../i18n/locales/ur.json");
const RAW_ID: &str = include_str!("../i18n/locales/id.json");
const RAW_FA: &str = include_str!("../i18n/locales/fa.json");
const RAW_VI: &str = include_str!("../i18n/locales/vi.json");
const RAW_TL: &str = include_str!("../i18n/locales/tl.json");
const RAW_TH: &str = include_str!("../i18n/locales/th.json");
const RAW_BAL: &str = include_str!("../i18n/locales/bal.json");

static MIN_EN: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_EN));
static MIN_ZH: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_ZH));
static MIN_HI: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_HI));
static MIN_ES: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_ES));
static MIN_BN: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_BN));
static MIN_RU: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_RU));
static MIN_UR: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_UR));
static MIN_ID: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_ID));
static MIN_FA: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_FA));
static MIN_VI: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_VI));
static MIN_TL: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_TL));
static MIN_TH: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_TH));
static MIN_BAL: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_BAL));

/// Typed schema enforced across every locale JSON file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocaleBundle {
    pub code: String,
    pub name: String,
    pub dir: String,
    pub flag: String,
    pub st: BTreeMap<String, String>,
    pub t: BTreeMap<String, String>,
}

fn minify_static_bundle(raw: &'static str) -> String {
    match serde_json::from_str::<LocaleBundle>(raw).and_then(|b| serde_json::to_string(&b)) {
        Ok(compact) => compact,
        Err(_) => raw.to_owned(),
    }
}

impl Locale {
    /// Strict allowlist lookup by BCP-47 / ISO 639 code (rejects unknown codes and traversal).
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "en" => Some(Self::En),
            "zh" => Some(Self::Zh),
            "hi" => Some(Self::Hi),
            "es" => Some(Self::Es),
            "bn" => Some(Self::Bn),
            "ru" => Some(Self::Ru),
            "ur" => Some(Self::Ur),
            "id" => Some(Self::Id),
            "fa" => Some(Self::Fa),
            "vi" => Some(Self::Vi),
            "tl" => Some(Self::Tl),
            "th" => Some(Self::Th),
            "bal" => Some(Self::Bal),
            _ => None,
        }
    }

    /// Returns static metadata for this locale.
    pub const fn meta(self) -> LocaleMeta {
        match self {
            Self::En => LocaleMeta {
                code: "en",
                native_name: "English",
                dir: "ltr",
                flag_id: "#fE",
            },
            Self::Zh => LocaleMeta {
                code: "zh",
                native_name: "中文",
                dir: "ltr",
                flag_id: "#fZ",
            },
            Self::Hi => LocaleMeta {
                code: "hi",
                native_name: "हिन्दी",
                dir: "ltr",
                flag_id: "#fH",
            },
            Self::Es => LocaleMeta {
                code: "es",
                native_name: "Español",
                dir: "ltr",
                flag_id: "#fS",
            },
            Self::Bn => LocaleMeta {
                code: "bn",
                native_name: "বাংলা",
                dir: "ltr",
                flag_id: "#fB",
            },
            Self::Ru => LocaleMeta {
                code: "ru",
                native_name: "Русский",
                dir: "ltr",
                flag_id: "#fR",
            },
            Self::Ur => LocaleMeta {
                code: "ur",
                native_name: "اردو",
                dir: "rtl",
                flag_id: "#fU",
            },
            Self::Id => LocaleMeta {
                code: "id",
                native_name: "Bahasa Indonesia",
                dir: "ltr",
                flag_id: "#fI",
            },
            Self::Fa => LocaleMeta {
                code: "fa",
                native_name: "فارسی",
                dir: "rtl",
                flag_id: "#fF",
            },
            Self::Vi => LocaleMeta {
                code: "vi",
                native_name: "Tiếng Việt",
                dir: "ltr",
                flag_id: "#fV",
            },
            Self::Tl => LocaleMeta {
                code: "tl",
                native_name: "Filipino",
                dir: "ltr",
                flag_id: "#fP",
            },
            Self::Th => LocaleMeta {
                code: "th",
                native_name: "ไทย",
                dir: "ltr",
                flag_id: "#fT",
            },
            Self::Bal => LocaleMeta {
                code: "bal",
                native_name: "بلوچی",
                dir: "rtl",
                flag_id: "#fA",
            },
        }
    }

    /// Returns the raw embedded JSON source string for this locale.
    pub const fn raw_json(self) -> &'static str {
        match self {
            Self::En => RAW_EN,
            Self::Zh => RAW_ZH,
            Self::Hi => RAW_HI,
            Self::Es => RAW_ES,
            Self::Bn => RAW_BN,
            Self::Ru => RAW_RU,
            Self::Ur => RAW_UR,
            Self::Id => RAW_ID,
            Self::Fa => RAW_FA,
            Self::Vi => RAW_VI,
            Self::Tl => RAW_TL,
            Self::Th => RAW_TH,
            Self::Bal => RAW_BAL,
        }
    }

    /// Returns the lazily pre-minified JSON payload for zero-overhead HTTP serving.
    pub fn minified_json(self) -> &'static str {
        match self {
            Self::En => &MIN_EN,
            Self::Zh => &MIN_ZH,
            Self::Hi => &MIN_HI,
            Self::Es => &MIN_ES,
            Self::Bn => &MIN_BN,
            Self::Ru => &MIN_RU,
            Self::Ur => &MIN_UR,
            Self::Id => &MIN_ID,
            Self::Fa => &MIN_FA,
            Self::Vi => &MIN_VI,
            Self::Tl => &MIN_TL,
            Self::Th => &MIN_TH,
            Self::Bal => &MIN_BAL,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_placeholders(s: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{'
                && let Some(end_off) = s[i + 1..].find('}')
            {
                out.push(&s[i + 1..i + 1 + end_off]);
                i += end_off + 2;
                continue;
            }
            i += 1;
        }
        out.sort_unstable();
        out
    }

    #[test]
    fn all_locales_have_exact_key_parity_security_hygiene_and_compact_size() {
        let base: LocaleBundle =
            serde_json::from_str(Locale::En.raw_json()).expect("valid en.json");
        assert!(!base.st.is_empty());
        assert!(!base.t.is_empty());

        for locale in SUPPORTED_LOCALES {
            let meta = locale.meta();
            let parsed: LocaleBundle =
                serde_json::from_str(locale.raw_json()).expect("valid locale json");
            assert_eq!(parsed.code, meta.code);
            assert_eq!(parsed.name, meta.native_name);
            assert_eq!(parsed.dir, meta.dir);
            assert_eq!(parsed.flag, meta.flag_id);

            let status_keys: Vec<&String> = parsed.st.keys().collect();
            let expected_status_keys: Vec<&String> = base.st.keys().collect();
            assert_eq!(
                status_keys, expected_status_keys,
                "status key mismatch in {}",
                meta.code
            );

            let label_keys: Vec<&String> = parsed.t.keys().collect();
            let expected_label_keys: Vec<&String> = base.t.keys().collect();
            assert_eq!(
                label_keys, expected_label_keys,
                "text key mismatch in {}",
                meta.code
            );

            for (k, v) in parsed.st.iter().chain(parsed.t.iter()) {
                assert!(
                    !v.trim().is_empty(),
                    "empty translation {k} in {}",
                    meta.code
                );
                let low = v.to_ascii_lowercase();
                assert!(
                    !v.contains('<')
                        && !v.contains('>')
                        && !low.contains("http://")
                        && !low.contains("https://")
                        && !low.contains("javascript:")
                        && !low.contains("data:")
                        && !v.chars().any(char::is_control),
                    "forbidden HTML/URL/control chars in {}:{k}",
                    meta.code
                );
            }

            // Every template placeholder ({n}, {p}, {h}, {s}) must match en.json exactly
            for (k, base_val) in &base.t {
                let localized = &parsed.t[k];
                assert_eq!(
                    extract_placeholders(localized),
                    extract_placeholders(base_val),
                    "placeholder mismatch in {}:{k}",
                    meta.code
                );
            }

            let min = locale.minified_json();
            assert!(
                min.len() < 7168,
                "locale {} minified JSON too large: {}B >= 7168B",
                meta.code,
                min.len()
            );
            let roundtrip: LocaleBundle =
                serde_json::from_str(min).expect("minified json must be valid");
            assert_eq!(roundtrip.code, meta.code);
        }
    }

    #[test]
    fn strict_locale_allowlist_rejects_unknown_and_traversal_inputs() {
        for locale in SUPPORTED_LOCALES {
            assert_eq!(Locale::from_code(locale.meta().code), Some(locale));
        }
        for bad in [
            "",
            "EN",
            "Fa",
            "BAL",
            "de",
            "fr",
            "../en",
            "en.json",
            "fa/../../etc/passwd",
            "hi%00",
        ] {
            assert_eq!(
                Locale::from_code(bad),
                None,
                "must reject invalid locale {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn dedicated_i18n_rate_limiter_allows_normal_traffic() {
        let ip: IpAddr = "198.51.100.42".parse().expect("valid test ip");
        for _ in 0..5 {
            assert!(check_i18n_rate_limit(ip).await.is_ok());
        }
    }
}
