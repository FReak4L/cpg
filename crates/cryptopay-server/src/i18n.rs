//! Modular zero-CDN embedded i18n catalog (`en`, `zh`, `ru`, `vi`, `es`, `fa`).
//!
//! Each locale lives in its own JSON file under `crates/cryptopay-server/i18n/locales/`
//! so adding future languages requires only one JSON file plus one [`Locale`] variant.
//! Bundles are compiled into the binary and minified once via [`LazyLock`] for zero-allocation,
//! low-RAM HTTP serving on `/v1/i18n/{lang}`.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

/// Supported checkout locales in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Locale {
    En,
    Zh,
    Ru,
    Vi,
    Es,
    Fa,
}

/// Public metadata for a supported locale (used in tests and future discovery endpoints).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocaleMeta {
    pub code: &'static str,
    pub native_name: &'static str,
    pub dir: &'static str,
    pub flag_id: &'static str,
}

/// Ordered list of all supported locales.
pub const SUPPORTED_LOCALES: [Locale; 6] = [
    Locale::En,
    Locale::Zh,
    Locale::Ru,
    Locale::Vi,
    Locale::Es,
    Locale::Fa,
];

const RAW_EN: &str = include_str!("../i18n/locales/en.json");
const RAW_ZH: &str = include_str!("../i18n/locales/zh.json");
const RAW_RU: &str = include_str!("../i18n/locales/ru.json");
const RAW_VI: &str = include_str!("../i18n/locales/vi.json");
const RAW_ES: &str = include_str!("../i18n/locales/es.json");
const RAW_FA: &str = include_str!("../i18n/locales/fa.json");

static MIN_EN: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_EN));
static MIN_ZH: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_ZH));
static MIN_RU: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_RU));
static MIN_VI: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_VI));
static MIN_ES: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_ES));
static MIN_FA: LazyLock<String> = LazyLock::new(|| minify_static_bundle(RAW_FA));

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
    /// Strict allowlist lookup by BCP-47 primary subtag (rejects unknown codes and traversal).
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "en" => Some(Self::En),
            "zh" => Some(Self::Zh),
            "ru" => Some(Self::Ru),
            "vi" => Some(Self::Vi),
            "es" => Some(Self::Es),
            "fa" => Some(Self::Fa),
            _ => None,
        }
    }

    /// Returns static metadata for this locale.
    pub const fn meta(self) -> LocaleMeta {
        match self {
            Self::En => LocaleMeta { code: "en", native_name: "English", dir: "ltr", flag_id: "#fE" },
            Self::Zh => LocaleMeta { code: "zh", native_name: "中文", dir: "ltr", flag_id: "#fZ" },
            Self::Ru => LocaleMeta { code: "ru", native_name: "Русский", dir: "ltr", flag_id: "#fR" },
            Self::Vi => LocaleMeta { code: "vi", native_name: "Tiếng Việt", dir: "ltr", flag_id: "#fV" },
            Self::Es => LocaleMeta { code: "es", native_name: "Español", dir: "ltr", flag_id: "#fS" },
            Self::Fa => LocaleMeta { code: "fa", native_name: "فارسی", dir: "rtl", flag_id: "#fF" },
        }
    }

    /// Returns the raw embedded JSON source string for this locale.
    pub const fn raw_json(self) -> &'static str {
        match self {
            Self::En => RAW_EN,
            Self::Zh => RAW_ZH,
            Self::Ru => RAW_RU,
            Self::Vi => RAW_VI,
            Self::Es => RAW_ES,
            Self::Fa => RAW_FA,
        }
    }

    /// Returns the lazily pre-minified JSON payload for zero-overhead HTTP serving.
    pub fn minified_json(self) -> &'static str {
        match self {
            Self::En => &MIN_EN,
            Self::Zh => &MIN_ZH,
            Self::Ru => &MIN_RU,
            Self::Vi => &MIN_VI,
            Self::Es => &MIN_ES,
            Self::Fa => &MIN_FA,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_locales_have_exact_key_parity_autonyms_and_compact_size() {
        let base: LocaleBundle = serde_json::from_str(Locale::En.raw_json()).expect("valid en.json");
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
            assert_eq!(status_keys, expected_status_keys, "status key mismatch in {}", meta.code);

            let label_keys: Vec<&String> = parsed.t.keys().collect();
            let expected_label_keys: Vec<&String> = base.t.keys().collect();
            assert_eq!(label_keys, expected_label_keys, "text key mismatch in {}", meta.code);

            for (k, v) in parsed.st.iter().chain(parsed.t.iter()) {
                assert!(!v.trim().is_empty(), "empty translation {k} in {}", meta.code);
                assert!(
                    !v.contains("http://") && !v.contains("https://") && !v.contains("<script"),
                    "forbidden URL or script markup in {}:{k}",
                    meta.code
                );
            }

            let min = locale.minified_json();
            assert!(
                min.len() < 4096,
                "locale {} minified JSON too large: {}B >= 4096B",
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
        for bad in ["", "EN", "Fa", "de", "fr", "../en", "en.json", "fa/../../etc/passwd"] {
            assert_eq!(Locale::from_code(bad), None, "must reject invalid locale {bad:?}");
        }
    }
}
