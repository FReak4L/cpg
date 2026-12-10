use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable public error codes exposed via `ProblemDetails` (zero stack traces or internal leaks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemCode {
    InvalidAddress,
    InvalidRail,
    AmountOutOfRange,
    AmountOverflow,
    SlotExhausted,
    InvalidStateTransition,
    RailSwitchLimitReached,
    SecretMaterialRejected,
    InvalidSignature,
    ReplayDetected,
    TimestampSkewed,
    RateLimited,
    CryptoOperationFailed,
    TxPendingFinality,
    TxFailedOnChain,
    FakeTokenContract,
    PreInvoiceTxRejected,
    ChainTemporarilyUnavailable,
    OracleUnavailable,
    AmountBelowChainMinimum,
    AmlQuarantined,
    PowRequired,
    OriginMismatch,
    LinkExpiredOrRevoked,
}

impl ProblemCode {
    /// Safe user-facing Persian message (never leaks SQL, RPC URLs, or internal diagnostics).
    pub const fn message_fa(self) -> &'static str {
        match self {
            Self::InvalidAddress => "آدرس کیف پول نامعتبر است.",
            Self::InvalidRail => "ارز یا شبکه انتخاب‌شده پشتیبانی نمی‌شود.",
            Self::AmountOutOfRange => "مبلغ فاکتور خارج از بازه مجاز است.",
            Self::AmountOverflow => "خطا در محاسبه دقیق مبلغ.",
            Self::SlotExhausted => {
                "ظرفیت موقت این مبلغ پر است؛ لطفاً چند ثانیه بعد دوباره تلاش کنید."
            }
            Self::InvalidStateTransition => "تغییر وضعیت فاکتور در مرحله فعلی مجاز نیست.",
            Self::RailSwitchLimitReached => {
                "حداکثر تعداد مجاز تغییر شبکه برای این فاکتور پر شده است."
            }
            Self::SecretMaterialRejected => {
                "ورود کلید خصوصی یا عبارت بازیابی اکیداً ممنوع است؛ فقط کلید یا آدرس عمومی وارد کنید."
            }
            Self::InvalidSignature => "امضای دیجیتال نامعتبر است.",
            Self::ReplayDetected => "درخواست تکراری شناسایی و مسدود شد.",
            Self::TimestampSkewed => "اختلاف زمان درخواست بیش از حد مجاز است.",
            Self::RateLimited => "تعداد درخواست‌ها بیش از حد مجاز است؛ لطفاً کمی صبر کنید.",
            Self::CryptoOperationFailed => "خطا در عملیات رمزنگاری یا احراز هویت.",
            Self::TxPendingFinality => {
                "تراکنش در شبکه دیده شده اما هنوز به تایید نهایی نرسیده است؛ لطفاً چند لحظه صبر کنید."
            }
            Self::TxFailedOnChain => {
                "تراکنش در بلاک‌چین ناموفق (Revert / Out of Energy / Bounced) بوده و مبلغی واریز نشده است."
            }
            Self::FakeTokenContract => {
                "قرارداد توکن ارسال‌شده با قرارداد رسمی شبکه مطابقت ندارد و تایید نمی‌شود."
            }
            Self::PreInvoiceTxRejected => {
                "این تراکنش مربوط به قبل از ایجاد فاکتور است و قابل استفاده نیست."
            }
            Self::ChainTemporarilyUnavailable => {
                "ارتباط با نودهای این شبکه موقتاً ناپایدار است؛ لطفاً شبکه دیگری انتخاب کنید یا کمی بعد تلاش کنید."
            }
            Self::OracleUnavailable => {
                "نرخ لحظه‌ای غیرمتمرکز این ارز موقتاً در دسترس نیست؛ لطفاً با استیبل‌کوین (USDT/USDC) پرداخت کنید."
            }
            Self::AmountBelowChainMinimum => {
                "مبلغ کمتر از حداقل مجاز این شبکه برای پوشش هزینه فعال‌سازی کیف پول است."
            }
            Self::AmlQuarantined => {
                "این تراکنش در بررسی امنیتی و پاکی وجوه نیاز به تایید دستی دارد؛ لطفاً با پشتیبانی تماس بگیرید."
            }
            Self::PowRequired => {
                "اعتبارسنجی امنیتی ضد ربات نامعتبر یا منقضی شده است؛ لطفاً دوباره تلاش کنید."
            }
            Self::OriginMismatch => "دامنه درخواست‌شده با دامنه رسمی درگاه مطابقت ندارد.",
            Self::LinkExpiredOrRevoked => "این لینک پرداخت منقضی، غیرفعال یا تکمیل ظرفیت شده است.",
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TypesError {
    #[error("invalid address: {0}")]
    InvalidAddress(&'static str),
    #[error("unsupported payment rail: {chain:?}/{asset:?}")]
    UnsupportedRail {
        chain: crate::Chain,
        asset: crate::Asset,
    },
    #[error("amount out of allowed bounds")]
    AmountOutOfRange,
    #[error("checked integer arithmetic overflow")]
    ArithmeticOverflow,
    #[error("no available unique amount slot on address")]
    SlotExhausted,
    #[error("invalid invoice state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: crate::InvoiceState,
        to: crate::InvoiceState,
    },
    #[error("maximum pre-payment rail switches ({0}) exceeded")]
    RailSwitchLimitExceeded(u8),
}

impl TypesError {
    pub const fn problem_code(&self) -> ProblemCode {
        match self {
            Self::InvalidAddress(_) => ProblemCode::InvalidAddress,
            Self::UnsupportedRail { .. } => ProblemCode::InvalidRail,
            Self::AmountOutOfRange => ProblemCode::AmountOutOfRange,
            Self::ArithmeticOverflow => ProblemCode::AmountOverflow,
            Self::SlotExhausted => ProblemCode::SlotExhausted,
            Self::InvalidTransition { .. } => ProblemCode::InvalidStateTransition,
            Self::RailSwitchLimitExceeded(_) => ProblemCode::RailSwitchLimitReached,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v54_problem_codes_expose_persian_messages() {
        for code in [
            ProblemCode::AmlQuarantined,
            ProblemCode::PowRequired,
            ProblemCode::OriginMismatch,
            ProblemCode::LinkExpiredOrRevoked,
        ] {
            assert_ne!(code.message_fa(), "");
        }
    }
}
