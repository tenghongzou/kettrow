//! 訊息語言（中文／英文）。
//!
//! 語言是整個行程共用的設定（CLI 依系統語系、GUI 依介面語言設定），
//! 錯誤與進度訊息用 [`tr!`](crate::tr)／[`trs!`](crate::trs) 依目前語言選字串。
//! 測試可用 [`with_lang`] 只在目前執行緒切換，不影響其他測試。

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

impl Lang {
    /// 依語系標籤判斷（`zh-TW`、`zh_Hant`、`en-US`…）；非中文一律視為英文
    pub fn from_tag(tag: &str) -> Lang {
        if tag.trim().to_ascii_lowercase().starts_with("zh") {
            Lang::Zh
        } else {
            Lang::En
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Lang::Zh => "zh",
            Lang::En => "en",
        }
    }
}

static GLOBAL: AtomicU8 = AtomicU8::new(0);

thread_local! {
    static OVERRIDE: Cell<Option<Lang>> = const { Cell::new(None) };
}

pub fn set_lang(lang: Lang) {
    GLOBAL.store(lang as u8, Ordering::Relaxed);
}

pub fn lang() -> Lang {
    OVERRIDE.with(Cell::get).unwrap_or_else(|| {
        if GLOBAL.load(Ordering::Relaxed) == Lang::En as u8 {
            Lang::En
        } else {
            Lang::Zh
        }
    })
}

pub fn is_en() -> bool {
    lang() == Lang::En
}

/// 只在目前執行緒用指定語言執行 `f`
pub fn with_lang<R>(lang: Lang, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Lang>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OVERRIDE.with(|o| o.set(self.0));
        }
    }
    let _restore = Restore(OVERRIDE.with(|o| o.replace(Some(lang))));
    f()
}

/// 依目前語言格式化：`tr!("中文 {x}", "English {x}", 其他參數…)`，回傳 `String`
#[macro_export]
macro_rules! tr {
    ($zh:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        if $crate::i18n::is_en() {
            format!($en $(, $arg)*)
        } else {
            format!($zh $(, $arg)*)
        }
    };
}

/// 依目前語言選靜態字串：`trs!("中文", "English")`，回傳 `&'static str`
#[macro_export]
macro_rules! trs {
    ($zh:literal, $en:literal $(,)?) => {
        if $crate::i18n::is_en() {
            $en
        } else {
            $zh
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_by_lang() {
        let n = 3;
        assert_eq!(
            with_lang(Lang::En, || tr!("共 {n} 個", "{n} in total")),
            "3 in total"
        );
        assert_eq!(
            with_lang(Lang::Zh, || tr!("共 {n} 個", "{n} in total")),
            "共 3 個"
        );
        assert_eq!(with_lang(Lang::En, || trs!("是", "yes")), "yes");
        assert_eq!(Lang::from_tag("zh-Hant-TW"), Lang::Zh);
        assert_eq!(Lang::from_tag("en_US.UTF-8"), Lang::En);
        assert_eq!(Lang::from_tag("ja-JP"), Lang::En);
    }

    #[test]
    fn error_display_translated() {
        let e = crate::Error::Invalid("x".into());
        assert_eq!(with_lang(Lang::En, || e.to_string()), "Invalid argument: x");
        assert_eq!(with_lang(Lang::Zh, || e.to_string()), "參數錯誤：x");
    }
}
