//! rlpa-core：SGP.22 (v2.x) LPA 核心。
//!
//! - [`tlv`]：BER-TLV 編解碼
//! - [`apdu`]：傳輸層 trait 與 APDU 工具（GET RESPONSE、邏輯通道 CLA）
//! - [`es10`]：LPA ↔ eUICC（STORE DATA）
//! - [`es9`]：LPA ↔ SM-DP+（HTTPS JSON）
//! - [`lpa`]：高階流程（下載、通知處理）
//! - [`sgp32`]：SGP.32 IoT eSIM 的 IPAd（向 eIM 輪詢、執行 eUICC 套件）
//!
//! 本 crate 不依賴任何原生函式庫，讀卡機／數據機驅動在其他 crate 實作，
//! 方便日後給 Android（JNI）與桌面 GUI 重用。

pub mod activation;
pub mod apdu;
pub mod es10;
pub mod es9;
#[cfg(feature = "http-ureq")]
pub mod http_ureq;
pub mod i18n;
pub mod lpa;
pub mod sgp32;
pub mod tlv;
pub mod types;

/// 模擬 eUICC 與 SM-DP+（測試，以及 GUI 的「模擬卡」展示模式）
#[cfg(any(test, feature = "simulator"))]
pub mod fake;

/// ISD-R 的 AID（SGP.22 2.2.3）
pub const ISD_R_AID: [u8; 16] = [
    0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00,
];

/// 已知的 ISD-R AID，依探測順序排列：GSMA 標準在前，其後是不接受標準 AID 的自訂 COS 卡。
/// 來源：<https://euicc-manual.osmocom.org/docs/lpa/applet-id-oem/>（與 OpenEUICC 的預設清單相同）
pub const KNOWN_ISD_R_AIDS: &[(&str, &str)] = &[
    ("GSMA", "A0000005591010FFFFFFFF8900000100"),
    ("eSIM.me", "A0000005591010000000008900000300"),
    ("5ber.eSIM", "A0000005591010FFFFFFFF8900050500"),
    ("Xesim", "A0000005591010FFFFFFFF8900000177"),
    ("LinksField", "A000000559104C696E6B736669656C64"),
    ("ESTKme SE0", "A06573746B6D65FFFF4953442D522030"),
    ("ESTKme SE1", "A06573746B6D65FFFF4953442D522031"),
    ("ESTKme AUX", "A06573746B6D65FFFFFFFF4953442D52"),
];

#[derive(Debug)]
pub enum Error {
    Transport(String),
    /// 卡片上沒有這個 AID 的應用程式（SELECT 失敗）；探測 ISD-R 時會改試下一個 AID
    AppletNotFound(String),
    /// 系統依卡片的存取規則（ARA-M）拒絕本 App 開通道，例如 Android OMAPI 的 SecurityException。
    /// 規則可能只限定部分 AID，所以探測 ISD-R 時一樣改試下一個，但全部失敗時優先回報這個原因
    AccessDenied(String),
    StatusWord(u16),
    Decode(String),
    Euicc(String),
    Http(String),
    /// 伺服器已回應 HTTP 狀態，但內容沒讀完（連得上，與 [`Error::Http`] 的連不上不同）
    HttpBody(String),
    Server(String),
    Invalid(String),
}

impl Error {
    /// 穩定的錯誤代碼（不隨語言改變），給介面判斷要不要提供後續動作
    pub fn code(&self) -> &'static str {
        match self {
            Error::Transport(_) => "transport",
            Error::AppletNotFound(_) => "applet_not_found",
            Error::AccessDenied(_) => "access_denied",
            Error::StatusWord(_) => "status_word",
            Error::Decode(_) => "decode",
            Error::Euicc(_) => "euicc",
            Error::Http(_) => "http",
            Error::HttpBody(_) => "http_body",
            Error::Server(_) => "server",
            Error::Invalid(_) => "invalid",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Error::Transport(m) => crate::tr!("傳輸層錯誤：{m}", "Transport error: {m}"),
            Error::AppletNotFound(m) => crate::tr!("找不到 ISD-R：{m}", "ISD-R not found: {m}"),
            Error::AccessDenied(m) => crate::tr!(
                "卡片拒絕本 App 存取（卡上的存取規則 ARA-M 沒有本 App 的憑證）：{m}。請改用 USB 讀卡機，或請卡片廠商加入本 App",
                "The card denied this app access (its ARA-M access rules do not list this app's certificate): {m}. Use a USB reader, or ask the card vendor to add this app"
            ),
            Error::StatusWord(sw) => {
                crate::tr!("APDU 失敗，SW={sw:04X}", "APDU failed, SW={sw:04X}")
            }
            Error::Decode(m) => crate::tr!("解析失敗：{m}", "Decode error: {m}"),
            Error::Euicc(m) => crate::tr!("eUICC 回報錯誤：{m}", "eUICC error: {m}"),
            Error::Http(m) | Error::HttpBody(m) => crate::tr!("HTTP 錯誤：{m}", "HTTP error: {m}"),
            Error::Server(m) => crate::tr!("SM-DP+ 回報失敗：{m}", "SM-DP+ error: {m}"),
            Error::Invalid(m) => crate::tr!("參數錯誤：{m}", "Invalid argument: {m}"),
        };
        f.write_str(&s)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
