//! SGP.32（IoT eSIM，v1.x）：裝置端 IPA（IPAd）。
//!
//! IoT 裝置沒有使用者介面，門號由遠端的 eIM（eSIM IoT remote Manager）管理：
//!
//! 1. IPAd 向 eIM 輪詢（ESipa.GetEimPackage，HTTPS + ASN.1）
//! 2. eIM 回傳其中一種套件：
//!    - **eUICC 套件**（eIM 簽章的 PSMO／eCO：啟用、停用、刪除、列出門號、管理 eIM…）：
//!      原封不動交給晶片（ES10b.LoadEuiccPackage），晶片驗簽後執行並回傳簽章過的結果
//!    - **IPA 資料請求**：IPAd 向晶片收集指定資料（EUICCInfo、憑證、通知…）
//!    - **下載觸發**：IPAd 直接向 SM-DP+ 下載（與 SGP.22 相同的 ES9+ 流程）
//! 3. IPAd 回報結果（ESipa.ProvideEimPackageResult），eIM 確認收到的結果
//!    會列在 eimAcknowledgements，IPAd 再把它們從晶片的通知清單移除
//!
//! ASN.1 依 SGP.32 v1.2 的 SGP32Definitions（AUTOMATIC TAGS）：沒有任何
//! 元件帶標籤的 SEQUENCE／CHOICE 會自動編上 [0]、[1]…，標了標籤的 CHOICE 一律是 explicit。

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::activation::ActivationCode;
use crate::apdu::ApduTransport;
use crate::es10::Es10;
use crate::es9::{Es9, HttpClient};
use crate::lpa::{self, DownloadOptions, DownloadResult, Progress};
use crate::tlv::{self, cons, tlv, Tlv};
use crate::types::{iccid_decode, DeviceInfo, ProfileInfo};
use crate::{Error, Result};

/// ESipa ASN.1 綁定的 Content-Type（SGP.32 6.1）
pub const CONTENT_TYPE: &str = "application/x-gsma-rsp-asn1";

/// ESipa 的 X-Admin-Protocol（SGP.32 6.1；與 SGP.22 ES9+ 的 v2.2.0 不同，onomondo-eim 只接受這個值）
pub const ADMIN_PROTOCOL: &str = "gsma/rsp/v2.1.0";

/// 拆解後的 eIM 位址
struct EimUrl {
    http: bool,
    /// 小寫主機名稱，不含尾點；IPv6 為標準寫法、不含方括號
    host: String,
    port: Option<u16>,
    path: String,
}

/// 嚴格拆解 eIM 位址。送出的 URL 由這裡的結果重新組成，
/// 所以安全判斷與 HTTP 用戶端看到的主機一定相同。
fn parse_address(address: &str) -> Option<EimUrl> {
    let a = address.trim().trim_end_matches('/');
    let (http, rest) = match a.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("https") => (false, r),
        Some((s, r)) if s.eq_ignore_ascii_case("http") => (true, r),
        // 「://」出現在路徑裡時不是 scheme
        Some((s, _)) if !s.contains('/') => return None,
        _ => (false, a),
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (ip, tail) = v6.split_once(']')?;
        let ip: std::net::Ipv6Addr = ip.parse().ok()?;
        let port = match tail {
            "" => None,
            t => Some(t.strip_prefix(':')?),
        };
        (ip.to_string(), port)
    } else {
        let (h, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let h = h.strip_suffix('.').unwrap_or(h);
        let valid = h
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
        if h.is_empty() || !valid || h.split('.').any(str::is_empty) {
            return None;
        }
        (h.to_ascii_lowercase(), port)
    };
    let port = match port {
        None => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => Some(p.parse().ok()?),
        Some(_) => return None,
    };
    if !path
        .chars()
        .all(|c| c.is_ascii_graphic() && !matches!(c, '@' | '?' | '#' | '\\'))
    {
        return None;
    }
    Some(EimUrl {
        http,
        host,
        port,
        path: path.to_string(),
    })
}

/// 比對用的主機名稱；不是合法位址時回傳 `None`
fn fqdn_of(address: &str) -> Option<String> {
    parse_address(address).map(|u| u.host)
}

/// ESipa 端點：`https://<eIM FQDN>/gsma/rsp2/asn1`。
/// 明文 `http://` 只允許本機位址（測試用），EID 與門號資料不可明文外送。
pub fn esipa_url(address: &str) -> Result<String> {
    let u = parse_address(address).ok_or_else(|| {
        Error::Invalid(crate::tr!(
            "eIM 位址格式錯誤：{address}",
            "Invalid eIM address: {address}"
        ))
    })?;
    let ip = u.host.parse::<std::net::IpAddr>().ok();
    if u.http && u.host != "localhost" && !ip.is_some_and(|ip| ip.is_loopback()) {
        return Err(Error::Invalid(crate::tr!(
            "eIM 必須使用 HTTPS（明文 HTTP 只允許本機測試）：{address}",
            "The eIM must use HTTPS (plain HTTP is only allowed for local testing): {address}"
        )));
    }
    let mut url = String::from(if u.http { "http://" } else { "https://" });
    match ip {
        Some(std::net::IpAddr::V6(v6)) => url.push_str(&format!("[{v6}]")),
        _ => url.push_str(&u.host),
    }
    if let Some(p) = u.port {
        url.push_str(&format!(":{p}"));
    }
    if !u.path.is_empty() {
        url.push('/');
        url.push_str(&u.path);
    }
    Ok(url + "/gsma/rsp2/asn1")
}

fn raw(t: &Tlv<'_>) -> Vec<u8> {
    t.raw.to_vec()
}

/// DER INTEGER 內容（二補數最短形式，可為負）
fn int(n: i64) -> Vec<u8> {
    let b = n.to_be_bytes();
    let mut i = 0;
    while i < 7 && ((b[i] == 0 && b[i + 1] & 0x80 == 0) || (b[i] == 0xFF && b[i + 1] & 0x80 != 0)) {
        i += 1;
    }
    b[i..].to_vec()
}

/// 把 DER SEQUENCE（30 …）改成 implicit 標籤 `tag`（內容不變）
fn retag(der: &[u8], tag: u32) -> Result<Vec<u8>> {
    let t = tlv::parse_exact(der)?;
    Ok(tlv(tag, t.value))
}

/// DER BIT STRING（具名位元）編碼：bit 0 是第一個位元組的最高位，結尾的 0 位元要去掉
fn named_bits(bits: &[u8]) -> Vec<u8> {
    let Some(&max) = bits.iter().max() else {
        return vec![0];
    };
    let nbytes = max as usize / 8 + 1;
    let mut out = vec![0u8; nbytes + 1];
    for &b in bits {
        out[1 + b as usize / 8] |= 0x80 >> (b % 8);
    }
    out[0] = 7 - max % 8;
    out
}

fn bits_set(v: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    for (i, byte) in v.iter().skip(1).enumerate() {
        for j in 0..8 {
            if byte & (0x80 >> j) != 0 {
                out.push((i * 8 + j) as u8);
            }
        }
    }
    out
}

const EIM_PROTOCOLS: [&str; 5] = [
    "retrieveHttps",
    "retrieveCoaps",
    "injectHttps",
    "injectCoaps",
    "proprietary",
];

// ───────────────────────── eIM 設定 ─────────────────────────

/// 晶片上的一筆 eIM 設定（EimConfigurationData）
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EimConfig {
    pub eim_id: String,
    pub fqdn: Option<String>,
    /// oid／fqdn／proprietary
    pub id_type: Option<String>,
    pub counter: Option<i64>,
    pub association_token: Option<i64>,
    /// 是否設定了驗證 eUICC 套件簽章用的公鑰／憑證
    pub has_signing_key: bool,
    /// 是否設定了 TLS 信任的公鑰／憑證
    pub has_tls_key: bool,
    pub protocols: Vec<String>,
}

fn id_type_name(n: i64) -> String {
    match n {
        1 => "oid".into(),
        2 => "fqdn".into(),
        3 => "proprietary".into(),
        n => n.to_string(),
    }
}

impl EimConfig {
    fn from_tlv(t: &Tlv<'_>) -> Result<Self> {
        let s = |tag| -> Result<Option<String>> { Ok(t.child(tag)?.map(|c| c.as_utf8())) };
        let i = |tag| -> Result<Option<i64>> { t.child(tag)?.map(|c| c.as_int()).transpose() };
        Ok(EimConfig {
            eim_id: s(0x80)?.unwrap_or_default(),
            fqdn: s(0x81)?,
            id_type: i(0x82)?.map(id_type_name),
            counter: i(0x83)?,
            association_token: i(0x84)?,
            has_signing_key: t.child(0xA5)?.is_some(),
            has_tls_key: t.child(0xA6)?.is_some(),
            protocols: t
                .child(0x87)?
                .map(|c| {
                    bits_set(c.value)
                        .into_iter()
                        .map(|b| {
                            EIM_PROTOCOLS
                                .get(b as usize)
                                .map_or_else(|| format!("bit{b}"), |s| s.to_string())
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
    }
}

/// eIM 的金鑰：SubjectPublicKeyInfo 或 X.509 憑證（DER）
#[derive(Debug, Clone)]
pub enum EimKey {
    PublicKey(Vec<u8>),
    Certificate(Vec<u8>),
}

impl EimKey {
    /// 從 PEM 或 DER 讀入，依內容判斷是公鑰還是憑證
    pub fn from_pem_or_der(data: &[u8]) -> Result<Self> {
        let text = String::from_utf8_lossy(data);
        let der = if let Some(start) = text.find("-----BEGIN ") {
            let rest = &text[start + 11..];
            let bad = || Error::Invalid(crate::trs!("PEM 格式錯誤", "Malformed PEM").to_string());
            let label_end = rest.find("-----").ok_or_else(bad)?;
            if rest[..label_end].contains("PRIVATE") {
                return Err(Error::Invalid(
                    crate::trs!(
                        "這是私鑰，請改給 eIM 的公鑰或憑證",
                        "This is a private key; provide the eIM's public key or certificate"
                    )
                    .to_string(),
                ));
            }
            let body: String = rest[label_end + 5..]
                .lines()
                .take_while(|l| !l.starts_with("-----END"))
                .collect();
            crate::es9::unb64(&body)?
        } else {
            data.to_vec()
        };
        // 公鑰（SPKI）：SEQUENCE { 演算法 SEQUENCE, BIT STRING }
        // 憑證：SEQUENCE { tbsCertificate SEQUENCE, 演算法 SEQUENCE, 簽章 BIT STRING }
        // 其餘（含各種私鑰）一律拒絕
        let t = tlv::parse_exact(&der)?;
        let tags: Vec<u32> = match t.tag {
            0x30 => t.children()?.iter().map(|c| c.tag).collect(),
            _ => vec![],
        };
        let is_cert = match tags.as_slice() {
            [0x30, 0x03] => false,
            [0x30, 0x30, 0x03] => true,
            _ => {
                return Err(Error::Invalid(crate::tr!(
                    "不是公鑰或憑證",
                    "Not a public key or certificate"
                )))
            }
        };
        Ok(if is_cert {
            EimKey::Certificate(der)
        } else {
            EimKey::PublicKey(der)
        })
    }

    /// `[n] CHOICE { publicKey [0], certificate [1] }`（AUTOMATIC TAGS，CHOICE 外層 explicit）
    fn encode(&self, tag: u32) -> Result<Vec<u8>> {
        let inner = match self {
            EimKey::PublicKey(d) => retag(d, 0xA0)?,
            EimKey::Certificate(d) => retag(d, 0xA1)?,
        };
        Ok(tlv(tag, &inner))
    }
}

/// 新增 eIM 時的設定
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EimConfigInput {
    pub eim_id: String,
    #[serde(default)]
    pub fqdn: Option<String>,
    /// 1=oid、2=fqdn、3=proprietary
    #[serde(default)]
    pub id_type: Option<i64>,
    #[serde(default)]
    pub counter: Option<i64>,
    #[serde(default)]
    pub association_token: Option<i64>,
    /// 驗證 eUICC 套件簽章用（PEM／DER 由呼叫端轉成 [`EimKey`]）
    #[serde(skip)]
    pub signing_key: Option<EimKey>,
    #[serde(skip)]
    pub tls_key: Option<EimKey>,
    /// 支援的協定（retrieveHttps…）；省略時有 FQDN 就填 retrieveHttps
    #[serde(default)]
    pub protocols: Option<Vec<String>>,
}

impl EimConfigInput {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.eim_id.is_empty() {
            return Err(Error::Invalid(crate::tr!("缺少 eIM ID", "Missing eIM ID")));
        }
        if let Some(n) = self.id_type.filter(|n| !(1..=3).contains(n)) {
            return Err(Error::Invalid(crate::tr!(
                "eIM ID 類型必須是 1–3：{n}",
                "eIM ID type must be 1-3: {n}"
            )));
        }
        let mut parts = vec![tlv(0x80, self.eim_id.as_bytes())];
        if let Some(f) = &self.fqdn {
            parts.push(tlv(0x81, f.as_bytes()));
        }
        if let Some(n) = self.id_type {
            parts.push(tlv(0x82, &int(n)));
        }
        // 晶片以 counterValue 擋重放，AddInitialEim 一定要給；省略時從 0 開始
        let counter = self.counter.unwrap_or(0);
        if counter < 0 {
            return Err(Error::Invalid(crate::tr!(
                "計數器不可為負：{counter}",
                "Counter must not be negative: {counter}"
            )));
        }
        parts.push(tlv(0x83, &int(counter)));
        if let Some(n) = self.association_token {
            parts.push(tlv(0x84, &int(n)));
        }
        if let Some(k) = &self.signing_key {
            parts.push(k.encode(0xA5)?);
        }
        if let Some(k) = &self.tls_key {
            parts.push(k.encode(0xA6)?);
        }
        let protocols: Vec<String> = match &self.protocols {
            Some(p) => p.clone(),
            None if self.fqdn.is_some() => vec!["retrieveHttps".into()],
            None => vec![],
        };
        if !protocols.is_empty() {
            let mut bits = vec![];
            for p in &protocols {
                let i = EIM_PROTOCOLS.iter().position(|x| x == p).ok_or_else(|| {
                    Error::Invalid(crate::tr!(
                        "未知的 eIM 協定：{p}",
                        "Unknown eIM protocol: {p}"
                    ))
                })?;
                bits.push(i as u8);
            }
            parts.push(tlv(0x87, &named_bits(&bits)));
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        Ok(cons(0x30, &refs))
    }
}

// ───────────────────────── ES10（IoT 擴充指令） ─────────────────────────

fn expect_tag<'a>(raw: &'a [u8], tag: u32) -> Result<Tlv<'a>> {
    let t = tlv::parse_exact(raw)?;
    if t.tag != tag {
        return Err(Error::Decode(crate::tr!(
            "預期回應 tag {:X}，實際 {:X}",
            "Expected response tag {:X}, got {:X}",
            tag,
            t.tag
        )));
    }
    Ok(t)
}

/// ES10b.GetEimConfigurationData（BF55）：列出晶片上設定的 eIM
pub fn get_eim_configs<T: ApduTransport>(e: &mut Es10<T>) -> Result<Vec<EimConfig>> {
    let resp = e.store_data(&tlv(0xBF55, &[]))?;
    let t = expect_tag(&resp, 0xBF55)?;
    let Some(list) = t.child(0xA0)? else {
        return Ok(vec![]);
    };
    list.children()?.iter().map(EimConfig::from_tlv).collect()
}

fn add_initial_eim_error(n: i64) -> String {
    match n {
        1 => "insufficientMemory".into(),
        2 => crate::tr!(
            "unsignedEimConfigDisallowed（晶片已有 eIM，只能由 eIM 以簽章套件新增）",
            "unsignedEimConfigDisallowed (the eUICC already has an eIM; add more through a signed eIM package)"
        ),
        3 => "ciPKUnknown".into(),
        5 => "invalidAssociationToken".into(),
        6 => "counterValueOutOfRange".into(),
        n => format!("undefinedError({n})"),
    }
}

/// ES10b.AddInitialEim（BF57）：設定第一個 eIM（晶片還沒有任何 eIM 時才允許）。
/// 回傳每筆設定的 associationToken（若晶片有產生）。
pub fn add_initial_eim<T: ApduTransport>(
    e: &mut Es10<T>,
    configs: &[EimConfigInput],
) -> Result<Vec<Option<i64>>> {
    if let Some(c) = configs.iter().find(|c| c.signing_key.is_none()) {
        return Err(Error::Invalid(crate::tr!(
            "eIM {} 缺少簽章公鑰／憑證，晶片將無法驗證它的套件",
            "eIM {} has no signing public key or certificate; the eUICC could not verify its packages",
            c.eim_id
        )));
    }
    let items = configs
        .iter()
        .map(EimConfigInput::encode)
        .collect::<Result<Vec<_>>>()?;
    let refs: Vec<&[u8]> = items.iter().map(|p| p.as_slice()).collect();
    let resp = e.store_data(&tlv(0xBF57, &cons(0xA0, &refs)))?;
    let t = expect_tag(&resp, 0xBF57)?;
    if let Some(err) = t.child(0x81)? {
        return Err(Error::Euicc(add_initial_eim_error(err.as_int()?)));
    }
    let ok = t.require_child(0xA0)?;
    ok.children()?
        .iter()
        .map(|c| match c.tag {
            0x84 => c.as_int().map(Some),
            _ => Ok(None),
        })
        .collect()
}

/// ES10b.LoadEuiccPackage（BF51）：把 eIM 簽章的套件交給晶片，回傳晶片的 EuiccPackageResult（BF51）
pub fn load_euicc_package<T: ApduTransport>(e: &mut Es10<T>, package: &[u8]) -> Result<Vec<u8>> {
    expect_tag(package, 0xBF51)?;
    let resp = e.store_data(package)?;
    expect_tag(&resp, 0xBF51)?;
    Ok(resp)
}

/// ES10b.GetCerts（BF56）：回傳 (EUM 憑證, eUICC 憑證)，皆為 DER
pub fn get_certs<T: ApduTransport>(
    e: &mut Es10<T>,
    ci_pkid: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (a5, a6) = get_certs_tagged(e, ci_pkid)?;
    Ok((retag(&a5, 0x30)?, retag(&a6, 0x30)?))
}

/// 同 [`get_certs`]，但保留晶片回傳的 implicit 標籤（A5／A6），IpaEuiccData 直接沿用
fn get_certs_tagged<T: ApduTransport>(
    e: &mut Es10<T>,
    ci_pkid: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let req = match ci_pkid {
        // GetCertsRequest 的元件沒有標籤 → AUTOMATIC TAGS 給 [0]（80）
        Some(k) => cons(0xBF56, &[&tlv(0x80, k)]),
        None => tlv(0xBF56, &[]),
    };
    let resp = e.store_data(&req)?;
    let t = expect_tag(&resp, 0xBF56)?;
    if let Some(err) = t.child(0x81)? {
        let code = err.as_int()?;
        return Err(Error::Euicc(match code {
            1 => "invalidCiPKId".into(),
            n => format!("undefinedError({n})"),
        }));
    }
    let certs = t.require_child(0xA0)?;
    Ok((
        raw(&certs.require_child(0xA5)?),
        raw(&certs.require_child(0xA6)?),
    ))
}

/// ES10b.RetrieveNotificationsList（BF2B），`criteria` 為 searchCriteria 的元素
/// （`80` 序號、`A1` 操作類型、`82 00` 只取 eUICC 套件結果），回傳原始回應
pub fn retrieve_notifications_raw<T: ApduTransport>(
    e: &mut Es10<T>,
    criteria: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let req = match criteria {
        Some(c) => tlv(0xBF2B, &tlv(0xA0, c)),
        None => tlv(0xBF2B, &[]),
    };
    let resp = e.store_data(&req)?;
    expect_tag(&resp, 0xBF2B)?;
    Ok(resp)
}

#[derive(Debug, Clone, Serialize)]
pub struct RollbackResult {
    pub result: String,
    pub package_result: Option<PackageOutcome>,
}

/// ProfileRollbackRequest：唯一元件 refreshFlag 沒有標籤 → AUTOMATIC TAGS 給 [0]（80）
fn encode_rollback_request(refresh: bool) -> Vec<u8> {
    tlv(0xBF58, &tlv(0x80, &[if refresh { 0xFF } else { 0 }]))
}

const ROLLBACK_CAT_BUSY: i64 = 5;

/// 送出 ProfileRollback，回傳 (cmdResult, 新的套件結果 BF51)
fn rollback_raw<T: ApduTransport>(
    e: &mut Es10<T>,
    refresh: bool,
) -> Result<(i64, Option<Vec<u8>>)> {
    let resp = e.store_data(&encode_rollback_request(refresh))?;
    let t = expect_tag(&resp, 0xBF58)?;
    let code = t.require_child(0x02)?.as_int()?;
    Ok((code, t.child(0xBF51)?.map(|p| raw(&p))))
}

fn rollback_error(code: i64) -> Error {
    Error::Euicc(match code {
        1 => crate::tr!(
            "rollbackNotAllowed（eIM 沒有允許回滾）",
            "rollbackNotAllowed (rollback was not granted by the eIM)"
        ),
        ROLLBACK_CAT_BUSY => "catBusy".into(),
        7 => "commandError".into(),
        n => format!("undefinedError({n})"),
    })
}

/// ES10b.ProfileRollback（BF58）：退回上一個啟用的門號（eIM 啟用時帶 rollbackFlag 才允許）
pub fn profile_rollback<T: ApduTransport>(
    e: &mut Es10<T>,
    refresh: bool,
) -> Result<RollbackResult> {
    let (code, epr) = rollback_raw(e, refresh)?;
    if code != 0 {
        return Err(rollback_error(code));
    }
    Ok(RollbackResult {
        result: "ok".into(),
        package_result: epr.map(|p| summarize_result(&p)).transpose()?,
    })
}

/// ES10b.ConfigureAutoProfileEnabling（BF59）
pub fn configure_auto_enable<T: ApduTransport>(
    e: &mut Es10<T>,
    enable: bool,
    smdp_address: Option<&str>,
) -> Result<()> {
    let mut parts = vec![];
    if enable {
        parts.push(tlv(0x80, &[]));
    }
    if let Some(a) = smdp_address {
        parts.push(tlv(0x82, a.as_bytes()));
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    let resp = e.store_data(&cons(0xBF59, &refs))?;
    let t = expect_tag(&resp, 0xBF59)?;
    match t.require_child(0x80)?.as_int()? {
        0 => Ok(()),
        1 => Err(Error::Euicc("insufficientMemory".into())),
        2 => Err(Error::Euicc(crate::tr!(
            "unsignedAutoEnableConfigDisallowed（晶片只接受 eIM 簽章的設定）",
            "unsignedAutoEnableConfigDisallowed (the eUICC only accepts this from a signed eIM package)"
        ))),
        n => Err(Error::Euicc(format!("undefinedError({n})"))),
    }
}

/// ES10b.EnableUsingDD（BF5A）：啟用剛下載、設定為自動啟用的門號
pub fn enable_using_dd<T: ApduTransport>(e: &mut Es10<T>) -> Result<()> {
    let resp = e.store_data(&tlv(0xBF5A, &[]))?;
    let t = expect_tag(&resp, 0xBF5A)?;
    match t.require_child(0x80)?.as_int()? {
        0 => Ok(()),
        1 => Err(Error::Euicc("autoEnableNotAvailable".into())),
        4 => Err(Error::Euicc("noSessionContext".into())),
        n => Err(Error::Euicc(format!("undefinedError({n})"))),
    }
}

// ───────────────────────── eUICC 套件內容與結果（給報告用） ─────────────────────────

/// eUICC 套件裡 eIM 要求的操作，例如 `enable 8988…`、`listProfileInfo`
pub fn describe_package(package: &[u8]) -> Result<Vec<String>> {
    let t = expect_tag(package, 0xBF51)?;
    let signed = t.require_child(0x30)?;
    let mut out = vec![];
    let iccid = |c: &Tlv<'_>| -> Result<String> {
        Ok(c.child(0x5A)?
            .map(|i| iccid_decode(i.value))
            .unwrap_or_default())
    };
    let eim = |c: &Tlv<'_>| -> Result<String> {
        Ok(c.child(0x80)?.map(|i| i.as_utf8()).unwrap_or_default())
    };
    if let Some(psmos) = signed.child(0xA0)? {
        for p in psmos.children()? {
            out.push(match p.tag {
                0xA3 => {
                    let rb = if p.child(0x05)?.is_some() {
                        " (rollback)"
                    } else {
                        ""
                    };
                    format!("enable {}{rb}", iccid(&p)?)
                }
                0xA4 => format!("disable {}", iccid(&p)?),
                0xA5 => format!("delete {}", iccid(&p)?),
                0xBF2D => "listProfileInfo".into(),
                0xA6 => "getRAT".into(),
                0xA7 => "configureAutoEnable".into(),
                t => format!("psmo {t:X}"),
            });
        }
    }
    if let Some(ecos) = signed.child(0xA1)? {
        for c in ecos.children()? {
            out.push(match c.tag {
                0xA8 => format!("addEim {}", eim(&c)?),
                0xA9 => format!("deleteEim {}", eim(&c)?),
                0xAA => format!("updateEim {}", eim(&c)?),
                0xAB => "listEim".into(),
                t => format!("eco {t:X}"),
            });
        }
    }
    Ok(out)
}

/// 套件裡有沒有允許回滾的啟用指令
fn grants_rollback(package: &[u8]) -> bool {
    let find = || -> Result<bool> {
        let t = expect_tag(package, 0xBF51)?;
        let Some(psmos) = t.require_child(0x30)?.child(0xA0)? else {
            return Ok(false);
        };
        for p in psmos.children()? {
            if p.tag == 0xA3 && p.child(0x05)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    };
    find().unwrap_or(false)
}

/// 晶片執行 eUICC 套件的結果
#[derive(Debug, Clone, Default, Serialize)]
pub struct PackageOutcome {
    pub eim_id: Option<String>,
    pub counter: Option<i64>,
    /// 結果在晶片通知清單裡的序號（eIM 確認後要移除）
    pub seq_number: Option<i64>,
    /// 每個操作的結果，例如 `enable: ok`
    pub results: Vec<String>,
    /// 套件成功啟用了門號
    #[serde(skip)]
    enabled: bool,
    /// 這是回滾後的結果
    #[serde(skip)]
    rolled_back: bool,
    /// listProfileInfo 的門號
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<ProfileInfo>,
    /// 整個套件被拒絕的原因（簽章、計數器…）
    pub error: Option<String>,
}

fn profile_result(n: i64, not_state: &str) -> String {
    match n {
        0 => "ok".into(),
        1 => "iccidOrAidNotFound".into(),
        2 => not_state.into(),
        n => format!("undefinedError({n})"),
    }
}

fn simple_result(n: i64, names: &[(i64, &str)]) -> String {
    names
        .iter()
        .find(|(k, _)| *k == n)
        .map_or_else(|| format!("undefinedError({n})"), |(_, s)| s.to_string())
}

/// 解析晶片回傳的 EuiccPackageResult（BF51）
pub fn summarize_result(result: &[u8]) -> Result<PackageOutcome> {
    let t = expect_tag(result, 0xBF51)?;
    let choice = t
        .children()?
        .into_iter()
        .next()
        .ok_or_else(|| Error::Decode("EuiccPackageResult".into()))?;
    let mut o = PackageOutcome::default();
    match choice.tag {
        0xA0 => {
            let d = choice.require_child(0x30)?;
            o.eim_id = d.child(0x80)?.map(|c| c.as_utf8());
            o.counter = d.child(0x81)?.map(|c| c.as_int()).transpose()?;
            o.seq_number = d.child(0x83)?.map(|c| c.as_int()).transpose()?;
            for r in d.require_child(0x30)?.children()? {
                let v = || r.as_int();
                o.enabled |= r.tag == 0x83 && v()? == 0;
                o.rolled_back |= r.tag == 0x8C && v()? == 0;
                o.results.push(match r.tag {
                    0x83 => format!(
                        "enable: {}",
                        profile_result(v()?, "profileNotInDisabledState")
                    ),
                    0x84 => format!(
                        "disable: {}",
                        profile_result(v()?, "profileNotInEnabledState")
                    ),
                    0x85 => format!(
                        "delete: {}",
                        profile_result(v()?, "profileNotInDisabledState")
                    ),
                    0xBF2D => match r.child(0xA0)? {
                        Some(list) => {
                            for p in list.children()? {
                                o.profiles.push(ProfileInfo::from_tlv(&p)?);
                            }
                            format!("listProfileInfo: {}", o.profiles.len())
                        }
                        None => {
                            let code = r.child(0x81)?.map(|c| c.as_int()).transpose()?;
                            let name = simple_result(
                                code.unwrap_or(127),
                                &[(1, "incorrectInputValues"), (11, "profileChangeOngoing")],
                            );
                            format!("listProfileInfo: {name}")
                        }
                    },
                    0xA6 => "getRAT: ok".into(),
                    0x87 => format!(
                        "configureAutoEnable: {}",
                        simple_result(
                            v()?,
                            &[(0, "ok"), (1, "insufficientMemory"), (7, "commandError")]
                        )
                    ),
                    0xA8 => match r.child(0x84)? {
                        Some(tok) => format!("addEim: ok (associationToken {})", tok.as_int()?),
                        None => {
                            let code = r
                                .child(0x02)?
                                .map(|c| c.as_int())
                                .transpose()?
                                .unwrap_or(127);
                            format!(
                                "addEim: {}",
                                simple_result(
                                    code,
                                    &[
                                        (0, "ok"),
                                        (1, "insufficientMemory"),
                                        (3, "ciPKUnknown"),
                                        (5, "invalidAssociationToken"),
                                        (6, "counterValueOutOfRange"),
                                        (7, "commandError"),
                                    ]
                                )
                            )
                        }
                    },
                    0x89 => format!(
                        "deleteEim: {}",
                        simple_result(
                            v()?,
                            &[
                                (0, "ok"),
                                (1, "eimNotFound"),
                                (2, "lastEimDeleted"),
                                (7, "commandError")
                            ]
                        )
                    ),
                    0x8A => format!(
                        "updateEim: {}",
                        simple_result(
                            v()?,
                            &[
                                (0, "ok"),
                                (1, "eimNotFound"),
                                (3, "ciPKUnknown"),
                                (6, "counterValueOutOfRange"),
                                (7, "commandError"),
                            ]
                        )
                    ),
                    0xAB => match r.child(0xA0)? {
                        Some(list) => {
                            let ids: Vec<String> = list
                                .children()?
                                .iter()
                                .filter_map(|e| e.child(0x80).ok().flatten().map(|c| c.as_utf8()))
                                .collect();
                            format!("listEim: {}", ids.join(", "))
                        }
                        None => "listEim: error".into(),
                    },
                    0x8C => format!("rollback: {}", simple_result(v()?, &[(0, "ok")])),
                    0x02 => format!(
                        "processingTerminated: {}",
                        simple_result(
                            v()?,
                            &[
                                (1, "resultSizeOverflow"),
                                (2, "unknownOrDamagedCommand"),
                                (3, "interruption"),
                            ]
                        )
                    ),
                    t => format!("result {t:X}"),
                });
            }
        }
        0xA1 => {
            let d = choice.require_child(0x30)?;
            o.eim_id = d.child(0x80)?.map(|c| c.as_utf8());
            o.counter = d.child(0x81)?.map(|c| c.as_int()).transpose()?;
            let code = d.require_child(0x02)?.as_int()?;
            o.error = Some(simple_result(
                code,
                &[
                    (3, "invalidEid"),
                    (4, "replayError"),
                    (6, "counterValueOutOfRange"),
                    (15, "sizeOverflow"),
                ],
            ));
        }
        0xA2 => {
            o.eim_id = choice.child(0x80)?.map(|c| c.as_utf8());
            o.error = Some(crate::tr!(
                "晶片不認得這個 eIM，或套件簽章無效",
                "The eUICC does not know this eIM, or the package signature is invalid"
            ));
        }
        t => {
            return Err(Error::Decode(format!("EuiccPackageResult {t:X}")));
        }
    }
    Ok(o)
}

// ───────────────────────── ESipa 訊息 ─────────────────────────

/// eIM 回傳的套件（GetEimPackageResponse）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EimPackage {
    /// EuiccPackageRequest（BF51），原封不動交給晶片
    Euicc(Vec<u8>),
    /// IpaEuiccDataRequest（BF52）
    IpaData(Vec<u8>),
    /// ProfileDownloadTriggerRequest（BF54）
    DownloadTrigger(Vec<u8>),
    NoPackage,
    Error(i64),
}

/// ESipa.GetEimPackage 請求（BF4F）
pub fn encode_get_eim_package(eid: &[u8], notify_state_change: bool) -> Vec<u8> {
    let mut parts = vec![tlv(0x5A, eid)];
    if notify_state_change {
        parts.push(tlv(0x80, &[]));
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    cons(0xBF4F, &refs)
}

/// 解析 GetEimPackageResponse。
///
/// 依 X.680，`getEimPackageResponse [79] GetEimPackageResponse`（本身是 `[79] CHOICE`）
/// 在線上只有一層 BF4F；但部分 ASN.1 編譯器（Erlang asn1ct、asn1tools）會多包一層 BF4F。
/// onomondo-eim 已繞過這個問題送單層，這裡兩種都接受。
pub fn decode_get_eim_package_response(resp: &[u8]) -> Result<EimPackage> {
    let t = expect_tag(resp, 0xBF4F)?;
    fn first<'a>(t: &Tlv<'a>) -> Result<Tlv<'a>> {
        t.children()?
            .into_iter()
            .next()
            .ok_or_else(|| Error::Decode("GetEimPackageResponse".into()))
    }
    let mut c = first(&t)?;
    if c.tag == 0xBF4F {
        c = first(&c)?;
    }
    Ok(match c.tag {
        0xBF51 => EimPackage::Euicc(raw(&c)),
        0xBF52 => EimPackage::IpaData(raw(&c)),
        0xBF54 => EimPackage::DownloadTrigger(raw(&c)),
        0x02 => match c.as_int()? {
            1 => EimPackage::NoPackage,
            n => EimPackage::Error(n),
        },
        t => return Err(Error::Decode(format!("GetEimPackageResponse {t:X}"))),
    })
}

/// IPAd 回報給 eIM 的結果（ProvideEimPackageResult 的各個選項）
#[derive(Debug, Clone)]
pub enum EimResult {
    /// 晶片回傳的 EuiccPackageResult（BF51）
    EuiccPackage(Vec<u8>),
    /// EuiccPackageResult（BF51）＋要交給 eIM 的通知（BF2B）
    EuiccPackageWithNotifications(Vec<u8>, Vec<u8>),
    /// IpaEuiccDataResponse（BF52，已含外層標籤）
    IpaData(Vec<u8>),
    /// ProfileDownloadTriggerResult（BF54）
    DownloadTrigger(Vec<u8>),
    /// eimPackageError：1=invalidPackageFormat、2=unknownPackage、127=undefinedError
    Error(i64),
}

/// ESipa.ProvideEimPackageResult 請求（BF50）
pub fn encode_provide_result(r: &EimResult) -> Vec<u8> {
    let inner = match r {
        EimResult::EuiccPackage(b) | EimResult::IpaData(b) | EimResult::DownloadTrigger(b) => {
            b.clone()
        }
        EimResult::EuiccPackageWithNotifications(epr, n) => cons(0x30, &[epr, n]),
        EimResult::Error(n) => tlv(0x02, &int(*n)),
    };
    tlv(0xBF50, &inner)
}

/// ProvideEimPackageResultResponse：回傳 eIM 確認收到的結果序號
pub fn decode_provide_result_response(resp: &[u8]) -> Result<Vec<i64>> {
    if resp.is_empty() {
        return Ok(vec![]);
    }
    let t = expect_tag(resp, 0xBF50)?;
    let mut out = vec![];
    for c in t.children()? {
        if c.tag != 0xBF53 {
            return Err(Error::Server(crate::tr!(
                "eIM 回應無法辨識（{}）",
                "Unrecognized eIM response ({})",
                hex::encode_upper(resp)
            )));
        }
        for a in c.children()? {
            if a.tag != 0x80 {
                return Err(Error::Decode(format!("EimAcknowledgements {:X}", a.tag)));
            }
            out.push(a.as_int()?);
        }
    }
    Ok(out)
}

fn parse_tag_list(v: &[u8]) -> Vec<u32> {
    let mut out = vec![];
    let mut i = 0;
    while i < v.len() {
        let mut tag = v[i] as u32;
        let multi = v[i] & 0x1F == 0x1F;
        i += 1;
        if multi {
            while i < v.len() {
                tag = (tag << 8) | v[i] as u32;
                i += 1;
                if v[i - 1] & 0x80 == 0 {
                    break;
                }
            }
        }
        out.push(tag);
    }
    out
}

/// IPA 能力（IpaCapabilities，[8] implicit SEQUENCE）：直接連 SM-DP+、以 HTTPS 輪詢 eIM
fn ipa_capabilities() -> Vec<u8> {
    cons(
        0xA8,
        &[&tlv(0x80, &named_bits(&[0])), &tlv(0x81, &named_bits(&[0]))],
    )
}

/// 依 IpaEuiccDataRequest 向晶片收集資料，回傳 IpaEuiccDataResponse（BF52 { A0 {…} }）
pub fn build_ipa_euicc_data<T: ApduTransport>(
    e: &mut Es10<T>,
    request: &[u8],
    device: &DeviceInfo,
) -> Result<Vec<u8>> {
    let t = expect_tag(request, 0xBF52)?;
    let tags = parse_tag_list(t.require_child(0x5C)?.value);
    let ci_pkid = t.child(0x04)?.map(|c| c.value.to_vec());
    let criteria = t
        .child(0xA1)?
        .and_then(|c| c.children().ok()?.into_iter().next().map(|x| raw(&x)));
    let want = |tag: u32| tags.contains(&tag);

    let mut parts: Vec<Vec<u8>> = vec![];
    // 順序依 IpaEuiccData 的定義
    let addrs = if want(0x80) || want(0x83) {
        Some(e.get_configured_addresses()?)
    } else {
        None
    };
    if want(0x80) {
        if let Some((Some(dp), _)) = &addrs {
            parts.push(tlv(0x80, dp.as_bytes()));
        }
    }
    if want(0xBF20) {
        parts.push(e.get_euicc_info1()?);
    }
    if want(0xBF22) {
        parts.push(e.get_euicc_info2_raw()?);
    }
    if want(0x83) {
        if let Some((_, Some(ds))) = &addrs {
            parts.push(tlv(0x83, ds.as_bytes()));
        }
    }
    if want(0xA5) || want(0xA6) {
        let (a5, a6) = get_certs_tagged(e, ci_pkid.as_deref())?;
        if want(0xA5) {
            parts.push(a5);
        }
        if want(0xA6) {
            parts.push(a6);
        }
    }
    // 規格註解寫 '88'，但 SEQUENCE 的 implicit 標籤是 constructed（A8），兩種都接受
    if want(0x88) || want(0xA8) {
        parts.push(ipa_capabilities());
    }
    if want(0xA9) {
        parts.push(tlv(0xA9, &device.encode_content()));
    }
    if want(0xBF2B) {
        parts.push(retrieve_notifications_raw(e, criteria.as_deref())?);
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    Ok(tlv(0xBF52, &cons(0xA0, &refs)))
}

/// 下載觸發的內容
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadTrigger {
    ActivationCode(String),
    DefaultSmdp,
    Smds(Option<String>),
}

/// 解析 ProfileDownloadTriggerRequest（BF54），回傳 (下載方式, eIM 交易 ID)
pub fn parse_download_trigger(req: &[u8]) -> Result<(Option<DownloadTrigger>, Option<Vec<u8>>)> {
    let t = expect_tag(req, 0xBF54)?;
    let tid = t.child(0x82)?.map(|c| c.value.to_vec());
    let data = match t.child(0xA0)? {
        None => None,
        Some(d) => {
            let ch = d.children()?;
            let [c] = ch.as_slice() else {
                return Err(Error::Decode("ProfileDownloadData".into()));
            };
            let text = |t: &Tlv<'_>| {
                std::str::from_utf8(t.value)
                    .map(str::to_string)
                    .map_err(|e| Error::Decode(format!("ProfileDownloadData: {e}")))
            };
            Some(match c.tag {
                0x80 => DownloadTrigger::ActivationCode(text(c)?),
                0x81 => DownloadTrigger::DefaultSmdp,
                0xA2 => DownloadTrigger::Smds(c.child(0x80)?.map(|a| text(&a)).transpose()?),
                t => return Err(Error::Decode(format!("ProfileDownloadData {t:X}"))),
            })
        }
    };
    Ok((data, tid))
}

/// ProfileDownloadTriggerResult（BF54）
pub fn encode_download_trigger_result(eim_tid: Option<&[u8]>, pir: Option<&[u8]>) -> Vec<u8> {
    let mut parts = vec![];
    if let Some(t) = eim_tid {
        parts.push(tlv(0x82, t));
    }
    parts.push(match pir {
        Some(p) => p.to_vec(),
        None => tlv(0x30, &[]),
    });
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    cons(0xBF54, &refs)
}

// ───────────────────────── IPAd 輪詢流程 ─────────────────────────

#[derive(Debug, Clone)]
pub struct PollOptions {
    /// eIM 位址；省略時用晶片上第一個有 FQDN 的 eIM 設定
    pub eim_address: Option<String>,
    /// 一次最多處理幾個套件
    pub max_packages: usize,
    /// 告訴 eIM 晶片狀態有變（例如本機改過門號），請它重新同步
    pub notify_state_change: bool,
    pub device_info: DeviceInfo,
    /// eIM 允許回滾的門號啟用後連不上 eIM 時，自動退回上一個門號
    pub auto_rollback: bool,
    /// 切換門號後等網路恢復的期限，超過才退回（退回後也等同樣的時間）。
    /// 進行中的一次 HTTP 嘗試不會被中斷，所以實際可能稍長
    pub rollback_timeout: Duration,
    /// 等待期間的重試間隔
    pub retry_interval: Duration,
}

impl Default for PollOptions {
    fn default() -> Self {
        PollOptions {
            eim_address: None,
            max_packages: 16,
            notify_state_change: false,
            device_info: DeviceInfo::default(),
            auto_rollback: true,
            rollback_timeout: Duration::from_secs(300),
            retry_interval: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HandledPackage {
    /// euicc_package／ipa_euicc_data／profile_download／eim_error／pending_result
    pub kind: &'static str,
    /// eIM 要求的內容
    pub request: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<PackageOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<DownloadResult>,
    pub error: Option<String>,
    /// eIM 確認收到、已從晶片移除的結果序號
    pub acknowledged: Vec<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PollReport {
    pub eim_address: String,
    pub packages: Vec<HandledPackage>,
    /// 新門號連不上 eIM，晶片已接受自動退回上一個門號；
    /// 沒能確認門號已切換時，該套件的 `error` 會註明
    pub rolled_back: bool,
}

fn esipa_post<H: HttpClient>(http: &H, url: &str, body: &[u8]) -> Result<Vec<u8>> {
    let (status, resp) = http.post_asn1(url, body)?;
    esipa_body(status, resp)
}

fn esipa_body(status: u16, resp: Vec<u8>) -> Result<Vec<u8>> {
    match status {
        200 => Ok(resp),
        204 => Ok(vec![]),
        s => Err(Error::Http(crate::tr!(
            "eIM 回傳 HTTP {s}",
            "eIM returned HTTP {s}"
        ))),
    }
}

/// 找出要連的 eIM 位址
pub fn resolve_eim_address<T: ApduTransport>(
    e: &mut Es10<T>,
    given: Option<&str>,
) -> Result<String> {
    if let Some(a) = given {
        return Ok(a.to_string());
    }
    configured_address(&get_eim_configs(e)?)
}

fn configured_address(configs: &[EimConfig]) -> Result<String> {
    configs
        .iter()
        .find_map(|c| c.fqdn.clone().filter(|f| !f.is_empty()))
        .ok_or_else(|| {
            Error::Invalid(crate::tr!(
                "晶片上沒有設定 eIM 位址，請指定 eIM",
                "No eIM address is configured on the eUICC; specify one"
            ))
        })
}

/// 通知（PendingNotification）在晶片通知清單裡的序號
fn notification_seq(item: &Tlv<'_>) -> Option<i64> {
    let seq = match item.tag {
        // profileInstallationResult：BF37 { BF27 { … BF2F { 80 … } } }
        0xBF37 => item.path(&[0xBF27, 0xBF2F, 0x80]),
        // compactProfileInstallationResult：A0 { A0 { 80 交易 ID, 02 序號, … } }
        0xA0 => item.path(&[0xA0, 0x02]),
        // otherSignedNotification（30）與精簡版（A1）：{ BF2F { 80 … }, … }
        _ => item.path(&[0xBF2F, 0x80]),
    };
    seq.ok()??.as_int().ok()
}

type RawList = Vec<Vec<u8>>;

/// 拆開 BF2B 回應：(通知, 套件結果)。套件結果的元素是不帶 BF51 外層的 CHOICE，這裡包回 BF51。
///
/// 回應是 A0 通知清單、A2 套件結果清單，或 A3 { A0, A1 } 兩者（不帶 searchCriteria 時）。
fn split_notifications(resp: &[u8]) -> Result<(RawList, RawList)> {
    let t = expect_tag(resp, 0xBF2B)?;
    if let Some(err) = t.child(0x81)? {
        return Err(Error::Euicc(format!(
            "notificationsListResultError({})",
            err.as_int()?
        )));
    }
    let both = t.child(0xA3)?;
    let (notifications, results) = match &both {
        Some(b) => (b.child(0xA0)?, b.child(0xA1)?),
        None => (t.child(0xA0)?, t.child(0xA2)?),
    };
    let items = |list: Option<Tlv<'_>>| -> Result<Vec<Vec<u8>>> {
        Ok(match list {
            Some(l) => l.children()?.iter().map(raw).collect(),
            None => vec![],
        })
    };
    Ok((
        items(notifications)?,
        items(results)?.iter().map(|r| tlv(0xBF51, r)).collect(),
    ))
}

/// BF2B 裡所有通知與套件結果的序號
fn list_seqs(bf2b: &[u8]) -> Vec<i64> {
    let Ok((notifications, results)) = split_notifications(bf2b) else {
        return vec![];
    };
    notifications
        .iter()
        .filter_map(|n| notification_seq(&tlv::parse_exact(n).ok()?))
        .chain(results.iter().filter_map(|r| epr_seq(r)))
        .collect()
}

/// EuiccPackageResult（BF51）的序號
fn epr_seq(result: &[u8]) -> Option<i64> {
    summarize_result(result).ok()?.seq_number
}

/// 這次交給 eIM 的通知／結果序號（eIM 只能確認這些）；只看各類結果裡固定的位置
fn sent_seqs(result: &EimResult) -> Vec<i64> {
    let nested = |bytes: &[u8], path: &[u32]| -> Option<Vec<u8>> {
        let t = tlv::parse_exact(bytes).ok()?;
        t.path(path).ok()?.map(|x| raw(&x))
    };
    match result {
        EimResult::EuiccPackage(r) => epr_seq(r).into_iter().collect(),
        EimResult::EuiccPackageWithNotifications(r, n) => {
            epr_seq(r).into_iter().chain(list_seqs(n)).collect()
        }
        // 只是查詢：其中的通知可能要送給別的 SM-DP+，不可因 eIM 回覆就刪掉；
        // 屬於這個 eIM 的套件結果會在下次輪詢開頭補送並確認
        EimResult::IpaData(_) => vec![],
        EimResult::DownloadTrigger(d) => nested(d, &[0xBF37])
            .and_then(|p| notification_seq(&tlv::parse_exact(&p).ok()?))
            .into_iter()
            .collect(),
        EimResult::Error(_) => vec![],
    }
}

/// 卡片指令失敗時（可能因切換門號而重設），重開通道再試一次；只用於可重複執行的指令
fn retry_card<T: ApduTransport, R>(
    e: &mut Es10<T>,
    mut op: impl FnMut(&mut Es10<T>) -> Result<R>,
) -> Result<R> {
    match op(e) {
        Err(err @ (Error::Transport(_) | Error::StatusWord(_))) => match e.reopen() {
            Ok(()) => op(e),
            Err(_) => Err(err),
        },
        r => r,
    }
}

/// 晶片上所有未確認的 eUICC 套件結果，依序號由舊到新
fn stored_package_results<T: ApduTransport>(
    e: &mut Es10<T>,
) -> Result<Vec<(PackageOutcome, Vec<u8>)>> {
    let resp = retrieve_notifications_raw(e, Some(&[0x82, 0x00]))?;
    let (_, results) = split_notifications(&resp)?;
    let mut out: Vec<_> = results
        .into_iter()
        .filter_map(|r| Some((summarize_result(&r).ok()?, r)))
        .filter(|(o, _)| o.seq_number.is_some())
        .collect();
    out.sort_by_key(|(o, _)| o.seq_number);
    Ok(out)
}

/// 同一個套件的結果（回滾後的新結果沿用原本的 eimId 與 counterValue）
fn same_package(a: &PackageOutcome, b: &PackageOutcome) -> bool {
    a.eim_id == b.eim_id && a.counter == b.counter
}

/// 還沒被這個 eIM 確認的套件結果（上次回報中斷時留下的），依序號由舊到新。
///
/// 第二個值：最後一筆是否可能需要回滾，也就是它是晶片最近執行的套件、
/// 啟用了門號而且還沒退回。eIM 有沒有允許回滾只有晶片知道。
fn pending_package_results<T: ApduTransport>(
    e: &mut Es10<T>,
    eim_id: &str,
) -> Result<(Vec<Vec<u8>>, bool)> {
    let all = stored_package_results(e)?;
    let may_roll_back = all
        .last()
        .is_some_and(|(o, _)| o.eim_id.as_deref() == Some(eim_id) && o.enabled && !o.rolled_back);
    let mut out = vec![];
    for (i, (o, r)) in all.iter().enumerate() {
        if o.eim_id.as_deref() != Some(eim_id) {
            continue;
        }
        // 已被回滾結果取代的舊結果不可再送給 eIM（SGP.32 3.3.2）
        if all[i + 1..]
            .iter()
            .any(|(n, _)| n.rolled_back && same_package(n, o))
        {
            if let Some(seq) = o.seq_number {
                let _ = e.remove_notification(seq);
            }
            continue;
        }
        out.push(r.clone());
    }
    Ok((out, may_roll_back))
}

/// 通知地址是這個 eIM 的待送通知，包成 BF2B 跟套件結果一起交給 eIM
fn notifications_for_eim<T: ApduTransport>(e: &mut Es10<T>, fqdn: &str) -> Result<Option<Vec<u8>>> {
    let seqs: Vec<i64> = e
        .list_notifications()?
        .into_iter()
        .filter(|n| fqdn_of(&n.address).as_deref() == Some(fqdn))
        .map(|n| n.seq_number)
        .collect();
    if seqs.is_empty() {
        return Ok(None);
    }
    let resp = retrieve_notifications_raw(e, None)?;
    let (mut items, _) = split_notifications(&resp)?;
    items.retain(|n| {
        tlv::parse_exact(n)
            .ok()
            .and_then(|t| notification_seq(&t))
            .is_some_and(|s| seqs.contains(&s))
    });
    if items.is_empty() {
        return Ok(None);
    }
    let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
    Ok(Some(tlv(0xBF2B, &cons(0xA0, &refs))))
}

/// 套件結果附上地址是這個 eIM 的通知（ePRAndNotifications）；讀不到通知時仍送出結果
fn with_notifications<T: ApduTransport>(
    e: &mut Es10<T>,
    fqdn: &str,
    result: Vec<u8>,
    h: &mut HandledPackage,
) -> EimResult {
    match retry_card(e, |e| notifications_for_eim(e, fqdn)) {
        Ok(Some(n)) => EimResult::EuiccPackageWithNotifications(result, n),
        Ok(None) => EimResult::EuiccPackage(result),
        Err(err) => {
            add_error(
                h,
                crate::tr!("讀取通知失敗：{err}", "Failed to read notifications: {err}"),
            );
            EimResult::EuiccPackage(result)
        }
    }
}

fn add_error(h: &mut HandledPackage, msg: String) {
    h.error = Some(match h.error.take() {
        Some(prev) => format!("{prev}; {msg}"),
        None => msg,
    });
}

/// 回報結果的四種情況
enum Delivery {
    Accepted,
    /// eIM 收到了但不接受：[`Error::Http`] 是 HTTP 錯誤狀態，
    /// 其餘是回應無法辨識（eIM 可能已經處理）
    Rejected(Error),
    /// 連得上，但 eIM 暫時無法服務
    Busy(Error),
    /// 連不上 eIM
    Offline(Error),
}

/// 送出 ProvideEimPackageResult，並移除 eIM 確認的序號（只接受這次送出的序號）。
fn send_result<T: ApduTransport, H: HttpClient>(
    e: &mut Es10<T>,
    es9: &Es9<H>,
    url: &str,
    result: &EimResult,
    handled: &mut HandledPackage,
) -> Delivery {
    let body = encode_provide_result(result);
    let expected = sent_seqs(result);
    let (status, resp) = match es9.http().post_asn1(url, &body) {
        Ok(r) => r,
        // 有 HTTP 狀態就代表連得上
        Err(err @ Error::HttpBody(_)) => return Delivery::Busy(err),
        Err(err) => return Delivery::Offline(err),
    };
    let acks = esipa_body(status, resp).and_then(|r| decode_provide_result_response(&r));
    let mut acks = match acks {
        Ok(a) => a,
        // 暫時性故障：中止並留待下次，否則較新的序號先送達後，eIM 會拒收較舊的結果
        Err(err) if matches!(status, 408 | 429 | 502 | 503 | 504) => return Delivery::Busy(err),
        Err(err) => return Delivery::Rejected(err),
    };
    acks.sort_unstable();
    acks.dedup();
    // 回滾結果是辨認舊結果已作廢的唯一依據：舊結果還在就不能先移除它
    if let Some(o) = handled.outcome.clone().filter(|o| o.rolled_back) {
        if let Err(err) = retry_card(e, |e| remove_superseded(e, &o)) {
            add_error(
                handled,
                crate::tr!(
                    "移除已作廢的舊結果失敗，下次再清：{err}",
                    "Failed to remove the superseded result; will retry next time: {err}"
                ),
            );
            acks.retain(|s| Some(*s) != o.seq_number);
        }
    }
    for seq in acks {
        if !expected.contains(&seq) {
            add_error(
                handled,
                crate::tr!(
                    "eIM 確認了這次沒有送出的序號 {seq}，已忽略",
                    "The eIM acknowledged sequence number {seq}, which was not sent; ignored"
                ),
            );
            continue;
        }
        match retry_card(e, |e| e.remove_notification(seq)) {
            Ok(()) => handled.acknowledged.push(seq),
            // 安裝結果送達 SM-DP+ 時就已從晶片移除，eIM 再確認不算錯
            // （只限卡片明確回覆「沒有這筆」，傳輸失敗仍要回報）
            Err(Error::Euicc(_))
                if matches!(result, EimResult::DownloadTrigger(_))
                    && e.list_notifications()
                        .is_ok_and(|l| l.iter().all(|n| n.seq_number != seq)) =>
            {
                handled.acknowledged.push(seq)
            }
            Err(err) => add_error(
                handled,
                crate::tr!(
                    "從晶片移除序號 {seq} 失敗：{err}",
                    "Failed to remove sequence number {seq} from the eUICC: {err}"
                ),
            ),
        }
    }
    Delivery::Accepted
}

/// 切換門號後等網路恢復的期限；同一階段的所有回報共用
#[derive(Clone, Copy)]
struct Wait {
    start: Instant,
    timeout: Duration,
    interval: Duration,
}

impl Wait {
    fn new(opts: &PollOptions) -> Self {
        Wait {
            start: Instant::now(),
            timeout: opts.rollback_timeout,
            interval: opts.retry_interval,
        }
    }
}

/// 同 [`send_result`]；`wait` 有值時，連不上就在期限內持續重試
fn deliver<T: ApduTransport, H: HttpClient>(
    e: &mut Es10<T>,
    es9: &Es9<H>,
    url: &str,
    result: &EimResult,
    handled: &mut HandledPackage,
    wait: Option<Wait>,
    progress: &mut impl FnMut(Progress<'_>),
) -> Delivery {
    loop {
        let r = send_result(e, es9, url, result, handled);
        let (Delivery::Offline(_), Some(w)) = (&r, wait) else {
            return r;
        };
        let left = w.timeout.saturating_sub(w.start.elapsed());
        if left.is_zero() {
            return r;
        }
        progress(Progress::Step(crate::trs!(
            "切換門號後連不上 eIM，等待網路恢復",
            "eIM unreachable after the profile switch; waiting for the network"
        )));
        std::thread::sleep(w.interval.min(left));
    }
}

/// 補送一筆上次未確認的套件結果。
///
/// eIM 拒收時只記錄、不中止：結果仍留在卡上，但不能讓一筆舊資料永遠擋住新的指令。
/// 所以回傳的 [`Delivery`] 不會是 `Rejected`。
#[allow(clippy::too_many_arguments)]
fn resend_result<T: ApduTransport, H: HttpClient>(
    e: &mut Es10<T>,
    es9: &Es9<H>,
    url: &str,
    fqdn: &str,
    epr: &[u8],
    wait: Option<Wait>,
    progress: &mut impl FnMut(Progress<'_>),
) -> (HandledPackage, Delivery) {
    let mut h = handled("pending_result", vec![]);
    h.outcome = summarize_result(epr).ok();
    let result = with_notifications(e, fqdn, epr.to_vec(), &mut h);
    let mut r = deliver(e, es9, url, &result, &mut h, wait, progress);
    if let (
        Delivery::Rejected(err @ Error::Http(_)),
        EimResult::EuiccPackageWithNotifications(..),
    ) = (&r, &result)
    {
        // 可能是通知太多超過 eIM 的大小上限：改成只送結果，通知留在卡上
        add_error(
            &mut h,
            crate::tr!(
                "附通知的回報被拒（{err}），改為只送結果",
                "The report with notifications was rejected ({err}); sending the result only"
            ),
        );
        let bare = EimResult::EuiccPackage(epr.to_vec());
        r = deliver(e, es9, url, &bare, &mut h, wait, progress);
    }
    if let Delivery::Rejected(err) = r {
        add_error(
            &mut h,
            crate::tr!(
                "eIM 拒收上次的結果：{err}",
                "The eIM rejected the previous result: {err}"
            ),
        );
        r = Delivery::Accepted;
    }
    (h, r)
}

/// 卡片重設後可能要幾秒才能用，重開通道失敗時多試幾次
const CARD_ATTEMPTS: u32 = 5;

fn reopen_card<T: ApduTransport>(e: &mut Es10<T>, opts: &PollOptions) -> Result<()> {
    for _ in 1..CARD_ATTEMPTS {
        if e.reopen().is_ok() {
            return Ok(());
        }
        std::thread::sleep(opts.retry_interval);
    }
    e.reopen()
}

/// 移除被這個回滾結果取代的舊結果（v1.0 的晶片要由 IPA 移除，v1.2 會自動移除）
fn remove_superseded<T: ApduTransport>(e: &mut Es10<T>, new: &PackageOutcome) -> Result<()> {
    for (o, _) in stored_package_results(e)? {
        if o.seq_number < new.seq_number && same_package(&o, new) {
            e.remove_notification(o.seq_number.unwrap_or_default())?;
        }
    }
    Ok(())
}

fn enabled_iccid<T: ApduTransport>(e: &mut Es10<T>) -> Result<Option<String>> {
    let enabled = |p: &ProfileInfo| p.state.as_deref() == Some("enabled");
    let list = retry_card(e, |e| e.list_profiles())?;
    Ok(list.into_iter().find(enabled).map(|p| p.iccid))
}

/// 新門號連不上 eIM：退回上一個門號（SGP.32 3.3.2），回傳要改送給 eIM 的新結果（BF51）。
///
/// 第二個值有內容時，表示晶片接受了退回，但沒能確認門號已切換。
fn roll_back<T: ApduTransport>(
    e: &mut Es10<T>,
    old: &PackageOutcome,
    opts: &PollOptions,
    progress: &mut impl FnMut(Progress<'_>),
) -> Result<(Vec<u8>, Option<String>)> {
    progress(Progress::Step(crate::trs!(
        "期限內連不上 eIM，退回上一個門號",
        "eIM still unreachable; rolling back to the previous profile"
    )));
    reopen_card(e, opts)?;
    let before = enabled_iccid(e).ok().flatten();
    let mut attempt = 1;
    let r = loop {
        match rollback_raw(e, true) {
            // 數據機正在使用卡片，稍後再試
            Ok((ROLLBACK_CAT_BUSY, _)) if attempt < CARD_ATTEMPTS => {
                attempt += 1;
                std::thread::sleep(opts.retry_interval);
            }
            r => break r,
        }
    };
    let epr = match r {
        Ok((0, Some(epr))) => epr,
        Ok((code, _)) if code != 0 => return Err(rollback_error(code)),
        // 沒拿到結果，但晶片可能已經執行（例如回應途中卡片被重設）：不可再送一次，改從清單確認
        r => {
            reopen_card(e, opts)?;
            let found = stored_package_results(e)?
                .into_iter()
                .find(|(o, _)| o.rolled_back && same_package(o, old));
            match (found, r) {
                (Some((_, epr)), _) => epr,
                (None, Err(err)) => return Err(err),
                (None, Ok(_)) => return Err(Error::Decode("ProfileRollbackResponse".into())),
            }
        }
    };
    let new = summarize_result(&epr)?;
    // 晶片先回 ok，等數據機處理完 REFRESH 才真的切換
    let mut switched = false;
    for i in 0..CARD_ATTEMPTS {
        if i > 0 {
            std::thread::sleep(opts.retry_interval);
        }
        switched =
            before.is_some() && enabled_iccid(e).is_ok_and(|now| now.is_some() && now != before);
        if switched || before.is_none() {
            break;
        }
    }
    let warning = (!switched).then(|| {
        crate::tr!(
            "晶片已接受退回，但無法確認門號是否已切換（數據機可能還沒重新讀卡）",
            "The eUICC accepted the rollback, but the profile switch could not be confirmed (the modem may not have refreshed the card yet)"
        )
    });
    // 這裡失敗沒關係：eIM 確認新結果時（見 send_result）或下次輪詢會再清
    let _ = retry_card(e, |e| remove_superseded(e, &new));
    Ok((epr, warning))
}

/// 退回失敗時，同時說明連不上 eIM 的原因
fn rollback_failed(offline: Error, err: Error) -> Error {
    let offline = match offline {
        Error::Http(m) => m,
        o => o.to_string(),
    };
    Error::Http(crate::tr!(
        "切換門號後連不上 eIM（{offline}），退回上一個門號也失敗：{err}",
        "eIM unreachable after the profile switch ({offline}), and rolling back failed: {err}"
    ))
}

fn handled(kind: &'static str, request: Vec<String>) -> HandledPackage {
    HandledPackage {
        kind,
        request,
        outcome: None,
        download: None,
        error: None,
        acknowledged: vec![],
    }
}

/// 向 eIM 輪詢並處理套件，直到 eIM 沒有套件或達到上限。
///
/// 開始前會先補送晶片上還沒被這個 eIM 確認的套件結果（上次回報中斷時）。
///
/// eIM 允許回滾的門號啟用後若連不上 eIM，會等到 `rollback_timeout`，再退回上一個門號、
/// 回報新結果並結束這一輪。等待期間斷電也沒關係：結果還在卡上，下次輪詢會接著處理。
pub fn poll<T: ApduTransport, H: HttpClient>(
    e: &mut Es10<T>,
    es9: &Es9<H>,
    opts: &PollOptions,
    mut progress: impl FnMut(Progress<'_>),
) -> Result<PollReport> {
    if opts.max_packages == 0 {
        return Ok(PollReport {
            eim_address: resolve_eim_address(e, opts.eim_address.as_deref())?,
            packages: vec![],
            rolled_back: false,
        });
    }
    let configs = match get_eim_configs(e) {
        // 已指定 eIM 時，不支援查詢設定的卡仍可輪詢，只是無法補送
        Err(err) if opts.eim_address.is_some() && !matches!(err, Error::Transport(_)) => vec![],
        r => r?,
    };
    let address = match &opts.eim_address {
        Some(a) => a.clone(),
        None => configured_address(&configs)?,
    };
    let url = esipa_url(&address)?;
    let eid = hex::decode(e.get_eid()?).map_err(|err| Error::Decode(format!("EID: {err}")))?;
    let mut report = PollReport {
        eim_address: address.clone(),
        packages: vec![],
        rolled_back: false,
    };
    let fqdn = fqdn_of(&address).unwrap_or_default();
    let eim_id = configs
        .into_iter()
        .find(|c| c.fqdn.as_deref().and_then(fqdn_of).as_deref() == Some(fqdn.as_str()))
        .map(|c| c.eim_id);

    if let Some(id) = &eim_id {
        let (mut pending, mut may_roll_back) = match pending_package_results(e, id) {
            Err(err @ Error::Transport(_)) => return Err(err),
            Err(err) => {
                let mut h = handled("pending_result", vec![]);
                add_error(
                    &mut h,
                    crate::tr!(
                        "讀取未確認的結果失敗：{err}",
                        "Failed to read unacknowledged results: {err}"
                    ),
                );
                report.packages.push(h);
                (vec![], false)
            }
            Ok(p) => p,
        };
        may_roll_back &= opts.auto_rollback;
        let mut wait = may_roll_back.then(|| Wait::new(opts));
        let mut warning = None;
        let mut i = 0;
        while i < pending.len() {
            progress(Progress::Step(crate::trs!(
                "補送上次未確認的結果",
                "Resending an unacknowledged result"
            )));
            let (mut h, r) = resend_result(e, es9, &url, &fqdn, &pending[i], wait, &mut progress);
            match r {
                Delivery::Accepted | Delivery::Rejected(_) => {
                    if h.outcome.as_ref().is_some_and(|o| o.rolled_back) {
                        if let Some(w) = warning.take() {
                            add_error(&mut h, w);
                        }
                    }
                    report.packages.push(h);
                    i += 1;
                }
                // 上次啟用門號後就一直連不上：退回後從同一筆繼續，最後一筆換成新結果
                Delivery::Offline(offline) if may_roll_back => {
                    may_roll_back = false;
                    let last = pending.len() - 1;
                    let old = summarize_result(&pending[last])?;
                    (pending[last], warning) = roll_back(e, &old, opts, &mut progress)
                        .map_err(|err| rollback_failed(offline, err))?;
                    wait = Some(Wait::new(opts));
                    report.rolled_back = true;
                }
                // 已經退回：要讓呼叫端知道，不能只回錯誤；結果留在卡上，下次再送
                Delivery::Offline(err) | Delivery::Busy(err) if report.rolled_back => {
                    if let Some(w) = warning.take() {
                        add_error(&mut h, w);
                    }
                    add_error(&mut h, err.to_string());
                    report.packages.push(h);
                    return Ok(report);
                }
                Delivery::Offline(err) | Delivery::Busy(err) => return Err(err),
            }
        }
        if report.rolled_back {
            return Ok(report);
        }
    }

    for i in 0..opts.max_packages {
        progress(Progress::Step(crate::trs!(
            "向 eIM 取得套件",
            "Fetching package from eIM"
        )));
        let req = encode_get_eim_package(&eid, opts.notify_state_change && i == 0);
        let pkg = decode_get_eim_package_response(&esipa_post(es9.http(), &url, &req)?)?;

        // 這個套件啟用了門號而且 eIM 允許回滾：連不上時要退回
        let mut may_roll_back = false;
        let (mut h, result) = match pkg {
            EimPackage::NoPackage => break,
            EimPackage::Error(code) => {
                let mut h = handled("eim_error", vec![]);
                h.error = Some(format!("eimPackageError({code})"));
                report.packages.push(h);
                break;
            }
            EimPackage::Euicc(p) => {
                progress(Progress::Step(crate::trs!(
                    "執行 eIM 套件",
                    "Running eIM package"
                )));
                let mut h = handled("euicc_package", describe_package(&p).unwrap_or_default());
                let res = load_euicc_package(e, &p)?;
                h.outcome = summarize_result(&res).ok();
                may_roll_back = opts.auto_rollback
                    && grants_rollback(&p)
                    && h.outcome.as_ref().is_some_and(|o| o.enabled);
                // 操作產生、地址是這個 eIM 的通知一起送出（ePRAndNotifications）
                let result = with_notifications(e, &fqdn, res, &mut h);
                (h, result)
            }
            EimPackage::IpaData(r) => {
                progress(Progress::Step(crate::trs!(
                    "收集晶片資料",
                    "Collecting eUICC data"
                )));
                let tags = expect_tag(&r, 0xBF52)
                    .and_then(|t| t.require_child(0x5C).map(|c| parse_tag_list(c.value)))
                    .unwrap_or_default();
                let mut h = handled(
                    "ipa_euicc_data",
                    tags.iter().map(|t| format!("{t:X}")).collect(),
                );
                let result = match build_ipa_euicc_data(e, &r, &opts.device_info) {
                    Ok(data) => EimResult::IpaData(data),
                    Err(err) => {
                        h.error = Some(err.to_string());
                        // ipaEuiccDataError undefinedError
                        EimResult::IpaData(tlv(0xBF52, &tlv(0x81, &[127])))
                    }
                };
                (h, result)
            }
            EimPackage::DownloadTrigger(r) => match parse_download_trigger(&r) {
                Ok((trigger, tid)) => {
                    let (h, pir) = download_for_eim(e, es9, trigger, opts, &mut progress);
                    let result = EimResult::DownloadTrigger(encode_download_trigger_result(
                        tid.as_deref(),
                        pir.as_deref(),
                    ));
                    (h, result)
                }
                Err(err) => {
                    let mut h = handled("profile_download", vec![]);
                    h.error = Some(err.to_string());
                    (h, EimResult::Error(1)) // invalidPackageFormat
                }
            },
        };

        progress(Progress::Step(crate::trs!(
            "回報結果給 eIM",
            "Reporting result to eIM"
        )));
        let wait = may_roll_back.then(|| Wait::new(opts));
        let mut r = deliver(e, es9, &url, &result, &mut h, wait, &mut progress);
        if let (true, Delivery::Offline(_), Some(old)) = (may_roll_back, &r, h.outcome.clone()) {
            let Delivery::Offline(offline) = r else {
                unreachable!()
            };
            let (epr, warning) = roll_back(e, &old, opts, &mut progress)
                .map_err(|err| rollback_failed(offline, err))?;
            report.rolled_back = true;
            h.outcome = summarize_result(&epr).ok();
            if let Some(w) = warning {
                add_error(&mut h, w);
            }
            let result = with_notifications(e, &fqdn, epr, &mut h);
            r = deliver(
                e,
                es9,
                &url,
                &result,
                &mut h,
                Some(Wait::new(opts)),
                &mut progress,
            );
        }
        match r {
            Delivery::Accepted => report.packages.push(h),
            Delivery::Rejected(err) | Delivery::Busy(err) | Delivery::Offline(err) => {
                if !report.rolled_back {
                    return Err(err);
                }
                add_error(&mut h, err.to_string());
                report.packages.push(h);
            }
        }
        // 退回後結束這一輪：eIM 可能馬上又要求啟用同一個門號
        if report.rolled_back {
            break;
        }
    }
    Ok(report)
}

fn download_for_eim<T: ApduTransport, H: HttpClient>(
    e: &mut Es10<T>,
    es9: &Es9<H>,
    trigger: Option<DownloadTrigger>,
    opts: &PollOptions,
    progress: &mut impl FnMut(Progress<'_>),
) -> (HandledPackage, Option<Vec<u8>>) {
    let mut handled = HandledPackage {
        kind: "profile_download",
        request: vec![],
        outcome: None,
        download: None,
        error: None,
        acknowledged: vec![],
    };
    let ac = (|| -> Result<ActivationCode> {
        match trigger {
            Some(DownloadTrigger::ActivationCode(code)) => {
                handled.request.push(format!("activationCode {code}"));
                ActivationCode::parse(&code)
            }
            Some(DownloadTrigger::DefaultSmdp) | None => {
                handled.request.push("contactDefaultSmdp".into());
                let (dp, _) = e.get_configured_addresses()?;
                let dp = dp.filter(|d| !d.is_empty()).ok_or_else(|| {
                    Error::Invalid(crate::tr!(
                        "晶片沒有預設 SM-DP+ 位址",
                        "The eUICC has no default SM-DP+ address"
                    ))
                })?;
                ActivationCode::parse(&format!("LPA:1${dp}$"))
            }
            Some(DownloadTrigger::Smds(addr)) => {
                let ds = match addr {
                    Some(a) => a,
                    None => e
                        .get_configured_addresses()?
                        .1
                        .unwrap_or_else(|| lpa::DEFAULT_SMDS.to_string()),
                };
                handled.request.push(format!("contactSmds {ds}"));
                let events = lpa::discover_events(e, es9, &ds, &opts.device_info)?;
                let first = events.first().ok_or_else(|| {
                    Error::Server(crate::tr!(
                        "SM-DS 沒有等待下載的門號",
                        "The SM-DS has no pending profile for this eUICC"
                    ))
                })?;
                ActivationCode::parse(&first.activation_code())
            }
        }
    })();
    let mut pir = None;
    match ac {
        Ok(ac) => {
            let dl_opts = DownloadOptions {
                confirmation_code: None,
                device_info: opts.device_info.clone(),
                send_notification: true,
            };
            match lpa::download_profile_with_pir(e, es9, &ac, &dl_opts, &mut pir, &mut *progress) {
                Ok(r) => handled.download = Some(r),
                Err(err) => handled.error = Some(err.to_string()),
            }
        }
        Err(err) => handled.error = Some(err.to_string()),
    }
    (handled, pir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_and_bits() {
        assert_eq!(
            esipa_url("eim.example.com").unwrap(),
            "https://eim.example.com/gsma/rsp2/asn1"
        );
        assert_eq!(
            esipa_url("https://eim.example.com/").unwrap(),
            "https://eim.example.com/gsma/rsp2/asn1"
        );
        assert_eq!(
            esipa_url("http://127.0.0.1:8000").unwrap(),
            "http://127.0.0.1:8000/gsma/rsp2/asn1"
        );
        assert_eq!(named_bits(&[0]), vec![0x07, 0x80]);
        assert_eq!(named_bits(&[0, 2]), vec![0x05, 0xA0]);
        assert_eq!(named_bits(&[9]), vec![0x06, 0x00, 0x40]);
        assert_eq!(bits_set(&[0x05, 0xA0]), vec![0, 2]);
        assert_eq!(
            parse_tag_list(&[0x80, 0xBF, 0x20, 0xA5, 0xBF, 0x2B]),
            vec![0x80, 0xBF20, 0xA5, 0xBF2B]
        );
    }

    #[test]
    fn get_eim_package_roundtrip() {
        let eid = [0x89; 16];
        let req = encode_get_eim_package(&eid, true);
        assert_eq!(&req[..4], &[0xBF, 0x4F, 0x14, 0x5A]);
        assert_eq!(&req[req.len() - 2..], &[0x80, 0x00]);
        let none = cons(0xBF4F, &[&tlv(0x02, &[1])]);
        assert_eq!(
            decode_get_eim_package_response(&none).unwrap(),
            EimPackage::NoPackage
        );
        let pkg = cons(0xBF51, &[&tlv(0x30, &[]), &tlv(0x5F37, &[1])]);
        let wrapped = tlv(0xBF4F, &pkg);
        assert_eq!(
            decode_get_eim_package_response(&wrapped).unwrap(),
            EimPackage::Euicc(pkg)
        );
    }

    #[test]
    fn eim_config_encode_decode() {
        let input = EimConfigInput {
            eim_id: "eim1".into(),
            fqdn: Some("eim.example.com".into()),
            counter: Some(1),
            ..Default::default()
        };
        let enc = input.encode().unwrap();
        let t = tlv::parse_exact(&enc).unwrap();
        let c = EimConfig::from_tlv(&t).unwrap();
        assert_eq!(c.eim_id, "eim1");
        assert_eq!(c.fqdn.as_deref(), Some("eim.example.com"));
        assert_eq!(c.counter, Some(1));
        assert_eq!(c.protocols, vec!["retrieveHttps"]);
    }

    #[test]
    fn eim_key_from_pem() {
        // 最小的 SubjectPublicKeyInfo 形狀：SEQUENCE { SEQUENCE { OID }, BIT STRING }
        let spki = cons(
            0x30,
            &[
                &cons(0x30, &[&tlv(0x06, &[0x2A, 0x86])]),
                &tlv(0x03, &[0, 4, 1]),
            ],
        );
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            crate::es9::b64(&spki)
        );
        let k = EimKey::from_pem_or_der(pem.as_bytes()).unwrap();
        assert!(matches!(&k, EimKey::PublicKey(d) if *d == spki));
        let enc = k.encode(0xA5).unwrap();
        assert_eq!(&enc[..3], &[0xA5, enc[1], 0xA0]);
    }

    use crate::fake::{
        eco_list_eim, psmo_disable, psmo_enable, psmo_enable_rollback, psmo_list_profiles, FakeEim,
        FakeEuicc, FakeSmdp,
    };

    /// 測試用的 P-256 SPKI 外形（內容不需是真金鑰，模擬卡不驗簽）
    fn test_key() -> EimKey {
        let mut spki = vec![
            0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        ];
        spki.extend([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
        let mut d = spki;
        d.extend([0x03, 0x03, 0x00, 0x04, 0x01]);
        EimKey::PublicKey(tlv(0x30, &d))
    }

    fn eim1() -> EimConfigInput {
        EimConfigInput {
            eim_id: "eim1".into(),
            fqdn: Some("eim.example.com".into()),
            counter: Some(0),
            signing_key: Some(test_key()),
            ..Default::default()
        }
    }

    #[test]
    fn es10_iot_requests_match_asn1() {
        // asn1tools 依 SGP32Definitions（AUTOMATIC TAGS）產生
        assert_eq!(
            hex::encode_upper(encode_rollback_request(true)),
            "BF58038001FF"
        );
        // 模擬卡會檢查 BF56／BF58 的元件標籤是 80
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        get_certs_tagged(&mut e, Some(&[1, 2])).unwrap();
        assert!(profile_rollback(&mut e, true).is_err()); // 模擬卡回 rollbackNotAllowed
    }

    #[test]
    fn pem_errors_do_not_panic() {
        assert!(EimKey::from_pem_or_der(b"-----BEGIN ").is_err());
        assert!(EimKey::from_pem_or_der("-----BEGIN 憑證".as_bytes()).is_err());
        assert!(EimKey::from_pem_or_der(
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
        )
        .is_err());
    }

    #[test]
    fn der_integer_signed() {
        assert_eq!(int(0), vec![0]);
        assert_eq!(int(127), vec![0x7F]);
        assert_eq!(int(128), vec![0, 0x80]);
        assert_eq!(int(-1), vec![0xFF]);
        assert_eq!(int(-128), vec![0x80]);
        assert_eq!(int(-129), vec![0xFF, 0x7F]);
        let c = EimConfigInput {
            association_token: Some(-1),
            ..eim1()
        };
        let enc = c.encode().unwrap();
        let t = tlv::parse_exact(&enc).unwrap();
        assert_eq!(t.require_child(0x84).unwrap().value, &[0xFF]);
    }

    #[test]
    fn esipa_url_policy() {
        assert!(esipa_url("http://localhost:8765").is_ok());
        assert!(esipa_url("http://[::1]:8765").is_ok());
        assert!(esipa_url("http://eim.example.com").is_err());
        assert!(esipa_url("http://10.0.0.1:80").is_err());
    }

    #[test]
    fn add_initial_eim_requires_key_and_counter() {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let no_key = EimConfigInput {
            signing_key: None,
            ..eim1()
        };
        assert!(matches!(
            add_initial_eim(&mut e, &[no_key]),
            Err(Error::Invalid(_))
        ));
        let no_counter = EimConfigInput {
            counter: None,
            ..eim1()
        };
        let enc = no_counter.encode().unwrap();
        let t = tlv::parse_exact(&enc).unwrap();
        assert_eq!(t.require_child(0x83).unwrap().value, &[0]);
    }

    #[test]
    fn decode_ack_rejects_garbage() {
        assert_eq!(
            decode_provide_result_response(&hex::decode("BF5006BF5303800107").unwrap()).unwrap(),
            vec![7]
        );
        // 標籤不是 80
        assert!(
            decode_provide_result_response(&hex::decode("BF5006BF5303020107").unwrap()).is_err()
        );
        // BF50 裡有不認得的內容（例如較新版本的錯誤結構）
        assert!(decode_provide_result_response(&hex::decode("BF5003810104").unwrap()).is_err());
        assert_eq!(
            decode_provide_result_response(&[]).unwrap(),
            Vec::<i64>::new()
        );
    }

    fn poll_env() -> (Es10<FakeEuicc>, FakeEim) {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        add_initial_eim(&mut e, &[eim1()]).unwrap();
        (e, FakeEim::new("eim1", FakeSmdp::new(false)))
    }

    #[test]
    fn resends_unacknowledged_result() {
        let (mut e, eim) = poll_env();
        eim.push_psmo(&[psmo_disable("8988600000000000001")]);
        eim.fail_results.set(1);
        let es9 = Es9::new(&eim);
        // 回報失敗：卡片已執行，結果留在晶片上
        assert!(poll(&mut e, &es9, &PollOptions::default(), |_| {}).is_err());
        assert_eq!(e.transport().eprs.len(), 1);
        // 下一次輪詢先補送，eIM 確認後移除
        let r = poll(&mut e, &es9, &PollOptions::default(), |_| {}).unwrap();
        assert_eq!(r.packages[0].kind, "pending_result");
        assert_eq!(r.packages[0].acknowledged.len(), 1);
        assert!(e.transport().eprs.is_empty());
        // 再一次就沒有東西要補送
        let r = poll(&mut e, &es9, &PollOptions::default(), |_| {}).unwrap();
        assert!(r.packages.is_empty());
    }

    #[test]
    fn esipa_url_rejects_userinfo() {
        for a in [
            "http://localhost:80@evil.example",
            "http://127.0.0.1:80@evil.example",
            "http://[::1]@evil.example",
            "https://eim.example.com@evil.example",
            "http://localhost?@evil.example",
            "http://localhost#x",
            "http://localhost\\@evil.example",
            "https://",
            "HTTP://evil.example",
            "ftp://localhost",
            "http://[::1]evil.example",
            "http://localhost:abc",
            "http://localhost..",
            "eim.example.com:99999",
        ] {
            assert!(esipa_url(a).is_err(), "{a}");
        }
        // 送出的 URL 由解析結果重組：尾點、大小寫都已正規化
        for (a, url) in [
            ("http://localhost.:8765", "http://localhost:8765"),
            (
                "HTTPS://EIM.example.com:8443/x/",
                "https://eim.example.com:8443/x",
            ),
            ("eim.example.com/a://b", "https://eim.example.com/a://b"),
            ("http://[0:0:0:0:0:0:0:1]:8765", "http://[::1]:8765"),
        ] {
            assert_eq!(esipa_url(a).unwrap(), format!("{url}/gsma/rsp2/asn1"));
        }
        assert_eq!(
            fqdn_of("https://EIM.example.com:8443/x").unwrap(),
            "eim.example.com"
        );
        assert_eq!(fqdn_of("http://[::1]:8765").unwrap(), "::1");
    }

    #[test]
    fn rejects_private_key_der_and_bad_trigger_utf8() {
        // PKCS#8：SEQUENCE { INTEGER 0, … }
        assert!(EimKey::from_pem_or_der(&hex::decode("3003020100").unwrap()).is_err());
        // 加密私鑰：SEQUENCE { SEQUENCE, OCTET STRING }
        assert!(EimKey::from_pem_or_der(&hex::decode("3006300004020102").unwrap()).is_err());
        for bad in ["8002FFFE", "A2048002FFFE", "8100800141"] {
            let t = tlv(0xBF54, &tlv(0xA0, &hex::decode(bad).unwrap()));
            assert!(parse_download_trigger(&t).is_err(), "{bad}");
        }
    }

    #[test]
    fn seqs_of_notification_variants() {
        // 通知清單 A0：精簡安裝結果（序號 15）與精簡通知（序號 16）；A1：套件結果
        let compact_pir = tlv(0xA0, &tlv(0xA0, &hex::decode("80017A02010F").unwrap()));
        let compact_other = tlv(0xA1, &tlv(0xBF2F, &tlv(0x80, &[16])));
        let list = cons(0xA0, &[&compact_pir, &compact_other]);
        assert_eq!(list_seqs(&tlv(0xBF2B, &list)), vec![15, 16]);
        let empty_eprs = tlv(0xA1, &[]);
        let both = tlv(0xBF2B, &cons(0xA3, &[&list, &empty_eprs]));
        assert_eq!(list_seqs(&both), vec![15, 16]);
    }

    /// 回報中斷後補送：位址帶連接埠也要認得 eIM、由舊到新、連同通知
    #[test]
    fn resend_orders_results_and_includes_notifications() {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let cfg = EimConfigInput {
            fqdn: Some("notify.example.com".into()),
            ..eim1()
        };
        add_initial_eim(&mut e, &[cfg]).unwrap();
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        eim.push_psmo(&[psmo_disable("8988600000000000001")]);
        eim.push_psmo(&[psmo_list_profiles()]);
        let opts = PollOptions {
            eim_address: Some("https://notify.example.com:8443".into()),
            ..Default::default()
        };
        // 兩個套件都執行了但都沒回報成功（直接交給晶片，不經 poll 的補送）
        for _ in 0..2 {
            let p = eim.queue.borrow_mut().pop_front().unwrap();
            load_euicc_package(&mut e, &p).unwrap();
        }
        // 晶片不保證清單順序
        e.transport_mut().eprs.reverse();
        let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        let seqs: Vec<i64> = r
            .packages
            .iter()
            .map(|p| p.outcome.as_ref().unwrap().seq_number.unwrap())
            .collect();
        assert_eq!(seqs.len(), 2);
        assert!(seqs[0] < seqs[1], "{seqs:?}");
        assert!(r.packages.iter().all(|p| p.error.is_none()), "{r:?}");
        assert!(e.transport().eprs.is_empty());
        assert!(e.transport().notifications.is_empty());
    }

    /// 建立一張卡：一筆已執行、尚未回報的套件結果
    fn card_with_pending(eim: &FakeEim) -> Es10<FakeEuicc> {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let cfg = EimConfigInput {
            fqdn: Some("notify.example.com".into()),
            ..eim1()
        };
        add_initial_eim(&mut e, &[cfg]).unwrap();
        eim.push_psmo(&[psmo_disable("8988600000000000001")]);
        let p = eim.queue.borrow_mut().pop_front().unwrap();
        load_euicc_package(&mut e, &p).unwrap();
        e
    }

    /// eIM 一直拒收舊結果時，仍要能拿到新的套件
    #[test]
    fn rejected_resend_does_not_block_polling() {
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        let mut e = card_with_pending(&eim);
        eim.push_ipa_data(&[0x80]);
        eim.fail_results.set(2); // 附通知、只送結果都被拒
        let r = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap();
        assert_eq!(r.packages.len(), 2, "{r:?}");
        assert!(r.packages[0].error.is_some());
        assert_eq!(r.packages[1].kind, "ipa_euicc_data");
        assert_eq!(e.transport().eprs.len(), 1, "被拒的結果要留在卡上");
    }

    /// eIM 暫時無法服務時要中止，不能先處理新套件（序號順序會亂，舊結果之後會被拒收）
    #[test]
    fn transient_failure_keeps_order() {
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        let mut e = card_with_pending(&eim);
        eim.push_ipa_data(&[0x80]);
        eim.fail_results.set(1);
        eim.fail_status.set(503);
        let es9 = Es9::new(&eim);
        assert!(poll(&mut e, &es9, &PollOptions::default(), |_| {}).is_err());
        assert_eq!(eim.queue.borrow().len(), 1, "不可先取新套件");
        let r = poll(&mut e, &es9, &PollOptions::default(), |_| {}).unwrap();
        assert!(r.packages.iter().all(|p| p.error.is_none()), "{r:?}");
        assert!(e.transport().eprs.is_empty());
    }

    /// 回應無法辨識時 eIM 可能已處理，不可同一輪再送一次
    #[test]
    fn unreadable_response_is_not_resent() {
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        let mut e = card_with_pending(&eim);
        eim.fail_results.set(1);
        eim.fail_status.set(200); // 200 但內容不是合法回應
        let sent = |eim: &FakeEim| {
            let r = eim.requests.borrow();
            r.iter().filter(|b| b.starts_with(&[0xBF, 0x50])).count()
        };
        let r = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap();
        assert!(r.packages[0].error.is_some());
        assert_eq!(sent(&eim), 1);
        assert_eq!(e.transport().eprs.len(), 1);
    }

    /// 附通知的回報被拒時，改成只送結果
    #[test]
    fn resend_falls_back_to_bare_result() {
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        let mut e = card_with_pending(&eim);
        eim.fail_results.set(1);
        let r = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap();
        assert_eq!(r.packages[0].acknowledged.len(), 1, "{r:?}");
        assert!(e.transport().eprs.is_empty());
        assert!(!e.transport().notifications.is_empty());
    }

    /// eIM 查詢通知清單後即使回覆序號，也不能刪掉卡上的通知
    #[test]
    fn ipa_data_never_removes_notifications() {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        add_initial_eim(&mut e, &[eim1()]).unwrap();
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        eim.push_ipa_data(&[0xBF, 0x2B]);
        eim.bogus_ack.set(Some(3));
        let before = e.transport().notifications.len();
        let r = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap();
        assert!(r.packages[0].acknowledged.is_empty());
        assert_eq!(e.transport().notifications.len(), before);
    }

    /// 不支援 BF55 的卡：有指定 eIM 就能輪詢，沒指定才報錯
    #[test]
    fn polls_card_without_eim_config_support() {
        struct NoBf55(FakeEuicc);
        impl ApduTransport for NoBf55 {
            fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
                self.0.open_logical_channel(aid)
            }
            fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
                if apdu.get(5..7) == Some(&[0xBF, 0x55]) {
                    return Ok(vec![0x6A, 0x88]);
                }
                self.0.transmit(apdu)
            }
            fn close_logical_channel(&mut self, ch: u8) -> Result<()> {
                self.0.close_logical_channel(ch)
            }
        }
        let mut e = Es10::open(NoBf55(FakeEuicc::new())).unwrap();
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        eim.push_ipa_data(&[0x80]);
        let es9 = Es9::new(&eim);
        assert!(poll(&mut e, &es9, &PollOptions::default(), |_| {}).is_err());
        let opts = PollOptions {
            eim_address: Some("eim.example.com".into()),
            ..Default::default()
        };
        assert_eq!(poll(&mut e, &es9, &opts, |_| {}).unwrap().packages.len(), 1);
    }

    #[test]
    fn notification_list_error_is_reported() {
        let e = split_notifications(&hex::decode("BF2B0381017F").unwrap()).unwrap_err();
        assert!(matches!(e, Error::Euicc(_)));
    }

    #[test]
    fn ignores_unexpected_ack() {
        let (mut e, eim) = poll_env();
        eim.push_psmo(&[psmo_list_profiles()]);
        // 卡上原有的通知 3 不是這次送出的，eIM 亂確認也不能刪
        eim.bogus_ack.set(Some(3));
        let r = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap();
        let p = &r.packages[0];
        assert_eq!(p.acknowledged.len(), 1);
        assert!(p.error.as_deref().unwrap().contains('3'), "{:?}", p.error);
        assert!(e.transport().notifications.iter().any(|n| n.seq == 3));
    }

    #[test]
    fn sends_eim_notifications_with_result() {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        // 模擬卡的通知地址是 notify.example.com，讓 eIM 就是它
        let cfg = EimConfigInput {
            fqdn: Some("notify.example.com".into()),
            ..eim1()
        };
        add_initial_eim(&mut e, &[cfg]).unwrap();
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        eim.push_psmo(&[psmo_disable("8988600000000000001")]);
        let r = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap();
        let body = eim.results.borrow()[0].clone();
        let t = tlv::parse_exact(&body).unwrap();
        assert!(
            t.path(&[0x30, 0xBF2B, 0xA0]).unwrap().is_some(),
            "{}",
            hex::encode_upper(&body)
        );
        // 套件結果與通知（原有的 3 與停用產生的）都被確認並移除
        assert!(r.packages[0].acknowledged.len() >= 2, "{:?}", r.packages[0]);
        assert!(e.transport().notifications.is_empty());
    }

    #[test]
    fn bad_download_trigger_reports_invalid_format() {
        let (mut e, eim) = poll_env();
        // ProfileDownloadData 用了不存在的選項 83
        eim.queue
            .borrow_mut()
            .push_back(tlv(0xBF54, &tlv(0xA0, &tlv(0x83, b"x"))));
        let r = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap();
        assert!(r.packages[0].error.is_some());
        assert_eq!(
            eim.results.borrow()[0],
            hex::decode("BF5003020101").unwrap()
        );
    }

    #[test]
    fn max_zero_does_nothing() {
        let (mut e, eim) = poll_env();
        eim.push_psmo(&[psmo_disable("8988600000000000001")]);
        let opts = PollOptions {
            max_packages: 0,
            ..Default::default()
        };
        poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        assert!(eim.requests.borrow().is_empty());
    }

    #[test]
    fn add_initial_eim_only_once() {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        assert!(get_eim_configs(&mut e).unwrap().is_empty());
        assert_eq!(add_initial_eim(&mut e, &[eim1()]).unwrap(), vec![None]);
        let list = get_eim_configs(&mut e).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].eim_id, "eim1");
        assert_eq!(list[0].fqdn.as_deref(), Some("eim.example.com"));
        let err = add_initial_eim(&mut e, &[eim1()]).unwrap_err().to_string();
        assert!(err.contains("unsignedEimConfigDisallowed"), "{err}");
    }

    #[test]
    fn poll_full_flow() {
        let mut fake = FakeEuicc::new();
        let smdp = FakeSmdp::new(false);
        fake.expected_segments = smdp.expected_segments();
        let mut e = Es10::open(fake).unwrap();
        add_initial_eim(&mut e, &[eim1()]).unwrap();

        let eim = FakeEim::new("eim1", smdp);
        eim.push_psmo(&[psmo_enable("8988600000000000002")]);
        eim.push_psmo(&[psmo_list_profiles()]);
        eim.push_eco(&[eco_list_eim()]);
        eim.push_ipa_data(&[0x80, 0xBF, 0x20, 0xA5, 0xA6, 0xA8, 0xA9, 0xBF, 0x2B]);
        eim.push_download("LPA:1$smdp.example.com$M1");
        let es9 = Es9::new(&eim);
        let mut steps = vec![];
        let report = poll(&mut e, &es9, &PollOptions::default(), |p| {
            if let Progress::Step(s) = p {
                steps.push(s)
            }
        })
        .unwrap();

        assert_eq!(report.eim_address, "eim.example.com");
        let p = &report.packages;
        assert_eq!(p.len(), 5, "{report:#?}");
        assert_eq!(p[0].kind, "euicc_package");
        assert_eq!(p[0].request, vec!["enable 8988600000000000002"]);
        let o = p[0].outcome.as_ref().unwrap();
        assert_eq!(o.results, vec!["enable: ok"]);
        assert_eq!(p[0].acknowledged, vec![o.seq_number.unwrap()]);
        assert_eq!(p[1].outcome.as_ref().unwrap().profiles.len(), 2);
        assert_eq!(
            p[1].outcome.as_ref().unwrap().profiles[1].state.as_deref(),
            Some("enabled")
        );
        assert_eq!(
            p[2].outcome.as_ref().unwrap().results,
            vec!["listEim: eim1"]
        );
        assert_eq!(p[3].kind, "ipa_euicc_data");
        assert!(p[3].error.is_none());
        assert_eq!(p[4].kind, "profile_download");
        assert!(p[4].error.is_none(), "{:?}", p[4].error);
        assert_eq!(
            p[4].download.as_ref().unwrap().iccid.as_deref(),
            Some("8988600000000000099")
        );

        // eIM 收到的 IpaEuiccData 依定義順序排列
        let results = eim.results.borrow();
        let ipa = tlv::parse_exact(&results[3]).unwrap();
        let data = ipa.path(&[0xBF52, 0xA0]).unwrap().unwrap();
        let tags: Vec<u32> = data.children().unwrap().iter().map(|c| c.tag).collect();
        assert_eq!(tags, vec![0x80, 0xBF20, 0xA5, 0xA6, 0xA8, 0xA9, 0xBF2B]);
        // 下載結果帶 eIM 交易 ID 與安裝結果
        let dl = tlv::parse_exact(&results[4]).unwrap();
        let r = dl.require_child(0xBF54).unwrap();
        assert_eq!(r.require_child(0x82).unwrap().value, &[0x7B; 16]);
        assert!(r.child(0xBF37).unwrap().is_some());
        // 安裝結果已由 SM-DP+ 流程移除，eIM 再確認不算錯
        assert_eq!(p[4].acknowledged.len(), 1);
        // eIM 確認過的結果都已從晶片移除
        assert!(e.transport().eprs.is_empty());
        assert!(steps.contains(&"向 eIM 取得套件") || steps.contains(&"Fetching package from eIM"));
    }

    #[test]
    fn replayed_package_is_rejected() {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        add_initial_eim(
            &mut e,
            &[EimConfigInput {
                counter: Some(100),
                ..eim1()
            }],
        )
        .unwrap();
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        eim.push_psmo(&[psmo_list_profiles()]);
        let report = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap();
        let o = report.packages[0].outcome.as_ref().unwrap();
        assert_eq!(o.error.as_deref(), Some("replayError"));
        assert!(report.packages[0].acknowledged.is_empty());
    }

    #[test]
    fn unknown_eim_and_no_address() {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let eim = FakeEim::new("nobody", FakeSmdp::new(false));
        let err = poll(&mut e, &Es9::new(&eim), &PollOptions::default(), |_| {}).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)));
        eim.push_psmo(&[psmo_list_profiles()]);
        let opts = PollOptions {
            eim_address: Some("eim.example.com".into()),
            ..Default::default()
        };
        let report = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        assert!(report.packages[0].outcome.as_ref().unwrap().error.is_some());
    }

    /// tools/sgp32/gen_vectors.py 以 SGP.32 ASN.1 定義（asn1tools）產生的標準編碼
    mod v {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/sgp32_vectors.rs"
        ));
    }

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn vectors_ipa_to_eim_encoding() {
        assert_eq!(
            encode_get_eim_package(&[0x89; 16], true),
            h(v::GET_EIM_PACKAGE)
        );
        let cfg = EimConfigInput {
            eim_id: "eim1".into(),
            fqdn: Some("eim.example.com".into()),
            id_type: Some(2),
            counter: Some(1),
            signing_key: Some(EimKey::PublicKey(h(v::SPKI))),
            ..Default::default()
        };
        assert_eq!(cfg.encode().unwrap(), h(v::EIM_CONFIG));
        assert_eq!(
            encode_provide_result(&EimResult::DownloadTrigger(encode_download_trigger_result(
                Some(&[0x7B; 16]),
                None
            ))),
            h(v::PROVIDE_DL_ERROR)
        );
        assert_eq!(
            encode_provide_result(&EimResult::Error(2)),
            h(v::PROVIDE_ERROR)
        );

        // IpaEuiccData：預設 SM-DP+ 位址＋IPA 能力
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let EimPackage::IpaData(req) =
            decode_get_eim_package_response(&h(v::RESP_IPA_DATA)).unwrap()
        else {
            panic!("not IpaData")
        };
        let data = build_ipa_euicc_data(&mut e, &req, &DeviceInfo::default()).unwrap();
        assert_eq!(
            encode_provide_result(&EimResult::IpaData(data)),
            h(v::PROVIDE_IPA_DATA)
        );
    }

    #[test]
    fn vectors_eim_to_ipa_decoding() {
        let pkg = h(v::PKG_PSMO);
        assert_eq!(
            decode_get_eim_package_response(&h(v::RESP_PKG)).unwrap(),
            EimPackage::Euicc(pkg.clone())
        );
        assert_eq!(
            describe_package(&pkg).unwrap(),
            vec![
                "enable 8988600000000000002 (rollback)",
                "listProfileInfo",
                "delete 8988600000000000001"
            ]
        );
        assert_eq!(
            describe_package(&h(v::PKG_ECO)).unwrap(),
            vec!["addEim eim1", "deleteEim old", "listEim"]
        );
        assert_eq!(
            decode_get_eim_package_response(&h(v::RESP_NONE)).unwrap(),
            EimPackage::NoPackage
        );
        for (raw, want) in [
            (
                v::RESP_TRIGGER_AC,
                DownloadTrigger::ActivationCode("LPA:1$smdp.example.com$M1".into()),
            ),
            (
                v::RESP_TRIGGER_SMDS,
                DownloadTrigger::Smds(Some("ds.example.com".into())),
            ),
            (v::RESP_TRIGGER_DP, DownloadTrigger::DefaultSmdp),
        ] {
            let EimPackage::DownloadTrigger(r) = decode_get_eim_package_response(&h(raw)).unwrap()
            else {
                panic!("not a trigger")
            };
            assert_eq!(parse_download_trigger(&r).unwrap().0, Some(want));
        }
        assert_eq!(
            decode_provide_result_response(&h(v::PROVIDE_RESP)).unwrap(),
            vec![12, 13]
        );
        assert!(decode_provide_result_response(&h(v::PROVIDE_RESP_EMPTY))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn vectors_euicc_package_results() {
        // BF50 { BF51 {…} }：取出晶片回傳的 EuiccPackageResult
        let epr = |s| {
            tlv::parse_exact(&h(s))
                .unwrap()
                .require_child(0xBF51)
                .unwrap()
                .raw
                .to_vec()
        };
        let o = summarize_result(&epr(v::PROVIDE_EPR)).unwrap();
        assert_eq!(o.seq_number, Some(12));
        assert_eq!(
            o.results,
            vec![
                "enable: ok",
                "delete: profileNotInDisabledState",
                "listProfileInfo: 1",
                "listEim: eim1",
                "addEim: ok",
                "processingTerminated: interruption"
            ]
        );
        assert_eq!(o.profiles[0].iccid, "8988600000000000002");
        assert_eq!(
            summarize_result(&epr(v::PROVIDE_EPE))
                .unwrap()
                .error
                .as_deref(),
            Some("replayError")
        );
        // 晶片結果原封不動轉給 eIM，外層編碼要與規格一致
        assert_eq!(
            encode_provide_result(&EimResult::EuiccPackage(epr(v::PROVIDE_EPR))),
            h(v::PROVIDE_EPR)
        );
    }

    /// 模擬卡與模擬 eIM 的結構要和規格一致，否則流程測試沒有意義
    #[test]
    fn fakes_match_spec_shape() {
        fn shape(t: &Tlv<'_>, depth: usize) -> Vec<String> {
            let mut out = vec![format!("{}{:X}", " ".repeat(depth), t.tag)];
            if t.is_constructed() && depth < 3 {
                for c in t.children().unwrap() {
                    out.extend(shape(&c, depth + 1));
                }
            }
            out
        }
        let eim = FakeEim::new("eim1", FakeSmdp::new(false));
        eim.push_psmo(&[psmo_enable("8988600000000000002")]);
        let fake_pkg = eim.queue.borrow_mut().pop_front().unwrap();
        let spec = h(v::PKG_PSMO);
        let (a, b) = (
            tlv::parse_exact(&fake_pkg).unwrap(),
            tlv::parse_exact(&spec).unwrap(),
        );
        // 規格範例多了 rollbackFlag 與兩個 PSMO，只比到 PSMO 清單這一層
        assert_eq!(shape(&a, 0)[..7], shape(&b, 0)[..7]);

        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        add_initial_eim(&mut e, &[eim1()]).unwrap();
        let res = load_euicc_package(&mut e, &fake_pkg).unwrap();
        let spec_bytes = h(v::PROVIDE_EPR);
        let spec_outer = tlv::parse_exact(&spec_bytes).unwrap();
        let spec_epr = spec_outer.require_child(0xBF51).unwrap();
        let fake_epr = tlv::parse_exact(&res).unwrap();
        assert_eq!(shape(&fake_epr, 0)[..8], shape(&spec_epr, 0)[..8]);
    }

    const OLD: &str = "8988600000000000001";
    const NEW: &str = "8988600000000000002";

    /// 切換門號會重設卡片的環境；`timeout` 為 0 表示只試一次
    fn rollback_env(timeout: Duration) -> (Es10<FakeEuicc>, FakeEim, PollOptions) {
        let (mut e, eim) = poll_env();
        e.transport_mut().reset_on_switch = true;
        let opts = PollOptions {
            rollback_timeout: timeout,
            retry_interval: Duration::from_millis(1),
            ..Default::default()
        };
        (e, eim, opts)
    }

    fn enabled(e: &Es10<FakeEuicc>) -> &str {
        let p = e.transport().profiles.iter().find(|p| p.enabled);
        &p.unwrap().iccid
    }

    fn results(h: &HandledPackage) -> &[String] {
        &h.outcome.as_ref().unwrap().results
    }

    /// 新門號連不上 eIM：退回、刪掉舊結果、只把新結果交給 eIM，並結束這一輪
    #[test]
    fn rolls_back_when_eim_unreachable() {
        for removes_old in [false, true] {
            let (mut e, eim, opts) = rollback_env(Duration::ZERO);
            e.transport_mut().rollback_removes_old = removes_old;
            eim.push_psmo(&[psmo_enable_rollback(NEW)]);
            eim.push_psmo(&[psmo_list_profiles()]);
            eim.offline.set(1);
            let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
            assert!(r.rolled_back);
            assert_eq!(enabled(&e), OLD);
            assert_eq!(r.packages.len(), 1);
            assert_eq!(results(&r.packages[0]), ["enable: ok", "rollback: ok"]);
            assert_eq!(r.packages[0].error, None);
            assert_eq!(r.packages[0].acknowledged.len(), 1);
            assert!(e.transport().eprs.is_empty());
            assert_eq!(eim.results.borrow().len(), 1);
            assert_eq!(eim.queue.borrow().len(), 1, "退回後不可再取新套件");
        }
    }

    /// 期限內網路恢復就不退回，並繼續處理後面的套件
    #[test]
    fn waits_for_network_before_rolling_back() {
        let (mut e, eim, opts) = rollback_env(Duration::from_secs(60));
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        eim.push_psmo(&[psmo_list_profiles()]);
        eim.offline.set(3);
        let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        assert!(!r.rolled_back);
        assert_eq!(enabled(&e), NEW);
        assert_eq!(r.packages.len(), 2);
        assert!(r.packages.iter().all(|p| p.error.is_none()), "{r:?}");
        assert!(!e.transport().log.contains(&"BF58".to_string()));
        assert!(e.transport().eprs.is_empty());
    }

    /// 不該退回的情況：eIM 沒允許、使用者關閉、啟用失敗、eIM 有回應（只是出錯）
    #[test]
    fn does_not_roll_back_without_reason() {
        let none = |_: &mut PollOptions, _: &FakeEim| {};
        let disabled = |o: &mut PollOptions, _: &FakeEim| o.auto_rollback = false;
        let busy = |_: &mut PollOptions, eim: &FakeEim| {
            eim.offline.set(0);
            eim.fail_results.set(1);
            eim.fail_status.set(503);
        };
        type Setup<'a> = &'a dyn Fn(&mut PollOptions, &FakeEim);
        let cases: [(Vec<u8>, Setup<'_>, &str); 4] = [
            (psmo_enable(NEW), &none, NEW),
            (psmo_enable_rollback(NEW), &disabled, NEW),
            (psmo_enable_rollback(OLD), &none, OLD), // 已啟用 → 啟用失敗
            (psmo_enable_rollback(NEW), &busy, NEW),
        ];
        for (i, (psmo, setup, expect)) in cases.into_iter().enumerate() {
            let (mut e, eim, mut opts) = rollback_env(Duration::ZERO);
            eim.push_psmo(&[psmo]);
            eim.offline.set(1);
            setup(&mut opts, &eim);
            assert!(poll(&mut e, &Es9::new(&eim), &opts, |_| {}).is_err());
            assert_eq!(enabled(&e), expect, "{i}");
            assert!(!e.transport().log.contains(&"BF58".to_string()), "{i}");
            assert_eq!(e.transport().eprs.len(), 1, "結果要留在卡上 {i}");
        }
    }

    /// 等待期間斷電：下次輪詢從卡上的結果接著處理，較舊的結果仍先送
    #[test]
    fn resumes_rollback_after_power_loss() {
        let (mut e, eim, opts) = rollback_env(Duration::ZERO);
        eim.push_psmo(&[psmo_list_profiles()]);
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        for _ in 0..2 {
            let p = eim.queue.borrow_mut().pop_front().unwrap();
            load_euicc_package(&mut e, &p).unwrap();
        }
        e.reopen().unwrap(); // 重新開機
        eim.offline.set(1);
        let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        assert!(r.rolled_back);
        assert_eq!(enabled(&e), OLD);
        assert_eq!(r.packages.len(), 2);
        assert_eq!(results(&r.packages[0]), ["listProfileInfo: 2"]);
        assert_eq!(results(&r.packages[1]), ["enable: ok", "rollback: ok"]);
        assert!(e.transport().eprs.is_empty());
    }

    /// 退回後仍連不上：回報已退回並保留新結果，下次只補送新結果、不再退回
    #[test]
    fn rollback_result_is_kept_while_offline() {
        let (mut e, eim, opts) = rollback_env(Duration::ZERO);
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        eim.offline.set(2);
        let es9 = Es9::new(&eim);
        let r = poll(&mut e, &es9, &opts, |_| {}).unwrap();
        assert!(r.rolled_back);
        assert!(r.packages[0].error.is_some());
        assert_eq!(e.transport().eprs.len(), 1);
        eim.offline.set(1);
        assert!(poll(&mut e, &es9, &opts, |_| {}).is_err());
        assert_eq!(enabled(&e), OLD);
        let sent = e.transport().log.iter().filter(|l| *l == "BF58").count();
        assert_eq!(sent, 1, "已退回就不可再要求退回");
        let r = poll(&mut e, &es9, &opts, |_| {}).unwrap();
        assert!(!r.rolled_back);
        assert_eq!(results(&r.packages[0]), ["enable: ok", "rollback: ok"]);
        assert!(e.transport().eprs.is_empty());
    }

    /// 手動退回後留下的舊結果不可送給 eIM
    #[test]
    fn superseded_result_is_discarded() {
        let (mut e, eim, opts) = rollback_env(Duration::ZERO);
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        let p = eim.queue.borrow_mut().pop_front().unwrap();
        load_euicc_package(&mut e, &p).unwrap();
        e.reopen().unwrap();
        profile_rollback(&mut e, true).unwrap();
        e.reopen().unwrap();
        assert_eq!(e.transport().eprs.len(), 2);
        let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        assert_eq!(r.packages.len(), 1);
        assert_eq!(results(&r.packages[0]), ["enable: ok", "rollback: ok"]);
        assert!(e.transport().eprs.is_empty());
    }

    /// 卡片忙碌時重試；回應遺失時從清單確認，不可重複退回
    #[test]
    fn rollback_survives_busy_card_and_lost_response() {
        for lost in [false, true] {
            let (mut e, eim, opts) = rollback_env(Duration::ZERO);
            e.transport_mut().cat_busy = if lost { 0 } else { 2 };
            e.transport_mut().lose_rollback_response = lost;
            eim.push_psmo(&[psmo_enable_rollback(NEW)]);
            eim.offline.set(1);
            let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
            assert!(r.rolled_back);
            assert_eq!(enabled(&e), OLD);
            assert!(e.transport().eprs.is_empty());
            let sent = e.transport().log.iter().filter(|l| *l == "BF58").count();
            assert_eq!(sent, if lost { 1 } else { 3 });
        }
    }

    /// 卡片重設的時間不固定：退回前、移除已確認的結果前都要能重開通道
    #[test]
    fn reopens_channel_after_card_reset() {
        let (mut e, eim, opts) = rollback_env(Duration::ZERO);
        let es9 = Es9::new(&eim);
        for roll in [true, false] {
            eim.push_psmo(&[psmo_enable_rollback(NEW)]);
            let p = eim.queue.borrow_mut().pop_front().unwrap();
            let mut epr = load_euicc_package(&mut e, &p).unwrap();
            if roll {
                let old = summarize_result(&epr).unwrap();
                let (new, warning) = roll_back(&mut e, &old, &opts, &mut |_| {}).unwrap();
                assert_eq!(warning, None);
                epr = new;
                assert_eq!(enabled(&e), OLD);
                e.transport_mut().reset();
            }
            let mut h = handled("euicc_package", vec![]);
            let url = esipa_url("eim.example.com").unwrap();
            send_result(&mut e, &es9, &url, &EimResult::EuiccPackage(epr), &mut h);
            assert_eq!(h.error, None);
            assert!(e.transport().eprs.is_empty());
        }
    }

    /// 晶片回 ok 但數據機沒有完成 REFRESH：要說明未能確認
    #[test]
    fn unconfirmed_rollback_is_reported() {
        for resumed in [false, true] {
            let (mut e, eim, opts) = rollback_env(Duration::ZERO);
            e.transport_mut().ignore_rollback_refresh = true;
            eim.push_psmo(&[psmo_enable_rollback(NEW)]);
            if resumed {
                let p = eim.queue.borrow_mut().pop_front().unwrap();
                load_euicc_package(&mut e, &p).unwrap();
                e.reopen().unwrap();
            }
            eim.offline.set(1);
            let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
            assert_eq!(enabled(&e), NEW);
            let err = r.packages[0].error.as_deref().unwrap();
            assert!(err.contains("無法確認"), "{err}");
        }
    }

    /// 舊結果刪不掉時不可先刪回滾結果，否則下次會把舊結果當成有效的送出
    #[test]
    fn keeps_rollback_result_until_old_one_is_removed() {
        let (mut e, eim, opts) = rollback_env(Duration::ZERO);
        e.transport_mut().fail_remove = 2;
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        eim.offline.set(1);
        let es9 = Es9::new(&eim);
        let r = poll(&mut e, &es9, &opts, |_| {}).unwrap();
        assert!(r.packages[0].error.is_some());
        assert_eq!(e.transport().eprs.len(), 2);
        let r = poll(&mut e, &es9, &opts, |_| {}).unwrap();
        assert_eq!(r.packages.len(), 1);
        assert_eq!(results(&r.packages[0]), ["enable: ok", "rollback: ok"]);
        assert!(e.transport().eprs.is_empty());
    }

    /// 位址不是卡上設定的那個 eIM：不可把別的 eIM 的結果交給它
    #[test]
    fn pending_results_stay_with_their_eim() {
        let (mut e, eim, mut opts) = rollback_env(Duration::ZERO);
        opts.eim_address = Some("other.example.org".into());
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        let p = eim.queue.borrow_mut().pop_front().unwrap();
        load_euicc_package(&mut e, &p).unwrap();
        e.reopen().unwrap();
        poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        assert!(eim.results.borrow().is_empty());
        assert_eq!(e.transport().eprs.len(), 1);
    }

    /// 退回時還有更舊的結果要送：警告要掛在退回的那一筆
    #[test]
    fn warning_is_attached_to_rollback_result() {
        let (mut e, eim, opts) = rollback_env(Duration::ZERO);
        e.transport_mut().ignore_rollback_refresh = true;
        eim.push_psmo(&[psmo_list_profiles()]);
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        for _ in 0..2 {
            let p = eim.queue.borrow_mut().pop_front().unwrap();
            load_euicc_package(&mut e, &p).unwrap();
        }
        e.reopen().unwrap();
        eim.offline.set(1);
        let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        assert_eq!(r.packages[0].error, None);
        assert!(r.packages[1].error.is_some());
    }

    /// eIM 回了 HTTP 狀態但內容中斷：連得上，不退回
    #[test]
    fn interrupted_response_is_not_offline() {
        let (mut e, eim, opts) = rollback_env(Duration::ZERO);
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        eim.offline.set(1);
        eim.offline_mid_response.set(true);
        assert!(poll(&mut e, &Es9::new(&eim), &opts, |_| {}).is_err());
        assert_eq!(enabled(&e), NEW);
    }

    /// 退回失敗時，錯誤要同時說明兩個原因
    #[test]
    fn failed_rollback_reports_both_errors() {
        let (mut e, eim, opts) = rollback_env(Duration::ZERO);
        e.transport_mut().cat_busy = 99;
        eim.push_psmo(&[psmo_enable_rollback(NEW)]);
        eim.offline.set(1);
        let err = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap_err();
        let err = err.to_string();
        assert!(
            err.contains("network unreachable") && err.contains("catBusy"),
            "{err}"
        );
        // 卡片恢復後，下次輪詢會再試
        e.transport_mut().cat_busy = 0;
        eim.offline.set(1);
        let r = poll(&mut e, &Es9::new(&eim), &opts, |_| {}).unwrap();
        assert!(r.rolled_back);
        assert_eq!(enabled(&e), OLD);
    }

    /// 對外部 eIM 的互通測試（手動執行）：
    /// `RLPA_TEST_EIM=http://127.0.0.1:8765 cargo test -p rlpa-core --features http-ureq live_eim -- --ignored`
    /// 搭配 tools/sgp32/mini_eim.py（以 SGP.32 ASN.1 解碼每個請求）
    #[cfg(feature = "http-ureq")]
    #[test]
    #[ignore]
    fn live_eim() {
        use crate::http_ureq::{UreqClient, UreqOptions};
        let url = std::env::var("RLPA_TEST_EIM").expect("RLPA_TEST_EIM");
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        add_initial_eim(&mut e, &[eim1()]).unwrap();
        let es9 = Es9::new(UreqClient::new(&UreqOptions::default()).unwrap());
        let opts = PollOptions {
            eim_address: Some(url),
            ..Default::default()
        };
        let report = poll(&mut e, &es9, &opts, |_| {}).unwrap();
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        assert_eq!(report.packages.len(), 3);
        assert_eq!(
            report.packages[0].outcome.as_ref().unwrap().results,
            vec!["enable: ok"]
        );
        assert!(report.packages.iter().all(|p| p.error.is_none()));
        assert_eq!(report.packages[0].acknowledged.len(), 1);
    }

    /// 同上，但 mini_eim.py 要加參數 `rollback`：第一次回報被切斷連線，應自動退回
    #[cfg(feature = "http-ureq")]
    #[test]
    #[ignore]
    fn live_rollback() {
        use crate::http_ureq::{UreqClient, UreqOptions};
        let url = std::env::var("RLPA_TEST_EIM").expect("RLPA_TEST_EIM");
        let (mut e, _, mut opts) = rollback_env(Duration::ZERO);
        opts.eim_address = Some(url);
        let es9 = Es9::new(UreqClient::new(&UreqOptions::default()).unwrap());
        let r = poll(&mut e, &es9, &opts, |_| {}).unwrap();
        assert!(r.rolled_back);
        assert_eq!(enabled(&e), OLD);
        assert_eq!(results(&r.packages[0]), ["enable: ok", "rollback: ok"]);
        assert_eq!(r.packages[0].error, None);
        assert_eq!(r.packages[0].acknowledged.len(), 1);
    }
}
