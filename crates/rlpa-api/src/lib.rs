//! JSON 指令層：CLI、Android（JNI）、桌面 GUI 共用同一套「請求 → 回應」介面，
//! 門號操作的流程（例如操作後送通知）只在這裡實作一次。
//!
//! 請求範例：
//! ```json
//! {"cmd": "profile.download", "activation_code": "LPA:1$smdp.io$ABC", "notify": true}
//! ```
//! 回應一律是 `{"ok": true, "data": ...}` 或 `{"ok": false, "error": "...", "code": "..."}`；
//! `code` 是不隨語言改變的錯誤代碼（例如 `access_denied`），見 [`rlpa_core::Error::code`]。

pub mod device;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use rlpa_core::activation::ActivationCode;
use rlpa_core::apdu::ApduTransport;
use rlpa_core::es10::{Es10, DEFAULT_CHUNK};
use rlpa_core::es9::{Es9, HttpClient};
use rlpa_core::http_ureq::{UreqClient, UreqOptions};
use rlpa_core::lpa::{self, DownloadOptions, Progress};
use rlpa_core::sgp32;
use rlpa_core::types::DeviceInfo;
use rlpa_core::{Error, Result};

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "cmd")]
pub enum Request {
    #[serde(rename = "chip.info")]
    ChipInfo,
    #[serde(rename = "chip.set_default_dp")]
    SetDefaultDp { address: String },
    #[serde(rename = "profile.list")]
    ProfileList,
    #[serde(rename = "profile.enable")]
    ProfileEnable {
        iccid: String,
        #[serde(default = "yes")]
        refresh: bool,
        #[serde(default = "yes")]
        notify: bool,
    },
    #[serde(rename = "profile.disable")]
    ProfileDisable {
        iccid: String,
        #[serde(default = "yes")]
        refresh: bool,
        #[serde(default = "yes")]
        notify: bool,
    },
    /// 刪除無法復原，呼叫端必須明確帶 `confirm: true`
    #[serde(rename = "profile.delete")]
    ProfileDelete {
        iccid: String,
        #[serde(default)]
        confirm: bool,
        #[serde(default = "yes")]
        notify: bool,
    },
    #[serde(rename = "profile.nickname")]
    ProfileNickname { iccid: String, nickname: String },
    #[serde(rename = "profile.download")]
    ProfileDownload {
        #[serde(default)]
        activation_code: Option<String>,
        #[serde(default)]
        smdp: Option<String>,
        #[serde(default)]
        matching_id: Option<String>,
        #[serde(default)]
        confirmation_code: Option<String>,
        #[serde(default)]
        tac: Option<String>,
        #[serde(default = "yes")]
        notify: bool,
    },
    #[serde(rename = "profile.discovery")]
    ProfileDiscovery {
        #[serde(default)]
        smds: Option<String>,
        #[serde(default)]
        tac: Option<String>,
    },
    #[serde(rename = "notification.list")]
    NotificationList,
    #[serde(rename = "notification.process")]
    NotificationProcess {
        #[serde(default)]
        seq: Vec<i64>,
        #[serde(default)]
        keep: bool,
    },
    /// 不送出直接移除，呼叫端必須明確帶 `confirm: true`
    #[serde(rename = "notification.remove")]
    NotificationRemove {
        seq: Vec<i64>,
        #[serde(default)]
        confirm: bool,
    },
    /// SGP.32：列出晶片上的 eIM 設定
    #[serde(rename = "iot.eim.list")]
    IotEimList,
    /// SGP.32：設定第一個 eIM（晶片沒有任何 eIM 時才允許）
    #[serde(rename = "iot.eim.add")]
    IotEimAdd {
        eim_id: String,
        #[serde(default)]
        fqdn: Option<String>,
        #[serde(default)]
        id_type: Option<i64>,
        #[serde(default)]
        counter: Option<i64>,
        #[serde(default)]
        association_token: Option<i64>,
        /// 驗證 eUICC 套件簽章的公鑰或憑證（PEM）
        #[serde(default)]
        signing_key_pem: Option<String>,
        /// TLS 信任的公鑰或憑證（PEM）
        #[serde(default)]
        tls_key_pem: Option<String>,
        #[serde(default)]
        protocols: Option<Vec<String>>,
    },
    /// SGP.32：向 eIM 輪詢並執行套件
    #[serde(rename = "iot.poll")]
    IotPoll {
        /// eIM 位址；省略時用晶片上的設定
        #[serde(default)]
        eim: Option<String>,
        #[serde(default)]
        max: Option<usize>,
        #[serde(default)]
        notify_state_change: bool,
        #[serde(default)]
        tac: Option<String>,
        /// 啟用新門號後連不上 eIM 時，自動退回上一個門號（eIM 允許時）
        #[serde(default = "yes")]
        auto_rollback: bool,
        /// 退回前等網路恢復的秒數（預設 300）
        #[serde(default)]
        rollback_timeout: Option<u64>,
    },
    /// SGP.32：退回上一個門號（eIM 啟用時允許回滾才可用）
    #[serde(rename = "iot.rollback")]
    IotRollback {
        #[serde(default = "yes")]
        refresh: bool,
    },
    /// SGP.32：設定自動啟用新下載的門號
    #[serde(rename = "iot.auto_enable")]
    IotAutoEnable {
        enable: bool,
        #[serde(default)]
        smdp_address: Option<String>,
    },
    /// SGP.32：啟用設定為自動啟用的已下載門號
    #[serde(rename = "iot.enable_using_dd")]
    IotEnableUsingDd,
}

/// 進度事件（下載時），以 JSON 送給 UI。
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Step { message: String },
    Metadata { profile: Value },
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Options {
    /// 額外信任的 CA（PEM 文字）
    #[serde(default)]
    pub extra_ca_pem: Option<String>,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default)]
    pub chunk: Option<usize>,
    /// 訊息語言（`zh-TW`、`en`…）；省略時沿用目前設定（預設中文）
    #[serde(default)]
    pub lang: Option<String>,
    /// 指定 ISD-R AID（十六進位）；省略時自動探測 GSMA 標準與已知廠商 AID
    #[serde(default)]
    pub aid: Option<String>,
}

impl Options {
    fn http(&self) -> Result<Es9<UreqClient>> {
        Ok(Es9::new(UreqClient::new(&UreqOptions {
            extra_ca_pem: self.extra_ca_pem.as_ref().map(|s| s.as_bytes().to_vec()),
            insecure: self.insecure_tls,
            timeout_secs: None,
        })?))
    }
}

fn to_json<T: Serialize>(v: T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

fn device(tac: &Option<String>) -> Result<DeviceInfo> {
    match tac {
        Some(t) => DeviceInfo::with_tac(t),
        None => Ok(DeviceInfo::default()),
    }
}

/// 在開卡之前檢查參數，避免參數錯誤卻已經動到卡片。
pub fn validate(req: &Request) -> Result<()> {
    match req {
        Request::ProfileDelete { confirm: false, .. } => Err(Error::Invalid(
            rlpa_core::tr!("刪除門號無法復原，需要明確確認（confirm）", "Deleting a profile cannot be undone; explicit confirmation is required (confirm)"),
        )),
        Request::NotificationRemove { confirm: false, .. } => Err(Error::Invalid(
            rlpa_core::tr!("移除後就無法再回報給電信商，需要明確確認（confirm）", "A removed notification can no longer be reported to the operator; explicit confirmation is required (confirm)"),
        )),
        Request::IotPoll { max: Some(0), .. } => Err(Error::Invalid(rlpa_core::tr!(
            "max 至少要 1",
            "max must be at least 1"
        ))),
        Request::NotificationRemove { seq, .. } if seq.is_empty() => {
            Err(Error::Invalid(rlpa_core::tr!("請指定要移除的通知序號", "Specify the notification sequence number to remove")))
        }
        Request::ProfileDownload {
            activation_code,
            smdp,
            tac,
            ..
        } => {
            activation(activation_code, smdp, &None)?;
            device(tac)?;
            Ok(())
        }
        Request::ProfileDiscovery { tac, .. } => device(tac).map(|_| ()),
        _ => Ok(()),
    }
}

fn activation(
    code: &Option<String>,
    smdp: &Option<String>,
    matching_id: &Option<String>,
) -> Result<ActivationCode> {
    match (code, smdp) {
        (Some(c), _) => ActivationCode::parse(c),
        (None, Some(s)) => Ok(ActivationCode {
            smdp_address: s.clone(),
            matching_id: matching_id.clone(),
            smdp_oid: None,
            confirmation_code_required: false,
        }),
        (None, None) => Err(Error::Invalid(rlpa_core::tr!(
            "請提供啟用碼或 SM-DP+ 位址",
            "Provide an activation code or SM-DP+ address"
        ))),
    }
}

/// 執行一個請求。`transport` 由呼叫端依平台建立（PC/SC、AT、QMI、MBIM、Android OMAPI…）。
pub fn execute<T: ApduTransport>(
    transport: T,
    opts: &Options,
    req: &Request,
    on_event: &mut dyn FnMut(Event),
) -> Result<Value> {
    execute_with_http(transport, opts, req, on_event, |o| o.http())
}

/// 同 [`execute`]，但可替換 HTTP 用戶端（測試或平台自帶的 HTTP 實作）。
pub fn execute_with_http<T: ApduTransport, H: HttpClient>(
    transport: T,
    opts: &Options,
    req: &Request,
    on_event: &mut dyn FnMut(Event),
    make_http: impl Fn(&Options) -> Result<Es9<H>>,
) -> Result<Value> {
    in_lang(opts.lang.as_deref(), || {
        execute_inner(transport, opts, req, on_event, make_http)
    })
}

/// 在指定語言裡執行 `f`（只影響目前執行緒）；`None` 時沿用目前設定。
///
/// [`Error`] 的前綴在格式化時才決定語言，所以帶 `Options.lang` 的呼叫端
/// 要把錯誤轉文字（或 [`envelope`]）也放進來。
pub fn in_lang<R>(lang: Option<&str>, f: impl FnOnce() -> R) -> R {
    match lang {
        Some(l) => rlpa_core::i18n::with_lang(rlpa_core::i18n::Lang::from_tag(l), f),
        None => f(),
    }
}

fn execute_inner<T: ApduTransport, H: HttpClient>(
    transport: T,
    opts: &Options,
    req: &Request,
    on_event: &mut dyn FnMut(Event),
    make_http: impl Fn(&Options) -> Result<Es9<H>>,
) -> Result<Value> {
    validate(req)?;
    let aid = match &opts.aid {
        Some(a) if !a.trim().is_empty() => {
            let b = hex::decode(a.trim().replace([' ', ':'], "")).map_err(|_| {
                Error::Invalid(rlpa_core::tr!(
                    "AID 不是十六進位：{a}",
                    "AID is not hexadecimal: {a}"
                ))
            })?;
            if !(5..=16).contains(&b.len()) {
                return Err(Error::Invalid(rlpa_core::tr!(
                    "AID 長度必須是 5–16 位元組：{a}",
                    "AID must be 5–16 bytes: {a}"
                )));
            }
            Some(b)
        }
        _ => None,
    };
    let mut e = Es10::open_with_aid(transport, aid.as_deref())?;
    e.set_chunk_size(opts.chunk.unwrap_or(DEFAULT_CHUNK));

    // 門號操作後送通知；HTTP 建立失敗只記錄，不讓操作變成失敗
    let notify = |e: &mut Es10<T>, before: &[i64], enabled: bool| -> Value {
        if !enabled {
            return json!({ "notifications": [] });
        }
        match make_http(opts) {
            Ok(es9) => {
                json!({ "notifications": to_json(lpa::notify_after_operation(e, &es9, before)) })
            }
            Err(err) => json!({ "notifications": [], "notification_error": err.to_string() }),
        }
    };

    let v = match req {
        Request::ChipInfo => to_json(e.chip_info()?),
        Request::SetDefaultDp { address } => {
            e.set_default_dp_address(address)?;
            Value::Null
        }
        Request::ProfileList => to_json(e.list_profiles()?),
        Request::ProfileEnable {
            iccid,
            refresh,
            notify: n,
        } => {
            let before = lpa::pending_seqs(&mut e).unwrap_or_default();
            e.enable_profile(iccid, *refresh)?;
            notify(&mut e, &before, *n)
        }
        Request::ProfileDisable {
            iccid,
            refresh,
            notify: n,
        } => {
            let before = lpa::pending_seqs(&mut e).unwrap_or_default();
            e.disable_profile(iccid, *refresh)?;
            notify(&mut e, &before, *n)
        }
        Request::ProfileDelete {
            iccid, notify: n, ..
        } => {
            let before = lpa::pending_seqs(&mut e).unwrap_or_default();
            e.delete_profile(iccid)?;
            notify(&mut e, &before, *n)
        }
        Request::ProfileNickname { iccid, nickname } => {
            e.set_nickname(iccid, nickname)?;
            Value::Null
        }
        Request::ProfileDownload {
            activation_code,
            smdp,
            matching_id,
            confirmation_code,
            tac,
            notify: n,
        } => {
            let ac = activation(activation_code, smdp, matching_id)?;
            let es9 = make_http(opts)?;
            let dl = DownloadOptions {
                confirmation_code: confirmation_code.clone(),
                device_info: device(tac)?,
                send_notification: *n,
            };
            let r = lpa::download_profile(&mut e, &es9, &ac, &dl, |p| match p {
                Progress::Step(s) => on_event(Event::Step {
                    message: s.to_string(),
                }),
                Progress::Metadata(m) => on_event(Event::Metadata {
                    profile: to_json(m),
                }),
            })?;
            to_json(r)
        }
        Request::ProfileDiscovery { smds, tac } => {
            let addr = match smds {
                Some(a) => a.clone(),
                None => e
                    .get_configured_addresses()?
                    .1
                    .unwrap_or_else(|| lpa::DEFAULT_SMDS.to_string()),
            };
            on_event(Event::Step {
                message: rlpa_core::tr!("查詢 SM-DS {addr}", "Querying SM-DS {addr}"),
            });
            let events = lpa::discover_events(&mut e, &make_http(opts)?, &addr, &device(tac)?)?;
            Value::Array(
                events
                    .iter()
                    .map(|ev| {
                        json!({ "event_id": ev.event_id, "rsp_server_address": ev.rsp_server_address,
                                "activation_code": ev.activation_code() })
                    })
                    .collect(),
            )
        }
        Request::NotificationList => to_json(e.list_notifications()?),
        Request::NotificationProcess { seq, keep } => to_json(lpa::process_notifications(
            &mut e,
            &make_http(opts)?,
            seq,
            !keep,
        )?),
        Request::NotificationRemove { seq, .. } => {
            for s in seq {
                e.remove_notification(*s)?;
            }
            Value::Null
        }
        Request::IotEimList => to_json(sgp32::get_eim_configs(&mut e)?),
        Request::IotEimAdd {
            eim_id,
            fqdn,
            id_type,
            counter,
            association_token,
            signing_key_pem,
            tls_key_pem,
            protocols,
        } => {
            let key = |pem: &Option<String>| {
                pem.as_ref()
                    .map(|p| sgp32::EimKey::from_pem_or_der(p.as_bytes()))
                    .transpose()
            };
            let cfg = sgp32::EimConfigInput {
                eim_id: eim_id.clone(),
                fqdn: fqdn.clone(),
                id_type: *id_type,
                counter: *counter,
                association_token: *association_token,
                signing_key: key(signing_key_pem)?,
                tls_key: key(tls_key_pem)?,
                protocols: protocols.clone(),
            };
            let tokens = sgp32::add_initial_eim(&mut e, &[cfg])?;
            json!({ "association_token": tokens.first().copied().flatten() })
        }
        Request::IotPoll {
            eim,
            max,
            notify_state_change,
            tac,
            auto_rollback,
            rollback_timeout,
        } => {
            let es9 = make_http(opts)?;
            let default = sgp32::PollOptions::default();
            let po = sgp32::PollOptions {
                eim_address: eim.clone(),
                max_packages: max.unwrap_or(16),
                notify_state_change: *notify_state_change,
                device_info: device(tac)?,
                auto_rollback: *auto_rollback,
                rollback_timeout: rollback_timeout
                    .map_or(default.rollback_timeout, std::time::Duration::from_secs),
                ..default
            };
            to_json(sgp32::poll(&mut e, &es9, &po, |p| match p {
                Progress::Step(s) => on_event(Event::Step {
                    message: s.to_string(),
                }),
                Progress::Metadata(m) => on_event(Event::Metadata {
                    profile: to_json(m),
                }),
            })?)
        }
        Request::IotRollback { refresh } => to_json(sgp32::profile_rollback(&mut e, *refresh)?),
        Request::IotAutoEnable {
            enable,
            smdp_address,
        } => {
            sgp32::configure_auto_enable(&mut e, *enable, smdp_address.as_deref())?;
            Value::Null
        }
        Request::IotEnableUsingDd => {
            sgp32::enable_using_dd(&mut e)?;
            Value::Null
        }
    };
    match e.close() {
        // 輪詢可能切換了門號，通道已隨卡片重設而失效；關閉失敗不可蓋掉已完成的結果
        Err(_) if matches!(req, Request::IotPoll { .. }) => Ok(v),
        r => r.map(|_| v),
    }
}

/// 事件轉 JSON 字串（給 FFI 的 listener）。
pub fn event_json(ev: &Event) -> String {
    serde_json::to_string(ev).unwrap_or_default()
}

/// 包成 `{"ok":...}` 信封；失敗時 `code` 是 [`rlpa_core::Error::code`]。
pub fn envelope(r: Result<Value>) -> Value {
    match r {
        Ok(data) => json!({ "ok": true, "data": data }),
        Err(e) => json!({ "ok": false, "error": e.to_string(), "code": e.code() }),
    }
}

/// 給 FFI 用：請求與選項都是 JSON 字串，回傳信封 JSON 字串。
pub fn execute_json<T: ApduTransport>(
    transport: T,
    options_json: &str,
    request_json: &str,
    on_event: &mut dyn FnMut(Event),
) -> String {
    // 先讀出語言，連解析錯誤與回應外殼都用它
    let lang = serde_json::from_str::<Options>(options_json)
        .ok()
        .and_then(|o| o.lang);
    let run = || {
        let r = (|| {
            let opts: Options = if options_json.trim().is_empty() {
                Options::default()
            } else {
                serde_json::from_str(options_json).map_err(|e| {
                    Error::Invalid(rlpa_core::tr!(
                        "選項 JSON 錯誤：{e}",
                        "Invalid options JSON: {e}"
                    ))
                })?
            };
            let req: Request = serde_json::from_str(request_json).map_err(|e| {
                Error::Invalid(rlpa_core::tr!(
                    "請求 JSON 錯誤：{e}",
                    "Invalid request JSON: {e}"
                ))
            })?;
            execute(transport, &opts, &req, on_event)
        })();
        envelope(r).to_string()
    };
    in_lang(lang.as_deref(), run)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_requests() {
        let r: Request =
            serde_json::from_str(r#"{"cmd":"profile.enable","iccid":"8988"}"#).unwrap();
        match r {
            Request::ProfileEnable {
                refresh, notify, ..
            } => assert!(refresh && notify),
            _ => panic!(),
        }
        let r: Request = serde_json::from_str(r#"{"cmd":"notification.process"}"#).unwrap();
        assert!(
            matches!(r, Request::NotificationProcess { ref seq, keep: false } if seq.is_empty())
        );
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"nope"}"#).is_err());
    }

    #[test]
    fn destructive_needs_confirm() {
        let r: Request =
            serde_json::from_str(r#"{"cmd":"profile.delete","iccid":"8988"}"#).unwrap();
        assert!(validate(&r).unwrap_err().to_string().contains("confirm"));
        let r: Request =
            serde_json::from_str(r#"{"cmd":"profile.delete","iccid":"8988","confirm":true}"#)
                .unwrap();
        assert!(validate(&r).is_ok());
    }

    #[test]
    fn bad_json_envelope() {
        struct Never;
        impl ApduTransport for Never {
            fn open_logical_channel(&mut self, _: &[u8]) -> Result<u8> {
                panic!("參數錯誤時不應開卡")
            }
            fn transmit(&mut self, _: &[u8]) -> Result<Vec<u8>> {
                unreachable!()
            }
            fn close_logical_channel(&mut self, _: u8) -> Result<()> {
                unreachable!()
            }
        }
        let out = execute_json(
            Never,
            "",
            r#"{"cmd":"profile.download","activation_code":"bad"}"#,
            &mut |_| {},
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().contains("啟用碼"));
        assert_eq!(v["code"], "invalid");
    }

    #[test]
    fn envelope_carries_error_code() {
        let v = envelope(Err(Error::AccessDenied("SIM2".into())));
        assert_eq!(v["ok"], false);
        assert_eq!(v["code"], "access_denied");
        assert!(v.get("data").is_none());
    }
}
