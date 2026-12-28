//! Android 讀卡通道：APDU 經 Kotlin 外掛（ApduPlugin.kt）送到 OMAPI 或 USB CCID 讀卡機。
//!
//! `run_mobile_plugin` 是同步呼叫，只能在背景執行緒用（卡片操作本來就在 spawn_blocking 裡）。

use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::{Manager, Runtime, Wry};

use rlpa_api::device::Backend;
use rlpa_core::apdu::ApduTransport;
use rlpa_core::{Error, Result};

pub struct Apdu(pub PluginHandle<Wry>);

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("rlpa-apdu")
        .setup(|app, api| {
            let h = api.register_android_plugin("io.rlpa.desktop", "ApduPlugin")?;
            app.manage(Apdu(h));
            Ok(())
        })
        .build()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reader {
    pub kind: String,
    pub name: String,
}

#[derive(Deserialize)]
struct Readers {
    readers: Vec<Reader>,
}
#[derive(Deserialize)]
struct Opened {
    channel: u8,
}
#[derive(Deserialize)]
struct Response {
    response: String,
}

fn plugin_err(what: &str, e: impl std::fmt::Display) -> Error {
    Error::Transport(rlpa_core::tr!("{what}：{e}", "{what}: {e}"))
}

/// 手機上能處理 `LPA:` 啟用碼的其他 App
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LpaApp {
    pub pkg: String,
    pub name: String,
}

#[derive(Deserialize)]
struct LpaApps {
    apps: Vec<LpaApp>,
}

fn plugin<R: Runtime>(app: &tauri::AppHandle<R>) -> Result<PluginHandle<Wry>> {
    app.try_state::<Apdu>().map(|h| h.0.clone()).ok_or_else(|| {
        Error::Transport(rlpa_core::tr!(
            "讀卡外掛未載入",
            "Card reader plugin not loaded"
        ))
    })
}

pub fn lpa_apps<R: Runtime>(app: &tauri::AppHandle<R>) -> Result<Vec<LpaApp>> {
    plugin(app)?
        .run_mobile_plugin::<LpaApps>("lpaApps", json!({}))
        .map(|r| r.apps)
        .map_err(|e| {
            plugin_err(
                rlpa_core::trs!("查詢 LPA App 失敗", "Failed to list LPA apps"),
                e,
            )
        })
}

/// 把啟用碼交給指定 App 下載
pub fn open_lpa_app<R: Runtime>(app: &tauri::AppHandle<R>, pkg: &str, code: &str) -> Result<()> {
    plugin(app)?
        .run_mobile_plugin::<serde_json::Value>("openLpaApp", json!({ "pkg": pkg, "code": code }))
        .map(|_| ())
        .map_err(|e| match e {
            tauri::plugin::mobile::PluginInvokeError::InvokeRejected(r) => {
                Error::Invalid(r.message.unwrap_or_default())
            }
            e => plugin_err(
                rlpa_core::trs!("開啟 App 失敗", "Failed to open the app"),
                e,
            ),
        })
}

pub fn list_readers<R: Runtime>(app: &tauri::AppHandle<R>) -> Result<Vec<Reader>>
where
    R: Runtime,
{
    let Some(h) = app.try_state::<Apdu>() else {
        return Err(Error::Transport(rlpa_core::tr!(
            "讀卡外掛未載入",
            "Card reader plugin not loaded"
        )));
    };
    h.0.run_mobile_plugin::<Readers>("listReaders", json!({}))
        .map(|r| r.readers)
        .map_err(|e| {
            plugin_err(
                rlpa_core::trs!("列出讀卡通道失敗", "Failed to list card channels"),
                e,
            )
        })
}

pub struct AndroidTransport {
    handle: PluginHandle<Wry>,
    kind: &'static str,
    reader: Option<String>,
}

impl AndroidTransport {
    pub fn new(handle: PluginHandle<Wry>, backend: Backend, reader: Option<String>) -> Self {
        let kind = if backend == Backend::Usb {
            "usb"
        } else {
            "omapi"
        };
        AndroidTransport {
            handle,
            kind,
            reader,
        }
    }
}

impl ApduTransport for AndroidTransport {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        let r: Opened = self
            .handle
            .run_mobile_plugin(
                "open",
                json!({ "kind": self.kind, "reader": self.reader, "aid": hex::encode_upper(aid) }),
            )
            .map_err(|e| match e {
                tauri::plugin::mobile::PluginInvokeError::InvokeRejected(r)
                    if r.code.as_deref() == Some("AID_NOT_FOUND") =>
                {
                    Error::AppletNotFound(r.message.unwrap_or_default())
                }
                tauri::plugin::mobile::PluginInvokeError::InvokeRejected(r)
                    if r.code.as_deref() == Some("ACCESS_DENIED") =>
                {
                    Error::AccessDenied(r.message.unwrap_or_default())
                }
                e => plugin_err(rlpa_core::trs!("開啟通道失敗", "Failed to open channel"), e),
            })?;
        Ok(r.channel)
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let r: Response = self
            .handle
            .run_mobile_plugin("transmit", json!({ "apdu": hex::encode_upper(apdu) }))
            .map_err(|e| plugin_err(rlpa_core::trs!("傳送 APDU 失敗", "Failed to send APDU"), e))?;
        hex::decode(&r.response).map_err(|e| {
            plugin_err(
                rlpa_core::trs!("讀卡回應格式錯誤", "Malformed card response"),
                e,
            )
        })
    }

    fn close_logical_channel(&mut self, _channel: u8) -> Result<()> {
        self.handle
            .run_mobile_plugin::<serde_json::Value>("close", json!({}))
            .map(|_| ())
            .map_err(|e| {
                plugin_err(
                    rlpa_core::trs!("關閉通道失敗", "Failed to close channel"),
                    e,
                )
            })
    }
}
