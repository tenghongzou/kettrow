//! 桌面 GUI 後端：把前端的 JSON 請求交給 rlpa-api 執行。
//! 讀卡與網路都在背景執行緒，畫面不會卡住；同一時間只允許一個卡片操作。

#[cfg(target_os = "android")]
mod android;

use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Emitter, State};

use rlpa_api::device::{self, Backend, DeviceSpec};
use rlpa_api::{Options, Request};
use rlpa_core::Error;

#[derive(Default)]
struct CardLock(Arc<Mutex<()>>);

#[derive(Serialize)]
struct Environment {
    version: &'static str,
    backends: Vec<Backend>,
    os: &'static str,
}

#[tauri::command]
fn environment() -> Environment {
    let mut backends = Backend::available();
    if cfg!(target_os = "android") {
        // Android 的實體通道放前面，模擬卡最後
        backends.retain(|b| *b == Backend::Sim);
        backends.insert(0, Backend::Usb);
        backends.insert(0, Backend::Omapi);
    }
    Environment {
        version: env!("CARGO_PKG_VERSION"),
        backends,
        os: std::env::consts::OS,
    }
}

/// 列出讀卡機名稱，回傳 `{"ok":...}` 信封。
/// 桌面：PC/SC 讀卡機；Android：`backend` 為 omapi 或 usb 時列出對應的通道。
#[tauri::command]
#[allow(unused_variables)]
async fn list_readers(app: AppHandle, backend: Option<Backend>) -> Value {
    let r = tauri::async_runtime::spawn_blocking(move || {
        #[cfg(target_os = "android")]
        {
            let kind = if backend == Some(Backend::Usb) {
                "usb"
            } else {
                "omapi"
            };
            return android::list_readers(&app).map(|v| {
                v.into_iter()
                    .filter(|r| r.kind == kind)
                    .map(|r| r.name)
                    .collect::<Vec<_>>()
            });
        }
        #[cfg(not(target_os = "android"))]
        device::list_readers()
    })
    .await
    .unwrap_or_else(|e| {
        Err(Error::Invalid(rlpa_core::tr!(
            "背景工作失敗：{e}",
            "Background task failed: {e}"
        )))
    });
    rlpa_api::envelope(r.map(|v| serde_json::to_value(v).unwrap_or_default()))
}

/// 執行一個 rlpa-api 請求；進度事件以 `rlpa://event` 推給前端。
#[tauri::command]
async fn execute(
    app: AppHandle,
    lock: State<'_, CardLock>,
    device: DeviceSpec,
    options: Options,
    request: Request,
) -> Result<Value, ()> {
    let lock = lock.0.clone();
    let v = tauri::async_runtime::spawn_blocking(move || {
        let lang = options.lang.clone();
        let run = || {
            let Ok(_guard) = lock.try_lock() else {
                return Err(Error::Invalid(rlpa_core::tr!(
                    "另一個卡片操作還在進行中，請稍候",
                    "Another card operation is still in progress, please wait"
                )));
            };
            let mut on_event = |ev: rlpa_api::Event| {
                let _ = app.emit("rlpa://event", &ev);
            };
            #[cfg(target_os = "android")]
            if matches!(device.backend, Backend::Omapi | Backend::Usb) {
                use tauri::Manager;
                rlpa_api::validate(&request)?;
                let h = app.try_state::<android::Apdu>().ok_or_else(|| {
                    Error::Transport(rlpa_core::tr!(
                        "讀卡外掛未載入",
                        "Card reader plugin not loaded"
                    ))
                })?;
                let t = android::AndroidTransport::new(
                    h.0.clone(),
                    device.backend,
                    device.reader.clone(),
                );
                return rlpa_api::execute(t, &options, &request, &mut on_event);
            }
            device::execute(&device, &options, &request, &mut on_event)
        };
        // 錯誤轉文字也要在同一個語言範圍內
        rlpa_api::in_lang(lang.as_deref(), || rlpa_api::envelope(run()))
    })
    .await
    .unwrap_or_else(|e| {
        rlpa_api::envelope(Err(Error::Invalid(rlpa_core::tr!(
            "背景工作失敗：{e}",
            "Background task failed: {e}"
        ))))
    });
    Ok(v)
}

/// Android：在首頁按返回鍵時把 App 退到背景（與原生 App 行為一致）
#[tauri::command]
#[allow(unused_variables)]
fn move_to_back(app: AppHandle) {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        if let Some(h) = app.try_state::<android::Apdu>() {
            let _ =
                h.0.run_mobile_plugin::<serde_json::Value>("moveToBack", serde_json::json!({}));
        }
    }
}

/// 手機上能處理 `LPA:` 啟用碼的其他 App（EasyEUICC、卡片廠商 App）；桌面版一律是空清單
#[tauri::command]
#[allow(unused_variables)]
async fn lpa_apps(app: AppHandle) -> Value {
    #[cfg(target_os = "android")]
    {
        let r = tauri::async_runtime::spawn_blocking(move || android::lpa_apps(&app))
            .await
            .unwrap_or_else(|e| Err(Error::Invalid(e.to_string())));
        rlpa_api::envelope(r.map(|apps| serde_json::json!(apps)))
    }
    #[cfg(not(target_os = "android"))]
    rlpa_api::envelope(Ok(serde_json::json!([])))
}

/// 把啟用碼交給其他 App 下載（卡片不允許本 App 存取時用）
#[tauri::command]
#[allow(unused_variables)]
async fn open_lpa_app(app: AppHandle, pkg: String, code: String) -> Value {
    #[cfg(target_os = "android")]
    {
        let r =
            tauri::async_runtime::spawn_blocking(move || android::open_lpa_app(&app, &pkg, &code))
                .await
                .unwrap_or_else(|e| Err(Error::Invalid(e.to_string())));
        rlpa_api::envelope(r.map(|_| Value::Null))
    }
    #[cfg(not(target_os = "android"))]
    rlpa_api::envelope(Err(Error::Invalid(rlpa_core::tr!(
        "只有手機版支援",
        "Only supported on Android"
    ))))
}

/// 介面語言變更時呼叫：Rust 錯誤／進度訊息與 Android 外掛訊息跟著切換
#[tauri::command]
#[allow(unused_variables)]
fn set_lang(app: AppHandle, lang: String) {
    let l = rlpa_core::i18n::Lang::from_tag(&lang);
    rlpa_core::i18n::set_lang(l);
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        if let Some(h) = app.try_state::<android::Apdu>() {
            let _ = h.0.run_mobile_plugin::<serde_json::Value>(
                "setLang",
                serde_json::json!({ "lang": l.code() }),
            );
        }
    }
}

/// 從圖片（PNG/JPEG/WebP/BMP/GIF 原始位元組）解析 QR，回傳所有內容。
#[tauri::command]
async fn decode_qr(request: tauri::ipc::Request<'_>) -> Result<Vec<String>, String> {
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else {
        return Err(rlpa_core::tr!(
            "請以二進位傳送圖片",
            "Image must be sent as binary"
        ));
    };
    let bytes = bytes.clone();
    tauri::async_runtime::spawn_blocking(move || qr_contents(&bytes))
        .await
        .map_err(|e| e.to_string())?
}

fn qr_contents(bytes: &[u8]) -> Result<Vec<String>, String> {
    let img = image::load_from_memory(bytes)
        .map_err(|e| rlpa_core::tr!("無法讀取圖片：{e}", "Cannot read image: {e}"))?;
    let mut luma = img.to_luma8();
    // 太大的截圖先縮小，rqrr 在數千像素的圖上會很慢
    let max = luma.width().max(luma.height());
    if max > 2000 {
        let scale = 2000.0 / max as f32;
        luma = image::imageops::resize(
            &luma,
            (luma.width() as f32 * scale) as u32,
            (luma.height() as f32 * scale) as u32,
            image::imageops::FilterType::Triangle,
        );
    }
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let mut out: Vec<String> = prepared
        .detect_grids()
        .into_iter()
        .filter_map(|g| g.decode().ok().map(|(_, s)| s.trim().to_string()))
        .collect();
    out.dedup();
    Ok(out)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let builder = builder
        .plugin(android::init())
        .plugin(tauri_plugin_barcode_scanner::init());
    builder
        .manage(CardLock::default())
        .invoke_handler(tauri::generate_handler![
            environment,
            list_readers,
            execute,
            decode_qr,
            move_to_back,
            set_lang,
            lpa_apps,
            open_lpa_app
        ])
        .run(tauri::generate_context!())
        .expect(rlpa_core::trs!("rlpa 啟動失敗", "rlpa failed to start"));
}

#[cfg(test)]
mod tests {
    #[test]
    fn decode_generated_qr() {
        // tests/qr-lpa.png 由 tests/make_qr.py 產生，內容為測試用啟用碼
        let png = include_bytes!("../tests/qr-lpa.png");
        let v = super::qr_contents(png).unwrap();
        assert_eq!(
            v,
            vec!["LPA:1$smdp.example.com$TEST-MATCHING-ID".to_string()]
        );
    }
}
