//! Android JNI 綁定。
//!
//! Kotlin 端實作讀卡通道（OMAPI、USB CCID…），Rust 端負責協定、HTTP 與 TLS
//! （內建 GSMA CI 根憑證，行為與桌面版一致）。
//!
//! 對應的 Kotlin 介面見 `android/rlpa-bindings/src/main/kotlin/io/rlpa/RlpaNative.kt`：
//!
//! ```kotlin
//! interface ApduChannel {
//!     fun openLogicalChannel(aid: ByteArray): Int
//!     fun transmit(apdu: ByteArray): ByteArray   // 回傳 data + SW1 SW2
//!     fun closeLogicalChannel(channel: Int)
//! }
//! interface EventListener { fun onEvent(json: String) }
//! object RlpaNative {
//!     external fun execute(channel: ApduChannel, optionsJson: String,
//!                          requestJson: String, listener: EventListener?): String
//! }
//! ```
//!
//! 套件名稱暫定 `io.rlpa`；更改時要同步修改下方匯出函式的名稱。

use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::jstring;
use jni::{JNIEnv, JavaVM};

use rlpa_core::apdu::ApduTransport;
use rlpa_core::{Error, Result};

/// 呼叫 Kotlin，並把 Java 例外轉成 Rust 錯誤。
/// 每次呼叫都在獨立的 local frame 裡，避免下載時上百次 APDU 用光 local reference。
fn with_env<T>(
    vm: &JavaVM,
    what: &str,
    f: impl FnOnce(&mut JNIEnv) -> jni::errors::Result<T>,
) -> Result<T> {
    let mut env = vm.get_env().map_err(|e| {
        Error::Transport(rlpa_core::tr!(
            "JNI 取得環境失敗：{e}",
            "JNI failed to get environment: {e}"
        ))
    })?;
    match env.with_local_frame(32, |env| f(env)) {
        Ok(v) => Ok(v),
        Err(e) => {
            let detail = describe_exception(&mut env).unwrap_or_else(|| e.to_string());
            Err(Error::Transport(rlpa_core::tr!(
                "{what}：{detail}",
                "{what}: {detail}"
            )))
        }
    }
}

/// 若有 pending 的 Java 例外，清除並回傳它的 toString()。
fn describe_exception(env: &mut JNIEnv) -> Option<String> {
    if !env.exception_check().unwrap_or(false) {
        return None;
    }
    let ex = env.exception_occurred().ok()?;
    env.exception_clear().ok()?;
    let s = env
        .call_method(&ex, "toString", "()Ljava/lang/String;", &[])
        .and_then(|v| v.l())
        .ok()?;
    let js = JString::from(s);
    let out: String = env.get_string(&js).ok()?.into();
    Some(out)
}

/// 由 Kotlin `ApduChannel` 物件實作的傳輸層。
pub struct JniTransport {
    vm: JavaVM,
    channel: GlobalRef,
}

impl ApduTransport for JniTransport {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        let ch = with_env(&self.vm, "openLogicalChannel", |env| {
            let arr = env.byte_array_from_slice(aid)?;
            env.call_method(
                &self.channel,
                "openLogicalChannel",
                "([B)I",
                &[JValue::Object(&arr)],
            )?
            .i()
        })?;
        if ch == -1 {
            return Err(Error::AppletNotFound(rlpa_core::tr!(
                "openLogicalChannel 回傳 -1（卡上沒有這個 AID，或無權存取）",
                "openLogicalChannel returned -1 (no such AID on the card, or access denied)"
            )));
        }
        u8::try_from(ch).ok().filter(|c| *c <= 19).ok_or_else(|| {
            Error::Transport(rlpa_core::tr!(
                "openLogicalChannel 回傳無效通道 {ch}",
                "openLogicalChannel returned invalid channel {ch}"
            ))
        })
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        with_env(&self.vm, "transmit", |env| {
            let arr = env.byte_array_from_slice(apdu)?;
            let out = env
                .call_method(&self.channel, "transmit", "([B)[B", &[JValue::Object(&arr)])?
                .l()?;
            env.convert_byte_array(JByteArray::from(out))
        })
    }

    fn close_logical_channel(&mut self, channel: u8) -> Result<()> {
        with_env(&self.vm, "closeLogicalChannel", |env| {
            env.call_method(
                &self.channel,
                "closeLogicalChannel",
                "(I)V",
                &[JValue::Int(channel as i32)],
            )?;
            Ok(())
        })
    }
}

fn get_string(env: &mut JNIEnv, s: &JString) -> std::result::Result<String, String> {
    if s.is_null() {
        return Ok(String::new());
    }
    env.get_string(s).map(Into::into).map_err(|e| e.to_string())
}

fn run(
    env: &mut JNIEnv,
    channel: &JObject,
    options: &JString,
    request: &JString,
    listener: &JObject,
) -> String {
    let error = |m: String| rlpa_api::envelope(Err(Error::Invalid(m))).to_string();
    if channel.is_null() {
        return error(rlpa_core::tr!(
            "channel 不可為 null",
            "channel must not be null"
        ));
    }
    let (opts, req) = match (get_string(env, options), get_string(env, request)) {
        (Ok(o), Ok(r)) => (o, r),
        (Err(e), _) | (_, Err(e)) => {
            return error(rlpa_core::tr!(
                "讀取字串參數失敗：{e}",
                "Failed to read string argument: {e}"
            ))
        }
    };
    let vm = match env.get_java_vm() {
        Ok(v) => v,
        Err(e) => {
            return error(rlpa_core::tr!(
                "取得 JavaVM 失敗：{e}",
                "Failed to get JavaVM: {e}"
            ))
        }
    };
    let (channel_ref, listener_ref) = match (
        env.new_global_ref(channel),
        (!listener.is_null())
            .then(|| env.new_global_ref(listener))
            .transpose(),
    ) {
        (Ok(c), Ok(l)) => (c, l),
        (Err(e), _) | (_, Err(e)) => {
            return error(rlpa_core::tr!(
                "建立 GlobalRef 失敗：{e}",
                "Failed to create GlobalRef: {e}"
            ))
        }
    };
    let listener_vm = match env.get_java_vm() {
        Ok(v) => v,
        Err(e) => {
            return error(rlpa_core::tr!(
                "取得 JavaVM 失敗：{e}",
                "Failed to get JavaVM: {e}"
            ))
        }
    };
    let transport = JniTransport {
        vm,
        channel: channel_ref,
    };
    let mut on_event = |ev: rlpa_api::Event| {
        if let Some(l) = &listener_ref {
            let json = serde_json_string(&ev);
            // 事件通知失敗不影響流程
            let _ = with_env(&listener_vm, "onEvent", |env| {
                let s = env.new_string(json)?;
                env.call_method(l, "onEvent", "(Ljava/lang/String;)V", &[JValue::Object(&s)])?;
                Ok(())
            });
        }
    };
    rlpa_api::execute_json(transport, &opts, &req, &mut on_event)
}

fn serde_json_string(ev: &rlpa_api::Event) -> String {
    // rlpa-api 已依賴 serde_json；Event 實作 Serialize
    rlpa_api::event_json(ev)
}

/// `RlpaNative.execute(channel, optionsJson, requestJson, listener): String`
///
/// # Safety
/// 由 JVM 呼叫；參數由 JNI 保證有效。
#[no_mangle]
pub extern "system" fn Java_io_rlpa_RlpaNative_execute<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    channel: JObject<'local>,
    options: JString<'local>,
    request: JString<'local>,
    listener: JObject<'local>,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        run(&mut env, &channel, &options, &request, &listener)
    }))
    .unwrap_or_else(|_| {
        rlpa_api::envelope(Err(Error::Invalid(rlpa_core::tr!(
            "rlpa 內部錯誤（panic）",
            "rlpa internal error (panic)"
        ))))
        .to_string()
    });
    match env.new_string(out) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// `RlpaNative.version(): String`
#[no_mangle]
pub extern "system" fn Java_io_rlpa_RlpaNative_version<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    env.new_string(env!("CARGO_PKG_VERSION"))
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
