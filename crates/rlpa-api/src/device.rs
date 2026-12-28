//! 依設定開啟讀卡通道（PC/SC、AT、QMI、MBIM），CLI 與桌面 GUI 共用。
//! Android 不走這裡，讀卡通道由 Kotlin 端提供。

use serde::{Deserialize, Serialize};

use rlpa_core::apdu::ApduTransport;
use rlpa_core::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    #[default]
    Pcsc,
    At,
    Qmi,
    Mbim,
    /// 模擬卡：不需硬體（需編入 simulator 功能）
    Sim,
    /// Android OMAPI（手機內的 SIM／eSIM 卡槽），通道由 App 端提供
    Omapi,
    /// Android USB CCID 讀卡機，通道由 App 端提供
    Usb,
}

impl Backend {
    /// 這個版本實際能用的連接方式（依編譯功能與作業系統）。
    pub fn available() -> Vec<Backend> {
        let mut v = Vec::new();
        if cfg!(feature = "pcsc") {
            v.push(Backend::Pcsc);
        }
        if cfg!(feature = "at") {
            v.push(Backend::At);
        }
        if cfg!(all(feature = "qmi", unix)) {
            v.push(Backend::Qmi);
        }
        if cfg!(all(feature = "mbim", unix)) {
            v.push(Backend::Mbim);
        }
        if cfg!(feature = "simulator") {
            v.push(Backend::Sim);
        }
        v
    }
}

fn default_slot() -> u8 {
    1
}
fn default_baud() -> u32 {
    115200
}

/// 要連哪一個裝置。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct DeviceSpec {
    #[serde(default)]
    pub backend: Backend,
    /// PC/SC 讀卡機：索引或名稱關鍵字（預設第一台）
    #[serde(default)]
    pub reader: Option<String>,
    /// AT 序列埠，或 QMI/MBIM 的 /dev/cdc-wdm0
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default = "default_slot")]
    pub slot: u8,
    #[serde(default = "default_baud")]
    pub baud: u32,
    /// 在 stderr 印出 APDU 往返
    #[serde(default)]
    pub debug: bool,
}

/// 列出 PC/SC 讀卡機。
pub fn list_readers() -> Result<Vec<String>> {
    #[cfg(feature = "pcsc")]
    return rlpa_pcsc::list_readers();
    #[cfg(not(feature = "pcsc"))]
    return Err(Error::Invalid(rlpa_core::tr!(
        "此版本未編入 PC/SC 支援",
        "This build has no PC/SC support"
    )));
}

#[allow(unused_variables, unreachable_code)]
pub fn open(spec: &DeviceSpec) -> Result<Box<dyn ApduTransport>> {
    let t: Box<dyn ApduTransport> = match spec.backend {
        Backend::Pcsc => {
            #[cfg(feature = "pcsc")]
            {
                Box::new(rlpa_pcsc::PcscTransport::connect(spec.reader.as_deref())?)
            }
            #[cfg(not(feature = "pcsc"))]
            return Err(Error::Invalid(rlpa_core::tr!(
                "此版本未編入 PC/SC 支援",
                "This build has no PC/SC support"
            )));
        }
        Backend::At => {
            #[cfg(feature = "at")]
            {
                let dev = spec.device.as_deref().ok_or_else(|| {
                    Error::Invalid(rlpa_core::tr!(
                        "AT 模式需要指定序列埠（例如 /dev/ttyUSB2 或 COM5）",
                        "AT mode needs a serial port (e.g. /dev/ttyUSB2 or COM5)"
                    ))
                })?;
                let mut t = rlpa_at::AtTransport::open_serial(dev, spec.baud)?;
                t.debug = spec.debug;
                Box::new(t)
            }
            #[cfg(not(feature = "at"))]
            return Err(Error::Invalid(rlpa_core::tr!(
                "此版本未編入 AT 支援",
                "This build has no AT support"
            )));
        }
        Backend::Qmi => {
            #[cfg(all(feature = "qmi", unix))]
            {
                let dev = spec.device.as_deref().unwrap_or("/dev/cdc-wdm0");
                let mut t = rlpa_qmi::open(dev, spec.slot)?;
                t.debug = spec.debug;
                Box::new(t)
            }
            #[cfg(not(all(feature = "qmi", unix)))]
            return Err(Error::Invalid(rlpa_core::tr!(
                "QMI 只支援 Linux（且需編入 qmi 功能）",
                "QMI is only supported on Linux (built with the qmi feature)"
            )));
        }
        Backend::Mbim => {
            #[cfg(all(feature = "mbim", unix))]
            {
                let dev = spec.device.as_deref().unwrap_or("/dev/cdc-wdm0");
                let mut t = rlpa_mbim::open(dev)?;
                t.debug = spec.debug;
                Box::new(t)
            }
            #[cfg(not(all(feature = "mbim", unix)))]
            return Err(Error::Invalid(rlpa_core::tr!(
                "MBIM 只支援 Linux（且需編入 mbim 功能）",
                "MBIM is only supported on Linux (built with the mbim feature)"
            )));
        }
        Backend::Omapi | Backend::Usb => {
            return Err(Error::Invalid(rlpa_core::tr!(
            "OMAPI／USB 通道由 Android App 提供，請用 rlpa_api::execute 傳入",
            "OMAPI/USB channels are provided by the Android app; pass them to rlpa_api::execute"
        )))
        }
        Backend::Sim => {
            #[cfg(feature = "simulator")]
            {
                Box::new(sim::SimTransport)
            }
            #[cfg(not(feature = "simulator"))]
            return Err(Error::Invalid(rlpa_core::tr!(
                "此版本未編入模擬卡",
                "This build has no simulator"
            )));
        }
    };
    Ok(if spec.debug { Box::new(Logged(t)) } else { t })
}

/// 除錯用：印出每個 APDU 往返（內含 EID、ICCID，分享前請遮蔽）
pub struct Logged<T>(pub T);

impl<T: ApduTransport> ApduTransport for Logged<T> {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        let r = self.0.open_logical_channel(aid);
        eprintln!(
            "[apdu] open channel {} -> {:?}",
            hex::encode_upper(aid),
            r.as_ref().map_err(|e| e.to_string())
        );
        r
    }
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        eprintln!("[apdu] >> {}", hex::encode_upper(apdu));
        let r = self.0.transmit(apdu);
        match &r {
            Ok(v) => eprintln!("[apdu] << {}", hex::encode_upper(v)),
            Err(e) => eprintln!("[apdu] !! {e}"),
        }
        r
    }
    fn close_logical_channel(&mut self, ch: u8) -> Result<()> {
        eprintln!("[apdu] close channel {ch}");
        self.0.close_logical_channel(ch)
    }
}

/// 依裝置設定執行請求；模擬卡會搭配模擬的 SM-DP+，其餘走真正的 HTTPS。
pub fn execute(
    spec: &DeviceSpec,
    opts: &crate::Options,
    req: &crate::Request,
    on_event: &mut dyn FnMut(crate::Event),
) -> Result<serde_json::Value> {
    crate::in_lang(opts.lang.as_deref(), || {
        crate::validate(req)?;
        #[cfg(feature = "simulator")]
        if spec.backend == Backend::Sim {
            return sim::execute(opts, req, on_event);
        }
        crate::execute(open(spec)?, opts, req, on_event)
    })
}

#[cfg(feature = "simulator")]
pub mod sim {
    //! 模擬卡：卡片狀態在程式執行期間保留，每個操作加一點延遲，讓介面能呈現進度。

    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    use rlpa_core::apdu::ApduTransport;
    use rlpa_core::es9::{Es9, HttpClient};
    use rlpa_core::fake::{FakeEuicc, FakeSmdp};
    use rlpa_core::{Error, Result};

    fn card() -> &'static Mutex<FakeEuicc> {
        static CARD: OnceLock<Mutex<FakeEuicc>> = OnceLock::new();
        CARD.get_or_init(|| Mutex::new(FakeEuicc::new()))
    }

    fn with_card<T>(f: impl FnOnce(&mut FakeEuicc) -> Result<T>) -> Result<T> {
        let mut c = card().lock().map_err(|_| {
            Error::Transport(rlpa_core::tr!(
                "模擬卡狀態損壞，請重新啟動程式",
                "Simulator state is corrupted, please restart the app"
            ))
        })?;
        f(&mut c)
    }

    pub struct SimTransport;

    impl ApduTransport for SimTransport {
        fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
            with_card(|c| c.open_logical_channel(aid))
        }
        fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
            std::thread::sleep(Duration::from_millis(12));
            with_card(|c| c.transmit(apdu))
        }
        fn close_logical_channel(&mut self, ch: u8) -> Result<()> {
            with_card(|c| c.close_logical_channel(ch))
        }
    }

    /// 模擬 SM-DP+，每次請求延遲 0.4 秒（接近真實網路）
    pub struct SimHttp(FakeSmdp);

    impl HttpClient for SimHttp {
        fn post_json(&self, url: &str, body: &str) -> Result<(u16, String)> {
            std::thread::sleep(Duration::from_millis(400));
            self.0.post_json(url, body)
        }
    }

    pub fn execute(
        opts: &crate::Options,
        req: &crate::Request,
        on_event: &mut dyn FnMut(crate::Event),
    ) -> Result<serde_json::Value> {
        // 模擬卡只接受固定的區塊大小與確認碼設定
        let opts = crate::Options {
            chunk: None,
            ..opts.clone()
        };
        let cc_required = matches!(
            req,
            crate::Request::ProfileDownload { activation_code: Some(c), .. } if c.split('$').nth(4) == Some("1")
        );
        if let crate::Request::ProfileDownload { .. } = req {
            let smdp = FakeSmdp::new(cc_required);
            let segs = smdp.expected_segments();
            with_card(|c| {
                c.expected_segments = segs;
                c.profiles.retain(|p| p.iccid != "8988600000000000099");
                Ok(())
            })?;
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::execute_with_http(SimTransport, &opts, req, on_event, |_| {
                let mut smdp = FakeSmdp::new(cc_required);
                if let crate::Request::ProfileDiscovery { .. } = req {
                    smdp.smds_events = Some(serde_json::json!([
                        { "eventId": "DEMO-EVENT-1", "rspServerAddress": "smdp.demo.rlpa" }
                    ]));
                }
                Ok(Es9::new(SimHttp(smdp)))
            })
        }));
        r.unwrap_or_else(|_| {
            Err(Error::Invalid(rlpa_core::tr!(
                "模擬卡不支援這個操作",
                "The simulator does not support this operation"
            )))
        })
    }
}
