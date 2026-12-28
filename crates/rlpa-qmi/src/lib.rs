//! QMI 傳輸層：直接對 `/dev/cdc-wdm*` 講 QMUX 協定，使用 UIM 服務的
//! Open Logical Channel / Send APDU / Logical Channel（關閉）。
//!
//! 訊息與 TLV 定義依據 libqmi 的 `data/qmi-service-uim.json`、
//! `qmi-service-ctl.json` 與 `src/libqmi-glib/qmi-message.c`（2026-12 取得）。
//! 不依賴 libqmi，因此可以在沒有 glib 的 OpenWrt 上執行。
//!
//! 限制：同一個裝置若已被 ModemManager 佔用，請先停掉它（或改用 qmi-proxy，尚未支援）。

use std::time::Duration;

use rlpa_core::apdu::ApduTransport;
use rlpa_core::{Error, Result};

pub const SERVICE_CTL: u8 = 0x00;
pub const SERVICE_UIM: u8 = 0x0B;

const CTL_ALLOCATE_CID: u16 = 0x0022;
const CTL_RELEASE_CID: u16 = 0x0023;
const UIM_SEND_APDU: u16 = 0x003B;
const UIM_LOGICAL_CHANNEL: u16 = 0x003F;
const UIM_OPEN_LOGICAL_CHANNEL: u16 = 0x0042;

const TLV_RESULT: u8 = 0x02;

/// 收送完整 QMUX 訊息（含開頭的 0x01）的通道。
pub trait QmiPort {
    fn send(&mut self, frame: &[u8]) -> std::io::Result<()>;
    /// 等待下一個完整訊息；逾時回傳 `None`。
    fn recv(&mut self, timeout: Duration) -> std::io::Result<Option<Vec<u8>>>;
}

// ---------- 編解碼 ----------

fn put_tlv(out: &mut Vec<u8>, t: u8, v: &[u8]) {
    out.push(t);
    out.extend((v.len() as u16).to_le_bytes());
    out.extend_from_slice(v);
}

/// 組一個 QMUX 訊息。CTL 的 transaction 只有 1 位元組。
pub fn build_frame(service: u8, client: u8, txn: u16, msg: u16, tlvs: &[u8]) -> Vec<u8> {
    let mut sdu = Vec::new();
    sdu.push(0x00); // 請求
    if service == SERVICE_CTL {
        sdu.push(txn as u8);
    } else {
        sdu.extend(txn.to_le_bytes());
    }
    sdu.extend(msg.to_le_bytes());
    sdu.extend((tlvs.len() as u16).to_le_bytes());
    sdu.extend_from_slice(tlvs);

    let len = (sdu.len() + 5) as u16; // qmux header（不含 0x01 marker）+ sdu
    let mut f = vec![0x01];
    f.extend(len.to_le_bytes());
    f.push(0x00); // 由主機發出
    f.push(service);
    f.push(client);
    f.extend(sdu);
    f
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub service: u8,
    pub client: u8,
    pub flags: u8,
    pub txn: u16,
    pub msg: u16,
    pub tlvs: Vec<(u8, Vec<u8>)>,
}

impl Response {
    pub fn tlv(&self, t: u8) -> Option<&[u8]> {
        self.tlvs
            .iter()
            .find(|(x, _)| *x == t)
            .map(|(_, v)| v.as_slice())
    }

    fn is_indication(&self) -> bool {
        if self.service == SERVICE_CTL {
            self.flags & 0x02 != 0
        } else {
            self.flags & 0x04 != 0
        }
    }

    /// 檢查 Result TLV（0x02）。
    pub fn check(&self, what: &str) -> Result<()> {
        let r = self.tlv(TLV_RESULT).ok_or_else(|| {
            Error::Transport(rlpa_core::tr!(
                "QMI {what} 回應缺少結果欄位",
                "QMI {what} response has no result TLV"
            ))
        })?;
        if r.len() < 4 {
            return Err(Error::Transport(rlpa_core::tr!(
                "QMI {what} 結果欄位長度錯誤",
                "QMI {what} result TLV has wrong length"
            )));
        }
        let status = u16::from_le_bytes([r[0], r[1]]);
        let code = u16::from_le_bytes([r[2], r[3]]);
        if status != 0 {
            return Err(Error::Transport(rlpa_core::tr!(
                "QMI {what} 失敗：{}（0x{code:04X}）",
                "QMI {what} failed: {} (0x{code:04X})",
                qmi_error_name(code)
            )));
        }
        Ok(())
    }
}

/// QMI 錯誤碼名稱，由 libqmi `qmi-errors.h`（2026-12）自動產生
fn qmi_error_name(code: u16) -> &'static str {
    match code {
        0 => "None",
        1 => "MalformedMessage",
        2 => "NoMemory",
        3 => "Internal",
        4 => "Aborted",
        5 => "ClientIdsExhausted",
        6 => "UnabortableTransaction",
        7 => "InvalidClientId",
        8 => "NoThresholdsProvided",
        9 => "InvalidHandle",
        10 => "InvalidProfile",
        11 => "InvalidPinId",
        12 => "IncorrectPin",
        13 => "NoNetworkFound",
        14 => "CallFailed",
        15 => "OutOfCall",
        16 => "NotProvisioned",
        17 => "MissingArgument",
        19 => "ArgumentTooLong",
        22 => "InvalidTransactionId",
        23 => "DeviceInUse",
        24 => "NetworkUnsupported",
        25 => "DeviceUnsupported",
        26 => "NoEffect",
        27 => "NoFreeProfile",
        28 => "InvalidPdpType",
        29 => "InvalidTechnologyPreference",
        30 => "InvalidProfileType",
        31 => "InvalidServiceType",
        32 => "InvalidRegisterAction",
        33 => "InvalidPsAttachAction",
        34 => "AuthenticationFailed",
        35 => "PinBlocked",
        36 => "PinAlwaysBlocked",
        37 => "UimUninitialized",
        38 => "MaximumQosRequestsInUse",
        39 => "IncorrectFlowFilter",
        40 => "NetworkQosUnaware",
        41 => "InvalidQosId",
        42 => "RequestedNumberUnsupported",
        43 => "InterfaceNotFound",
        44 => "FlowSuspended",
        45 => "InvalidDataFormat",
        46 => "GeneralError",
        47 => "UnknownError",
        48 => "InvalidArgument",
        49 => "InvalidIndex",
        50 => "NoEntry",
        51 => "DeviceStorageFull",
        52 => "DeviceNotReady",
        53 => "NetworkNotReady",
        54 => "WmsCauseCode",
        55 => "WmsMessageNotSent",
        56 => "WmsMessageDeliveryFailure",
        57 => "WmsInvalidMessageId",
        58 => "WmsEncoding",
        59 => "AuthenticationLock",
        60 => "InvalidTransition",
        61 => "NotMcastInterface",
        62 => "MaximumMcastRequestsInUse",
        63 => "InvalidMcastHandle",
        64 => "InvalidIpFamilyPreference",
        65 => "SessionInactive",
        66 => "SessionInvalid",
        67 => "SessionOwnership",
        68 => "InsufficientResources",
        69 => "Disabled",
        70 => "InvalidOperation",
        71 => "InvalidQmiCommand",
        72 => "WmsTPduType",
        73 => "WmsSmscAddress",
        74 => "InformationUnavailable",
        75 => "SegmentTooLong",
        76 => "SegmentOrder",
        77 => "BundlingNotSupported",
        78 => "OperationPartialFailure",
        79 => "PolicyMismatch",
        80 => "SimFileNotFound",
        81 => "ExtendedInternal",
        82 => "AccessDenied",
        83 => "HardwareRestricted",
        84 => "AckNotSent",
        85 => "InjectTimeout",
        90 => "IncompatibleState",
        91 => "FdnRestrict",
        92 => "SupsFailureCase",
        93 => "NoRadio",
        94 => "NotSupported",
        95 => "NoSubscription",
        96 => "CardCallControlFailed",
        97 => "NetworkAborted",
        98 => "MsgBlocked",
        100 => "InvalidSessionType",
        101 => "InvalidPbType",
        102 => "NoSim",
        103 => "PbNotReady",
        104 => "PinRestriction",
        105 => "Pin2Restriction",
        106 => "PukRestriction",
        107 => "Puk2Restriction",
        108 => "PbAccessRestricted",
        109 => "PbDeleteInProgress",
        110 => "PbTextTooLong",
        111 => "PbNumberTooLong",
        112 => "PbHiddenKeyRestriction",
        113 => "PbNotAvailable",
        114 => "DeviceMemoryError",
        115 => "NoPermission",
        116 => "TooSoon",
        117 => "TimeNotAcquired",
        118 => "OperationInProgress",
        388 => "FwWriteFailed",
        389 => "FwInfoReadFailed",
        390 => "FwFileNotFound",
        391 => "FwDirNotFound",
        392 => "FwAlreadyActivated",
        393 => "FwCannotGenericImage",
        400 => "FwFileOpenFailed",
        401 => "FwUpdateDiscontinuousFrame",
        402 => "FwUpdateFailed",
        61441 => "CatEventRegistrationFailed",
        61442 => "CatInvalidTerminalResponse",
        61443 => "CatInvalidEnvelopeCommand",
        61444 => "CatEnvelopeCommandBusy",
        61445 => "CatEnvelopeCommandFailed",
        _ => "QMI error",
    }
}

pub fn parse_frame(f: &[u8]) -> Result<Response> {
    let bad = |m: &str| {
        Error::Transport(rlpa_core::tr!(
            "QMI 訊息格式錯誤：{m}",
            "Malformed QMI message: {m}"
        ))
    };
    if f.len() < 6 || f[0] != 0x01 {
        return Err(bad(rlpa_core::trs!(
            "開頭不是 0x01",
            "does not start with 0x01"
        )));
    }
    let len = u16::from_le_bytes([f[1], f[2]]) as usize;
    if f.len() < len + 1 {
        return Err(bad(rlpa_core::trs!("長度不足", "too short")));
    }
    let (flags_q, service, client) = (f[3], f[4], f[5]);
    let _ = flags_q;
    let sdu = &f[6..len + 1];
    let (flags, txn, rest) = if service == SERVICE_CTL {
        if sdu.len() < 6 {
            return Err(bad(rlpa_core::trs!("CTL 標頭太短", "CTL header too short")));
        }
        (sdu[0], sdu[1] as u16, &sdu[2..])
    } else {
        if sdu.len() < 7 {
            return Err(bad(rlpa_core::trs!(
                "服務標頭太短",
                "service header too short"
            )));
        }
        (sdu[0], u16::from_le_bytes([sdu[1], sdu[2]]), &sdu[3..])
    };
    let msg = u16::from_le_bytes([rest[0], rest[1]]);
    let tlv_len = u16::from_le_bytes([rest[2], rest[3]]) as usize;
    let mut body = rest.get(4..4 + tlv_len).ok_or_else(|| {
        bad(rlpa_core::trs!(
            "TLV 長度超出訊息",
            "TLV length exceeds message"
        ))
    })?;
    let mut tlvs = Vec::new();
    while !body.is_empty() {
        if body.len() < 3 {
            return Err(bad(rlpa_core::trs!("TLV 截斷", "truncated TLV")));
        }
        let t = body[0];
        let l = u16::from_le_bytes([body[1], body[2]]) as usize;
        let v = body
            .get(3..3 + l)
            .ok_or_else(|| bad(rlpa_core::trs!("TLV 值截斷", "truncated TLV value")))?;
        tlvs.push((t, v.to_vec()));
        body = &body[3 + l..];
    }
    Ok(Response {
        service,
        client,
        flags,
        txn,
        msg,
        tlvs,
    })
}

// ---------- 傳輸層 ----------

pub struct QmiTransport<P: QmiPort> {
    port: P,
    cid: u8,
    slot: u8,
    txn: u16,
    ctl_txn: u8,
    timeout: Duration,
    pub debug: bool,
}

impl<P: QmiPort> QmiTransport<P> {
    /// 向 CTL 申請 UIM 的 client ID。`slot` 從 1 開始。
    pub fn new(port: P, slot: u8) -> Result<Self> {
        let mut t = QmiTransport {
            port,
            cid: 0,
            slot,
            txn: 0,
            ctl_txn: 0,
            timeout: Duration::from_secs(30),
            debug: false,
        };
        let mut tl = Vec::new();
        put_tlv(&mut tl, 0x01, &[SERVICE_UIM]);
        let r = t.request(SERVICE_CTL, 0, CTL_ALLOCATE_CID, &tl)?;
        r.check("Allocate CID")?;
        let info = r
            .tlv(0x01)
            .filter(|v| v.len() >= 2 && v[0] == SERVICE_UIM)
            .ok_or_else(|| {
                Error::Transport(rlpa_core::tr!(
                    "Allocate CID 回應格式錯誤",
                    "Malformed Allocate CID response"
                ))
            })?;
        t.cid = info[1];
        Ok(t)
    }

    fn next_txn(&mut self, service: u8) -> u16 {
        if service == SERVICE_CTL {
            self.ctl_txn = self.ctl_txn.wrapping_add(1).max(1);
            self.ctl_txn as u16
        } else {
            self.txn = self.txn.wrapping_add(1).max(1);
            self.txn
        }
    }

    fn request(&mut self, service: u8, client: u8, msg: u16, tlvs: &[u8]) -> Result<Response> {
        let txn = self.next_txn(service);
        let frame = build_frame(service, client, txn, msg, tlvs);
        if self.debug {
            eprintln!("[qmi] >> {}", hex(&frame));
        }
        self.port.send(&frame).map_err(|e| {
            Error::Transport(rlpa_core::tr!("QMI 寫入失敗：{e}", "QMI write failed: {e}"))
        })?;
        let deadline = std::time::Instant::now() + self.timeout;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(Error::Transport(rlpa_core::tr!(
                    "QMI 等待回應逾時（訊息 0x{msg:04X}）",
                    "QMI response timed out (message 0x{msg:04X})"
                )));
            }
            let Some(raw) = self.port.recv(left).map_err(|e| {
                Error::Transport(rlpa_core::tr!("QMI 讀取失敗：{e}", "QMI read failed: {e}"))
            })?
            else {
                continue;
            };
            if self.debug {
                eprintln!("[qmi] << {}", hex(&raw));
            }
            let r = parse_frame(&raw)?;
            // 略過指示訊息與其他 client／交易的回應
            if r.is_indication() || r.service != service || r.msg != msg || r.txn != txn {
                continue;
            }
            if service != SERVICE_CTL && r.client != client {
                continue;
            }
            return Ok(r);
        }
    }

    fn uim(&mut self, msg: u16, tlvs: &[u8]) -> Result<Response> {
        let cid = self.cid;
        self.request(SERVICE_UIM, cid, msg, tlvs)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

impl<P: QmiPort> ApduTransport for QmiTransport<P> {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        let mut tl = Vec::new();
        put_tlv(&mut tl, 0x01, &[self.slot]);
        let mut a = vec![aid.len() as u8];
        a.extend_from_slice(aid);
        put_tlv(&mut tl, 0x10, &a);
        let r = self.uim(UIM_OPEN_LOGICAL_CHANNEL, &tl)?;
        let assigned = r
            .tlv(0x10)
            .and_then(|v| v.first().copied())
            .filter(|c| *c != 0);
        let channel = assigned.filter(|c| *c <= 19);
        // 00 00 表示指令沒送到卡片（沒插卡、通道用盡…），交給下面的 QMI 錯誤碼處理
        if let Some(sw) = r
            .tlv(0x11)
            .filter(|v| v.len() == 2 && v != &[0, 0])
            .map(|v| u16::from_be_bytes([v[0], v[1]]))
        {
            if !rlpa_core::apdu::select_ok(sw) {
                // 數據機若已配了通道，關掉再試下一個 AID，避免通道用盡
                if let Some(ch) = assigned {
                    let _ = self.close_logical_channel(ch);
                }
                return Err(rlpa_core::apdu::select_error(sw));
            }
        }
        let checked = r.check("Open Logical Channel");
        if let Some(ch) = assigned.filter(|_| checked.is_err() || channel.is_none()) {
            let _ = self.close_logical_channel(ch); // 失敗或超出 1–19：釋放後回報
        }
        checked?;
        channel.ok_or_else(|| {
            Error::Transport(rlpa_core::tr!(
                "Open Logical Channel 沒有回傳有效的通道號碼",
                "Open Logical Channel returned no valid channel number"
            ))
        })
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let cla = apdu[0];
        let ch = if cla & 0x40 != 0 {
            (cla & 0x0F) + 4
        } else {
            cla & 0x03
        };
        let mut tl = Vec::new();
        put_tlv(&mut tl, 0x01, &[self.slot]);
        let mut a = (apdu.len() as u16).to_le_bytes().to_vec();
        a.extend_from_slice(apdu);
        put_tlv(&mut tl, 0x02, &a);
        put_tlv(&mut tl, 0x10, &[ch]);
        let r = self.uim(UIM_SEND_APDU, &tl)?;
        r.check("Send APDU")?;
        let v = r.tlv(0x10).ok_or_else(|| {
            Error::Transport(rlpa_core::tr!(
                "Send APDU 沒有回應資料",
                "Send APDU returned no data"
            ))
        })?;
        if v.len() < 2 {
            return Err(Error::Transport(rlpa_core::tr!(
                "Send APDU 回應太短",
                "Send APDU response too short"
            )));
        }
        let n = u16::from_le_bytes([v[0], v[1]]) as usize;
        v.get(2..2 + n).map(|d| d.to_vec()).ok_or_else(|| {
            Error::Transport(rlpa_core::tr!(
                "Send APDU 回應長度不符",
                "Send APDU response length mismatch"
            ))
        })
    }

    fn close_logical_channel(&mut self, channel: u8) -> Result<()> {
        let mut tl = Vec::new();
        put_tlv(&mut tl, 0x01, &[self.slot]);
        put_tlv(&mut tl, 0x11, &[channel]);
        let r = self.uim(UIM_LOGICAL_CHANNEL, &tl)?;
        r.check(rlpa_core::trs!(
            "Logical Channel（關閉）",
            "Logical Channel (close)"
        ))
    }
}

impl<P: QmiPort> Drop for QmiTransport<P> {
    fn drop(&mut self) {
        if self.cid != 0 {
            let mut tl = Vec::new();
            put_tlv(&mut tl, 0x01, &[SERVICE_UIM, self.cid]);
            let old = std::mem::replace(&mut self.timeout, Duration::from_secs(3));
            let _ = self.request(SERVICE_CTL, 0, CTL_RELEASE_CID, &tl);
            self.timeout = old;
        }
    }
}

// ---------- Linux 字元裝置 ----------

#[cfg(unix)]
mod device {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::sync::mpsc::{channel, Receiver};

    /// `/dev/cdc-wdmN`。讀取在背景執行緒進行，以便支援逾時。
    pub struct CdcWdm {
        file: File,
        rx: Receiver<std::io::Result<Vec<u8>>>,
        buf: Vec<u8>,
    }

    impl CdcWdm {
        pub fn open(path: &str) -> std::io::Result<Self> {
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            let mut reader = file.try_clone()?;
            let (tx, rx) = channel();
            std::thread::spawn(move || {
                let mut b = vec![0u8; 8192];
                loop {
                    match reader.read(&mut b) {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx.send(Ok(b[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
            });
            Ok(CdcWdm {
                file,
                rx,
                buf: Vec::new(),
            })
        }

        /// 從緩衝區切出一個完整訊息
        fn take_frame(&mut self) -> Option<Vec<u8>> {
            while !self.buf.is_empty() && self.buf[0] != 0x01 {
                self.buf.remove(0);
            }
            if self.buf.len() < 3 {
                return None;
            }
            let len = u16::from_le_bytes([self.buf[1], self.buf[2]]) as usize + 1;
            if self.buf.len() < len {
                return None;
            }
            Some(self.buf.drain(..len).collect())
        }
    }

    impl QmiPort for CdcWdm {
        fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
            self.file.write_all(frame)
        }
        fn recv(&mut self, timeout: Duration) -> std::io::Result<Option<Vec<u8>>> {
            if let Some(f) = self.take_frame() {
                return Ok(Some(f));
            }
            match self.rx.recv_timeout(timeout) {
                Ok(Ok(chunk)) => {
                    self.buf.extend(chunk);
                    Ok(self.take_frame())
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Ok(None),
            }
        }
    }
}

#[cfg(unix)]
pub use device::CdcWdm;

/// 開啟 QMI 裝置並建立傳輸層。
#[cfg(unix)]
pub fn open(path: &str, slot: u8) -> Result<QmiTransport<CdcWdm>> {
    let port = CdcWdm::open(path).map_err(|e| {
        Error::Transport(rlpa_core::tr!(
            "無法開啟 {path}：{e}",
            "Cannot open {path}: {e}"
        ))
    })?;
    QmiTransport::new(port, slot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    type Reply = (u16, Vec<(u8, Vec<u8>)>);

    /// 收到請求後，依序回傳預設的回應（自動套用請求的 txn／client）
    struct FakeModem {
        replies: VecDeque<Reply>,
        sent: Vec<Vec<u8>>,
        out: VecDeque<Vec<u8>>,
        noise: bool,
    }

    fn resp_frame(
        service: u8,
        client: u8,
        flags: u8,
        txn: u16,
        msg: u16,
        tlvs: &[(u8, Vec<u8>)],
    ) -> Vec<u8> {
        let mut tl = Vec::new();
        for (t, v) in tlvs {
            put_tlv(&mut tl, *t, v);
        }
        let mut f = build_frame(service, client, txn, msg, &tl);
        f[3] = 0x80;
        f[6] = flags;
        f
    }

    fn ok() -> (u8, Vec<u8>) {
        (TLV_RESULT, vec![0, 0, 0, 0])
    }

    impl QmiPort for FakeModem {
        fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
            self.sent.push(frame.to_vec());
            let req = parse_frame(frame).unwrap();
            let (msg, tlvs) = self.replies.pop_front().expect("沒有預期更多請求");
            assert_eq!(req.msg, msg, "請求訊息 ID 不符");
            let flags = if req.service == SERVICE_CTL {
                0x01
            } else {
                0x02
            };
            if self.noise {
                // 先塞一個 UIM 指示訊息與一個別人的交易，確認會被略過
                self.out
                    .push_back(resp_frame(SERVICE_UIM, req.client, 0x04, 0, 0x0032, &[]));
                self.out.push_back(resp_frame(
                    req.service,
                    req.client,
                    flags,
                    req.txn.wrapping_add(7),
                    msg,
                    &[ok()],
                ));
            }
            self.out.push_back(resp_frame(
                req.service,
                req.client,
                flags,
                req.txn,
                msg,
                &tlvs,
            ));
            Ok(())
        }
        fn recv(&mut self, _: Duration) -> std::io::Result<Option<Vec<u8>>> {
            Ok(self.out.pop_front())
        }
    }

    fn modem(replies: Vec<Reply>) -> FakeModem {
        FakeModem {
            replies: replies.into(),
            sent: vec![],
            out: VecDeque::new(),
            noise: true,
        }
    }

    #[test]
    fn frame_layout_matches_libqmi() {
        // CTL Allocate CID(UIM)：01 0F00 00 00 00 | 00 01 2200 0400 | 01 0100 0B
        let f = build_frame(
            SERVICE_CTL,
            0,
            1,
            CTL_ALLOCATE_CID,
            &[0x01, 0x01, 0x00, 0x0B],
        );
        assert_eq!(
            f,
            vec![
                0x01, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x22, 0x00, 0x04, 0x00, 0x01, 0x01,
                0x00, 0x0B
            ]
        );
        // 服務訊息的 transaction 是 2 位元組
        let f = build_frame(SERVICE_UIM, 3, 0x0102, UIM_SEND_APDU, &[]);
        assert_eq!(
            f,
            vec![0x01, 0x0C, 0x00, 0x00, 0x0B, 0x03, 0x00, 0x02, 0x01, 0x3B, 0x00, 0x00, 0x00]
        );
        let r = parse_frame(&f).unwrap();
        assert_eq!(
            (r.service, r.client, r.txn, r.msg),
            (SERVICE_UIM, 3, 0x0102, UIM_SEND_APDU)
        );
    }

    #[test]
    fn full_session() {
        let m = modem(vec![
            (CTL_ALLOCATE_CID, vec![ok(), (0x01, vec![SERVICE_UIM, 5])]),
            (
                UIM_OPEN_LOGICAL_CHANNEL,
                vec![ok(), (0x10, vec![2]), (0x11, vec![0x90, 0x00])],
            ),
            (
                UIM_SEND_APDU,
                vec![ok(), (0x10, vec![0x04, 0x00, 0xBF, 0x2E, 0x90, 0x00])],
            ),
            (UIM_LOGICAL_CHANNEL, vec![ok()]),
            (CTL_RELEASE_CID, vec![ok(), (0x01, vec![SERVICE_UIM, 5])]),
        ]);
        let mut t = QmiTransport::new(m, 1).unwrap();
        assert_eq!(t.cid, 5);
        let ch = t.open_logical_channel(&rlpa_core::ISD_R_AID).unwrap();
        assert_eq!(ch, 2);
        let r = t.transmit(&[0x82, 0xE2, 0x91, 0x00, 0x00]).unwrap();
        assert_eq!(r, vec![0xBF, 0x2E, 0x90, 0x00]);
        t.close_logical_channel(2).unwrap();

        // 檢查 Open Logical Channel 與 Send APDU 的 TLV 內容
        let open = parse_frame(&t.port.sent[1]).unwrap();
        assert_eq!(open.client, 5);
        assert_eq!(open.tlv(0x01), Some(&[1u8][..]));
        let aid = open.tlv(0x10).unwrap();
        assert_eq!(aid[0], 16);
        assert_eq!(&aid[1..], &rlpa_core::ISD_R_AID);
        let send = parse_frame(&t.port.sent[2]).unwrap();
        assert_eq!(
            send.tlv(0x02),
            Some(&[0x05, 0x00, 0x82, 0xE2, 0x91, 0x00, 0x00][..])
        );
        assert_eq!(send.tlv(0x10), Some(&[2u8][..]));
        let close = parse_frame(&t.port.sent[3]).unwrap();
        assert_eq!(close.tlv(0x11), Some(&[2u8][..]));
        drop(t); // 會送出 Release CID
    }

    #[test]
    fn qmi_error_and_bad_select() {
        let m = modem(vec![
            (CTL_ALLOCATE_CID, vec![ok(), (0x01, vec![SERVICE_UIM, 1])]),
            (
                UIM_OPEN_LOGICAL_CHANNEL,
                vec![(TLV_RESULT, vec![1, 0, 52, 0]), (0x11, vec![0x6A, 0x82])],
            ),
            (UIM_SEND_APDU, vec![(TLV_RESULT, vec![1, 0, 94, 0])]),
            (CTL_RELEASE_CID, vec![ok()]),
        ]);
        let mut t = QmiTransport::new(m, 1).unwrap();
        let e = t
            .open_logical_channel(&rlpa_core::ISD_R_AID)
            .unwrap_err()
            .to_string();
        assert!(e.contains("6A82"), "{e}");
        let e = t
            .transmit(&[0x81, 0xE2, 0x91, 0x00, 0x00])
            .unwrap_err()
            .to_string();
        assert!(e.contains("NotSupported"), "{e}");
    }
}
