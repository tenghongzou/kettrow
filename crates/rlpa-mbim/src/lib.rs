//! MBIM 傳輸層：透過 `/dev/cdc-wdm*` 的 MBIM 控制通道，
//! 使用 Microsoft「MS UICC Low Level Access」服務的 Open Channel / APDU / Close Channel。
//!
//! 依據（2026-12 取得）：
//! - libmbim `data/mbim-service-ms-uicc-low-level-access.json`（欄位）
//! - libmbim `mbim-uuid.c`（服務 UUID）、`mbim-cid.h`（CID 2/3/4）
//! - libmbim `mbim-message.c`：`uicc-ref-byte-array` 為「length 在前、offset 在後」，
//!   offset 相對於 information buffer 起點，資料補齊到 4 位元組
//!
//! ⚠ 假設（未實機驗證）：回應的 `Status` 欄位是 SW1SW2（例如 0x9000），
//! `Response` 只有資料不含 SW，所以這裡把兩者組回「資料 + SW」。

use std::time::Duration;

use rlpa_core::apdu::ApduTransport;
use rlpa_core::{Error, Result};

pub const UUID_MS_UICC_LOW_LEVEL_ACCESS: [u8; 16] = [
    0xC2, 0xF6, 0x58, 0x8E, 0xF0, 0x37, 0x4B, 0xC9, 0x86, 0x65, 0xF4, 0xD4, 0x4B, 0xD0, 0x93, 0x67,
];
const CID_OPEN_CHANNEL: u32 = 2;
const CID_CLOSE_CHANNEL: u32 = 3;
const CID_APDU: u32 = 4;

const MSG_OPEN: u32 = 0x0000_0001;
const MSG_CLOSE: u32 = 0x0000_0002;
const MSG_COMMAND: u32 = 0x0000_0003;
const MSG_OPEN_DONE: u32 = 0x8000_0001;
const MSG_CLOSE_DONE: u32 = 0x8000_0002;
const MSG_COMMAND_DONE: u32 = 0x8000_0003;
const MSG_FUNCTION_ERROR: u32 = 0x8000_0004;

const COMMAND_SET: u32 = 1;
const CHANNEL_GROUP: u32 = 1;
pub const MAX_CONTROL_TRANSFER: u32 = 4096;

pub trait MbimPort {
    fn send(&mut self, frame: &[u8]) -> std::io::Result<()>;
    fn recv(&mut self, timeout: Duration) -> std::io::Result<Option<Vec<u8>>>;
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

// ---------- information buffer ----------

/// 依 libmbim struct builder 的規則組 information buffer。
#[derive(Default)]
pub struct InfoBuilder {
    fixed: Vec<u8>,
    variable: Vec<u8>,
    /// fixed 中需要加上 fixed 長度的 offset 欄位位置
    fixups: Vec<usize>,
}

impl InfoBuilder {
    pub fn u32(mut self, v: u32) -> Self {
        self.fixed.extend(v.to_le_bytes());
        self
    }

    /// uicc-ref-byte-array：length、offset，資料放 variable 並補齊到 4 位元組
    pub fn uicc_bytes(mut self, data: &[u8]) -> Self {
        self.fixed.extend((data.len() as u32).to_le_bytes());
        if data.is_empty() {
            self.fixed.extend(0u32.to_le_bytes());
        } else {
            self.fixups.push(self.fixed.len());
            self.fixed
                .extend((self.variable.len() as u32).to_le_bytes());
            self.variable.extend_from_slice(data);
            while self.variable.len() % 4 != 0 {
                self.variable.push(0);
            }
        }
        self
    }

    pub fn build(mut self) -> Vec<u8> {
        let flen = self.fixed.len() as u32;
        for at in self.fixups {
            let v = le32(&self.fixed, at).unwrap() + flen;
            self.fixed[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        self.fixed.extend(self.variable);
        self.fixed
    }
}

/// 讀 information buffer 中 `at` 位置的 uicc-ref-byte-array
pub fn read_uicc_bytes(info: &[u8], at: usize) -> Result<Vec<u8>> {
    let bad = || {
        Error::Transport(rlpa_core::tr!(
            "MBIM 回應的位元組陣列欄位超出範圍",
            "MBIM response byte array field out of range"
        ))
    };
    let len = le32(info, at).ok_or_else(bad)? as usize;
    let off = le32(info, at + 4).ok_or_else(bad)? as usize;
    if len == 0 {
        return Ok(vec![]);
    }
    info.get(off..off + len).map(|d| d.to_vec()).ok_or_else(bad)
}

// ---------- 訊息 ----------

pub fn build_open(txn: u32) -> Vec<u8> {
    let mut f = Vec::with_capacity(16);
    f.extend(MSG_OPEN.to_le_bytes());
    f.extend(16u32.to_le_bytes());
    f.extend(txn.to_le_bytes());
    f.extend(MAX_CONTROL_TRANSFER.to_le_bytes());
    f
}

pub fn build_close(txn: u32) -> Vec<u8> {
    let mut f = Vec::with_capacity(12);
    f.extend(MSG_CLOSE.to_le_bytes());
    f.extend(12u32.to_le_bytes());
    f.extend(txn.to_le_bytes());
    f
}

pub fn build_command(
    txn: u32,
    service: &[u8; 16],
    cid: u32,
    command_type: u32,
    info: &[u8],
) -> Vec<u8> {
    let total = 48 + info.len();
    let mut f = Vec::with_capacity(total);
    f.extend(MSG_COMMAND.to_le_bytes());
    f.extend((total as u32).to_le_bytes());
    f.extend(txn.to_le_bytes());
    f.extend(1u32.to_le_bytes()); // TotalFragments
    f.extend(0u32.to_le_bytes()); // CurrentFragment
    f.extend_from_slice(service);
    f.extend(cid.to_le_bytes());
    f.extend(command_type.to_le_bytes());
    f.extend((info.len() as u32).to_le_bytes());
    f.extend_from_slice(info);
    f
}

/// MBIM 狀態碼名稱，由 libmbim `mbim-errors.h`（2026-12）MbimStatusError 自動產生
fn status_name(s: u32) -> &'static str {
    match s {
        0 => "NONE",
        1 => "BUSY",
        2 => "FAILURE",
        3 => "SIM_NOT_INSERTED",
        4 => "BAD_SIM",
        5 => "PIN_REQUIRED",
        6 => "PIN_DISABLED",
        7 => "NOT_REGISTERED",
        8 => "PROVIDERS_NOT_FOUND",
        9 => "NO_DEVICE_SUPPORT",
        10 => "PROVIDER_NOT_VISIBLE",
        11 => "DATA_CLASS_NOT_AVAILABLE",
        12 => "PACKET_SERVICE_DETACHED",
        13 => "MAX_ACTIVATED_CONTEXTS",
        14 => "NOT_INITIALIZED",
        15 => "VOICE_CALL_IN_PROGRESS",
        16 => "CONTEXT_NOT_ACTIVATED",
        17 => "SERVICE_NOT_ACTIVATED",
        18 => "INVALID_ACCESS_STRING",
        19 => "INVALID_USER_NAME_PWD",
        20 => "RADIO_POWER_OFF",
        21 => "INVALID_PARAMETERS",
        22 => "READ_FAILURE",
        23 => "WRITE_FAILURE",
        25 => "NO_PHONEBOOK",
        26 => "PARAMETER_TOO_LONG",
        27 => "STK_BUSY",
        28 => "OPERATION_NOT_ALLOWED",
        29 => "MEMORY_FAILURE",
        30 => "INVALID_MEMORY_INDEX",
        31 => "MEMORY_FULL",
        32 => "FILTER_NOT_SUPPORTED",
        33 => "DSS_INSTANCE_LIMIT",
        34 => "INVALID_DEVICE_SERVICE_OPERATION",
        35 => "AUTH_INCORRECT_AUTN",
        36 => "AUTH_SYNC_FAILURE",
        37 => "AUTH_AMF_NOT_SET",
        38 => "CONTEXT_NOT_SUPPORTED",
        100 => "SMS_UNKNOWN_SMSC_ADDRESS",
        101 => "SMS_NETWORK_TIMEOUT",
        102 => "SMS_LANG_NOT_SUPPORTED",
        103 => "SMS_ENCODING_NOT_SUPPORTED",
        104 => "SMS_FORMAT_NOT_SUPPORTED",
        2269315073 => "MS_NO_LOGICAL_CHANNELS",
        2269315074 => "MS_SELECT_FAILED",
        2269315075 => "MS_INVALID_LOGICAL_CHANNEL",
        2432696321 => "INVALID_SIGNATURE",
        2432696322 => "INVALID_IMEI",
        2432696323 => "INVALID_TIMESTAMP",
        2432696324 => "NETWORK_LIST_TOO_LARGE",
        2432696325 => "SIGNATURE_ALGORITHM_NOT_SUPPORTED",
        2432696326 => "FEATURE_NOT_SUPPORTED",
        2432696327 => "DECODE_OR_PARSING_ERROR",
        _ => "MBIM error",
    }
}

pub struct MbimTransport<P: MbimPort> {
    port: P,
    txn: u32,
    timeout: Duration,
    opened: bool,
    pub debug: bool,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

impl<P: MbimPort> MbimTransport<P> {
    /// 送出 MBIM OPEN 建立控制通道。
    pub fn new(port: P) -> Result<Self> {
        let mut t = MbimTransport {
            port,
            txn: 0,
            timeout: Duration::from_secs(30),
            opened: false,
            debug: false,
        };
        let txn = t.next_txn();
        let r = t.exchange(&build_open(txn), MSG_OPEN_DONE, txn)?;
        let status = le32(&r, 12).unwrap_or(u32::MAX);
        if status != 0 {
            return Err(Error::Transport(rlpa_core::tr!(
                "MBIM OPEN 失敗：{}（{status}）",
                "MBIM OPEN failed: {} ({status})",
                status_name(status)
            )));
        }
        t.opened = true;
        Ok(t)
    }

    fn next_txn(&mut self) -> u32 {
        self.txn = self.txn.wrapping_add(1).max(1);
        self.txn
    }

    /// 送出並等待指定類型與交易 ID 的回應；COMMAND_DONE 會重組分段。
    fn exchange(&mut self, frame: &[u8], expect: u32, txn: u32) -> Result<Vec<u8>> {
        if self.debug {
            eprintln!("[mbim] >> {}", hex(frame));
        }
        self.port.send(frame).map_err(|e| {
            Error::Transport(rlpa_core::tr!(
                "MBIM 寫入失敗：{e}",
                "MBIM write failed: {e}"
            ))
        })?;
        let deadline = std::time::Instant::now() + self.timeout;
        let mut assembled: Option<(Vec<u8>, u32, u32)> = None; // (首段, 總段數, 已收段數)
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(Error::Transport(rlpa_core::tr!(
                    "MBIM 等待回應逾時",
                    "MBIM response timed out"
                )));
            }
            let Some(m) = self.port.recv(left).map_err(|e| {
                Error::Transport(rlpa_core::tr!(
                    "MBIM 讀取失敗：{e}",
                    "MBIM read failed: {e}"
                ))
            })?
            else {
                continue;
            };
            if self.debug {
                eprintln!("[mbim] << {}", hex(&m));
            }
            let (Some(kind), Some(rtxn)) = (le32(&m, 0), le32(&m, 8)) else {
                continue;
            };
            if rtxn != txn {
                continue; // 指示訊息或其他交易
            }
            if kind == MSG_FUNCTION_ERROR {
                let e = le32(&m, 12).unwrap_or(0);
                return Err(Error::Transport(rlpa_core::tr!(
                    "MBIM 函式錯誤（{e}）",
                    "MBIM function error ({e})"
                )));
            }
            if kind != expect {
                continue;
            }
            if kind != MSG_COMMAND_DONE {
                return Ok(m);
            }
            let total = le32(&m, 12).unwrap_or(1).max(1);
            let current = le32(&m, 16).unwrap_or(0);
            match assembled.as_mut() {
                None if current == 0 => assembled = Some((m, total, 1)),
                Some((buf, _, got)) if current == *got => {
                    // 後續分段：header(12) + fragment header(8) 之後都是資料
                    buf.extend_from_slice(m.get(20..).unwrap_or(&[]));
                    *got += 1;
                }
                _ => {
                    return Err(Error::Transport(rlpa_core::tr!(
                        "MBIM 分段順序錯誤",
                        "MBIM fragment out of order"
                    )))
                }
            }
            if let Some((buf, total, got)) = &assembled {
                if got == total {
                    return Ok(buf.clone());
                }
            }
        }
    }

    fn close_channel(&mut self, channel: u32) -> Result<()> {
        let info = InfoBuilder::default()
            .u32(channel)
            .u32(CHANNEL_GROUP)
            .build();
        let r = self.set(CID_CLOSE_CHANNEL, &info)?;
        let status = le32(&r, 0).unwrap_or(0x9000);
        if status != 0x9000 && status != 0 {
            return Err(Error::Transport(rlpa_core::tr!(
                "關閉通道失敗，狀態 {status:04X}",
                "Failed to close channel, status {status:04X}"
            )));
        }
        Ok(())
    }

    /// 送出 SET 指令，回傳 information buffer。
    fn set(&mut self, cid: u32, info: &[u8]) -> Result<Vec<u8>> {
        let (status, buf) = self.set_raw(cid, info)?;
        if status != 0 {
            return Err(Error::Transport(rlpa_core::tr!(
                "MBIM UICC 指令 {cid} 失敗：{}（{status}）",
                "MBIM UICC command {cid} failed: {} ({status})",
                status_name(status)
            )));
        }
        Ok(buf)
    }

    /// 回傳 (MBIM 狀態, information buffer)；狀態非 0 時 buffer 仍可能帶資料
    fn set_raw(&mut self, cid: u32, info: &[u8]) -> Result<(u32, Vec<u8>)> {
        let txn = self.next_txn();
        let frame = build_command(txn, &UUID_MS_UICC_LOW_LEVEL_ACCESS, cid, COMMAND_SET, info);
        let r = self.exchange(&frame, MSG_COMMAND_DONE, txn)?;
        // COMMAND_DONE：header 12 + frag 8 + uuid 16 + cid 4 + status 4 + len 4
        let status = le32(&r, 40).ok_or_else(|| {
            Error::Transport(rlpa_core::tr!("MBIM 回應太短", "MBIM response too short"))
        })?;
        let len = le32(&r, 44).unwrap_or(0) as usize;
        let buf = 48usize.checked_add(len).and_then(|end| r.get(48..end));
        match buf {
            Some(d) => Ok((status, d.to_vec())),
            // 已經是失敗狀態時，保留真正的錯誤碼
            None if status != 0 => Ok((status, vec![])),
            None => Err(Error::Transport(rlpa_core::tr!(
                "MBIM information buffer 長度不符",
                "MBIM information buffer length mismatch"
            ))),
        }
    }
}

/// MBIM_STATUS_MS_SELECT_FAILED（MS UICC Low Level Access）
const STATUS_MS_SELECT_FAILED: u32 = 0x8743_0002;

fn sw_bytes(status: u32) -> [u8; 2] {
    [(status >> 8) as u8, status as u8]
}

impl<P: MbimPort> ApduTransport for MbimTransport<P> {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        let info = InfoBuilder::default()
            .uicc_bytes(aid)
            .u32(0)
            .u32(CHANNEL_GROUP)
            .build();
        let (mbim_status, r) = self.set_raw(CID_OPEN_CHANNEL, &info)?;
        if mbim_status == STATUS_MS_SELECT_FAILED {
            // 卡片拒絕 SELECT：數據機在 MBIM 層回報，buffer 可能帶 SW 與已配的通道
            if let Some(ch) = le32(&r, 4).filter(|c| *c != 0) {
                let _ = self.close_channel(ch);
            }
            return Err(match le32(&r, 0).map(sw_bytes) {
                Some(sw) if sw != [0, 0] => rlpa_core::apdu::select_error(u16::from_be_bytes(sw)),
                _ => Error::AppletNotFound("MBIM_STATUS_MS_SELECT_FAILED".into()),
            });
        }
        if mbim_status != 0 {
            return Err(Error::Transport(rlpa_core::tr!(
                "MBIM UICC 指令 {CID_OPEN_CHANNEL} 失敗：{}（{mbim_status}）",
                "MBIM UICC command {CID_OPEN_CHANNEL} failed: {} ({mbim_status})",
                status_name(mbim_status)
            )));
        }
        let status = le32(&r, 0).ok_or_else(|| {
            Error::Transport(rlpa_core::tr!(
                "Open Channel 回應太短",
                "Open Channel response too short"
            ))
        })?;
        let sw = sw_bytes(status);
        if !rlpa_core::apdu::select_ok(u16::from_be_bytes(sw)) {
            // 數據機若已配了通道，關掉再試下一個 AID，避免通道用盡
            if let Some(ch) = le32(&r, 4).filter(|c| *c != 0) {
                let _ = self.close_channel(ch);
            }
            return Err(rlpa_core::apdu::select_error(u16::from_be_bytes(sw)));
        }
        let ch = le32(&r, 4).ok_or_else(|| {
            Error::Transport(rlpa_core::tr!(
                "Open Channel 沒有通道號碼",
                "Open Channel returned no channel number"
            ))
        })?;
        // 0 表示失敗；邏輯通道是 1–19。超出範圍的先釋放再回報
        if ch > 19 {
            let _ = self.close_channel(ch);
        }
        u8::try_from(ch)
            .ok()
            .filter(|c| (1..=19).contains(c))
            .ok_or_else(|| {
                Error::Transport(rlpa_core::tr!(
                    "通道號碼 {ch} 超出範圍",
                    "Channel number {ch} out of range"
                ))
            })
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let cla = apdu[0];
        let ch = if cla & 0x40 != 0 {
            (cla & 0x0F) + 4
        } else {
            cla & 0x03
        } as u32;
        let info = InfoBuilder::default()
            .u32(ch)
            .u32(0)
            .u32(0)
            .uicc_bytes(apdu)
            .build();
        let r = self.set(CID_APDU, &info)?;
        let status = le32(&r, 0).ok_or_else(|| {
            Error::Transport(rlpa_core::tr!("APDU 回應太短", "APDU response too short"))
        })?;
        let mut data = read_uicc_bytes(&r, 4)?;
        data.extend(sw_bytes(status));
        Ok(data)
    }

    fn close_logical_channel(&mut self, channel: u8) -> Result<()> {
        self.close_channel(channel as u32)
    }
}

impl<P: MbimPort> Drop for MbimTransport<P> {
    fn drop(&mut self) {
        if self.opened {
            self.timeout = Duration::from_secs(3);
            let txn = self.next_txn();
            let _ = self.exchange(&build_close(txn), MSG_CLOSE_DONE, txn);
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
                let mut b = vec![0u8; MAX_CONTROL_TRANSFER as usize];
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

        fn take(&mut self) -> Option<Vec<u8>> {
            let len = le32(&self.buf, 4)? as usize;
            if len < 12 {
                self.buf.clear();
                return None;
            }
            if self.buf.len() < len {
                return None;
            }
            Some(self.buf.drain(..len).collect())
        }
    }

    impl MbimPort for CdcWdm {
        fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
            self.file.write_all(frame)
        }
        fn recv(&mut self, timeout: Duration) -> std::io::Result<Option<Vec<u8>>> {
            if let Some(f) = self.take() {
                return Ok(Some(f));
            }
            match self.rx.recv_timeout(timeout) {
                Ok(Ok(chunk)) => {
                    self.buf.extend(chunk);
                    Ok(self.take())
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Ok(None),
            }
        }
    }
}

#[cfg(unix)]
pub use device::CdcWdm;

#[cfg(unix)]
pub fn open(path: &str) -> Result<MbimTransport<CdcWdm>> {
    let port = CdcWdm::open(path).map_err(|e| {
        Error::Transport(rlpa_core::tr!(
            "無法開啟 {path}：{e}",
            "Cannot open {path}: {e}"
        ))
    })?;
    MbimTransport::new(port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// 回應產生器：依收到的 CID 回傳 (status, information buffer)
    type Handler = Box<dyn FnMut(u32, &[u8]) -> (u32, Vec<u8>)>;

    struct FakeModem {
        handler: Handler,
        out: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
        fragment: bool,
    }

    fn done(txn: u32, cid: u32, status: u32, info: &[u8]) -> Vec<u8> {
        let total = 48 + info.len();
        let mut f = Vec::new();
        f.extend(MSG_COMMAND_DONE.to_le_bytes());
        f.extend((total as u32).to_le_bytes());
        f.extend(txn.to_le_bytes());
        f.extend(1u32.to_le_bytes());
        f.extend(0u32.to_le_bytes());
        f.extend_from_slice(&UUID_MS_UICC_LOW_LEVEL_ACCESS);
        f.extend(cid.to_le_bytes());
        f.extend(status.to_le_bytes());
        f.extend((info.len() as u32).to_le_bytes());
        f.extend_from_slice(info);
        f
    }

    impl MbimPort for FakeModem {
        fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
            self.sent.push(frame.to_vec());
            let kind = le32(frame, 0).unwrap();
            let txn = le32(frame, 8).unwrap();
            let reply = |k: u32| {
                let mut f = Vec::new();
                f.extend(k.to_le_bytes());
                f.extend(16u32.to_le_bytes());
                f.extend(txn.to_le_bytes());
                f.extend(0u32.to_le_bytes());
                f
            };
            match kind {
                MSG_OPEN => self.out.push_back(reply(MSG_OPEN_DONE)),
                MSG_CLOSE => self.out.push_back(reply(MSG_CLOSE_DONE)),
                MSG_COMMAND => {
                    assert_eq!(&frame[20..36], &UUID_MS_UICC_LOW_LEVEL_ACCESS);
                    assert_eq!(le32(frame, 40), Some(COMMAND_SET));
                    let cid = le32(frame, 36).unwrap();
                    let ilen = le32(frame, 44).unwrap() as usize;
                    assert_eq!(frame.len(), 48 + ilen);
                    // 先塞一個無關的指示訊息
                    let mut ind = done(0, 99, 0, &[]);
                    ind[0..4].copy_from_slice(&0x8000_0007u32.to_le_bytes());
                    self.out.push_back(ind);
                    let (status, info) = (self.handler)(cid, &frame[48..]);
                    let whole = done(txn, cid, status, &info);
                    if self.fragment && whole.len() > 52 {
                        // 拆成兩段：第二段只帶 header + fragment header + 剩餘資料
                        let (a, b) = whole.split_at(52);
                        let mut f1 = a.to_vec();
                        f1[12..16].copy_from_slice(&2u32.to_le_bytes());
                        let mut f2 = Vec::new();
                        f2.extend(MSG_COMMAND_DONE.to_le_bytes());
                        f2.extend(((20 + b.len()) as u32).to_le_bytes());
                        f2.extend(txn.to_le_bytes());
                        f2.extend(2u32.to_le_bytes());
                        f2.extend(1u32.to_le_bytes());
                        f2.extend_from_slice(b);
                        self.out.push_back(f1);
                        self.out.push_back(f2);
                    } else {
                        self.out.push_back(whole);
                    }
                }
                _ => panic!("非預期訊息 {kind:X}"),
            }
            Ok(())
        }
        fn recv(&mut self, _: Duration) -> std::io::Result<Option<Vec<u8>>> {
            Ok(self.out.pop_front())
        }
    }

    #[test]
    fn info_builder_layout() {
        // Open Channel：AppId(len,off) + P2 + group；AID 16 位元組放在 offset 16
        let info = InfoBuilder::default()
            .uicc_bytes(&[0xAA; 3])
            .u32(0)
            .u32(1)
            .build();
        assert_eq!(&info[0..4], &3u32.to_le_bytes());
        assert_eq!(&info[4..8], &16u32.to_le_bytes());
        assert_eq!(&info[8..12], &0u32.to_le_bytes());
        assert_eq!(&info[12..16], &1u32.to_le_bytes());
        assert_eq!(&info[16..], &[0xAA, 0xAA, 0xAA, 0x00]); // 補齊
        assert_eq!(read_uicc_bytes(&info, 0).unwrap(), vec![0xAA; 3]);
    }

    fn session(fragment: bool) {
        let handler: Handler = Box::new(|cid, info| match cid {
            CID_OPEN_CHANNEL => {
                let aid = read_uicc_bytes(info, 0).unwrap();
                assert_eq!(aid, rlpa_core::ISD_R_AID.to_vec());
                assert_eq!(le32(info, 12), Some(CHANNEL_GROUP));
                (
                    0,
                    InfoBuilder::default()
                        .u32(0x9000)
                        .u32(3)
                        .uicc_bytes(&[0x6F, 0x00])
                        .build(),
                )
            }
            CID_APDU => {
                assert_eq!(le32(info, 0), Some(3)); // 通道
                let apdu = read_uicc_bytes(info, 12).unwrap();
                assert_eq!(apdu, vec![0x83, 0xE2, 0x91, 0x00, 0x00]);
                (
                    0,
                    InfoBuilder::default()
                        .u32(0x9000)
                        .uicc_bytes(&[0xBF; 40])
                        .build(),
                )
            }
            CID_CLOSE_CHANNEL => {
                assert_eq!(le32(info, 0), Some(3));
                (0, InfoBuilder::default().u32(0x9000).build())
            }
            _ => panic!(),
        });
        let m = FakeModem {
            handler,
            out: VecDeque::new(),
            sent: vec![],
            fragment,
        };
        let mut t = MbimTransport::new(m).unwrap();
        assert_eq!(t.open_logical_channel(&rlpa_core::ISD_R_AID).unwrap(), 3);
        let r = t.transmit(&[0x83, 0xE2, 0x91, 0x00, 0x00]).unwrap();
        assert_eq!(r.len(), 42);
        assert_eq!(&r[40..], &[0x90, 0x00]);
        t.close_logical_channel(3).unwrap();
    }

    #[test]
    fn full_session() {
        session(false);
    }

    #[test]
    fn fragmented_response() {
        session(true);
    }

    #[test]
    fn errors() {
        let handler: Handler = Box::new(|cid, _| match cid {
            CID_OPEN_CHANNEL => (
                0,
                InfoBuilder::default()
                    .u32(0x6A82)
                    .u32(0)
                    .uicc_bytes(&[])
                    .build(),
            ),
            CID_APDU => (9, vec![]),
            _ => (0, InfoBuilder::default().u32(0x9000).build()),
        });
        let mut t = MbimTransport::new(FakeModem {
            handler,
            out: VecDeque::new(),
            sent: vec![],
            fragment: false,
        })
        .unwrap();
        assert!(t
            .open_logical_channel(&rlpa_core::ISD_R_AID)
            .unwrap_err()
            .to_string()
            .contains("6A82"));
        assert!(t
            .transmit(&[0x81, 0xE2, 0x91, 0, 0])
            .unwrap_err()
            .to_string()
            .contains("NO_DEVICE_SUPPORT"));
    }

    /// 數據機在 MBIM 層回 MS_SELECT_FAILED：要當成「沒有這個 AID」，探測才會試下一個
    #[test]
    fn select_failed_status_probes_next_aid() {
        let handler: Handler = Box::new(|cid, info| match cid {
            CID_OPEN_CHANNEL => {
                let aid = read_uicc_bytes(info, 0).unwrap();
                if aid == rlpa_core::ISD_R_AID.to_vec() {
                    (STATUS_MS_SELECT_FAILED, vec![])
                } else {
                    (
                        0,
                        InfoBuilder::default()
                            .u32(0x9000)
                            .u32(2)
                            .uicc_bytes(&[])
                            .build(),
                    )
                }
            }
            _ => (0, InfoBuilder::default().u32(0x9000).build()),
        });
        let t = MbimTransport::new(FakeModem {
            handler,
            out: VecDeque::new(),
            sent: vec![],
            fragment: false,
        })
        .unwrap();
        let e = rlpa_core::es10::Es10::open(t).unwrap();
        assert_eq!(e.aid()[11..13], [0x89, 0x00]);
        assert_eq!(e.aid()[7], 0x00); // eSIM.me：A0000005591010 000000 0089000003 00
    }

    /// 失敗回應的 buffer 長度欄異常時，仍要回報真正的 MBIM 錯誤
    #[test]
    fn keeps_status_when_buffer_length_is_wrong() {
        struct BadLen(FakeModem);
        impl MbimPort for BadLen {
            fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
                self.0.send(frame)?;
                for f in self.0.out.iter_mut() {
                    if le32(f, 0) == Some(MSG_COMMAND_DONE) {
                        f[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
                    }
                }
                Ok(())
            }
            fn recv(&mut self, timeout: Duration) -> std::io::Result<Option<Vec<u8>>> {
                self.0.recv(timeout)
            }
        }
        let mut t = MbimTransport::new(BadLen(FakeModem {
            handler: Box::new(|_, _| (3, vec![])),
            out: VecDeque::new(),
            sent: vec![],
            fragment: false,
        }))
        .unwrap();
        let e = t
            .open_logical_channel(&rlpa_core::ISD_R_AID)
            .unwrap_err()
            .to_string();
        assert!(e.contains("SIM_NOT_INSERTED"), "{e}");
    }
}
