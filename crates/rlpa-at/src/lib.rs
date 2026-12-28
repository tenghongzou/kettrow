//! AT 指令傳輸層：透過數據機（例如 Quectel、SIMCom 4G/5G 模組）的序列埠，
//! 用 3GPP TS 27.007 的 `AT+CCHO` / `AT+CGLA` / `AT+CCHC` 存取 eUICC。
//!
//! 注意：與 lpac 相同，把 `AT+CCHO` 回傳的 session ID 當成邏輯通道號碼使用。
//! 大多數模組兩者相同，若遇到不同的模組需要另外處理。

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use rlpa_core::apdu::ApduTransport;
use rlpa_core::{Error, Result};

/// 抽象出「一行一行收送」的通道，讓解析邏輯可以不接硬體測試。
pub trait AtPort {
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()>;
    /// 讀取可用資料，逾時回傳 0。
    fn read_some(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
}

struct SerialAt(Box<dyn serialport::SerialPort>);

impl AtPort for SerialAt {
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.0.write_all(data)?;
        self.0.flush()
    }
    fn read_some(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(0),
            Err(e) => Err(e),
        }
    }
}

pub struct AtTransport<P: AtPort = Box<dyn AtPortDyn>> {
    port: P,
    timeout: Duration,
    pub debug: bool,
    /// 上一個指令是否以 ERROR／+CME ERROR 結束（而非逾時或 I/O 錯誤）
    last_was_error: bool,
    /// 上一個指令逾時，回應可能晚到
    late_reply: bool,
}

/// 物件安全版本（給 Box 用）
pub trait AtPortDyn: AtPort {}
impl<T: AtPort> AtPortDyn for T {}
impl AtPort for Box<dyn AtPortDyn> {
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        (**self).write_all(data)
    }
    fn read_some(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (**self).read_some(buf)
    }
}

fn ioerr(e: impl std::fmt::Display) -> Error {
    Error::Transport(rlpa_core::tr!("序列埠：{e}", "Serial port: {e}"))
}

impl AtTransport {
    /// 開啟序列埠，例如 Linux 的 `/dev/ttyUSB2`、Windows 的 `COM5`。
    pub fn open_serial(path: &str, baud: u32) -> Result<Self> {
        let port = serialport::new(path, baud)
            .timeout(Duration::from_millis(200))
            .open()
            .map_err(|e| {
                Error::Transport(rlpa_core::tr!(
                    "無法開啟 {path}：{e}",
                    "Cannot open {path}: {e}"
                ))
            })?;
        let mut t = AtTransport::new(Box::new(SerialAt(port)) as Box<dyn AtPortDyn>);
        t.init()?;
        Ok(t)
    }
}

impl<P: AtPort> AtTransport<P> {
    pub fn new(port: P) -> Self {
        AtTransport {
            last_was_error: false,
            late_reply: false,
            port,
            timeout: Duration::from_secs(30),
            debug: false,
        }
    }

    fn init(&mut self) -> Result<()> {
        // 關閉回顯；部分模組第一個指令會失敗，所以 AT 先送一次
        let _ = self.command("AT");
        self.command("ATE0")?;
        Ok(())
    }

    /// 送出一個 AT 指令，回傳 OK 之前的所有非空白行。
    pub fn command(&mut self, cmd: &str) -> Result<Vec<String>> {
        if std::mem::take(&mut self.late_reply) {
            self.discard_late_reply(cmd)?;
        }
        if self.debug {
            eprintln!("AT> {cmd}");
        }
        self.port
            .write_all(format!("{cmd}\r").as_bytes())
            .map_err(ioerr)?;
        self.last_was_error = false;
        let start = Instant::now();
        let mut acc = String::new();
        let mut buf = [0u8; 512];
        loop {
            if start.elapsed() > self.timeout {
                self.late_reply = true;
                return Err(Error::Transport(rlpa_core::tr!(
                    "AT 指令逾時：{cmd}",
                    "AT command timed out: {cmd}"
                )));
            }
            let n = self.port.read_some(&mut buf).map_err(ioerr)?;
            if n == 0 {
                continue;
            }
            acc.push_str(&String::from_utf8_lossy(&buf[..n]));
            if let Some(result) = parse_final(&acc, cmd) {
                self.last_was_error = result.is_err();
                if self.debug {
                    eprintln!("AT< {}", acc.trim());
                }
                return result;
            }
        }
    }
}

impl<P: AtPort> AtTransport<P> {
    /// 上一個指令逾時後，它的回應可能晚到；先等它結束，免得被當成下一個指令的回應
    fn discard_late_reply(&mut self, cmd: &str) -> Result<()> {
        let start = Instant::now();
        let mut acc = String::new();
        let mut buf = [0u8; 512];
        while start.elapsed() < self.timeout.min(LATE_REPLY_WAIT) {
            let n = self.port.read_some(&mut buf).map_err(ioerr)?;
            acc.push_str(&String::from_utf8_lossy(&buf[..n]));
            if parse_final(&acc, cmd).is_some() {
                break;
            }
        }
        Ok(())
    }
}

/// 逾時後最多再等多久
const LATE_REPLY_WAIT: Duration = Duration::from_secs(5);

/// 檢查累積的輸出是否已出現最終結果（OK / ERROR / +CME ERROR）。
fn parse_final(acc: &str, cmd: &str) -> Option<Result<Vec<String>>> {
    let lines: Vec<&str> = acc
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    // 輸出還沒以換行結束時，最後一行可能不完整
    let complete = acc.ends_with('\n') || acc.ends_with('\r');
    for (i, l) in lines.iter().enumerate() {
        let is_last = i == lines.len() - 1;
        if is_last && !complete {
            break;
        }
        if *l == "OK" {
            let body = lines[..i]
                .iter()
                .filter(|x| **x != cmd)
                .map(|x| x.to_string())
                .collect();
            return Some(Ok(body));
        }
        if *l == "ERROR" || l.starts_with("+CME ERROR") || l.starts_with("+CMS ERROR") {
            return Some(Err(Error::Transport(rlpa_core::tr!(
                "{cmd} 回傳 {l}（模組可能不支援，或卡片不在）",
                "{cmd} returned {l} (the modem may not support it, or no card is inserted)"
            ))));
        }
    }
    None
}

/// +CME ERROR 是否屬於卡片／模組狀態問題（而非 AID 不存在）：
/// 4 不支援、10 沒插卡、11–12 需要 PIN／PUK、13 卡片故障、14 忙碌、15 卡錯誤、17–18 PIN2／PUK2、
/// 20 memory full（邏輯通道用盡）
fn card_state_error(msg: &str) -> bool {
    let Some(rest) = msg.split("+CME ERROR:").nth(1) else {
        return false;
    };
    let v = rest
        .trim()
        .trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    let v = v.split(['（', '(']).next().unwrap_or(v).trim();
    if let Ok(n) = v.parse::<u32>() {
        return matches!(n, 4 | 10..=15 | 17 | 18 | 20);
    }
    let l = v.to_ascii_lowercase();
    [
        "not supported",
        "sim not inserted",
        "sim failure",
        "sim busy",
        "sim wrong",
        "pin required",
        "puk required",
        "pin2 required",
        "puk2 required",
        "memory full",
    ]
    .iter()
    .any(|k| l.contains(k))
}

/// 從 `+PREFIX: ...` 行取出值。
fn value_after<'a>(lines: &'a [String], prefix: &str) -> Option<&'a str> {
    lines
        .iter()
        .find_map(|l| l.strip_prefix(prefix).map(str::trim))
}

/// 解析 `+CGLA: <len>,"<hex>"`
fn parse_cgla(lines: &[String]) -> Result<Vec<u8>> {
    let v = value_after(lines, "+CGLA:").ok_or_else(|| {
        Error::Transport(rlpa_core::tr!(
            "CGLA 回應格式錯誤：{lines:?}",
            "Malformed CGLA response: {lines:?}"
        ))
    })?;
    let (len_s, hex_s) = v.split_once(',').ok_or_else(|| {
        Error::Transport(rlpa_core::tr!(
            "CGLA 回應格式錯誤：{v}",
            "Malformed CGLA response: {v}"
        ))
    })?;
    let hex_s = hex_s.trim().trim_matches('"');
    let data = hex::decode(hex_s).map_err(|e| {
        Error::Transport(rlpa_core::tr!(
            "CGLA 回應不是 hex：{e}",
            "CGLA response is not hex: {e}"
        ))
    })?;
    if let Ok(n) = len_s.trim().parse::<usize>() {
        if n != hex_s.len() {
            return Err(Error::Transport(rlpa_core::tr!(
                "CGLA 長度不符：宣告 {n}，實際 {}",
                "CGLA length mismatch: declared {n}, got {}",
                hex_s.len()
            )));
        }
    }
    Ok(data)
}

impl<P: AtPort> ApduTransport for AtTransport<P> {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        let lines = match self.command(&format!("AT+CCHO=\"{}\"", hex::encode_upper(aid))) {
            // 模組回 ERROR：通常是卡上沒有這個 AID；但沒插卡、卡片故障、需要 PIN、
            // 模組不支援等（27.007 9.2）直接回報，不再試其他 AID
            Err(Error::Transport(m)) if self.last_was_error && !card_state_error(&m) => {
                return Err(Error::AppletNotFound(m))
            }
            r => r?,
        };
        let v = value_after(&lines, "+CCHO:")
            .or_else(|| {
                lines
                    .iter()
                    .map(String::as_str)
                    .find(|l| l.chars().all(|c| c.is_ascii_digit()))
            })
            .ok_or_else(|| {
                Error::Transport(rlpa_core::tr!(
                    "CCHO 回應格式錯誤：{lines:?}",
                    "Malformed CCHO response: {lines:?}"
                ))
            })?;
        let id: u32 = v.trim().parse().map_err(|_| {
            Error::Transport(rlpa_core::tr!(
                "CCHO 回應不是數字：{v}",
                "CCHO response is not a number: {v}"
            ))
        })?;
        match u8::try_from(id).ok().filter(|c| (1..=19).contains(c)) {
            Some(ch) => Ok(ch),
            None => {
                // 數據機已配了這個 session，釋放後再回報，避免反覆嘗試時用盡
                let _ = self.command(&format!("AT+CCHC={id}"));
                Err(Error::Transport(rlpa_core::tr!(
                    "CCHO 回傳的 session ID {id} 超出邏輯通道範圍",
                    "CCHO session ID {id} is out of logical channel range"
                )))
            }
        }
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        // CGLA 需要通道號碼；從 CLA 還原
        let cla = apdu[0];
        let ch = if cla & 0x40 != 0 {
            (cla & 0x0F) + 4
        } else {
            cla & 0x03
        };
        let h = hex::encode_upper(apdu);
        let lines = self.command(&format!("AT+CGLA={ch},{},\"{h}\"", h.len()))?;
        parse_cgla(&lines)
    }

    fn close_logical_channel(&mut self, channel: u8) -> Result<()> {
        self.command(&format!("AT+CCHC={channel}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// 腳本化的假數據機：每收到一個指令就回一段預設輸出，可分多次吐出。
    struct FakeModem {
        script: VecDeque<(String, Vec<&'static str>)>,
        out: VecDeque<Vec<u8>>,
    }

    impl AtPort for FakeModem {
        fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
            let got = String::from_utf8_lossy(data).trim_end().to_string();
            let (exp, chunks) = self.script.pop_front().expect("沒有預期更多指令");
            assert_eq!(got, exp);
            for c in chunks {
                self.out.push_back(c.as_bytes().to_vec());
            }
            Ok(())
        }
        fn read_some(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.out.pop_front() {
                Some(c) => {
                    buf[..c.len()].copy_from_slice(&c);
                    Ok(c.len())
                }
                None => Ok(0),
            }
        }
    }

    fn modem(script: Vec<(&str, Vec<&'static str>)>) -> AtTransport<FakeModem> {
        AtTransport::new(FakeModem {
            script: script
                .into_iter()
                .map(|(a, b)| (a.to_string(), b))
                .collect(),
            out: VecDeque::new(),
        })
    }

    #[test]
    fn open_transmit_close() {
        let mut t = modem(vec![
            (
                "AT+CCHO=\"A0000005591010FFFFFFFF8900000100\"",
                vec!["\r\n+CCHO: 2\r\n", "\r\nOK\r\n"],
            ),
            (
                "AT+CGLA=2,10,\"82E2910000\"",
                vec!["\r\n+CGLA: 8,\"BF2E9000\"\r\n\r\nOK\r\n"],
            ),
            ("AT+CCHC=2", vec!["\r\nOK\r\n"]),
        ]);
        let ch = t.open_logical_channel(&rlpa_core::ISD_R_AID).unwrap();
        assert_eq!(ch, 2);
        let r = t.transmit(&[0x82, 0xE2, 0x91, 0x00, 0x00]).unwrap();
        assert_eq!(r, vec![0xBF, 0x2E, 0x90, 0x00]);
        t.close_logical_channel(2).unwrap();
    }

    /// 逾時指令的回應晚到，不可當成下一個指令的回應
    #[test]
    fn late_reply_is_discarded() {
        let mut t = modem(vec![
            ("AT+CSIM", vec![]),
            ("AT+CCHO=\"A0\"", vec!["\r\n+CCHO: 2\r\n\r\nOK\r\n"]),
        ]);
        t.timeout = Duration::ZERO;
        assert!(t.command("AT+CSIM").is_err());
        t.timeout = Duration::from_secs(1);
        let late = b"\r\n+CCHO: 1\r\n\r\nOK\r\n".to_vec();
        t.port.out.push_back(late);
        assert_eq!(t.open_logical_channel(&[0xA0]).unwrap(), 2);
    }

    #[test]
    fn bare_number_and_echo() {
        // 未關回顯時，指令本身會被回傳；有些模組 CCHO 只回數字
        let mut t = modem(vec![(
            "AT+CCHO=\"A0000005591010FFFFFFFF8900000100\"",
            vec!["AT+CCHO=\"A0000005591010FFFFFFFF8900000100\"\r\r\n1\r\n\r\nOK\r\n"],
        )]);
        assert_eq!(t.open_logical_channel(&rlpa_core::ISD_R_AID).unwrap(), 1);
    }

    #[test]
    fn cme_error() {
        let mut t = modem(vec![(
            "AT+CCHO=\"A0000005591010FFFFFFFF8900000100\"",
            vec!["\r\n+CME ERROR: 3\r\n"],
        )]);
        let e = t
            .open_logical_channel(&rlpa_core::ISD_R_AID)
            .unwrap_err()
            .to_string();
        assert!(e.contains("+CME ERROR: 3"), "{e}");
    }

    #[test]
    fn card_state_errors_stop_probing() {
        assert!(card_state_error(
            "AT+CCHO=\"A0\" 回傳 +CME ERROR: 10（模組可能不支援，或卡片不在）"
        ));
        assert!(card_state_error(
            "AT+CCHO returned +CME ERROR: SIM not inserted (x)"
        ));
        assert!(!card_state_error(
            "AT+CCHO=\"A0\" returned +CME ERROR: 3 (x)"
        ));
        assert!(!card_state_error("AT+CCHO returned ERROR (x)"));
        let t = modem(vec![(
            "AT+CCHO=\"A0000005591010FFFFFFFF8900000100\"",
            vec!["\r\n+CME ERROR: 10\r\n"],
        )]);
        let e = rlpa_core::es10::Es10::open(t).err().unwrap();
        assert!(matches!(e, Error::Transport(_)), "{e}");
    }

    #[test]
    fn probes_next_aid_after_cme_error() {
        let t = modem(vec![
            (
                "AT+CCHO=\"A0000005591010FFFFFFFF8900000100\"",
                vec!["\r\n+CME ERROR: 3\r\n"],
            ),
            (
                "AT+CCHO=\"A0000005591010000000008900000300\"",
                vec!["\r\n+CCHO: 1\r\n\r\nOK\r\n"],
            ),
            ("AT+CCHC=1", vec!["\r\nOK\r\n"]),
        ]);
        let e = rlpa_core::es10::Es10::open(t).unwrap();
        assert_eq!(
            hex::encode_upper(e.aid()),
            "A0000005591010000000008900000300"
        );
    }

    #[test]
    fn partial_line_waits() {
        assert!(parse_final("\r\nO", "AT").is_none());
        assert!(parse_final("\r\nOK", "AT").is_none());
        assert!(parse_final("\r\nOK\r\n", "AT").is_some());
    }
}
