//! PC/SC 傳輸層：USB 讀卡機 + 可拔插 eSIM 卡（或任何 SGP.22 eUICC）。
//!
//! Windows 走 winscard，Linux/macOS 走 pcsc-lite。

use std::ffi::CString;

use pcsc::{
    Card, Context, Disposition, Protocol, Protocols, Scope, ShareMode, MAX_BUFFER_SIZE_EXTENDED,
};
use rlpa_core::apdu::{cla_for_channel, split_sw, transmit_full, ApduTransport};
use rlpa_core::{Error, Result};

fn perr(e: pcsc::Error) -> Error {
    Error::Transport(rlpa_core::tr!("PC/SC：{e}", "PC/SC: {e}"))
}

/// Windows 內建 CCID 驅動遇到「延伸 APDU 等級」的讀卡機把長回應分塊串接時，會回
/// ERROR_INSUFFICIENT_BUFFER（0x7A），不在 pcsc 的錯誤碼範圍內，變成 `UnknownError`。
/// 實測 InfoThink（VID_1403&PID_7506）在 AuthenticateServer 必現，與接收緩衝區大小、Le 無關。
/// 指令可能已被卡片執行，所以不重送。
fn transmit_err(e: pcsc::Error) -> Error {
    if cfg!(windows) && e == pcsc::Error::UnknownError {
        return Error::Transport(rlpa_core::tr!(
            "PC/SC：讀卡機驅動回報不明錯誤，可能是這台讀卡機或驅動不支援這個指令或過長的回應；請換讀卡機或驅動再試",
            "PC/SC: the reader driver reported an unknown error; this reader or its driver may not support this command or such a long response. Try another reader or driver"
        ));
    }
    perr(e)
}

/// 列出所有讀卡機名稱。
pub fn list_readers() -> Result<Vec<String>> {
    let Some(ctx) = establish()? else {
        return Ok(vec![]);
    };
    match ctx.list_readers_owned() {
        Ok(v) => Ok(v
            .into_iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect()),
        Err(pcsc::Error::NoReadersAvailable) => Ok(vec![]),
        Err(e) => Err(perr(e)),
    }
}

/// Windows 沒插讀卡機時智慧卡服務不會啟動，視同沒有讀卡機。
fn establish() -> Result<Option<Context>> {
    match Context::establish(Scope::User) {
        Ok(c) => Ok(Some(c)),
        Err(pcsc::Error::NoService) | Err(pcsc::Error::ServiceStopped) => Ok(None),
        Err(e) => Err(perr(e)),
    }
}

/// T=0 的 TPDU 沒有 Le：帶資料又帶 Le 的指令（case 4）要去掉 Le，回應改由 61xx／GET RESPONSE 取。
/// 多數驅動會自動處理，但虹堡 EZ100PU 的原廠驅動會直接拒絕。
fn t0_command(apdu: &[u8]) -> &[u8] {
    if apdu.len() > 6 && apdu[4] != 0 && apdu.len() == 6 + apdu[4] as usize {
        &apdu[..apdu.len() - 1]
    } else {
        apdu
    }
}

pub struct PcscTransport {
    card: Card,
    pub reader: String,
}

impl PcscTransport {
    /// `selector` 可以是讀卡機索引（"0"）、名稱的一部分，或留空選第一台。
    pub fn connect(selector: Option<&str>) -> Result<Self> {
        let ctx = establish()?.ok_or_else(|| {
            Error::Transport(rlpa_core::tr!("找不到任何讀卡機（智慧卡服務未啟動，通常代表沒插讀卡機）", "No card reader found (the smart card service is not running, which usually means no reader is plugged in)"))
        })?;
        let readers = match ctx.list_readers_owned() {
            Ok(v) => v,
            Err(pcsc::Error::NoReadersAvailable) => vec![],
            Err(e) => return Err(perr(e)),
        };
        if readers.is_empty() {
            return Err(Error::Transport(rlpa_core::tr!(
                "找不到任何讀卡機",
                "No card reader found"
            )));
        }
        let names: Vec<String> = readers
            .iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect();
        let idx = match selector {
            None | Some("") => 0,
            Some(s) => match s.parse::<usize>() {
                Ok(i) if i < names.len() => i,
                _ => names
                    .iter()
                    .position(|n| n.to_lowercase().contains(&s.to_lowercase()))
                    .ok_or_else(|| {
                        Error::Transport(rlpa_core::tr!(
                            "找不到讀卡機「{s}」，可用：{names:?}",
                            "Card reader \"{s}\" not found, available: {names:?}"
                        ))
                    })?,
            },
        };
        let name = CString::new(names[idx].clone()).map_err(|e| Error::Transport(e.to_string()))?;
        let card = ctx
            .connect(&name, ShareMode::Shared, Protocols::ANY)
            .map_err(|e| match e {
                pcsc::Error::NoSmartcard | pcsc::Error::RemovedCard => {
                    Error::Transport(rlpa_core::tr!(
                        "讀卡機「{}」裡沒有卡片",
                        "No card in reader \"{}\"",
                        names[idx]
                    ))
                }
                e => perr(e),
            })?;
        Ok(PcscTransport {
            card,
            reader: names[idx].clone(),
        })
    }
}

impl ApduTransport for PcscTransport {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        // MANAGE CHANNEL（開啟），由卡片指派通道號碼
        let manage = [0x00, 0x70, 0x00, 0x00, 0x01];
        let mut buf = [0u8; 258];
        let resp = match self.card.transmit(&manage, &mut buf) {
            Ok(r) => r.to_vec(),
            // 卡片重設後，同一個連線要先 reconnect 才能再用
            Err(pcsc::Error::ResetCard) => {
                self.card
                    .reconnect(ShareMode::Shared, Protocols::ANY, Disposition::LeaveCard)
                    .map_err(perr)?;
                self.transmit(&manage)?
            }
            Err(e) => return Err(perr(e)),
        };
        let (data, sw) = split_sw(&resp)?;
        if sw != 0x9000 || data.is_empty() {
            return Err(Error::Transport(rlpa_core::tr!(
                "開啟邏輯通道失敗，SW={sw:04X}",
                "Failed to open logical channel, SW={sw:04X}"
            )));
        }
        let ch = data[0];
        // SELECT by AID
        let mut sel = vec![cla_for_channel(0x00, ch), 0xA4, 0x04, 0x00, aid.len() as u8];
        sel.extend_from_slice(aid);
        sel.push(0x00);
        let sw = match transmit_full(self, &sel) {
            Ok((_, sw)) => sw,
            Err(e) => {
                let _ = self.close_logical_channel(ch);
                return Err(e);
            }
        };
        if !rlpa_core::apdu::select_ok(sw) {
            let _ = self.close_logical_channel(ch);
            return Err(rlpa_core::apdu::select_error(sw));
        }
        Ok(ch)
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_BUFFER_SIZE_EXTENDED];
        let t0 = self.card.status2_owned().map_err(perr)?.protocol2() == Some(Protocol::T0);
        let apdu = if t0 { t0_command(apdu) } else { apdu };
        let r = self.card.transmit(apdu, &mut buf).map_err(transmit_err)?;
        Ok(r.to_vec())
    }

    fn close_logical_channel(&mut self, channel: u8) -> Result<()> {
        if channel == 0 {
            return Ok(());
        }
        let resp = self.transmit(&[0x00, 0x70, 0x80, channel])?;
        let (_, sw) = split_sw(&resp)?;
        if sw != 0x9000 {
            return Err(Error::Transport(rlpa_core::tr!(
                "關閉邏輯通道失敗，SW={sw:04X}",
                "Failed to close logical channel, SW={sw:04X}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::t0_command;

    #[test]
    fn t0_strips_le_only_for_case4() {
        // case 4：去掉 Le
        assert_eq!(
            t0_command(&[0x01, 0xA4, 0x04, 0x00, 0x02, 0xA0, 0x00, 0x00]),
            &[0x01, 0xA4, 0x04, 0x00, 0x02, 0xA0, 0x00]
        );
        // case 1、2、3 原樣送出
        for apdu in [
            &[0x00, 0x70, 0x80, 0x01][..],
            &[0x00, 0xC0, 0x00, 0x00, 0x21][..],
            &[0x81, 0xE2, 0x91, 0x00, 0x03, 0xBF, 0x20, 0x00][..],
        ] {
            assert_eq!(t0_command(apdu), apdu);
        }
    }
}
