//! 傳輸層抽象。
//!
//! 每種硬體（PC/SC 讀卡機、AT 指令數據機、QMI/MBIM、Android OMAPI）實作
//! [`ApduTransport`]，核心邏輯只透過這個 trait 和卡片溝通。

use crate::{Error, Result};

pub trait ApduTransport {
    /// 開啟邏輯通道並選取 `aid`，回傳通道號碼。
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8>;
    /// 傳送一個完整 APDU（CLA 已含通道號碼），回傳 data + SW1 SW2。
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>>;
    fn close_logical_channel(&mut self, channel: u8) -> Result<()>;
}

impl<T: ApduTransport + ?Sized> ApduTransport for Box<T> {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        (**self).open_logical_channel(aid)
    }
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        (**self).transmit(apdu)
    }
    fn close_logical_channel(&mut self, channel: u8) -> Result<()> {
        (**self).close_logical_channel(channel)
    }
}

/// 依 ISO 7816-4 把通道號碼編進 CLA。
/// `base` 為 0x00（業界通用）或 0x80（專屬，例如 GlobalPlatform STORE DATA）。
pub fn cla_for_channel(base: u8, channel: u8) -> u8 {
    let base = base & 0x80;
    if channel < 4 {
        base | channel
    } else {
        base | 0x40 | ((channel - 4) & 0x0F)
    }
}

pub fn split_sw(resp: &[u8]) -> Result<(&[u8], u16)> {
    if resp.len() < 2 {
        return Err(Error::Transport(crate::tr!(
            "回應太短（{} 位元組）",
            "Response too short ({} bytes)",
            resp.len()
        )));
    }
    let n = resp.len();
    Ok((
        &resp[..n - 2],
        u16::from_be_bytes([resp[n - 2], resp[n - 1]]),
    ))
}

/// 傳送 APDU 並處理 `61xx`（GET RESPONSE）與 `6Cxx`（重送正確 Le）。
/// 回傳完整資料與最後的 SW。
pub fn transmit_full<T: ApduTransport + ?Sized>(t: &mut T, apdu: &[u8]) -> Result<(Vec<u8>, u16)> {
    let mut resp = t.transmit(apdu)?;
    let (_, mut sw) = split_sw(&resp)?;

    // 延伸長度（第 5 位元組為 0 且後面還有資料）的 Le 是兩位元組，本專案不使用，原樣回報 6Cxx
    let extended = apdu.len() > 5 && apdu[4] == 0;
    if sw >> 8 == 0x6C && !extended {
        let mut retry = apdu.to_vec();
        // 已有 Le（case 2，或 case 4 的 Lc 資料後還有一個位元組）就替換，否則補上
        let has_le = apdu.len() == 5 || (apdu.len() > 5 && apdu.len() == 6 + apdu[4] as usize);
        if has_le {
            retry[apdu.len() - 1] = (sw & 0xFF) as u8;
        } else {
            retry.push((sw & 0xFF) as u8);
        }
        resp = t.transmit(&retry)?;
        sw = split_sw(&resp)?.1;
    }

    let mut data = split_sw(&resp)?.0.to_vec();
    // GET RESPONSE 屬於業界通用指令：只保留通道號碼，清掉專屬位元與其他旗標
    let gr_cla = if apdu[0] & 0x40 != 0 {
        apdu[0] & 0x4F
    } else {
        apdu[0] & 0x03
    };
    let mut guard = 0;
    while sw >> 8 == 0x61 {
        guard += 1;
        if guard > 256 {
            return Err(Error::Transport(crate::tr!(
                "GET RESPONSE 迴圈過多",
                "Too many GET RESPONSE rounds"
            )));
        }
        let le = (sw & 0xFF) as u8;
        let r = t.transmit(&[gr_cla, 0xC0, 0x00, 0x00, le])?;
        let (d, s) = split_sw(&r)?;
        data.extend_from_slice(d);
        sw = s;
    }
    Ok((data, sw))
}

pub fn sw_ok(sw: u16) -> bool {
    sw == 0x9000 || sw >> 8 == 0x91 || sw >> 8 == 0x92
}

/// SELECT（開通道）成功：9000、91xx／92xx（有主動式指令待取）、61xx（還有回應資料）
pub fn select_ok(sw: u16) -> bool {
    sw_ok(sw) || sw >> 8 == 0x61
}

/// SELECT 失敗時的錯誤：指令或通道層面的問題（不支援邏輯通道、長度錯誤、
/// CLA／INS 不支援、內部錯誤）直接回報；其餘視為卡上沒有（或不允許選取）這個 AID，
/// 讓 ISD-R 探測改試下一個（自訂 COS 拒絕標準 AID 時回什麼 SW 並不一致）
pub fn select_error(sw: u16) -> Error {
    let hard = matches!(sw, 0x6881 | 0x6700 | 0x6D00 | 0x6E00 | 0x6F00) || sw >> 8 == 0x6C;
    if hard {
        Error::Transport(crate::tr!(
            "選取應用程式失敗，SW={sw:04X}",
            "Failed to select the application, SW={sw:04X}"
        ))
    } else {
        Error::AppletNotFound(format!("SW={sw:04X}"))
    }
}

#[cfg(test)]
mod tests {
    /// 6Cxx：SELECT（case 4）要替換原本的 Le，沒有 Le 時才補上
    #[test]
    fn wrong_le_is_replaced() {
        struct T(Vec<Vec<u8>>);
        impl super::ApduTransport for T {
            fn open_logical_channel(&mut self, _: &[u8]) -> crate::Result<u8> {
                Ok(1)
            }
            fn transmit(&mut self, a: &[u8]) -> crate::Result<Vec<u8>> {
                self.0.push(a.to_vec());
                Ok(if self.0.len() == 1 {
                    vec![0x6C, 0x10]
                } else {
                    vec![0x90, 0x00]
                })
            }
            fn close_logical_channel(&mut self, _: u8) -> crate::Result<()> {
                Ok(())
            }
        }
        for (apdu, retry) in [
            (
                vec![0, 0xA4, 4, 0, 2, 1, 2, 0],
                vec![0, 0xA4, 4, 0, 2, 1, 2, 0x10],
            ),
            (
                vec![0, 0xA4, 4, 0, 2, 1, 2],
                vec![0, 0xA4, 4, 0, 2, 1, 2, 0x10],
            ),
            (vec![0, 0xC0, 0, 0, 0], vec![0, 0xC0, 0, 0, 0x10]),
        ] {
            let mut t = T(vec![]);
            super::transmit_full(&mut t, &apdu).unwrap();
            assert_eq!(t.0[1], retry);
        }
    }

    #[test]
    fn select_status_classification() {
        use crate::Error;
        assert!(super::select_ok(0x9000) && super::select_ok(0x9110) && super::select_ok(0x6110));
        assert!(!super::select_ok(0x6A82));
        for sw in [0x6A82, 0x6999, 0x6982, 0x6A86] {
            assert!(
                matches!(super::select_error(sw), Error::AppletNotFound(_)),
                "{sw:04X}"
            );
        }
        for sw in [0x6881, 0x6700, 0x6C10, 0x6E00, 0x6F00] {
            assert!(
                matches!(super::select_error(sw), Error::Transport(_)),
                "{sw:04X}"
            );
        }
    }

    use super::*;

    #[test]
    fn cla_channels() {
        assert_eq!(cla_for_channel(0x80, 0), 0x80);
        assert_eq!(cla_for_channel(0x80, 1), 0x81);
        assert_eq!(cla_for_channel(0x00, 3), 0x03);
        assert_eq!(cla_for_channel(0x00, 4), 0x40);
        assert_eq!(cla_for_channel(0x80, 5), 0xC1);
        assert_eq!(cla_for_channel(0x00, 19), 0x4F);
    }

    struct Scripted(Vec<(Vec<u8>, Vec<u8>)>);
    impl ApduTransport for Scripted {
        fn open_logical_channel(&mut self, _: &[u8]) -> Result<u8> {
            Ok(1)
        }
        fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
            let (exp, resp) = self.0.remove(0);
            assert_eq!(apdu, &exp[..], "非預期 APDU");
            Ok(resp)
        }
        fn close_logical_channel(&mut self, _: u8) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn get_response_chain() {
        let mut t = Scripted(vec![
            (vec![0x81, 0xE2, 0x91, 0x00, 0x01, 0xAA], vec![0x61, 0x02]),
            (vec![0x01, 0xC0, 0x00, 0x00, 0x02], vec![1, 2, 0x61, 0x01]),
            (vec![0x01, 0xC0, 0x00, 0x00, 0x01], vec![3, 0x90, 0x00]),
        ]);
        let (d, sw) = transmit_full(&mut t, &[0x81, 0xE2, 0x91, 0x00, 0x01, 0xAA]).unwrap();
        assert_eq!(d, vec![1, 2, 3]);
        assert_eq!(sw, 0x9000);
    }

    #[test]
    fn get_response_high_channel() {
        let mut t = Scripted(vec![
            (vec![0xC1, 0xE2, 0x91, 0x00, 0x00], vec![0x61, 0x01]),
            (vec![0x41, 0xC0, 0x00, 0x00, 0x01], vec![9, 0x90, 0x00]),
        ]);
        let (d, _) = transmit_full(&mut t, &[0xC1, 0xE2, 0x91, 0x00, 0x00]).unwrap();
        assert_eq!(d, vec![9]);
    }
}
