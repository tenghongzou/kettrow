//! ES10a/b/c：LPA ↔ eUICC（ISD-R），以 GlobalPlatform STORE DATA 傳送。

use crate::apdu::{cla_for_channel, sw_ok, transmit_full, ApduTransport};
use crate::tlv::{self, cons, tlv, Tlv};
use crate::types::{iccid_encode, ChipInfo, EuiccInfo2, NotificationMetadata, ProfileInfo};
use crate::{Error, Result, KNOWN_ISD_R_AIDS};

/// 預設每個 STORE DATA 區塊的資料長度（與 lpac 相同，部分數據機上限較低）。
pub const DEFAULT_CHUNK: usize = 120;

pub struct Es10<T: ApduTransport> {
    transport: T,
    channel: u8,
    aid: Vec<u8>,
    chunk: usize,
    closed: bool,
}

/// 啟用、停用、刪除、改名的 eUICC 結果碼。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileOp {
    Enable,
    Disable,
    Delete,
}

fn profile_op_error(op: ProfileOp, code: i64) -> String {
    let s = match (op, code) {
        (_, 1) => crate::trs!("找不到該 ICCID/AID", "ICCID/AID not found"),
        (ProfileOp::Enable, 2) | (ProfileOp::Delete, 2) => {
            crate::trs!("門號不在停用狀態", "Profile is not disabled")
        }
        (ProfileOp::Disable, 2) => crate::trs!("門號不在啟用狀態", "Profile is not enabled"),
        (_, 3) => crate::trs!(
            "被門號政策規則（PPR）禁止",
            "Disallowed by profile policy rules (PPR)"
        ),
        (ProfileOp::Enable, 4) => "wrongProfileReenabling",
        (ProfileOp::Enable, 5) | (ProfileOp::Disable, 5) => {
            crate::trs!(
                "CAT 忙碌中（數據機正在使用卡片），請稍後重試",
                "CAT busy (the modem is using the card), try again later"
            )
        }
        (_, 127) => crate::trs!("未定義錯誤", "Undefined error"),
        _ => crate::trs!("未知錯誤", "Unknown error"),
    };
    crate::tr!("{s}（code {code}）", "{s} (code {code})")
}

impl<T: ApduTransport> Es10<T> {
    /// 開啟邏輯通道並選取 ISD-R；依序試 [`KNOWN_ISD_R_AIDS`]（標準 AID 優先）。
    pub fn open(transport: T) -> Result<Self> {
        Self::open_with_aid(transport, None)
    }

    /// 同 [`Es10::open`]；`aid` 有值時只用這個 AID，不探測。
    pub fn open_with_aid(mut transport: T, aid: Option<&[u8]>) -> Result<Self> {
        let new = |transport, channel, aid: &[u8]| Es10 {
            transport,
            channel,
            aid: aid.to_vec(),
            chunk: DEFAULT_CHUNK,
            closed: false,
        };
        if let Some(aid) = aid {
            let channel = transport.open_logical_channel(aid)?;
            return Ok(new(transport, channel, aid));
        }
        // (AID 名稱, 原因, 是否為存取被拒)
        let mut tried: Vec<(String, String, bool)> = Vec::new();
        for (name, hex_aid) in KNOWN_ISD_R_AIDS {
            let aid = hex::decode(hex_aid).expect("KNOWN_ISD_R_AIDS");
            // 只有「沒有這個應用程式」與「存取被拒」才改試下一個；其他錯誤（沒插卡、傳輸中斷）直接回報
            let (reason, denied) = match transport.open_logical_channel(&aid) {
                Ok(channel) => return Ok(new(transport, channel, &aid)),
                Err(Error::AppletNotFound(m)) => (m, false),
                Err(Error::AccessDenied(m)) => (m, true),
                Err(e) => return Err(e),
            };
            // 同樣的原因只列一次
            match tried
                .iter_mut()
                .find(|(_, r, d)| *r == reason && *d == denied)
            {
                Some((names, _, _)) => *names = format!("{names}, {name}"),
                None => tried.push((name.to_string(), reason, denied)),
            }
        }
        let join = |denied: bool| {
            tried
                .iter()
                .filter(|t| t.2 == denied)
                .map(|(names, reason, _)| format!("{names}: {reason}"))
                .collect::<Vec<_>>()
                .join("; ")
        };
        // 有任何一個 AID 被存取規則擋下，最可能的原因就是它：放在最前面，其餘附在後面
        if tried.iter().any(|t| t.2) {
            let others = join(false);
            let denied = join(true);
            return Err(Error::AccessDenied(if others.is_empty() {
                denied
            } else {
                crate::tr!(
                    "{denied}（其他 AID：{others}）",
                    "{denied} (other AIDs: {others})"
                )
            }));
        }
        let detail = join(false);
        Err(Error::AppletNotFound(crate::tr!(
            "試過 {} 個已知 AID 都失敗：{detail}。這張卡可能不是 eUICC，或使用未知的自訂 AID（可手動指定 AID）",
            "none of the {} known AIDs worked: {detail}. The card may not be an eUICC, or it uses an unknown custom AID (specify the AID manually)",
            KNOWN_ISD_R_AIDS.len()
        )))
    }

    /// 實際選到的 ISD-R AID
    pub fn aid(&self) -> &[u8] {
        &self.aid
    }

    #[cfg(test)]
    pub(crate) fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn set_chunk_size(&mut self, n: usize) {
        self.chunk = n.clamp(1, 255);
    }

    pub fn close(mut self) -> Result<()> {
        self.closed = true;
        self.transport.close_logical_channel(self.channel)
    }

    /// 重新開啟邏輯通道。切換門號後數據機會重設卡片（REFRESH），原本的通道就失效了。
    pub fn reopen(&mut self) -> Result<()> {
        if !self.closed {
            // 卡片沒有重設時要先釋放舊通道，否則會用盡；已重設時關閉失敗是正常的
            let _ = self.transport.close_logical_channel(self.channel);
            self.closed = true;
        }
        self.channel = self.transport.open_logical_channel(&self.aid)?;
        self.closed = false;
        Ok(())
    }

    /// 以 STORE DATA 送出一個 ES10 指令（完整 TLV），回傳 eUICC 的回應資料。
    pub fn store_data(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let cla = cla_for_channel(0x80, self.channel);
        let blocks: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(self.chunk).collect()
        };
        if blocks.len() > 256 {
            return Err(Error::Invalid(crate::tr!(
                "指令太長（{} 位元組）",
                "Command too long ({} bytes)",
                data.len()
            )));
        }
        let mut out = Vec::new();
        for (i, block) in blocks.iter().enumerate() {
            let last = i == blocks.len() - 1;
            let mut apdu = vec![
                cla,
                0xE2,
                if last { 0x91 } else { 0x11 },
                i as u8,
                block.len() as u8,
            ];
            apdu.extend_from_slice(block);
            let (resp, sw) = transmit_full(&mut self.transport, &apdu)?;
            if !sw_ok(sw) {
                return Err(Error::StatusWord(sw));
            }
            if last {
                out = resp;
            }
        }
        Ok(out)
    }

    /// 送出指令並解析成單一 TLV，檢查回應 tag。
    fn command(&mut self, req: &[u8], expect_tag: u32) -> Result<Vec<u8>> {
        let resp = self.store_data(req)?;
        let t = tlv::parse_one(&resp)?.0;
        if t.tag != expect_tag {
            return Err(Error::Decode(crate::tr!(
                "預期回應 tag {:X}，實際 {:X}",
                "Expected response tag {:X}, got {:X}",
                expect_tag,
                t.tag
            )));
        }
        Ok(t.raw.to_vec())
    }

    // ---------- 基本資訊 ----------

    pub fn get_eid(&mut self) -> Result<String> {
        let raw = self.command(&tlv(0xBF3E, &tlv(0x5C, &[0x5A])), 0xBF3E)?;
        let t = tlv::parse_exact(&raw)?;
        Ok(hex::encode_upper(t.require_child(0x5A)?.value))
    }

    /// EUICCInfo1（BF20），原樣回傳以便轉送給 SM-DP+。
    pub fn get_euicc_info1(&mut self) -> Result<Vec<u8>> {
        self.command(&[0xBF, 0x20, 0x00], 0xBF20)
    }

    pub fn get_euicc_info2_raw(&mut self) -> Result<Vec<u8>> {
        self.command(&[0xBF, 0x22, 0x00], 0xBF22)
    }

    pub fn get_euicc_challenge(&mut self) -> Result<Vec<u8>> {
        let raw = self.command(&[0xBF, 0x2E, 0x00], 0xBF2E)?;
        let t = tlv::parse_exact(&raw)?;
        Ok(t.require_child(0x80)?.value.to_vec())
    }

    /// (defaultDpAddress, rootDsAddress)
    pub fn get_configured_addresses(&mut self) -> Result<(Option<String>, Option<String>)> {
        let raw = self.command(&[0xBF, 0x3C, 0x00], 0xBF3C)?;
        let t = tlv::parse_exact(&raw)?;
        let s = |tag| -> Result<Option<String>> {
            Ok(t.child(tag)?.map(|c| c.as_utf8()).filter(|s| !s.is_empty()))
        };
        Ok((s(0x80)?, s(0x81)?))
    }

    pub fn set_default_dp_address(&mut self, addr: &str) -> Result<()> {
        let raw = self.command(&tlv(0xBF3F, &tlv(0x80, addr.as_bytes())), 0xBF3F)?;
        self.check_result(&raw, |c| {
            crate::tr!(
                "設定預設 SM-DP+ 位址失敗（code {c}）",
                "Failed to set default SM-DP+ address (code {c})"
            )
        })
    }

    pub fn chip_info(&mut self) -> Result<ChipInfo> {
        let eid = self.get_eid()?;
        let (dp, ds) = self.get_configured_addresses()?;
        let info2 = match self.get_euicc_info2_raw() {
            Ok(raw) => Some(EuiccInfo2::from_tlv(&tlv::parse_exact(&raw)?)?),
            Err(_) => None,
        };
        Ok(ChipInfo {
            isd_r_aid: hex::encode_upper(&self.aid),
            eid,
            default_dp_address: dp,
            root_ds_address: ds,
            euicc_info2: info2,
        })
    }

    // ---------- 門號管理 ----------

    pub fn list_profiles(&mut self) -> Result<Vec<ProfileInfo>> {
        // tagList：只要需要的欄位，避免回傳大圖示
        let tags = [0x5A, 0x4F, 0x9F, 0x70, 0x90, 0x91, 0x92, 0x95];
        let raw = self.command(&tlv(0xBF2D, &tlv(0x5C, &tags)), 0xBF2D)?;
        let t = tlv::parse_exact(&raw)?;
        if let Some(err) = t.child(0x81)? {
            return Err(Error::Euicc(crate::tr!(
                "讀取門號清單失敗（code {}）",
                "Failed to read profile list (code {})",
                err.as_int()?
            )));
        }
        let list = match t.child(0xA0)? {
            Some(l) => l,
            None => return Ok(vec![]),
        };
        list.children()?
            .iter()
            .filter(|c| c.tag == 0xE3)
            .map(ProfileInfo::from_tlv)
            .collect()
    }

    fn check_result(&self, raw: &[u8], msg: impl Fn(i64) -> String) -> Result<()> {
        let t = tlv::parse_exact(raw)?;
        let code = t.require_child(0x80)?.as_int()?;
        if code == 0 {
            Ok(())
        } else {
            Err(Error::Euicc(msg(code)))
        }
    }

    fn profile_op(&mut self, op: ProfileOp, iccid: &str, refresh: bool) -> Result<()> {
        let id = tlv(0x5A, &iccid_encode(iccid)?);
        let (tag, req) = match op {
            ProfileOp::Enable | ProfileOp::Disable => {
                let tag = if op == ProfileOp::Enable {
                    0xBF31
                } else {
                    0xBF32
                };
                let refresh_flag = tlv(0x81, &[if refresh { 0xFF } else { 0x00 }]);
                (tag, cons(tag, &[&tlv(0xA0, &id), &refresh_flag]))
            }
            ProfileOp::Delete => (0xBF33, tlv(0xBF33, &id)),
        };
        let raw = self.command(&req, tag)?;
        self.check_result(&raw, |c| profile_op_error(op, c))
    }

    /// 啟用門號。`refresh` 為 true 時 eUICC 會發 REFRESH 讓數據機重新讀卡。
    pub fn enable_profile(&mut self, iccid: &str, refresh: bool) -> Result<()> {
        self.profile_op(ProfileOp::Enable, iccid, refresh)
    }

    pub fn disable_profile(&mut self, iccid: &str, refresh: bool) -> Result<()> {
        self.profile_op(ProfileOp::Disable, iccid, refresh)
    }

    /// 刪除門號（無法復原）。
    pub fn delete_profile(&mut self, iccid: &str) -> Result<()> {
        self.profile_op(ProfileOp::Delete, iccid, false)
    }

    pub fn set_nickname(&mut self, iccid: &str, nickname: &str) -> Result<()> {
        if nickname.len() > 64 {
            return Err(Error::Invalid(crate::tr!(
                "暱稱最長 64 位元組",
                "Nickname must be at most 64 bytes"
            )));
        }
        let req = cons(
            0xBF29,
            &[
                &tlv(0x5A, &iccid_encode(iccid)?),
                &tlv(0x90, nickname.as_bytes()),
            ],
        );
        let raw = self.command(&req, 0xBF29)?;
        self.check_result(&raw, |c| match c {
            1 => crate::tr!("找不到該 ICCID（code 1）", "ICCID not found (code 1)"),
            c => crate::tr!(
                "設定暱稱失敗（code {c}）",
                "Failed to set nickname (code {c})"
            ),
        })
    }

    // ---------- 通知 ----------

    pub fn list_notifications(&mut self) -> Result<Vec<NotificationMetadata>> {
        let raw = self.command(&[0xBF, 0x28, 0x00], 0xBF28)?;
        let t = tlv::parse_exact(&raw)?;
        if let Some(err) = t.child(0x81)? {
            return Err(Error::Euicc(crate::tr!(
                "讀取通知清單失敗（code {}）",
                "Failed to read notification list (code {})",
                err.as_int()?
            )));
        }
        let list = match t.child(0xA0)? {
            Some(l) => l,
            None => return Ok(vec![]),
        };
        list.children()?
            .iter()
            .filter(|c| c.tag == 0xBF2F)
            .map(NotificationMetadata::from_tlv)
            .collect()
    }

    /// 取出指定序號的待送通知（PendingNotification 的完整 TLV）。
    pub fn retrieve_notification(&mut self, seq: i64) -> Result<Vec<u8>> {
        let seq_u = u64::try_from(seq).map_err(|_| {
            Error::Invalid(crate::tr!(
                "序號不可為負",
                "Sequence number must not be negative"
            ))
        })?;
        let req = tlv(0xBF2B, &tlv(0xA0, &tlv(0x80, &tlv::encode_uint(seq_u))));
        let raw = self.command(&req, 0xBF2B)?;
        let t = tlv::parse_exact(&raw)?;
        if let Some(err) = t.child(0x81)? {
            return Err(Error::Euicc(crate::tr!(
                "取出通知 {seq} 失敗（code {}）",
                "Failed to retrieve notification {seq} (code {})",
                err.as_int()?
            )));
        }
        let list = t.child(0xA0)?.ok_or_else(|| {
            Error::Decode(crate::tr!(
                "通知回應缺少清單",
                "Notification response has no list"
            ))
        })?;
        let first = list.children()?.into_iter().next().ok_or_else(|| {
            Error::Euicc(crate::tr!(
                "找不到序號 {seq} 的通知",
                "Notification {seq} not found"
            ))
        })?;
        Ok(first.raw.to_vec())
    }

    pub fn remove_notification(&mut self, seq: i64) -> Result<()> {
        let seq_u = u64::try_from(seq).map_err(|_| {
            Error::Invalid(crate::tr!(
                "序號不可為負",
                "Sequence number must not be negative"
            ))
        })?;
        let raw = self.command(&tlv(0xBF30, &tlv(0x80, &tlv::encode_uint(seq_u))), 0xBF30)?;
        self.check_result(&raw, |c| match c {
            1 => crate::tr!(
                "找不到序號 {seq} 的通知（code 1）",
                "Notification {seq} not found (code 1)"
            ),
            c => crate::tr!(
                "移除通知失敗（code {c}）",
                "Failed to remove notification (code {c})"
            ),
        })
    }

    // ---------- 下載用（ES10b） ----------

    pub fn authenticate_server(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        self.command(req, 0xBF38)
    }

    pub fn prepare_download(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        self.command(req, 0xBF21)
    }

    /// CancelSession（BF41），reason 見 SGP.22 CancelSessionReason。
    pub fn cancel_session(&mut self, transaction_id: &[u8], reason: u8) -> Result<Vec<u8>> {
        let req = cons(0xBF41, &[&tlv(0x80, transaction_id), &tlv(0x81, &[reason])]);
        self.command(&req, 0xBF41)
    }

    /// 依 SGP.22 2.5.5 把 Bound Profile Package 拆段寫入。
    /// 回傳 ProfileInstallationResult（BF37）的完整 TLV。
    pub fn load_bound_profile_package(&mut self, bpp: &[u8]) -> Result<Vec<u8>> {
        for seg in bpp_segments(bpp)? {
            let resp = self.store_data(&seg)?;
            if !resp.is_empty() {
                // eUICC 回傳資料代表流程結束（成功的最後一段或中途錯誤）
                let t = tlv::parse_one(&resp)?.0;
                if t.tag != 0xBF37 {
                    return Err(Error::Decode(crate::tr!(
                        "BPP 載入回應 tag {:X} 非預期",
                        "Unexpected BPP load response tag {:X}",
                        t.tag
                    )));
                }
                return Ok(t.raw.to_vec());
            }
        }
        Err(Error::Euicc(crate::tr!(
            "BPP 已全部送出但 eUICC 沒有回傳安裝結果",
            "All BPP segments were sent but the eUICC returned no installation result"
        )))
    }
}

impl<T: ApduTransport> Drop for Es10<T> {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.transport.close_logical_channel(self.channel);
        }
    }
}

/// 把 BPP（BF36）切成要依序送出的段落：
/// 1. BF36 標頭 + BF23（initialiseSecureChannelRequest）
/// 2. A0 整段（firstSequenceOf87）
/// 3. A1 標頭，接著每個 88 各自一段
/// 4. A2 整段（若有）
/// 5. A3 標頭，接著每個 86 各自一段
pub fn bpp_segments(bpp: &[u8]) -> Result<Vec<Vec<u8>>> {
    let root = tlv::parse_exact(bpp)?;
    if root.tag != 0xBF36 {
        return Err(Error::Decode(crate::tr!(
            "BPP 根 tag 應為 BF36，實際 {:X}",
            "BPP root tag should be BF36, got {:X}",
            root.tag
        )));
    }
    let children = root.children()?;
    let mut segs: Vec<Vec<u8>> = Vec::new();
    let find = |tag: u32| -> Option<Tlv<'_>> { children.iter().copied().find(|c| c.tag == tag) };

    let isc = find(0xBF23)
        .ok_or_else(|| Error::Decode(crate::tr!("BPP 缺少 BF23", "BPP is missing BF23")))?;
    segs.push([tlv::header_of(&root), isc.raw].concat());

    let a0 =
        find(0xA0).ok_or_else(|| Error::Decode(crate::tr!("BPP 缺少 A0", "BPP is missing A0")))?;
    segs.push(a0.raw.to_vec());

    let a1 =
        find(0xA1).ok_or_else(|| Error::Decode(crate::tr!("BPP 缺少 A1", "BPP is missing A1")))?;
    segs.push(tlv::header_of(&a1).to_vec());
    for c in a1.children()? {
        segs.push(c.raw.to_vec());
    }

    if let Some(a2) = find(0xA2) {
        segs.push(a2.raw.to_vec());
    }

    let a3 =
        find(0xA3).ok_or_else(|| Error::Decode(crate::tr!("BPP 缺少 A3", "BPP is missing A3")))?;
    segs.push(tlv::header_of(&a3).to_vec());
    for c in a3.children()? {
        segs.push(c.raw.to_vec());
    }
    Ok(segs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpp_split_order() {
        let isc = tlv(0xBF23, &[1, 2]);
        let a0 = cons(0xA0, &[&tlv(0x87, &[3])]);
        let a1 = cons(0xA1, &[&tlv(0x88, &[4]), &tlv(0x88, &[5])]);
        let a2 = cons(0xA2, &[&tlv(0x87, &[6])]);
        let a3 = cons(
            0xA3,
            &[&tlv(0x86, &[7]), &tlv(0x86, &[8]), &tlv(0x86, &[9])],
        );
        let bpp = cons(0xBF36, &[&isc, &a0, &a1, &a2, &a3]);
        let segs = bpp_segments(&bpp).unwrap();
        let hdr_len = bpp.len() - (isc.len() + a0.len() + a1.len() + a2.len() + a3.len());
        assert_eq!(segs[0], [&bpp[..hdr_len], &isc[..]].concat());
        assert_eq!(segs[1], a0);
        assert_eq!(segs[2], vec![0xA1, 0x06]);
        assert_eq!(segs[3], tlv(0x88, &[4]));
        assert_eq!(segs[4], tlv(0x88, &[5]));
        assert_eq!(segs[5], a2);
        assert_eq!(segs[6], vec![0xA3, 0x09]);
        assert_eq!(segs.len(), 10);
        // 所有段落串起來必須等於原始 BPP
        assert_eq!(segs.concat(), bpp);
    }

    #[test]
    fn bpp_without_a2() {
        let bpp = cons(
            0xBF36,
            &[
                &tlv(0xBF23, &[1]),
                &cons(0xA0, &[&tlv(0x87, &[3])]),
                &cons(0xA1, &[&tlv(0x88, &[4])]),
                &cons(0xA3, &[&tlv(0x86, &[7])]),
            ],
        );
        let segs = bpp_segments(&bpp).unwrap();
        assert_eq!(segs.len(), 6);
        assert_eq!(segs.concat(), bpp);
    }
}
