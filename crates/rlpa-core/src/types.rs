//! 對外輸出的資料型別與編碼小工具。

use serde::Serialize;

use crate::tlv::{self, Tlv};
use crate::{Error, Result};

// ---------- ICCID（交換半位元組的 BCD，補 F） ----------

pub fn iccid_decode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        for nib in [byte & 0x0F, byte >> 4] {
            if nib <= 9 {
                s.push((b'0' + nib) as char);
            } else if nib == 0x0F {
                // 補位
            } else {
                s.push(
                    char::from_digit(nib as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
            }
        }
    }
    s
}

pub fn iccid_encode(s: &str) -> Result<Vec<u8>> {
    let digits: Vec<u8> = s
        .chars()
        .map(|c| {
            c.to_digit(10).map(|d| d as u8).ok_or_else(|| {
                Error::Invalid(crate::tr!(
                    "ICCID 只能是數字：{s}",
                    "ICCID must be digits only: {s}"
                ))
            })
        })
        .collect::<Result<_>>()?;
    if !(18..=20).contains(&digits.len()) {
        return Err(Error::Invalid(crate::tr!(
            "ICCID 長度應為 18–20 位：{s}",
            "ICCID must be 18–20 digits: {s}"
        )));
    }
    let mut out = Vec::with_capacity(10);
    for pair in digits.chunks(2) {
        let lo = pair[0];
        let hi = *pair.get(1).unwrap_or(&0x0F);
        out.push((hi << 4) | lo);
    }
    while out.len() < 10 {
        out.push(0xFF);
    }
    Ok(out)
}

/// 版本號（OCTET STRING SIZE(3)）轉成 "a.b.c"
pub fn version_string(b: &[u8]) -> String {
    b.iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// 解析 BIT STRING（第一個位元組是未使用位元數），回傳設定為 1 的位元索引。
pub fn bit_string_bits(v: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if v.len() < 2 {
        return out;
    }
    let unused = v[0] as usize;
    let total = (v.len() - 1) * 8 - unused.min(7);
    for i in 0..total {
        if v[1 + i / 8] & (0x80 >> (i % 8)) != 0 {
            out.push(i);
        }
    }
    out
}

// ---------- 門號（Profile） ----------

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProfileInfo {
    pub iccid: String,
    pub isdp_aid: Option<String>,
    /// enabled / disabled
    pub state: Option<String>,
    pub nickname: Option<String>,
    pub service_provider_name: Option<String>,
    pub profile_name: Option<String>,
    /// test / provisioning / operational
    pub profile_class: Option<String>,
}

pub fn profile_class_name(n: i64) -> String {
    match n {
        0 => "test".into(),
        1 => "provisioning".into(),
        2 => "operational".into(),
        x => format!("unknown({x})"),
    }
}

impl ProfileInfo {
    /// 解析 ProfileInfo（E3）或 StoreMetadataRequest（BF25），兩者欄位 tag 相同。
    pub fn from_tlv(t: &Tlv<'_>) -> Result<Self> {
        let mut p = ProfileInfo::default();
        for c in t.children()? {
            match c.tag {
                0x5A => p.iccid = iccid_decode(c.value),
                0x4F => p.isdp_aid = Some(hex::encode_upper(c.value)),
                0x9F70 => {
                    p.state = Some(match c.as_int()? {
                        0 => "disabled".into(),
                        1 => "enabled".into(),
                        x => format!("unknown({x})"),
                    })
                }
                0x90 => p.nickname = Some(c.as_utf8()),
                0x91 => p.service_provider_name = Some(c.as_utf8()),
                0x92 => p.profile_name = Some(c.as_utf8()),
                0x95 => p.profile_class = Some(profile_class_name(c.as_int()?)),
                _ => {}
            }
        }
        Ok(p)
    }
}

// ---------- 通知 ----------

#[derive(Debug, Clone, Serialize)]
pub struct NotificationMetadata {
    pub seq_number: i64,
    /// install / enable / disable / delete
    pub operation: String,
    pub address: String,
    pub iccid: Option<String>,
}

pub fn notification_event_name(bits: &[usize]) -> String {
    let names: Vec<&str> = bits
        .iter()
        .map(|b| match b {
            0 => "install",
            1 => "enable",
            2 => "disable",
            3 => "delete",
            _ => "unknown",
        })
        .collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join("+")
    }
}

impl NotificationMetadata {
    /// 解析 NotificationMetadata（BF2F）
    pub fn from_tlv(t: &Tlv<'_>) -> Result<Self> {
        let mut seq = None;
        let mut op = String::from("none");
        let mut addr = String::new();
        let mut iccid = None;
        for c in t.children()? {
            match c.tag {
                0x80 => seq = Some(c.as_int()?),
                0x81 => op = notification_event_name(&bit_string_bits(c.value)),
                0x0C => addr = c.as_utf8(),
                0x5A => iccid = Some(iccid_decode(c.value)),
                _ => {}
            }
        }
        Ok(NotificationMetadata {
            seq_number: seq.ok_or_else(|| {
                Error::Decode(crate::tr!(
                    "通知缺少 seqNumber",
                    "Notification is missing seqNumber"
                ))
            })?,
            operation: op,
            address: addr,
            iccid,
        })
    }
}

// ---------- 晶片資訊 ----------

#[derive(Debug, Clone, Serialize, Default)]
pub struct ChipInfo {
    pub eid: String,
    /// 實際使用的 ISD-R AID（自訂 COS 的卡不是 GSMA 標準值）
    pub isd_r_aid: String,
    pub default_dp_address: Option<String>,
    pub root_ds_address: Option<String>,
    pub euicc_info2: Option<EuiccInfo2>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct EuiccInfo2 {
    pub profile_version: Option<String>,
    pub svn: Option<String>,
    pub firmware_version: Option<String>,
    pub installed_applications: Option<i64>,
    pub free_nonvolatile_memory: Option<i64>,
    pub free_volatile_memory: Option<i64>,
    pub pp_version: Option<String>,
    pub sas_accreditation_number: Option<String>,
    pub ci_pkid_verification: Vec<String>,
    pub ci_pkid_signing: Vec<String>,
}

impl EuiccInfo2 {
    pub fn from_tlv(t: &Tlv<'_>) -> Result<Self> {
        let mut e = EuiccInfo2::default();
        let ski_list = |c: &Tlv<'_>| -> Result<Vec<String>> {
            Ok(c.children()?
                .iter()
                .filter(|x| x.tag == 0x04)
                .map(|x| hex::encode_upper(x.value))
                .collect())
        };
        for c in t.children()? {
            match c.tag {
                0x81 => e.profile_version = Some(version_string(c.value)),
                0x82 => e.svn = Some(version_string(c.value)),
                0x83 => e.firmware_version = Some(version_string(c.value)),
                0x84 => {
                    // extCardResource 內容本身是一串 TLV
                    if let Ok(items) = tlv::parse_all(c.value) {
                        for i in items {
                            let v = tlv::decode_int(i.value).ok();
                            match i.tag {
                                0x81 => e.installed_applications = v,
                                0x82 => e.free_nonvolatile_memory = v,
                                0x83 => e.free_volatile_memory = v,
                                _ => {}
                            }
                        }
                    }
                }
                0x04 => e.pp_version = Some(version_string(c.value)),
                0x0C => e.sas_accreditation_number = Some(c.as_utf8()),
                0xA9 => e.ci_pkid_verification = ski_list(&c)?,
                0xAA => e.ci_pkid_signing = ski_list(&c)?,
                _ => {}
            }
        }
        Ok(e)
    }
}

// ---------- 裝置資訊（送給 SM-DP+ 的 DeviceInfo） ----------

#[derive(Debug, Clone)]
pub struct DeviceInfo {
    /// Type Allocation Code，4 位元組（8 位數字 BCD）
    pub tac: [u8; 4],
}

impl Default for DeviceInfo {
    fn default() -> Self {
        // 與 lpac 相同的預設 TAC
        DeviceInfo {
            tac: [0x35, 0x29, 0x06, 0x11],
        }
    }
}

impl DeviceInfo {
    pub fn with_tac(tac: &str) -> Result<Self> {
        if tac.len() != 8 || !tac.chars().all(|c| c.is_ascii_digit()) {
            return Err(Error::Invalid(crate::tr!(
                "TAC 必須是 8 位數字：{tac}",
                "TAC must be 8 digits: {tac}"
            )));
        }
        let b = hex::decode(tac).map_err(|e| Error::Invalid(e.to_string()))?;
        Ok(DeviceInfo {
            tac: [b[0], b[1], b[2], b[3]],
        })
    }

    /// DeviceInfo ::= SEQUENCE { tac [0], deviceCapabilities [1], imei [2] OPTIONAL }
    /// 這裡回傳的是「內容」，外層 tag 由呼叫端決定（在 CtxParams 內是 A1）。
    pub fn encode_content(&self) -> Vec<u8> {
        let rel = [0x0F, 0x00, 0x00];
        let caps = [
            tlv::tlv(0x80, &rel), // gsmSupportedRelease
            tlv::tlv(0x81, &rel), // utranSupportedRelease
            tlv::tlv(0x85, &rel), // eutranEpcSupportedRelease
        ]
        .concat();
        [tlv::tlv(0x80, &self.tac), tlv::tlv(0xA1, &caps)].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iccid_roundtrip() {
        let s = "8988211000000123456";
        let enc = iccid_encode(s).unwrap();
        assert_eq!(enc[0], 0x98);
        assert_eq!(enc[9], 0xF6);
        assert_eq!(iccid_decode(&enc), s);
        let s20 = "89852000000012345678";
        assert_eq!(iccid_decode(&iccid_encode(s20).unwrap()), s20);
        assert!(iccid_encode("12ab").is_err());
    }

    #[test]
    fn bitstring() {
        assert_eq!(bit_string_bits(&[0x07, 0x80]), vec![0]);
        assert_eq!(bit_string_bits(&[0x04, 0x10]), vec![3]);
        assert_eq!(
            notification_event_name(&bit_string_bits(&[0x06, 0x40])),
            "enable"
        );
    }

    #[test]
    fn tac() {
        assert_eq!(
            DeviceInfo::with_tac("35290611").unwrap().tac,
            [0x35, 0x29, 0x06, 0x11]
        );
        assert!(DeviceInfo::with_tac("1234").is_err());
    }
}
