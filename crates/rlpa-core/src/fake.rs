//! 測試用：模擬 eUICC 與 SM-DP+。
//!
//! 不做任何密碼學驗證，只檢查 LPA 送出的結構與順序是否正確，
//! 讓沒有實體卡片也能跑完整流程。

use std::cell::RefCell;
use std::collections::VecDeque;

use serde_json::{json, Value};

use crate::apdu::ApduTransport;
use crate::es10::bpp_segments;
use crate::es9::{b64, unb64, HttpClient};
use crate::tlv::{self, cons, tlv};
use crate::types::{iccid_decode, iccid_encode};
use crate::{Error, Result};

pub const TID: [u8; 16] = [0x11; 16];

#[derive(Clone)]
pub struct FakeProfile {
    pub iccid: String,
    pub enabled: bool,
    pub nickname: Option<String>,
}

#[derive(Clone)]
pub struct FakeNotification {
    pub seq: i64,
    pub op_bit: u8,
    pub iccid: String,
}

/// 模擬晶片上的 eIM 設定（SGP.32）
#[derive(Clone)]
pub struct FakeEimConfig {
    pub id: String,
    pub fqdn: Option<String>,
    pub counter: i64,
    /// 新增時的其他欄位（金鑰、協定…），原樣回傳
    pub extra: Vec<Vec<u8>>,
}

impl FakeEimConfig {
    fn from_tlv(c: &tlv::Tlv<'_>) -> Self {
        FakeEimConfig {
            id: c.require_child(0x80).unwrap().as_utf8(),
            fqdn: c.child(0x81).unwrap().map(|x| x.as_utf8()),
            counter: c.child(0x83).unwrap().map_or(0, |x| x.as_int().unwrap()),
            extra: c
                .children()
                .unwrap()
                .iter()
                .filter(|x| ![0x80, 0x81, 0x83].contains(&x.tag))
                .map(|x| x.raw.to_vec())
                .collect(),
        }
    }
}

pub struct FakeEuicc {
    pub profiles: Vec<FakeProfile>,
    /// SGP.32：eIM 設定與尚未被 eIM 確認的 eUICC 套件結果（序號, 不含 BF51 外層的結果）
    pub eims: Vec<FakeEimConfig>,
    pub eprs: Vec<(i64, Vec<u8>)>,
    pub notifications: Vec<FakeNotification>,
    pending_cmd: Vec<u8>,
    pending_resp: Vec<u8>,
    /// 預期的 BPP 段落，依序比對
    pub expected_segments: VecDeque<Vec<u8>>,
    pub received_hash_cc: Option<Vec<u8>>,
    pub received_matching_id: Option<String>,
    pub cancelled: bool,
    pub log: Vec<String>,
    next_seq: i64,
    /// 模擬 T=0：回應超過此長度時用 61xx 分段
    pub max_resp: usize,
    /// 卡片的 ISD-R AID（預設 GSMA 標準）；設成自訂值可模擬 5ber 等不接受標準 AID 的卡
    pub isd_r_aid: Vec<u8>,
    /// 這些 AID 開通道時回「存取被拒」（模擬 Android OMAPI 依 ARA-M 拒絕）
    pub denied_aids: Vec<Vec<u8>>,
    /// 每次開通道時收到的 AID
    pub selected_aids: Vec<Vec<u8>>,
    /// eIM 允許回滾時，套件執行前啟用的門號
    pub rollback_to: Option<String>,
    /// 模擬數據機：門號狀態改變後重設卡片，原本的邏輯通道失效
    pub reset_on_switch: bool,
    /// SGP.32 v1.2 的晶片回滾時會自動移除舊結果，v1.0 不會
    pub rollback_removes_old: bool,
    /// 回滾已執行，但回應途中卡片被重設（只發生一次）
    pub lose_rollback_response: bool,
    /// 接下來幾次回滾回 catBusy
    pub cat_busy: u32,
    /// 回滾回 ok，但數據機沒有完成 REFRESH，門號沒有切換
    pub ignore_rollback_refresh: bool,
    /// 接下來幾次移除通知／結果失敗
    pub fail_remove: u32,
    channel_open: bool,
}

impl Default for FakeEuicc {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeEuicc {
    pub fn new() -> Self {
        FakeEuicc {
            profiles: vec![
                FakeProfile {
                    iccid: "8988600000000000001".into(),
                    enabled: true,
                    nickname: Some("主號".into()),
                },
                FakeProfile {
                    iccid: "8988600000000000002".into(),
                    enabled: false,
                    nickname: None,
                },
            ],
            notifications: vec![FakeNotification {
                seq: 3,
                op_bit: 1,
                iccid: "8988600000000000001".into(),
            }],
            eims: vec![],
            eprs: vec![],
            pending_cmd: vec![],
            pending_resp: vec![],
            expected_segments: VecDeque::new(),
            received_hash_cc: None,
            received_matching_id: None,
            cancelled: false,
            log: vec![],
            next_seq: 10,
            isd_r_aid: crate::ISD_R_AID.to_vec(),
            denied_aids: Vec::new(),
            selected_aids: vec![],
            max_resp: 64,
            rollback_to: None,
            reset_on_switch: false,
            rollback_removes_old: false,
            lose_rollback_response: false,
            cat_busy: 0,
            ignore_rollback_refresh: false,
            fail_remove: 0,
            channel_open: false,
        }
    }

    fn result(tag: u32, code: u8) -> Vec<u8> {
        tlv(tag, &tlv(0x80, &[code]))
    }

    /// ProfileInstallationResult（BF37）
    fn install_result(n: &FakeNotification) -> Vec<u8> {
        let success = cons(
            0xA0,
            &[
                &tlv(0x4F, &[0xA0; 16]),
                &tlv(
                    0x04,
                    &[0x30, 0x07, 0xA0, 0x05, 0x30, 0x03, 0x80, 0x01, 0x00],
                ),
            ],
        );
        cons(
            0xBF37,
            &[
                &cons(
                    0xBF27,
                    &[
                        &tlv(0x80, &TID),
                        &Self::notif_meta(n),
                        &tlv(0x06, &[0x2B, 0x06]),
                        &cons(0xA2, &[&success]),
                    ],
                ),
                &tlv(0x5F37, &[0xEE; 8]),
            ],
        )
    }

    /// PendingNotification：安裝是 ProfileInstallationResult，其他是
    /// OtherSignedNotification：{ BF2F, 5F37, euiccCertificate, eumCertificate }
    fn signed_notif(n: &FakeNotification) -> Vec<u8> {
        if n.op_bit == 0 {
            return Self::install_result(n);
        }
        let cert = tlv(0x30, &[]);
        cons(
            0x30,
            &[&Self::notif_meta(n), &tlv(0x5F37, &[1; 4]), &cert, &cert],
        )
    }

    fn notif_meta(n: &FakeNotification) -> Vec<u8> {
        let bits = [0x07 - n.op_bit.min(7), 0x80 >> n.op_bit];
        cons(
            0xBF2F,
            &[
                &tlv(0x80, &tlv::encode_uint(n.seq as u64)),
                &tlv(0x81, &bits),
                &tlv(0x0C, b"notify.example.com"),
                &tlv(0x5A, &iccid_encode(&n.iccid).unwrap()),
            ],
        )
    }

    fn find(&mut self, iccid_raw: &[u8]) -> Option<&mut FakeProfile> {
        let id = iccid_decode(iccid_raw);
        self.profiles.iter_mut().find(|p| p.iccid == id)
    }

    fn handle(&mut self, cmd: &[u8]) -> Vec<u8> {
        // BPP 段落模式
        if let Some(exp) = self.expected_segments.front() {
            if cmd.starts_with(&[0xBF, 0x36])
                || !self.log.is_empty() && self.log.last().unwrap() == "bpp"
            {
                assert_eq!(cmd, &exp[..], "BPP 段落不符");
                self.expected_segments.pop_front();
                self.log.push("bpp".into());
                if self.expected_segments.is_empty() {
                    self.log.push("bpp-done".into());
                    let iccid = "8988600000000000099".to_string();
                    self.profiles.push(FakeProfile {
                        iccid: iccid.clone(),
                        enabled: false,
                        nickname: None,
                    });
                    let n = FakeNotification {
                        seq: self.next_seq,
                        op_bit: 0,
                        iccid,
                    };
                    self.next_seq += 1;
                    let pir = Self::install_result(&n);
                    self.notifications.push(n);
                    return pir;
                }
                return vec![];
            }
        }

        let t = tlv::parse_exact(cmd).expect("指令不是合法 TLV");
        self.log.push(format!("{:X}", t.tag));
        match t.tag {
            0xBF3E => tlv(0xBF3E, &tlv(0x5A, &[0x89; 16])),
            0xBF3C => cons(
                0xBF3C,
                &[
                    &tlv(0x80, b"default.example.com"),
                    &tlv(0x81, b"lpa.ds.gsma.com"),
                ],
            ),
            0xBF20 => tlv(0xBF20, &tlv(0x82, &[2, 2, 0])),
            0xBF22 => cons(
                0xBF22,
                &[
                    &tlv(0x81, &[2, 2, 0]),
                    &tlv(0x82, &[2, 2, 2]),
                    &tlv(0x83, &[1, 0, 0]),
                    &tlv(0x84, &[0x81, 1, 2, 0x82, 3, 0x01, 0x00, 0x00]),
                    &cons(0xA9, &[&tlv(0x04, &[0xAB; 20])]),
                ],
            ),
            0xBF2E => tlv(0xBF2E, &tlv(0x80, &[0x42; 16])),
            0xBF2D => {
                let items: Vec<Vec<u8>> = self
                    .profiles
                    .iter()
                    .map(|p| {
                        let mut f = vec![
                            tlv(0x5A, &iccid_encode(&p.iccid).unwrap()),
                            tlv(0x9F70, &[p.enabled as u8]),
                            tlv(0x91, b"Fake Telecom"),
                            tlv(0x95, &[2]),
                        ];
                        if let Some(n) = &p.nickname {
                            f.push(tlv(0x90, n.as_bytes()));
                        }
                        // 下載進來的門號帶有名稱（與 FakeSmdp 的 metadata 一致）
                        if p.iccid == "8988600000000000099" {
                            f.push(tlv(0x92, b"Travel 5GB"));
                        }
                        cons(0xE3, &f.iter().map(|x| x.as_slice()).collect::<Vec<_>>())
                    })
                    .collect();
                let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
                tlv(0xBF2D, &cons(0xA0, &refs))
            }
            0xBF31 | 0xBF32 => {
                let enable = t.tag == 0xBF31;
                let id = t.path(&[0xA0, 0x5A]).unwrap().unwrap().value.to_vec();
                let any_enabled_other = self.profiles.iter().any(|p| p.enabled);
                match self.find(&id) {
                    None => Self::result(t.tag, 1),
                    Some(p) if p.enabled == enable => Self::result(t.tag, 2),
                    Some(p) => {
                        p.enabled = enable;
                        let _ = any_enabled_other;
                        let n = FakeNotification {
                            seq: self.next_seq,
                            op_bit: if enable { 1 } else { 2 },
                            iccid: iccid_decode(&id),
                        };
                        self.next_seq += 1;
                        self.notifications.push(n);
                        if enable {
                            let target = iccid_decode(&id);
                            let mut disabled = vec![];
                            for q in self.profiles.iter_mut() {
                                if q.enabled && q.iccid != target {
                                    disabled.push(q.iccid.clone());
                                }
                                q.enabled = q.iccid == target;
                            }
                            for d in disabled {
                                let n = FakeNotification {
                                    seq: self.next_seq,
                                    op_bit: 2,
                                    iccid: d,
                                };
                                self.next_seq += 1;
                                self.notifications.push(n);
                            }
                        }
                        Self::result(t.tag, 0)
                    }
                }
            }
            0xBF33 => {
                let id = t.require_child(0x5A).unwrap().value.to_vec();
                match self.find(&id) {
                    None => Self::result(0xBF33, 1),
                    Some(p) if p.enabled => Self::result(0xBF33, 2),
                    Some(_) => {
                        let target = iccid_decode(&id);
                        self.profiles.retain(|p| p.iccid != target);
                        let n = FakeNotification {
                            seq: self.next_seq,
                            op_bit: 3,
                            iccid: target,
                        };
                        self.next_seq += 1;
                        self.notifications.push(n);
                        Self::result(0xBF33, 0)
                    }
                }
            }
            0xBF29 => {
                let id = t.require_child(0x5A).unwrap().value.to_vec();
                let nick = t.require_child(0x90).unwrap().as_utf8();
                match self.find(&id) {
                    None => Self::result(0xBF29, 1),
                    Some(p) => {
                        p.nickname = Some(nick);
                        Self::result(0xBF29, 0)
                    }
                }
            }
            0xBF28 => {
                let items: Vec<Vec<u8>> = self.notifications.iter().map(Self::notif_meta).collect();
                let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
                tlv(0xBF28, &cons(0xA0, &refs))
            }
            0xBF2B if t.path(&[0xA0, 0x82]).unwrap().is_some() => {
                let items: Vec<&[u8]> = self.eprs.iter().map(|(_, r)| r.as_slice()).collect();
                tlv(0xBF2B, &cons(0xA2, &items))
            }
            0xBF2B if t.path(&[0xA0, 0x80]).unwrap().is_none() => {
                let items: Vec<Vec<u8>> =
                    self.notifications.iter().map(Self::signed_notif).collect();
                let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
                let list = cons(0xA0, &refs);
                // SGP.32：不帶 searchCriteria 時回 notificationAndEprList（清單可為空）
                let eprs: Vec<&[u8]> = self.eprs.iter().map(|(_, r)| r.as_slice()).collect();
                tlv(0xBF2B, &cons(0xA3, &[&list, &cons(0xA1, &eprs)]))
            }
            0xBF2B => {
                let seq = t.path(&[0xA0, 0x80]).unwrap().unwrap().as_int().unwrap();
                match self.notifications.iter().find(|n| n.seq == seq) {
                    None => tlv(0xBF2B, &tlv(0x81, &[127])),
                    Some(n) => tlv(0xBF2B, &tlv(0xA0, &Self::signed_notif(n))),
                }
            }
            0xBF30 if self.fail_remove > 0 => {
                self.fail_remove -= 1;
                Self::result(0xBF30, 127)
            }
            0xBF30 => {
                let seq = t.require_child(0x80).unwrap().as_int().unwrap();
                let before = self.notifications.len() + self.eprs.len();
                self.notifications.retain(|n| n.seq != seq);
                self.eprs.retain(|(s, _)| *s != seq);
                Self::result(
                    0xBF30,
                    if self.notifications.len() + self.eprs.len() < before {
                        0
                    } else {
                        1
                    },
                )
            }
            0xBF38 => {
                let tags: Vec<u32> = t.children().unwrap().iter().map(|c| c.tag).collect();
                assert_eq!(
                    tags,
                    vec![0x30, 0x5F37, 0x04, 0x30, 0xA0],
                    "AuthenticateServer 結構錯誤"
                );
                self.received_matching_id = t.path(&[0xA0, 0x80]).unwrap().map(|m| m.as_utf8());
                tlv(0xBF38, &cons(0xA0, &[&tlv(0x30, &[0xA1])]))
            }
            0xBF21 => {
                let ch = t.children().unwrap();
                assert_eq!(ch.first().unwrap().tag, 0x30);
                assert_eq!(ch[1].tag, 0x5F37);
                self.received_hash_cc = ch.iter().find(|c| c.tag == 0x04).map(|c| c.value.to_vec());
                tlv(0xBF21, &cons(0xA0, &[&tlv(0x30, &[0xB2])]))
            }
            0xBF41 => {
                self.cancelled = true;
                tlv(0xBF41, &cons(0xA0, &[&tlv(0x30, &[0])]))
            }
            0xBF55 => {
                let items: Vec<Vec<u8>> = self
                    .eims
                    .iter()
                    .map(|c| {
                        let mut f = vec![tlv(0x80, c.id.as_bytes())];
                        if let Some(q) = &c.fqdn {
                            f.push(tlv(0x81, q.as_bytes()));
                        }
                        f.push(tlv(0x83, &tlv::encode_uint(c.counter as u64)));
                        f.extend(c.extra.iter().cloned());
                        // 依定義順序（context 標籤編號），不是標籤位元組大小
                        f.sort_by_key(|x| tlv::parse_exact(x).unwrap().tag & 0x1F);
                        cons(0x30, &f.iter().map(|x| x.as_slice()).collect::<Vec<_>>())
                    })
                    .collect();
                let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
                tlv(0xBF55, &cons(0xA0, &refs))
            }
            0xBF57 => {
                if !self.eims.is_empty() {
                    return tlv(0xBF57, &tlv(0x81, &[2]));
                }
                let list = t.require_child(0xA0).unwrap().children().unwrap();
                let mut oks = vec![];
                for c in list {
                    self.eims.push(FakeEimConfig::from_tlv(&c));
                    oks.push(tlv(0x05, &[]));
                }
                let refs: Vec<&[u8]> = oks.iter().map(|x| x.as_slice()).collect();
                tlv(0xBF57, &cons(0xA0, &refs))
            }
            0xBF51 => self.load_euicc_package(&t),
            0xBF56 => {
                // GetCertsRequest：euiccCiPKId 是 AUTOMATIC TAGS 的 [0]
                for c in t.children().unwrap() {
                    assert_eq!(c.tag, 0x80, "GetCertsRequest 元件標籤錯誤");
                }
                cons(
                    0xBF56,
                    &[&cons(
                        0xA0,
                        &[
                            &tlv(0xA5, &tlv(0x30, &[0xE5])),
                            &tlv(0xA6, &tlv(0x30, &[0xE6])),
                        ],
                    )],
                )
            }
            0xBF58 => {
                // ProfileRollbackRequest：refreshFlag 是 AUTOMATIC TAGS 的 [0]
                assert!(
                    t.child(0x80).unwrap().is_some(),
                    "ProfileRollbackRequest 缺 refreshFlag [0]"
                );
                self.rollback()
            }
            0xBF59 => tlv(0xBF59, &tlv(0x80, &[0])),
            0xBF5A => tlv(0xBF5A, &tlv(0x80, &[1])),
            other => panic!("FakeEuicc 不支援 tag {other:X}"),
        }
    }
}

impl FakeEuicc {
    /// 模擬數據機重設卡片
    pub fn reset(&mut self) {
        self.channel_open = false;
    }

    /// SGP.32 ProfileRollback：新結果沿用舊結果的內容，換新序號並加上 rollbackResult [12]
    fn rollback(&mut self) -> Vec<u8> {
        if self.cat_busy > 0 {
            self.cat_busy -= 1;
            return tlv(0xBF58, &tlv(0x02, &[5]));
        }
        let Some(prev) = self.rollback_to.take() else {
            return tlv(0xBF58, &tlv(0x02, &[1]));
        };
        let id = tlv(0x5A, &iccid_encode(&prev).unwrap());
        if !self.ignore_rollback_refresh {
            self.handle(&tlv(0xBF31, &tlv(0xA0, &id)));
        }
        let (old_seq, old) = self.eprs.last().unwrap().clone();
        let seq = self.next_seq;
        self.next_seq += 1;
        let t = tlv::parse_exact(&old).unwrap();
        let fields: Vec<Vec<u8>> = t
            .require_child(0x30)
            .unwrap()
            .children()
            .unwrap()
            .iter()
            .map(|c| match c.tag {
                0x83 => tlv(0x83, &tlv::encode_uint(seq as u64)),
                0x30 => cons(0x30, &[c.value, &tlv(0x8C, &[0])]),
                _ => c.raw.to_vec(),
            })
            .collect();
        let refs: Vec<&[u8]> = fields.iter().map(|x| x.as_slice()).collect();
        let inner = cons(0xA0, &[&cons(0x30, &refs), &tlv(0x5F37, &[0xEE; 8])]);
        if self.rollback_removes_old {
            self.eprs.retain(|(s, _)| *s != old_seq);
        }
        self.eprs.push((seq, inner.clone()));
        cons(0xBF58, &[&tlv(0x02, &[0]), &tlv(0xBF51, &inner)])
    }

    /// SGP.32 LoadEuiccPackage：不驗簽，只檢查 EID、eIM 與計數器，PSMO 交給 SGP.22 的指令處理
    fn load_euicc_package(&mut self, t: &tlv::Tlv<'_>) -> Vec<u8> {
        let signed = t.require_child(0x30).unwrap();
        assert!(t.child(0x5F37).unwrap().is_some(), "eUICC 套件缺少簽章");
        let eim_id = signed.require_child(0x80).unwrap().as_utf8();
        let counter = signed.require_child(0x81).unwrap().as_int().unwrap();
        let tid = signed.child(0x82).unwrap().map(|c| c.raw.to_vec());
        let error = |code: u8| {
            let mut d = vec![
                tlv(0x80, eim_id.as_bytes()),
                tlv(0x81, &tlv::encode_uint(counter as u64)),
            ];
            d.extend(tid.clone());
            d.push(tlv(0x02, &[code]));
            let data = cons(0x30, &d.iter().map(|x| x.as_slice()).collect::<Vec<_>>());
            tlv(0xBF51, &cons(0xA1, &[&data, &tlv(0x5F37, &[0xEE; 8])]))
        };
        let Some(idx) = self.eims.iter().position(|c| c.id == eim_id) else {
            return tlv(0xBF51, &cons(0xA2, &[&tlv(0x80, eim_id.as_bytes())]));
        };
        if signed.require_child(0x5A).unwrap().value != [0x89; 16] {
            return error(3);
        }
        if counter <= self.eims[idx].counter {
            return error(4);
        }
        self.eims[idx].counter = counter;
        self.rollback_to = None;
        let before = self.profiles.iter().find(|p| p.enabled);
        let before = before.map(|p| p.iccid.clone());

        let mut results: Vec<Vec<u8>> = vec![];
        let code = |r: Vec<u8>| {
            tlv::parse_exact(&r)
                .unwrap()
                .require_child(0x80)
                .unwrap()
                .value
                .to_vec()
        };
        if let Some(psmos) = signed.child(0xA0).unwrap() {
            for p in psmos.children().unwrap() {
                let iccid = p.child(0x5A).unwrap().map(|c| c.raw.to_vec());
                if p.tag == 0xA3 && p.child(0x05).unwrap().is_some() {
                    self.rollback_to = before.clone();
                }
                results.push(match p.tag {
                    0xA3 => tlv(
                        0x83,
                        &code(self.handle(&tlv(0xBF31, &tlv(0xA0, &iccid.unwrap())))),
                    ),
                    0xA4 => tlv(
                        0x84,
                        &code(self.handle(&tlv(0xBF32, &tlv(0xA0, &iccid.unwrap())))),
                    ),
                    0xA5 => tlv(0x85, &code(self.handle(&tlv(0xBF33, &iccid.unwrap())))),
                    0xBF2D => self.handle(&tlv(0xBF2D, &[])),
                    0xA6 => tlv(0xA6, &[]),
                    0xA7 => tlv(0x87, &[0]),
                    t => panic!("FakeEuicc 不支援 PSMO {t:X}"),
                });
            }
        }
        if let Some(ecos) = signed.child(0xA1).unwrap() {
            for c in ecos.children().unwrap() {
                results.push(match c.tag {
                    0xA8 => {
                        self.eims.push(FakeEimConfig::from_tlv(&c));
                        tlv(0xA8, &tlv(0x02, &[0]))
                    }
                    0xA9 => {
                        let id = c.require_child(0x80).unwrap().as_utf8();
                        let before = self.eims.len();
                        self.eims.retain(|e| e.id != id);
                        tlv(0x89, &[if self.eims.len() < before { 0 } else { 1 }])
                    }
                    0xAB => {
                        let ids: Vec<Vec<u8>> = self
                            .eims
                            .iter()
                            .map(|e| tlv(0x30, &tlv(0x80, e.id.as_bytes())))
                            .collect();
                        let refs: Vec<&[u8]> = ids.iter().map(|x| x.as_slice()).collect();
                        tlv(0xAB, &cons(0xA0, &refs))
                    }
                    t => panic!("FakeEuicc 不支援 eCO {t:X}"),
                });
            }
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let mut d = vec![
            tlv(0x80, eim_id.as_bytes()),
            tlv(0x81, &tlv::encode_uint(counter as u64)),
        ];
        d.extend(tid);
        d.push(tlv(0x83, &tlv::encode_uint(seq as u64)));
        let refs: Vec<&[u8]> = results.iter().map(|x| x.as_slice()).collect();
        d.push(cons(0x30, &refs));
        let data = cons(0x30, &d.iter().map(|x| x.as_slice()).collect::<Vec<_>>());
        let inner = cons(0xA0, &[&data, &tlv(0x5F37, &[0xEE; 8])]);
        self.eprs.push((seq, inner.clone()));
        tlv(0xBF51, &inner)
    }
}

impl ApduTransport for FakeEuicc {
    fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8> {
        self.selected_aids.push(aid.to_vec());
        if self.denied_aids.iter().any(|d| d == aid) {
            return Err(Error::AccessDenied("SIM2: denied".into()));
        }
        if aid != self.isd_r_aid.as_slice() {
            return Err(Error::AppletNotFound("SW=6A82".into()));
        }
        self.channel_open = true;
        Ok(1)
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let (cla, ins, p1) = (apdu[0], apdu[1], apdu[2]);
        if ins == 0xC0 {
            assert_eq!(cla, 0x01, "GET RESPONSE CLA 錯誤");
            return Ok(self.emit());
        }
        assert_eq!(cla, 0x81, "STORE DATA CLA 錯誤");
        if !self.channel_open {
            return Ok(vec![0x68, 0x81]); // logical channel not supported
        }
        assert_eq!(ins, 0xE2);
        let lc = apdu[4] as usize;
        assert_eq!(apdu.len(), 5 + lc, "STORE DATA 長度錯誤");
        assert!(lc <= 120, "區塊超過 120 位元組");
        self.pending_cmd.extend_from_slice(&apdu[5..]);
        if p1 == 0x11 {
            return Ok(vec![0x90, 0x00]);
        }
        assert_eq!(p1, 0x91);
        let cmd = std::mem::take(&mut self.pending_cmd);
        let enabled = |f: &Self| f.profiles.iter().position(|p| p.enabled);
        let before = enabled(self);
        self.pending_resp = self.handle(&cmd);
        if self.reset_on_switch && enabled(self) != before {
            self.channel_open = false; // 這個回應仍會送達，之後的指令才失敗
            if cmd.starts_with(&[0xBF, 0x58]) && std::mem::take(&mut self.lose_rollback_response) {
                self.pending_resp.clear();
                return Err(Error::Transport("card reset".into()));
            }
        }
        if self.pending_resp.is_empty() {
            return Ok(vec![0x90, 0x00]);
        }
        Ok(self.emit_first())
    }

    fn close_logical_channel(&mut self, _: u8) -> Result<()> {
        Ok(())
    }
}

impl FakeEuicc {
    fn emit_first(&mut self) -> Vec<u8> {
        if self.pending_resp.len() <= self.max_resp {
            let mut r = std::mem::take(&mut self.pending_resp);
            r.extend([0x90, 0x00]);
            r
        } else {
            vec![0x61, self.max_resp as u8]
        }
    }

    fn emit(&mut self) -> Vec<u8> {
        let n = self.pending_resp.len().min(self.max_resp);
        let mut r: Vec<u8> = self.pending_resp.drain(..n).collect();
        if self.pending_resp.is_empty() {
            r.extend([0x90, 0x00]);
        } else {
            r.extend([0x61, self.pending_resp.len().min(self.max_resp) as u8]);
        }
        r
    }
}

/// 假 SM-DP+
pub struct FakeSmdp {
    pub calls: RefCell<Vec<(String, Value)>>,
    pub bpp: Vec<u8>,
    pub cc_required: bool,
    /// 模擬 SM-DS：authenticateClient 回傳事件
    pub smds_events: Option<Value>,
}

pub fn sample_bpp() -> Vec<u8> {
    let big87: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
    cons(
        0xBF36,
        &[
            &tlv(0xBF23, &[0xAA; 40]),
            &cons(0xA0, &[&tlv(0x87, &big87)]),
            &cons(0xA1, &[&tlv(0x88, &[1; 10]), &tlv(0x88, &[2; 10])]),
            &cons(0xA3, &[&tlv(0x86, &[3; 200]), &tlv(0x86, &[4; 50])]),
        ],
    )
}

impl FakeSmdp {
    pub fn new(cc_required: bool) -> Self {
        FakeSmdp {
            calls: RefCell::new(vec![]),
            bpp: sample_bpp(),
            cc_required,
            smds_events: None,
        }
    }

    pub fn expected_segments(&self) -> VecDeque<Vec<u8>> {
        bpp_segments(&self.bpp).unwrap().into()
    }

    fn ok(extra: Value) -> Value {
        let mut v = json!({"header":{"functionExecutionStatus":{"status":"Executed-Success"}}});
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            for (k, val) in e {
                o.insert(k.clone(), val.clone());
            }
        }
        v
    }
}

impl HttpClient for FakeSmdp {
    fn post_json(&self, url: &str, body: &str) -> Result<(u16, String)> {
        let v: Value = serde_json::from_str(body).unwrap();
        let func = url.rsplit('/').next().unwrap().to_string();
        self.calls.borrow_mut().push((url.to_string(), v.clone()));
        let tid_hex = hex::encode_upper(TID);
        let resp = match func.as_str() {
            "initiateAuthentication" => {
                assert_eq!(
                    unb64(v["euiccChallenge"].as_str().unwrap()).unwrap(),
                    vec![0x42; 16]
                );
                Self::ok(json!({
                    "transactionId": tid_hex,
                    "serverSigned1": b64(&tlv(0x30, &[0x01])),
                    "serverSignature1": b64(&tlv(0x5F37, &[0x02])),
                    "euiccCiPKIdToBeUsed": b64(&tlv(0x04, &[0x03])),
                    "serverCertificate": b64(&tlv(0x30, &[0x04])),
                }))
            }
            "authenticateClient" if self.smds_events.is_some() => {
                let mut v = Self::ok(json!({ "transactionId": tid_hex }));
                v["eventEntries"] = self.smds_events.clone().unwrap();
                v
            }
            "authenticateClient" => {
                let meta = cons(
                    0xBF25,
                    &[
                        &tlv(0x5A, &iccid_encode("8988600000000000099").unwrap()),
                        &tlv(0x91, b"Fake Telecom"),
                        &tlv(0x92, b"Travel 5GB"),
                    ],
                );
                let signed2 = cons(
                    0x30,
                    &[
                        &tlv(0x80, &TID),
                        &tlv(0x01, &[if self.cc_required { 0xFF } else { 0 }]),
                    ],
                );
                Self::ok(json!({
                    "transactionId": tid_hex,
                    "profileMetadata": b64(&meta),
                    "smdpSigned2": b64(&signed2),
                    "smdpSignature2": b64(&tlv(0x5F37, &[0x05])),
                    "smdpCertificate": b64(&tlv(0x30, &[0x06])),
                }))
            }
            "getBoundProfilePackage" => Self::ok(json!({
                "transactionId": tid_hex,
                "boundProfilePackage": b64(&self.bpp),
            })),
            "handleNotification" => return Ok((204, String::new())),
            "cancelSession" => Self::ok(json!({})),
            f => panic!("FakeSmdp 不支援 {f}"),
        };
        Ok((200, resp.to_string()))
    }
}

/// 假 eIM（SGP.32 ESipa）：依序送出排好的套件，記錄 IPAd 回報的結果；
/// ES9+（下載）轉給內含的 [`FakeSmdp`]。
pub struct FakeEim {
    pub smdp: FakeSmdp,
    pub eim_id: String,
    pub queue: RefCell<VecDeque<Vec<u8>>>,
    /// IPAd 回報的 ProvideEimPackageResult
    pub results: RefCell<Vec<Vec<u8>>>,
    pub requests: RefCell<Vec<Vec<u8>>>,
    counter: std::cell::Cell<i64>,
    /// 接下來幾次 ProvideEimPackageResult 回 HTTP 500（模擬回報中斷）
    pub fail_results: std::cell::Cell<u32>,
    /// 失敗時的 HTTP 狀態；200 表示回傳無法辨識的內容
    pub fail_status: std::cell::Cell<u16>,
    /// 額外確認一個沒送出的序號（模擬 eIM 佇列錯亂）
    pub bogus_ack: std::cell::Cell<Option<i64>>,
    /// 接下來幾次 ProvideEimPackageResult 連不上（沒有任何 HTTP 回應）
    pub offline: std::cell::Cell<u32>,
    /// 連不上改成「已回 HTTP 狀態，但內容中斷」
    pub offline_mid_response: std::cell::Cell<bool>,
}

impl FakeEim {
    pub fn new(eim_id: &str, smdp: FakeSmdp) -> Self {
        FakeEim {
            smdp,
            eim_id: eim_id.into(),
            queue: RefCell::new(VecDeque::new()),
            results: RefCell::new(vec![]),
            requests: RefCell::new(vec![]),
            counter: std::cell::Cell::new(0),
            fail_results: std::cell::Cell::new(0),
            fail_status: std::cell::Cell::new(500),
            bogus_ack: std::cell::Cell::new(None),
            offline: std::cell::Cell::new(0),
            offline_mid_response: std::cell::Cell::new(false),
        }
    }

    fn signed_package(&self, choice: Vec<u8>) -> Vec<u8> {
        self.counter.set(self.counter.get() + 1);
        let signed = cons(
            0x30,
            &[
                &tlv(0x80, self.eim_id.as_bytes()),
                &tlv(0x5A, &[0x89; 16]),
                &tlv(0x81, &tlv::encode_uint(self.counter.get() as u64)),
                &tlv(0x82, &[0x7A; 16]),
                &choice,
            ],
        );
        cons(0xBF51, &[&signed, &tlv(0x5F37, &[0x51; 64])])
    }

    /// 排入 PSMO 套件，每個元素是一個已編碼的 Psmo（例如 [`psmo_enable`]）
    pub fn push_psmo(&self, psmos: &[Vec<u8>]) {
        let refs: Vec<&[u8]> = psmos.iter().map(|x| x.as_slice()).collect();
        let pkg = self.signed_package(cons(0xA0, &refs));
        self.queue.borrow_mut().push_back(pkg);
    }

    pub fn push_eco(&self, ecos: &[Vec<u8>]) {
        let refs: Vec<&[u8]> = ecos.iter().map(|x| x.as_slice()).collect();
        let pkg = self.signed_package(cons(0xA1, &refs));
        self.queue.borrow_mut().push_back(pkg);
    }

    pub fn push_ipa_data(&self, tag_list: &[u8]) {
        self.queue
            .borrow_mut()
            .push_back(cons(0xBF52, &[&tlv(0x5C, tag_list)]));
    }

    pub fn push_download(&self, activation_code: &str) {
        self.queue.borrow_mut().push_back(cons(
            0xBF54,
            &[
                &tlv(0xA0, &tlv(0x80, activation_code.as_bytes())),
                &tlv(0x82, &[0x7B; 16]),
            ],
        ));
    }
}

pub fn psmo_enable(iccid: &str) -> Vec<u8> {
    tlv(0xA3, &tlv(0x5A, &iccid_encode(iccid).unwrap()))
}
/// 啟用並允許回滾
pub fn psmo_enable_rollback(iccid: &str) -> Vec<u8> {
    let id = tlv(0x5A, &iccid_encode(iccid).unwrap());
    cons(0xA3, &[&id, &tlv(0x05, &[])])
}
pub fn psmo_disable(iccid: &str) -> Vec<u8> {
    tlv(0xA4, &tlv(0x5A, &iccid_encode(iccid).unwrap()))
}
pub fn psmo_delete(iccid: &str) -> Vec<u8> {
    tlv(0xA5, &tlv(0x5A, &iccid_encode(iccid).unwrap()))
}
pub fn psmo_list_profiles() -> Vec<u8> {
    tlv(0xBF2D, &[])
}
pub fn eco_list_eim() -> Vec<u8> {
    tlv(0xAB, &[])
}

impl HttpClient for FakeEim {
    fn post_json(&self, url: &str, body: &str) -> Result<(u16, String)> {
        self.smdp.post_json(url, body)
    }

    fn post_asn1(&self, url: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
        assert!(url.ends_with("/gsma/rsp2/asn1"), "ESipa 路徑錯誤：{url}");
        if body.starts_with(&[0xBF, 0x50]) && self.offline.get() > 0 {
            self.offline.set(self.offline.get() - 1);
            if self.offline_mid_response.get() {
                return Err(Error::HttpBody("connection reset".into()));
            }
            return Err(Error::Http("network unreachable".into()));
        }
        self.requests.borrow_mut().push(body.to_vec());
        let t = tlv::parse_exact(body).expect("ESipa 請求不是合法 TLV");
        match t.tag {
            0xBF4F => {
                assert_eq!(t.require_child(0x5A).unwrap().value, &[0x89; 16]);
                let resp = match self.queue.borrow_mut().pop_front() {
                    Some(pkg) => tlv(0xBF4F, &pkg),
                    None => tlv(0xBF4F, &tlv(0x02, &[1])),
                };
                Ok((200, resp))
            }
            0xBF50 => {
                if self.fail_results.get() > 0 {
                    self.fail_results.set(self.fail_results.get() - 1);
                    return Ok((self.fail_status.get(), vec![0xFF]));
                }
                self.results.borrow_mut().push(body.to_vec());
                // 確認 eUICC 套件結果的序號：BF50 { BF51 { A0 { 30 { … 83 seq … } } } }，
                // ePRAndNotifications 時是 BF50 { 30 { BF51 …, BF2B { A0 { 通知… } } } }
                let mut seqs: Vec<i64> = vec![];
                let epr = t
                    .path(&[0xBF51, 0xA0, 0x30, 0x83])
                    .unwrap()
                    .or_else(|| t.path(&[0x30, 0xBF51, 0xA0, 0x30, 0x83]).unwrap());
                seqs.extend(epr.map(|c| c.as_int().unwrap()));
                if let Some(list) = t.path(&[0x30, 0xBF2B, 0xA0]).unwrap() {
                    for n in list.children().unwrap() {
                        seqs.extend(
                            n.path(&[0xBF2F, 0x80])
                                .unwrap()
                                .map(|c| c.as_int().unwrap()),
                        );
                    }
                }
                // 下載觸發的安裝結果：BF50 { BF54 { BF37 { BF27 { BF2F { 80 } } } } }
                seqs.extend(
                    t.path(&[0xBF54, 0xBF37, 0xBF27, 0xBF2F, 0x80])
                        .unwrap()
                        .map(|c| c.as_int().unwrap()),
                );
                seqs.extend(self.bogus_ack.get());
                let resp = if seqs.is_empty() {
                    tlv(0xBF50, &[])
                } else {
                    let items: Vec<Vec<u8>> = seqs
                        .iter()
                        .map(|s| tlv(0x80, &tlv::encode_uint(*s as u64)))
                        .collect();
                    let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
                    tlv(0xBF50, &cons(0xBF53, &refs))
                };
                Ok((200, resp))
            }
            other => panic!("FakeEim 不支援 {other:X}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activation::ActivationCode;
    use crate::es10::Es10;
    use crate::es9::Es9;
    use crate::lpa::{
        download_profile, hash_confirmation_code, process_notifications, DownloadOptions,
    };

    #[test]
    fn profile_management() {
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let list = e.list_profiles().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].state.as_deref(), Some("enabled"));
        assert_eq!(list[0].nickname.as_deref(), Some("主號"));
        assert_eq!(list[0].profile_class.as_deref(), Some("operational"));

        e.enable_profile("8988600000000000002", true).unwrap();
        let list = e.list_profiles().unwrap();
        assert_eq!(list[0].state.as_deref(), Some("disabled"));
        assert_eq!(list[1].state.as_deref(), Some("enabled"));

        let err = e
            .enable_profile("8988600000000000002", true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("不在停用狀態"), "{err}");
        let err = e
            .delete_profile("8988600000000000002")
            .unwrap_err()
            .to_string();
        assert!(err.contains("code 2"), "{err}");

        e.set_nickname("8988600000000000001", "備用 eSIM").unwrap();
        e.delete_profile("8988600000000000001").unwrap();
        assert_eq!(e.list_profiles().unwrap().len(), 1);
        assert!(e
            .delete_profile("8988600000000000001")
            .unwrap_err()
            .to_string()
            .contains("找不到"));
    }

    #[test]
    fn chip_info_with_get_response() {
        let mut f = FakeEuicc::new();
        f.max_resp = 8; // 逼出多次 GET RESPONSE
        let mut e = Es10::open(f).unwrap();
        let info = e.chip_info().unwrap();
        assert_eq!(info.eid, "89".repeat(16));
        assert_eq!(
            info.default_dp_address.as_deref(),
            Some("default.example.com")
        );
        let i2 = info.euicc_info2.unwrap();
        assert_eq!(i2.profile_version.as_deref(), Some("2.2.0"));
        assert_eq!(i2.free_nonvolatile_memory, Some(0x010000));
        assert_eq!(i2.ci_pkid_verification.len(), 1);
    }

    #[test]
    fn notifications() {
        let smdp = FakeSmdp::new(false);
        let es9 = Es9::new(&smdp);
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let list = e.list_notifications().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].seq_number, 3);
        assert_eq!(list[0].operation, "enable");
        let r = process_notifications(&mut e, &es9, &[], true).unwrap();
        assert!(r[0].sent && r[0].removed);
        assert!(e.list_notifications().unwrap().is_empty());
        let calls = smdp.calls.borrow();
        assert_eq!(
            calls[0].0,
            "https://notify.example.com/gsma/rsp2/es9plus/handleNotification"
        );
        let sent = unb64(calls[0].1["pendingNotification"].as_str().unwrap()).unwrap();
        assert_eq!(tlv::parse_exact(&sent).unwrap().tag, 0x30);
    }

    #[test]
    fn full_download() {
        let smdp = FakeSmdp::new(false);
        let es9 = Es9::new(&smdp);
        let mut fake = FakeEuicc::new();
        fake.expected_segments = smdp.expected_segments();
        let mut e = Es10::open(fake).unwrap();
        let ac = ActivationCode::parse("LPA:1$smdp.example.com$MATCH-01").unwrap();
        let opts = DownloadOptions {
            send_notification: true,
            ..Default::default()
        };
        let mut steps = vec![];
        let r =
            download_profile(&mut e, &es9, &ac, &opts, |p| steps.push(format!("{p:?}"))).unwrap();
        assert_eq!(r.iccid.as_deref(), Some("8988600000000000099"));
        assert!(r.notification_sent);
        assert_eq!(r.notification_seq, Some(10));
        assert!(steps.iter().any(|s| s.contains("Travel 5GB")));

        let funcs: Vec<String> = smdp
            .calls
            .borrow()
            .iter()
            .map(|(u, _)| u.rsplit('/').next().unwrap().to_string())
            .collect();
        assert_eq!(
            funcs,
            vec![
                "initiateAuthentication",
                "authenticateClient",
                "getBoundProfilePackage",
                "handleNotification"
            ]
        );
        // 安裝通知已送出並移除，晶片上只剩原本那筆
        let list = e.list_notifications().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(e.list_profiles().unwrap().len(), 3);
    }

    #[test]
    fn download_with_confirmation_code() {
        let smdp = FakeSmdp::new(true);
        let es9 = Es9::new(&smdp);
        let mut fake = FakeEuicc::new();
        fake.expected_segments = smdp.expected_segments();
        let mut e = Es10::open(fake).unwrap();
        let ac = ActivationCode::parse("LPA:1$smdp.example.com$MATCH-01").unwrap();
        let opts = DownloadOptions {
            confirmation_code: Some("8642".into()),
            ..Default::default()
        };
        download_profile(&mut e, &es9, &ac, &opts, |_| {}).unwrap();
        let expect = hash_confirmation_code("8642", &TID);
        assert_eq!(e.transport().received_hash_cc.as_deref(), Some(&expect[..]));
        assert_eq!(
            e.transport().received_matching_id.as_deref(),
            Some("MATCH-01")
        );
    }

    #[test]
    fn notify_after_enable_sends_only_new_notifications() {
        let smdp = FakeSmdp::new(false);
        let es9 = Es9::new(&smdp);
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let before = crate::lpa::pending_seqs(&mut e).unwrap();
        e.enable_profile("8988600000000000002", true).unwrap();
        let r = crate::lpa::notify_after_operation(&mut e, &es9, &before);
        // 啟用 B 的通知 + 連帶停用 A 的通知
        let mut ops: Vec<&str> = r.iter().map(|x| x.operation.as_str()).collect();
        ops.sort();
        assert_eq!(ops, vec!["disable", "enable"]);
        assert!(r.iter().all(|x| x.sent && x.removed));
        // 原本那筆（另一個 ICCID）不受影響
        let left = e.list_notifications().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].seq_number, 3);
    }

    #[test]
    fn smds_discovery() {
        let mut smds = FakeSmdp::new(false);
        smds.smds_events = Some(json!([{"eventId": "EV-1", "rspServerAddress": "dp.example.com"}]));
        let es9 = Es9::new(&smds);
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let ev = crate::lpa::discover_events(&mut e, &es9, "lpa.ds.gsma.com", &Default::default())
            .unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].activation_code(), "LPA:1$dp.example.com$EV-1");
        // SM-DS 驗證不帶 Matching ID
        assert_eq!(e.transport().received_matching_id, None);
        let calls = smds.calls.borrow();
        assert_eq!(
            calls[0].0,
            "https://lpa.ds.gsma.com/gsma/rsp2/es9plus/initiateAuthentication"
        );
        assert_eq!(calls[0].1["smdpAddress"], "lpa.ds.gsma.com");
    }

    #[test]
    fn download_cc_missing_cancels() {
        let smdp = FakeSmdp::new(true);
        let es9 = Es9::new(&smdp);
        let mut e = Es10::open(FakeEuicc::new()).unwrap();
        let ac = ActivationCode::parse("LPA:1$smdp.example.com$MATCH-01").unwrap();
        let err =
            download_profile(&mut e, &es9, &ac, &DownloadOptions::default(), |_| {}).unwrap_err();
        assert!(err.to_string().contains("確認碼"));
        let funcs: Vec<String> = smdp
            .calls
            .borrow()
            .iter()
            .map(|(u, _)| u.rsplit('/').next().unwrap().to_string())
            .collect();
        assert_eq!(funcs.last().unwrap(), "cancelSession");
        assert!(e.transport().cancelled, "晶片端也要取消工作階段");
    }

    #[test]
    fn access_denied_is_reported_first() {
        let all: Vec<Vec<u8>> = crate::KNOWN_ISD_R_AIDS
            .iter()
            .map(|(_, a)| hex::decode(a).unwrap())
            .collect();

        // 全部被拒：回報存取被拒，同一個原因只列一次
        let mut f = FakeEuicc::new();
        f.denied_aids = all.clone();
        let err = Es10::open(f).err().unwrap();
        assert!(matches!(err, Error::AccessDenied(_)), "{err}");
        let msg = err.to_string();
        assert!(msg.starts_with("卡片拒絕本 App 存取"), "{msg}");
        assert_eq!(msg.matches("SIM2: denied").count(), 1, "{msg}");
        assert!(
            msg.contains("GSMA, eSIM.me") && msg.contains("ESTKme AUX"),
            "{msg}"
        );

        // 只有標準 AID 被拒、其他找不到：仍以存取被拒為主，其他原因附在後面
        let mut f = FakeEuicc::new();
        f.isd_r_aid = vec![0xA0, 1, 2, 3];
        f.denied_aids = vec![all[0].clone()];
        let err = Es10::open(f).err().unwrap();
        assert!(matches!(err, Error::AccessDenied(_)), "{err}");
        let msg = err.to_string();
        assert!(
            msg.contains("GSMA: SIM2: denied") && msg.contains("SW=6A82"),
            "{msg}"
        );

        // 被拒的 AID 之後還有可用的：繼續探測並成功
        let mut f = FakeEuicc::new();
        f.isd_r_aid = all[2].clone();
        f.denied_aids = vec![all[0].clone()];
        let e = Es10::open(f).unwrap();
        assert_eq!(e.aid(), all[2].as_slice());
    }

    #[test]
    fn probes_custom_isd_r_aid() {
        // 5ber：拒絕標準 AID，只接受自訂 AID
        let mut f = FakeEuicc::new();
        f.isd_r_aid = hex::decode("A0000005591010FFFFFFFF8900050500").unwrap();
        let mut e = Es10::open(f).unwrap();
        assert_eq!(
            hex::encode_upper(e.aid()),
            "A0000005591010FFFFFFFF8900050500"
        );
        assert_eq!(
            e.chip_info().unwrap().isd_r_aid,
            "A0000005591010FFFFFFFF8900050500"
        );
        // 先試標準 AID，再試 eSIM.me，第三個才中
        assert_eq!(e.transport().selected_aids.len(), 3);

        // 標準卡只送一次 SELECT
        let e = Es10::open(FakeEuicc::new()).unwrap();
        assert_eq!(e.transport().selected_aids.len(), 1);

        // 未知 AID：全部試完後回報
        let mut f = FakeEuicc::new();
        f.isd_r_aid = vec![0xA0, 1, 2, 3];
        let err = Es10::open(f).err().unwrap();
        assert!(matches!(err, Error::AppletNotFound(_)), "{err}");
        let msg = err.to_string();
        assert!(
            msg.contains("5ber.eSIM") && msg.matches("SW=6A82").count() == 1,
            "{msg}"
        );

        // 手動指定時不探測
        let mut f = FakeEuicc::new();
        f.isd_r_aid = vec![0xA0, 1, 2, 3];
        let e = Es10::open_with_aid(f, Some(&[0xA0, 1, 2, 3])).unwrap();
        assert_eq!(e.transport().selected_aids.len(), 1);
    }

    #[test]
    fn known_aids_are_valid() {
        for (name, aid) in crate::KNOWN_ISD_R_AIDS {
            let b = hex::decode(aid).unwrap();
            assert!((5..=16).contains(&b.len()), "{name}");
        }
        assert_eq!(
            hex::decode(crate::KNOWN_ISD_R_AIDS[0].1).unwrap(),
            crate::ISD_R_AID
        );
    }
}
