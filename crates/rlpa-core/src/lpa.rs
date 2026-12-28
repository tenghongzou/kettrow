//! 高階流程：下載門號、處理通知。

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::activation::ActivationCode;
use crate::apdu::ApduTransport;
use crate::es10::Es10;
use crate::es9::{parse_event_entries, Es9, EventEntry, HttpClient};
use crate::tlv::{self, cons, tlv};
use crate::types::{DeviceInfo, NotificationMetadata, ProfileInfo};
use crate::{Error, Result};

/// 下載進度，給 UI 顯示用。
#[derive(Debug, Clone)]
pub enum Progress<'a> {
    Step(&'static str),
    /// SM-DP+ 回傳的門號資訊（安裝前）
    Metadata(&'a ProfileInfo),
}

#[derive(Debug, Clone, Default)]
pub struct DownloadOptions {
    pub confirmation_code: Option<String>,
    pub device_info: DeviceInfo,
    /// 安裝後是否自動把安裝結果通知送回 SM-DP+ 並從晶片移除
    pub send_notification: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadResult {
    pub iccid: Option<String>,
    pub profile: Option<ProfileInfo>,
    pub notification_seq: Option<i64>,
    pub notification_sent: bool,
}

/// CancelSessionReason
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum CancelReason {
    EndUserRejection = 0,
    Postponed = 1,
    Timeout = 2,
    PprNotAllowed = 3,
    LoadBppExecutionError = 5,
    Undefined = 127,
}

pub fn bpp_command_name(n: i64) -> &'static str {
    match n {
        0 => "initialiseSecureChannel",
        1 => "configureISDP",
        2 => "storeMetadata",
        3 => "storeMetadata2",
        4 => "replaceSessionKeys",
        5 => "loadProfileElements",
        _ => "unknown",
    }
}

pub fn install_error_name(n: i64) -> &'static str {
    match n {
        1 => "incorrectInputValues",
        2 => "invalidSignature",
        3 => "invalidTransactionId",
        4 => "unsupportedCrtValues",
        5 => "unsupportedRemoteOperationType",
        6 => "unsupportedProfileClass",
        7 => "scp03tStructureError",
        8 => "scp03tSecurityError",
        9 => crate::trs!(
            "ICCID 已存在於晶片上（installFailedDueToIccidAlreadyExistsOnEuicc）",
            "ICCID already exists on the eUICC (installFailedDueToIccidAlreadyExistsOnEuicc)"
        ),
        10 => crate::trs!(
            "晶片空間不足（installFailedDueToInsufficientMemoryForProfile）",
            "Not enough eUICC memory (installFailedDueToInsufficientMemoryForProfile)"
        ),
        11 => crate::trs!(
            "安裝中斷（installFailedDueToInterruption）",
            "Installation interrupted (installFailedDueToInterruption)"
        ),
        12 => "installFailedDueToPEProcessingError",
        13 => "installFailedDueToIccidMismatch",
        14 => "testProfileInstallFailedDueToInvalidNaaKey",
        15 => "pprNotAllowed",
        127 => "installFailedDueToUnknownError",
        _ => "unknown",
    }
}

/// 確認碼雜湊：SHA256(SHA256(確認碼) || transactionId)
pub fn hash_confirmation_code(code: &str, transaction_id: &[u8]) -> [u8; 32] {
    let inner = Sha256::digest(code.as_bytes());
    let mut h = Sha256::new();
    h.update(inner);
    h.update(transaction_id);
    h.finalize().into()
}

/// AuthenticateServerRequest（BF38）
pub fn build_authenticate_server_request(
    server_signed1: &[u8],
    server_signature1: &[u8],
    euicc_ci_pkid: &[u8],
    server_certificate: &[u8],
    matching_id: Option<&str>,
    device: &DeviceInfo,
) -> Vec<u8> {
    let mut ctx = Vec::new();
    if let Some(m) = matching_id {
        ctx.extend(tlv(0x80, m.as_bytes()));
    }
    ctx.extend(tlv(0xA1, &device.encode_content()));
    cons(
        0xBF38,
        &[
            server_signed1,
            server_signature1,
            euicc_ci_pkid,
            server_certificate,
            &tlv(0xA0, &ctx),
        ],
    )
}

/// 從 smdpSigned2 取出 (transactionId, ccRequiredFlag)
pub fn parse_smdp_signed2(raw: &[u8]) -> Result<(Vec<u8>, bool)> {
    let t = tlv::parse_exact(raw)?;
    let tid = t.require_child(0x80)?.value.to_vec();
    let cc = t
        .child(0x01)?
        .map(|b| b.value.first().copied().unwrap_or(0) != 0)
        .unwrap_or(false);
    Ok((tid, cc))
}

/// 解析 ProfileInstallationResult（BF37），成功回傳 (iccid, 通知序號, 通知位址)。
pub fn parse_install_result(raw: &[u8]) -> Result<InstallOutcome> {
    let t = tlv::parse_exact(raw)?;
    let data = t.require_child(0xBF27)?;
    let meta = data
        .child(0xBF2F)?
        .map(|m| NotificationMetadata::from_tlv(&m))
        .transpose()?;
    let final_result = data.require_child(0xA2)?;
    if let Some(err) = final_result.child(0xA1)? {
        let cmd = err
            .child(0x80)?
            .map(|c| c.as_int())
            .transpose()?
            .unwrap_or(-1);
        let reason = err
            .child(0x81)?
            .map(|c| c.as_int())
            .transpose()?
            .unwrap_or(-1);
        return Ok(InstallOutcome {
            meta,
            error: Some(crate::tr!(
                "安裝失敗：步驟 {}（{cmd}），原因 {}（{reason}）",
                "Installation failed: step {} ({cmd}), reason {} ({reason})",
                bpp_command_name(cmd),
                install_error_name(reason)
            )),
        });
    }
    if final_result.child(0xA0)?.is_none() {
        return Err(Error::Decode(crate::tr!(
            "安裝結果缺少 success/error",
            "Installation result has neither success nor error"
        )));
    }
    Ok(InstallOutcome { meta, error: None })
}

#[derive(Debug, Clone)]
pub struct InstallOutcome {
    pub meta: Option<NotificationMetadata>,
    pub error: Option<String>,
}

/// AuthenticateServer／PrepareDownload 的回應是 CHOICE：A0 成功、A1 錯誤。
/// 錯誤時回傳錯誤碼。
fn choice_error_code(raw: &[u8]) -> Result<Option<i64>> {
    let t = tlv::parse_exact(raw)?;
    match t.child(0xA1)? {
        Some(e) => {
            let code = e
                .children()?
                .iter()
                .rev()
                .find(|c| c.tag == 0x81 || c.tag == 0x02)
                .map(|c| c.as_int())
                .transpose()?
                .unwrap_or(-1);
            Ok(Some(code))
        }
        None => Ok(None),
    }
}

/// 下載並安裝門號。
pub fn download_profile<T: ApduTransport, H: HttpClient>(
    euicc: &mut Es10<T>,
    es9: &Es9<H>,
    ac: &ActivationCode,
    opts: &DownloadOptions,
    progress: impl FnMut(Progress<'_>),
) -> Result<DownloadResult> {
    download_profile_with_pir(euicc, es9, ac, opts, &mut None, progress)
}

/// 同 [`download_profile`]，另外把晶片回傳的安裝結果（BF37，成功或失敗都有）放進 `pir_out`。
/// SGP.32 要把它轉交給 eIM。
pub fn download_profile_with_pir<T: ApduTransport, H: HttpClient>(
    euicc: &mut Es10<T>,
    es9: &Es9<H>,
    ac: &ActivationCode,
    opts: &DownloadOptions,
    pir_out: &mut Option<Vec<u8>>,
    mut progress: impl FnMut(Progress<'_>),
) -> Result<DownloadResult> {
    let addr = ac.smdp_address.as_str();

    if ac.confirmation_code_required && opts.confirmation_code.is_none() {
        return Err(Error::Invalid(crate::tr!(
            "此啟用碼需要確認碼（confirmation code）",
            "This activation code requires a confirmation code"
        )));
    }

    progress(Progress::Step(crate::trs!(
        "讀取晶片資訊",
        "Reading chip info"
    )));
    let info1 = euicc.get_euicc_info1()?;
    let challenge = euicc.get_euicc_challenge()?;

    progress(Progress::Step(crate::trs!(
        "向 SM-DP+ 發起驗證",
        "Starting authentication with SM-DP+"
    )));
    let init = es9.initiate_authentication(addr, &challenge, &info1)?;
    let tid_str = init.transaction_id.clone();

    // 從這裡開始，失敗時要取消工作階段，避免伺服器端門號卡在下載中
    let cancel = |euicc: &mut Es10<T>, tid: &[u8], reason: CancelReason| {
        if let Ok(resp) = euicc.cancel_session(tid, reason as u8) {
            let _ = es9.cancel_session(addr, &tid_str, &resp);
        }
    };

    progress(Progress::Step(crate::trs!(
        "晶片驗證伺服器",
        "Chip verifying server"
    )));
    let req = build_authenticate_server_request(
        &init.server_signed1,
        &init.server_signature1,
        &init.euicc_ci_pkid_to_be_used,
        &init.server_certificate,
        ac.matching_id.as_deref(),
        &opts.device_info,
    );
    let auth_resp = euicc.authenticate_server(&req)?;
    let auth_err = choice_error_code(&auth_resp)?;

    progress(Progress::Step(crate::trs!(
        "伺服器驗證晶片",
        "Server verifying chip"
    )));
    // 即使晶片回報錯誤也要送給伺服器，讓伺服器結束交易
    let client = es9.authenticate_client(addr, &tid_str, &auth_resp);
    if let Some(code) = auth_err {
        return Err(Error::Euicc(crate::tr!(
            "晶片拒絕伺服器驗證（AuthenticateServer error {code}）",
            "eUICC rejected server authentication (AuthenticateServer error {code})"
        )));
    }
    let client = client?;

    let (tid, cc_required) = parse_smdp_signed2(&client.smdp_signed2)?;
    let meta_tlv = tlv::parse_exact(&client.profile_metadata)?;
    let metadata = ProfileInfo::from_tlv(&meta_tlv)?;
    progress(Progress::Metadata(&metadata));

    let hash_cc = match (cc_required, &opts.confirmation_code) {
        (true, Some(code)) => Some(hash_confirmation_code(code, &tid)),
        (true, None) => {
            cancel(euicc, &tid, CancelReason::Postponed);
            return Err(Error::Invalid(crate::tr!(
                "SM-DP+ 要求確認碼，請用 --confirmation-code 提供",
                "SM-DP+ requires a confirmation code; provide it with --confirmation-code"
            )));
        }
        (false, _) => None,
    };

    progress(Progress::Step(crate::trs!(
        "準備下載",
        "Preparing download"
    )));
    let mut parts: Vec<Vec<u8>> = vec![client.smdp_signed2.clone(), client.smdp_signature2.clone()];
    if let Some(h) = hash_cc {
        parts.push(tlv(0x04, &h));
    }
    parts.push(client.smdp_certificate.clone());
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    let pd_req = cons(0xBF21, &refs);
    let pd_resp = match euicc.prepare_download(&pd_req) {
        Ok(r) => r,
        Err(e) => {
            cancel(euicc, &tid, CancelReason::Undefined);
            return Err(e);
        }
    };
    let pd_err = choice_error_code(&pd_resp)?;

    progress(Progress::Step(crate::trs!(
        "下載門號套件",
        "Downloading profile package"
    )));
    let bpp = es9.get_bound_profile_package(addr, &tid_str, &pd_resp);
    if let Some(code) = pd_err {
        return Err(Error::Euicc(crate::tr!(
            "晶片拒絕準備下載（PrepareDownload error {code}）",
            "eUICC rejected PrepareDownload (error {code})"
        )));
    }
    let bpp = match bpp {
        Ok(b) => b,
        Err(e) => {
            cancel(euicc, &tid, CancelReason::Undefined);
            return Err(e);
        }
    };

    progress(Progress::Step(crate::trs!(
        "寫入晶片",
        "Installing on chip"
    )));
    let pir = match euicc.load_bound_profile_package(&bpp) {
        Ok(p) => p,
        Err(e) => {
            cancel(euicc, &tid, CancelReason::LoadBppExecutionError);
            return Err(e);
        }
    };
    *pir_out = Some(pir.clone());
    let outcome = parse_install_result(&pir)?;

    // 不論成功失敗，安裝結果都要回報給 SM-DP+
    let mut sent = false;
    if opts.send_notification {
        progress(Progress::Step(crate::trs!(
            "回報安裝結果",
            "Reporting installation result"
        )));
        if let Some(meta) = &outcome.meta {
            let target = if meta.address.is_empty() {
                addr
            } else {
                meta.address.as_str()
            };
            if es9.handle_notification(target, &pir).is_ok() {
                sent = true;
                let _ = euicc.remove_notification(meta.seq_number);
            }
        }
    }

    if let Some(err) = outcome.error {
        return Err(Error::Euicc(err));
    }
    Ok(DownloadResult {
        iccid: Some(metadata.iccid.clone()).filter(|s| !s.is_empty()),
        profile: Some(metadata),
        notification_seq: outcome.meta.map(|m| m.seq_number),
        notification_sent: sent,
    })
}

/// GSMA 的根 SM-DS（晶片沒有設定 rootDsAddress 時使用）
pub const DEFAULT_SMDS: &str = "lpa.ds.gsma.com";

/// 向 SM-DS 查詢是否有等著這張晶片下載的門號（SGP.22 3.6 事件查詢）。
///
/// 實測 GSMA 根 SM-DS 的端點與 ES9+ 相同（`/gsma/rsp2/es9plus/`）。
/// ⚠ authenticateClient 之後的回應格式尚未以真實晶片驗證。
pub fn discover_events<T: ApduTransport, H: HttpClient>(
    euicc: &mut Es10<T>,
    es9: &Es9<H>,
    smds_address: &str,
    device: &DeviceInfo,
) -> Result<Vec<EventEntry>> {
    let info1 = euicc.get_euicc_info1()?;
    let challenge = euicc.get_euicc_challenge()?;
    let init = es9.initiate_authentication(smds_address, &challenge, &info1)?;
    let req = build_authenticate_server_request(
        &init.server_signed1,
        &init.server_signature1,
        &init.euicc_ci_pkid_to_be_used,
        &init.server_certificate,
        None,
        device,
    );
    let auth_resp = euicc.authenticate_server(&req)?;
    let auth_err = choice_error_code(&auth_resp)?;
    let v = es9.authenticate_client_raw(smds_address, &init.transaction_id, &auth_resp);
    if let Some(code) = auth_err {
        return Err(Error::Euicc(crate::tr!(
            "晶片拒絕 SM-DS 驗證（AuthenticateServer error {code}）",
            "eUICC rejected SM-DS authentication (AuthenticateServer error {code})"
        )));
    }
    parse_event_entries(&v?)
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationSendResult {
    pub seq_number: i64,
    pub operation: String,
    pub sent: bool,
    pub removed: bool,
    pub error: Option<String>,
}

/// 送出待送通知。`seqs` 為空時處理全部。
pub fn process_notifications<T: ApduTransport, H: HttpClient>(
    euicc: &mut Es10<T>,
    es9: &Es9<H>,
    seqs: &[i64],
    remove: bool,
) -> Result<Vec<NotificationSendResult>> {
    let list = euicc.list_notifications()?;
    let targets: Vec<&NotificationMetadata> = list
        .iter()
        .filter(|n| seqs.is_empty() || seqs.contains(&n.seq_number))
        .collect();
    for s in seqs {
        if !list.iter().any(|n| n.seq_number == *s) {
            return Err(Error::Invalid(crate::tr!(
                "找不到序號 {s} 的通知",
                "Notification {s} not found"
            )));
        }
    }
    let mut out = Vec::new();
    for n in targets {
        let mut r = NotificationSendResult {
            seq_number: n.seq_number,
            operation: n.operation.clone(),
            sent: false,
            removed: false,
            error: None,
        };
        let res = euicc
            .retrieve_notification(n.seq_number)
            .and_then(|pending| es9.handle_notification(&n.address, &pending));
        match res {
            Ok(()) => {
                r.sent = true;
                if remove {
                    match euicc.remove_notification(n.seq_number) {
                        Ok(()) => r.removed = true,
                        Err(e) => r.error = Some(e.to_string()),
                    }
                }
            }
            Err(e) => r.error = Some(e.to_string()),
        }
        out.push(r);
    }
    Ok(out)
}

/// 目前晶片上所有待送通知的序號（門號操作前先記下來）。
pub fn pending_seqs<T: ApduTransport>(euicc: &mut Es10<T>) -> Result<Vec<i64>> {
    Ok(euicc
        .list_notifications()?
        .iter()
        .map(|n| n.seq_number)
        .collect())
}

/// 門號操作（啟用／停用／刪除）後，送出「這次操作新產生」的通知並移除。
/// 啟用 B 時晶片會同時停用 A，產生兩筆通知，所以用操作前後的序號差異判斷，
/// 而不是只看 ICCID。
///
/// 失敗不回傳錯誤而是記錄在結果裡：門號操作本身已完成，
/// 通知可以之後用 `notification process` 補送。
pub fn notify_after_operation<T: ApduTransport, H: HttpClient>(
    euicc: &mut Es10<T>,
    es9: &Es9<H>,
    before: &[i64],
) -> Vec<NotificationSendResult> {
    let failed = |op: &str, msg: String| NotificationSendResult {
        seq_number: -1,
        operation: op.into(),
        sent: false,
        removed: false,
        error: Some(msg),
    };
    let new: Vec<i64> = match pending_seqs(euicc) {
        Ok(now) => now.into_iter().filter(|s| !before.contains(s)).collect(),
        Err(e) => {
            return vec![failed(
                "list",
                crate::tr!("讀取通知清單失敗：{e}（數據機可能在 REFRESH 後重置了通道，稍後再執行 notification process）", "Failed to read notification list: {e} (the modem may have reset the channel after REFRESH; run notification process again later)"),
            )]
        }
    };
    if new.is_empty() {
        return vec![];
    }
    process_notifications(euicc, es9, &new, true)
        .unwrap_or_else(|e| vec![failed("process", e.to_string())])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cc_hash_matches_manual() {
        let tid = [0x01u8; 16];
        let h = hash_confirmation_code("1234", &tid);
        let mut buf = Sha256::digest(b"1234").to_vec();
        buf.extend_from_slice(&tid);
        assert_eq!(h.to_vec(), Sha256::digest(&buf).to_vec());
    }

    #[test]
    fn auth_server_request_layout() {
        let req = build_authenticate_server_request(
            &tlv(0x30, &[1]),
            &tlv(0x5F37, &[2]),
            &tlv(0x04, &[3]),
            &tlv(0x30, &[4]),
            Some("MID"),
            &DeviceInfo::default(),
        );
        let t = tlv::parse_exact(&req).unwrap();
        assert_eq!(t.tag, 0xBF38);
        let tags: Vec<u32> = t.children().unwrap().iter().map(|c| c.tag).collect();
        assert_eq!(tags, vec![0x30, 0x5F37, 0x04, 0x30, 0xA0]);
        let ctx = t.require_child(0xA0).unwrap();
        assert_eq!(ctx.require_child(0x80).unwrap().value, b"MID");
        let dev = ctx.require_child(0xA1).unwrap();
        assert_eq!(
            dev.require_child(0x80).unwrap().value,
            &[0x35, 0x29, 0x06, 0x11]
        );
        assert!(dev.require_child(0xA1).is_ok());
    }

    #[test]
    fn install_result_error() {
        let pir = cons(
            0xBF37,
            &[
                &cons(
                    0xBF27,
                    &[
                        &tlv(0x80, &[0; 16]),
                        &cons(
                            0xBF2F,
                            &[
                                &tlv(0x80, &[7]),
                                &tlv(0x81, &[0x07, 0x80]),
                                &tlv(0x0C, b"dp.io"),
                            ],
                        ),
                        &tlv(0x06, &[0x2B]),
                        &cons(0xA2, &[&cons(0xA1, &[&tlv(0x80, &[1]), &tlv(0x81, &[9])])]),
                    ],
                ),
                &tlv(0x5F37, &[0]),
            ],
        );
        let o = parse_install_result(&pir).unwrap();
        assert_eq!(o.meta.as_ref().unwrap().seq_number, 7);
        assert_eq!(o.meta.as_ref().unwrap().operation, "install");
        let e = o.error.unwrap();
        assert!(
            e.contains("configureISDP") && e.contains("ICCID 已存在"),
            "{e}"
        );
    }
}
