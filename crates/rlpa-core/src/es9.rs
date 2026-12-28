//! ES9+：LPA ↔ SM-DP+，HTTPS POST + JSON（SGP.22 6.5）。

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};

use crate::{Error, Result};

pub const ADMIN_PROTOCOL: &str = "gsma/rsp/v2.2.0";

/// HTTP 用戶端抽象，方便替換（ureq、Android 的 OkHttp、測試用假伺服器）。
pub trait HttpClient {
    /// 送出 JSON POST，回傳 (HTTP 狀態碼, 回應本文)。
    /// 實作必須帶上 `X-Admin-Protocol` 與 `Content-Type: application/json`。
    fn post_json(&self, url: &str, body: &str) -> Result<(u16, String)>;

    /// 送出 ASN.1 POST（SGP.32 ESipa，`Content-Type: application/x-gsma-rsp-asn1`），
    /// 回傳 (HTTP 狀態碼, 回應本文)。預設不支援。
    fn post_asn1(&self, url: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
        let _ = body;
        Err(Error::Http(crate::tr!(
            "這個 HTTP 用戶端不支援 ESipa（{url}）",
            "This HTTP client does not support ESipa ({url})"
        )))
    }
}

impl<H: HttpClient + ?Sized> HttpClient for &H {
    fn post_json(&self, url: &str, body: &str) -> Result<(u16, String)> {
        (**self).post_json(url, body)
    }

    fn post_asn1(&self, url: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
        (**self).post_asn1(url, body)
    }
}

pub fn b64(data: &[u8]) -> String {
    B64.encode(data)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    B64.decode(s.trim())
        .map_err(|e| Error::Decode(crate::tr!("base64：{e}", "base64: {e}")))
}

fn url(address: &str, func: &str) -> String {
    let a = address.trim().trim_end_matches('/');
    let a = a.strip_prefix("https://").unwrap_or(a);
    format!("https://{a}/gsma/rsp2/es9plus/{func}")
}

pub struct Es9<H: HttpClient> {
    http: H,
}

#[derive(Debug, Clone)]
pub struct InitiateAuthResp {
    pub transaction_id: String,
    pub server_signed1: Vec<u8>,
    pub server_signature1: Vec<u8>,
    pub euicc_ci_pkid_to_be_used: Vec<u8>,
    pub server_certificate: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AuthClientResp {
    pub profile_metadata: Vec<u8>,
    pub smdp_signed2: Vec<u8>,
    pub smdp_signature2: Vec<u8>,
    pub smdp_certificate: Vec<u8>,
}

/// SM-DS 回傳的事件：到 `rsp_server_address` 用 `event_id` 當 Matching ID 下載。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EventEntry {
    pub event_id: String,
    pub rsp_server_address: String,
}

impl EventEntry {
    pub fn activation_code(&self) -> String {
        format!("LPA:1${}${}", self.rsp_server_address, self.event_id)
    }
}

/// 解析 SM-DS AuthenticateClient 回應中的 `eventEntries`。
///
/// ⚠ 未用真實 SM-DS 驗證：同時接受兩種形式
/// - JSON 陣列：`[{"eventId": "...", "rspServerAddress": "..."}]`
/// - base64 的 ASN.1：`SEQUENCE OF SEQUENCE { eventId [0], rspServerAddress [1] }`
pub fn parse_event_entries(v: &Value) -> Result<Vec<EventEntry>> {
    match v.get("eventEntries") {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|it| {
                let get = |k: &str| {
                    it.get(k)
                        .and_then(Value::as_str)
                        .map(String::from)
                        .ok_or_else(|| {
                            Error::Server(crate::tr!(
                                "eventEntries 缺少 {k}",
                                "eventEntries is missing {k}"
                            ))
                        })
                };
                Ok(EventEntry {
                    event_id: get("eventId")?,
                    rsp_server_address: get("rspServerAddress")?,
                })
            })
            .collect(),
        Some(Value::String(s)) => {
            let raw = unb64(s)?;
            let mut out = Vec::new();
            let top = crate::tlv::parse_all(&raw)?;
            // 可能是外層包一個 SEQUENCE OF，也可能直接是多個 SEQUENCE
            let entries = if top.len() == 1
                && top[0]
                    .children()
                    .map(|c| c.iter().all(|x| x.tag == 0x30))
                    .unwrap_or(false)
            {
                top[0].children()?
            } else {
                top
            };
            for e in entries {
                let get = |tag| -> Result<String> {
                    Ok(e.child(tag)?
                        .ok_or_else(|| {
                            Error::Decode(crate::tr!(
                                "EventEntries 缺少 tag {tag:X}",
                                "EventEntries is missing tag {tag:X}"
                            ))
                        })?
                        .as_utf8())
                };
                out.push(EventEntry {
                    event_id: get(0x80)?,
                    rsp_server_address: get(0x81)?,
                });
            }
            Ok(out)
        }
        Some(other) => Err(Error::Server(crate::tr!(
            "eventEntries 格式無法辨識：{other}",
            "Unrecognized eventEntries format: {other}"
        ))),
    }
}

fn field(v: &Value, name: &str) -> Result<Vec<u8>> {
    let s = v.get(name).and_then(Value::as_str).ok_or_else(|| {
        Error::Server(crate::tr!(
            "回應缺少欄位 {name}",
            "Response is missing field {name}"
        ))
    })?;
    unb64(s)
}

/// 檢查 header.functionExecutionStatus，失敗時組出可讀的錯誤訊息。
fn check_status(v: &Value) -> Result<()> {
    let st = &v["header"]["functionExecutionStatus"];
    let status = st["status"].as_str().unwrap_or("");
    if status.starts_with("Executed-") {
        return Ok(());
    }
    let d = &st["statusCodeData"];
    let subject = d["subjectCode"].as_str().unwrap_or("?");
    let reason = d["reasonCode"].as_str().unwrap_or("?");
    let msg = d["message"].as_str().unwrap_or("");
    // subject/reason 代碼定義見 SGP.22 附錄 H，原樣回報避免誤導
    Err(Error::Server(format!(
        "{status} subject={subject} reason={reason} {msg}"
    )))
}

impl<H: HttpClient> Es9<H> {
    /// 底層 HTTP 用戶端（SGP.32 的 ESipa 也用它）
    pub fn http(&self) -> &H {
        &self.http
    }

    pub fn new(http: H) -> Self {
        Es9 { http }
    }

    fn call(&self, address: &str, func: &str, body: Value) -> Result<Option<Value>> {
        let (status, text) = self
            .http
            .post_json(&url(address, func), &body.to_string())?;
        if status == 204 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            let snippet: String = text.chars().take(300).collect();
            return Err(Error::Http(crate::tr!(
                "{func} 回傳 HTTP {status}：{snippet}",
                "{func} returned HTTP {status}: {snippet}"
            )));
        }
        if text.trim().is_empty() {
            return Ok(None);
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| {
            Error::Server(crate::tr!(
                "{func} 回應不是 JSON：{e}",
                "{func} response is not JSON: {e}"
            ))
        })?;
        check_status(&v)?;
        Ok(Some(v))
    }

    fn call_required(&self, address: &str, func: &str, body: Value) -> Result<Value> {
        self.call(address, func, body)?
            .ok_or_else(|| Error::Server(crate::tr!("{func} 回應為空", "{func} response is empty")))
    }

    pub fn initiate_authentication(
        &self,
        address: &str,
        euicc_challenge: &[u8],
        euicc_info1: &[u8],
    ) -> Result<InitiateAuthResp> {
        let v = self.call_required(
            address,
            "initiateAuthentication",
            json!({
                "euiccChallenge": b64(euicc_challenge),
                "euiccInfo1": b64(euicc_info1),
                "smdpAddress": address,
            }),
        )?;
        Ok(InitiateAuthResp {
            transaction_id: v["transactionId"]
                .as_str()
                .ok_or_else(|| {
                    Error::Server(crate::tr!(
                        "回應缺少 transactionId",
                        "Response is missing transactionId"
                    ))
                })?
                .to_string(),
            server_signed1: field(&v, "serverSigned1")?,
            server_signature1: field(&v, "serverSignature1")?,
            euicc_ci_pkid_to_be_used: field(&v, "euiccCiPKIdToBeUsed")?,
            server_certificate: field(&v, "serverCertificate")?,
        })
    }

    /// AuthenticateClient，回傳原始 JSON（SM-DP+ 與 SM-DS 的回應內容不同）。
    pub fn authenticate_client_raw(
        &self,
        address: &str,
        transaction_id: &str,
        authenticate_server_response: &[u8],
    ) -> Result<Value> {
        self.call_required(
            address,
            "authenticateClient",
            json!({
                "transactionId": transaction_id,
                "authenticateServerResponse": b64(authenticate_server_response),
            }),
        )
    }

    pub fn authenticate_client(
        &self,
        address: &str,
        transaction_id: &str,
        authenticate_server_response: &[u8],
    ) -> Result<AuthClientResp> {
        let v =
            self.authenticate_client_raw(address, transaction_id, authenticate_server_response)?;
        Ok(AuthClientResp {
            profile_metadata: field(&v, "profileMetadata")?,
            smdp_signed2: field(&v, "smdpSigned2")?,
            smdp_signature2: field(&v, "smdpSignature2")?,
            smdp_certificate: field(&v, "smdpCertificate")?,
        })
    }

    pub fn get_bound_profile_package(
        &self,
        address: &str,
        transaction_id: &str,
        prepare_download_response: &[u8],
    ) -> Result<Vec<u8>> {
        let v = self.call_required(
            address,
            "getBoundProfilePackage",
            json!({
                "transactionId": transaction_id,
                "prepareDownloadResponse": b64(prepare_download_response),
            }),
        )?;
        field(&v, "boundProfilePackage")
    }

    pub fn handle_notification(&self, address: &str, pending_notification: &[u8]) -> Result<()> {
        self.call(
            address,
            "handleNotification",
            json!({ "pendingNotification": b64(pending_notification) }),
        )?;
        Ok(())
    }

    pub fn cancel_session(
        &self,
        address: &str,
        transaction_id: &str,
        cancel_session_response: &[u8],
    ) -> Result<()> {
        self.call(
            address,
            "cancelSession",
            json!({
                "transactionId": transaction_id,
                "cancelSessionResponse": b64(cancel_session_response),
            }),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(url("smdp.io", "x"), "https://smdp.io/gsma/rsp2/es9plus/x");
        assert_eq!(
            url("https://smdp.io:8443/", "x"),
            "https://smdp.io:8443/gsma/rsp2/es9plus/x"
        );
    }

    #[test]
    fn event_entries_forms() {
        let a = json!({"eventEntries":[{"eventId":"E1","rspServerAddress":"dp.example.com"}]});
        let ev = parse_event_entries(&a).unwrap();
        assert_eq!(ev[0].activation_code(), "LPA:1$dp.example.com$E1");

        use crate::tlv::{cons, tlv};
        let one = cons(0x30, &[&tlv(0x80, b"E2"), &tlv(0x81, b"dp2.example.com")]);
        let wrapped = cons(0x30, &[&one]);
        for raw in [wrapped.clone(), one.clone()] {
            let ev = parse_event_entries(&json!({"eventEntries": b64(&raw)})).unwrap();
            assert_eq!(
                ev,
                vec![EventEntry {
                    event_id: "E2".into(),
                    rsp_server_address: "dp2.example.com".into()
                }]
            );
        }
        assert!(parse_event_entries(&json!({})).unwrap().is_empty());
    }

    #[test]
    fn status_errors() {
        let ok = json!({"header":{"functionExecutionStatus":{"status":"Executed-Success"}}});
        assert!(check_status(&ok).is_ok());
        let bad = json!({"header":{"functionExecutionStatus":{"status":"Failed",
            "statusCodeData":{"subjectCode":"8.2.6","reasonCode":"3.8","message":"cc"}}}});
        let e = check_status(&bad).unwrap_err().to_string();
        assert!(
            e.contains("subject=8.2.6") && e.contains("reason=3.8"),
            "{e}"
        );
    }
}
