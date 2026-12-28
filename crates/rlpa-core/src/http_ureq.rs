//! 以 ureq + rustls(ring) 實作的 [`HttpClient`]。
//!
//! 信任清單 = 公開 CA（webpki-root-certs）+ 內建 GSMA eSIM CI 根憑證 + 使用者指定的 CA。
//! 2026-12 實測 5 台 SM-DP+/SM-DS 的 TLS 憑證都由 GSMA CI 簽發，公開 CA 驗不過，
//! 加入 CI 根憑證後全部通過。
//!
//! `insecure` 可完全關閉 TLS 驗證（eUICC 仍會用 GSMA CI 驗證伺服器簽章，
//! 但啟用碼與 EID 等資料可能被中間人看到）。

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use ureq::tls::{Certificate, RootCerts, TlsConfig};

use crate::es9::{HttpClient, ADMIN_PROTOCOL};
use crate::{Error, Result};

/// 內建的 GSMA eSIM CI 根憑證（SGP.21/22 正式環境）。
/// SM-DP+ 的 TLS 憑證由這些 CI 簽發，一般公開 CA 清單裡沒有。
/// 來源與核對：
/// - GSM Association - RSP2 Root CI1：rsp-0001.oberthur.net 的 TLS 憑證鏈，
///   SHA-256 5E3E91FD...806BB3，Key ID 81370F51... 與 osmocom eUICC manual 相符
/// - OISTE GSMA CI G1：http://public.wisekey.com/crt/ogsmacig1.cer，
///   SHA-256 543F5A89...05A69C，Key ID 4C27967A... 與 osmocom eUICC manual 相符
pub const GSMA_CI_ROOTS: &[(&str, &[u8])] = &[
    (
        "GSM Association - RSP2 Root CI1",
        include_bytes!("../certs/gsma-rsp2-root-ci1.der"),
    ),
    (
        "OISTE GSMA CI G1",
        include_bytes!("../certs/oiste-gsma-ci-g1.der"),
    ),
];

pub struct UreqClient {
    agent: ureq::Agent,
}

#[derive(Debug, Clone, Default)]
pub struct UreqOptions {
    pub extra_ca_pem: Option<Vec<u8>>,
    pub insecure: bool,
    pub timeout_secs: Option<u64>,
}

impl UreqClient {
    pub fn new(opts: &UreqOptions) -> Result<Self> {
        let mut roots: Vec<Certificate<'static>> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|c| Certificate::from_der(c.as_ref()).to_owned())
            .chain(
                GSMA_CI_ROOTS
                    .iter()
                    .map(|(_, der)| Certificate::from_der(der).to_owned()),
            )
            .collect();
        if let Some(pem) = &opts.extra_ca_pem {
            let mut n = 0;
            for item in ureq::tls::parse_pem(pem) {
                if let ureq::tls::PemItem::Certificate(c) = item.map_err(|e| {
                    Error::Invalid(crate::tr!(
                        "CA 檔解析失敗：{e}",
                        "Failed to parse CA file: {e}"
                    ))
                })? {
                    roots.push(c);
                    n += 1;
                }
            }
            if n == 0 {
                return Err(Error::Invalid(crate::tr!(
                    "CA 檔裡沒有任何憑證",
                    "CA file contains no certificates"
                )));
            }
        }
        // ring 的 provider 因不支援後量子演算法被標為 deprecated；SM-DP+ 只用傳統 ECDHE，不影響
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .root_certs(RootCerts::new_with_certs(&roots))
            .disable_verification(opts.insecure)
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(opts.timeout_secs.unwrap_or(60))))
            .user_agent("gsma-rsp-lpad")
            .build()
            .into();
        Ok(UreqClient { agent })
    }
}

impl HttpClient for UreqClient {
    fn post_json(&self, url: &str, body: &str) -> Result<(u16, String)> {
        let resp = self
            .agent
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Admin-Protocol", ADMIN_PROTOCOL)
            .send(body)
            .map_err(|e| Error::Http(crate::tr!("{url}：{e}", "{url}: {e}")))?;
        let status = resp.status().as_u16();
        let mut text = String::new();
        resp.into_body()
            .into_reader()
            .take(16 * 1024 * 1024)
            .read_to_string(&mut text)
            .map_err(|e| {
                Error::Http(crate::tr!(
                    "讀取回應失敗：{e}",
                    "Failed to read response: {e}"
                ))
            })?;
        Ok((status, text))
    }

    fn post_asn1(&self, url: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
        let mut req = self.agent.post(url);
        // 明文 HTTP 只用於本機測試（見 sgp32::esipa_url），不可經 HTTP_PROXY 送到外面
        if url
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        {
            req = req.config().proxy(None).build();
        }
        let resp = req
            .header("Content-Type", crate::sgp32::CONTENT_TYPE)
            .header("X-Admin-Protocol", crate::sgp32::ADMIN_PROTOCOL)
            .header("User-Agent", "gsma-rsp-ipad")
            .send(body)
            .map_err(|e| Error::Http(crate::tr!("{url}：{e}", "{url}: {e}")))?;
        let status = resp.status().as_u16();
        let mut buf = Vec::new();
        resp.into_body()
            .into_reader()
            .take(16 * 1024 * 1024)
            .read_to_end(&mut buf)
            .map_err(|e| {
                Error::HttpBody(crate::tr!(
                    "讀取回應失敗：{e}",
                    "Failed to read response: {e}"
                ))
            })?;
        Ok((status, buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv;

    #[test]
    fn embedded_ci_roots_are_valid_der_with_expected_key_ids() {
        let expected = [
            hex::decode("81370F5125D0B1D408D4C3B232E6D25E795BEBFB").unwrap(),
            hex::decode("4C27967AD20C14B391E9601E41E604AD57C0222F").unwrap(),
        ];
        for ((name, der), kid) in GSMA_CI_ROOTS.iter().zip(expected.iter()) {
            let t = tlv::parse_exact(der).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(t.tag, 0x30);
            assert!(
                der.windows(kid.len()).any(|w| w == &kid[..]),
                "{name} 缺少預期的 Key ID"
            );
        }
        UreqClient::new(&UreqOptions::default()).unwrap();
    }
}
