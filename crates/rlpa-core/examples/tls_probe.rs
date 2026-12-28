//! 檢查 SM-DP+ 的 TLS 憑證能否用內建信任清單（公開 CA + GSMA CI）驗證，並確認 ES9+ 端點有回應。
//! 只送一個空的 initiateAuthentication，不含任何晶片資料。
//!
//! cargo run -p rlpa-core --example tls_probe -- rsp.example.com [...]
use rlpa_core::es9::HttpClient;
use rlpa_core::http_ureq::{UreqClient, UreqOptions};

fn main() {
    let strict = UreqClient::new(&UreqOptions::default()).unwrap();
    let insecure = UreqClient::new(&UreqOptions {
        insecure: true,
        ..Default::default()
    })
    .unwrap();
    for host in std::env::args().skip(1) {
        let url = format!("https://{host}/gsma/rsp2/es9plus/initiateAuthentication");
        match strict.post_json(&url, "{}") {
            Ok((st, body)) => println!(
                "{host}: TLS 驗證 OK，HTTP {st}，{}",
                body.chars().take(160).collect::<String>()
            ),
            Err(e) => match insecure.post_json(&url, "{}") {
                Ok((st, _)) => println!("{host}: TLS 驗證失敗（{e}）；不驗證時 HTTP {st}"),
                Err(e2) => println!("{host}: 連不上：{e2}"),
            },
        }
    }
}
