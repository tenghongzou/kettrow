//! 用偽造的 EUICCInfo1 對 SM-DS / SM-DP+ 送 initiateAuthentication，
//! 確認端點路徑與 JSON 欄位名稱（不涉及任何真實晶片）。
use rlpa_core::es9::{b64, HttpClient};
use rlpa_core::http_ureq::{UreqClient, UreqOptions};
use rlpa_core::tlv::{cons, tlv};

fn main() {
    let ci = hex::decode("81370F5125D0B1D408D4C3B232E6D25E795BEBFB").unwrap();
    let info1 = cons(
        0xBF20,
        &[
            &tlv(0x82, &[2, 2, 0]),
            &tlv(0xA9, &tlv(0x04, &ci)),
            &tlv(0xAA, &tlv(0x04, &ci)),
        ],
    );
    let http = UreqClient::new(&UreqOptions::default()).unwrap();
    let mut args = std::env::args().skip(1);
    let (iface, host, addr_field) = (
        args.next().unwrap(),
        args.next().unwrap(),
        args.next().unwrap(),
    );
    let body = serde_json::json!({
        "euiccChallenge": b64(&[0x5Au8; 16]),
        "euiccInfo1": b64(&info1),
        addr_field: host,
    });
    let url = format!("https://{host}/gsma/rsp2/{iface}/initiateAuthentication");
    match http.post_json(&url, &body.to_string()) {
        Ok((st, text)) => {
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            println!("HTTP {st} header={}", v["header"]);
            if let Some(o) = v.as_object() {
                println!("fields: {:?}", o.keys().collect::<Vec<_>>());
            } else {
                println!("{}", text.chars().take(300).collect::<String>());
            }
        }
        Err(e) => println!("錯誤：{e}"),
    }
}
