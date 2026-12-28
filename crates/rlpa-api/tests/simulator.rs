//! 模擬卡整合測試：走跟桌面 GUI 相同的 device::execute 路徑。
#![cfg(feature = "simulator")]

use rlpa_api::device::{self, Backend, DeviceSpec};
use rlpa_api::{Event, Options, Request};
use serde_json::Value;

fn run(req: &str) -> (Value, Vec<String>) {
    let spec = DeviceSpec {
        backend: Backend::Sim,
        ..Default::default()
    };
    let req: Request = serde_json::from_str(req).unwrap();
    let mut steps = vec![];
    let v = device::execute(&spec, &Options::default(), &req, &mut |e| {
        if let Event::Step { message } = e {
            steps.push(message)
        }
    })
    .unwrap();
    (v, steps)
}

#[test]
fn simulator_full_flow() {
    // 測試共用同一張模擬卡，依序執行
    let (list, _) = run(r#"{"cmd":"profile.list"}"#);
    assert_eq!(list.as_array().unwrap().len(), 2);

    let (r, _) = run(r#"{"cmd":"profile.enable","iccid":"8988600000000000002"}"#);
    let sent = r["notifications"].as_array().unwrap();
    assert!(
        !sent.is_empty() && sent.iter().all(|n| n["sent"] == true),
        "{r}"
    );

    let (r, steps) =
        run(r#"{"cmd":"profile.download","activation_code":"LPA:1$smdp.demo.rlpa$DEMO"}"#);
    assert_eq!(r["iccid"], "8988600000000000099");
    assert!(steps.iter().any(|s| s == "寫入晶片"), "{steps:?}");
    let (list, _) = run(r#"{"cmd":"profile.list"}"#);
    assert_eq!(list.as_array().unwrap().len(), 3);

    // 重複下載不會產生重複的門號
    run(r#"{"cmd":"profile.download","activation_code":"LPA:1$smdp.demo.rlpa$DEMO"}"#);
    let (list, _) = run(r#"{"cmd":"profile.list"}"#);
    assert_eq!(list.as_array().unwrap().len(), 3);

    let (ev, _) = run(r#"{"cmd":"profile.discovery","smds":"lpa.ds.gsma.com"}"#);
    assert_eq!(ev[0]["rsp_server_address"], "smdp.demo.rlpa");

    let (info, _) = run(r#"{"cmd":"chip.info"}"#);
    assert!(info["eid"].as_str().unwrap().len() == 32, "{info}");
}

/// SGP.32：JSON 指令 → IPAd 輪詢 → 模擬 eIM 與模擬卡
#[test]
fn iot_json_flow() {
    use rlpa_core::es9::Es9;
    use rlpa_core::fake::{psmo_list_profiles, FakeEim, FakeEuicc, FakeSmdp};
    use std::cell::RefCell;

    let eim = FakeEim::new("eim1", FakeSmdp::new(false));
    eim.push_psmo(&[psmo_list_profiles()]);
    let card = RefCell::new(Some(FakeEuicc::new()));
    let exec = |req: &str| {
        let req: Request = serde_json::from_str(req).unwrap();
        // 每個指令重新開卡（與真實硬體相同），卡片狀態在指令間保留
        struct Card<'a>(&'a RefCell<Option<FakeEuicc>>, Option<FakeEuicc>);
        impl rlpa_core::apdu::ApduTransport for Card<'_> {
            fn open_logical_channel(&mut self, aid: &[u8]) -> rlpa_core::Result<u8> {
                self.1.as_mut().unwrap().open_logical_channel(aid)
            }
            fn transmit(&mut self, apdu: &[u8]) -> rlpa_core::Result<Vec<u8>> {
                self.1.as_mut().unwrap().transmit(apdu)
            }
            fn close_logical_channel(&mut self, ch: u8) -> rlpa_core::Result<()> {
                self.1.as_mut().unwrap().close_logical_channel(ch)
            }
        }
        impl Drop for Card<'_> {
            fn drop(&mut self) {
                *self.0.borrow_mut() = self.1.take();
            }
        }
        let t = Card(&card, card.borrow_mut().take());
        rlpa_api::execute_with_http(t, &Options::default(), &req, &mut |_| {}, |_| {
            Ok(Es9::new(&eim))
        })
    };

    let r = exec(r#"{"cmd":"iot.eim.list"}"#).unwrap();
    assert_eq!(r, serde_json::json!([]));
    // 缺簽章公鑰時拒絕
    assert!(exec(r#"{"cmd":"iot.eim.add","eim_id":"eim1","fqdn":"eim.example.com"}"#).is_err());
    let key = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE80dxYtwdeKY9WU/RnSERMXcoo5XHb1lhWR2hCIT8JKqXsl/mwlXH49FZ2VsvKioOxa/0foD+i/bkOoz86pQHDQ==\n-----END PUBLIC KEY-----\n";
    let add = serde_json::json!({"cmd":"iot.eim.add","eim_id":"eim1","fqdn":"eim.example.com","counter":0,"signing_key_pem":key});
    exec(&add.to_string()).unwrap();
    let r = exec(r#"{"cmd":"iot.eim.list"}"#).unwrap();
    assert_eq!(r[0]["eim_id"], "eim1");
    assert_eq!(r[0]["protocols"], serde_json::json!(["retrieveHttps"]));

    let r = exec(r#"{"cmd":"iot.poll"}"#).unwrap();
    assert_eq!(r["eim_address"], "eim.example.com");
    let p = &r["packages"][0];
    assert_eq!(p["kind"], "euicc_package");
    assert_eq!(p["outcome"]["results"][0], "listProfileInfo: 2");
    assert_eq!(p["acknowledged"].as_array().unwrap().len(), 1);

    let err = exec(r#"{"cmd":"iot.rollback"}"#).unwrap_err().to_string();
    assert!(err.contains("rollbackNotAllowed"), "{err}");
}

/// 自訂 ISD-R AID 的卡（5ber 等）：自動探測，或用 options.aid 指定
#[test]
fn custom_isd_r_aid() {
    use rlpa_core::es9::Es9;
    use rlpa_core::fake::{FakeEuicc, FakeSmdp};
    let smdp = FakeSmdp::new(false);
    let card = || {
        let mut c = FakeEuicc::new();
        c.isd_r_aid = hex::decode("A0000005591010FFFFFFFF8900000177").unwrap();
        c
    };
    let req: Request = serde_json::from_str(r#"{"cmd":"chip.info"}"#).unwrap();
    let run = |opts: &Options| {
        rlpa_api::execute_with_http(card(), opts, &req, &mut |_| {}, |_| Ok(Es9::new(&smdp)))
    };
    let r = run(&Options::default()).unwrap();
    assert_eq!(r["isd_r_aid"], "A0000005591010FFFFFFFF8900000177");

    let opts = Options {
        aid: Some("a0000005591010ffffffff8900000177".into()),
        ..Default::default()
    };
    assert_eq!(
        run(&opts).unwrap()["isd_r_aid"],
        "A0000005591010FFFFFFFF8900000177"
    );

    let opts = Options {
        aid: Some("A0000005591010FFFFFFFF8900000100".into()),
        ..Default::default()
    };
    let e = run(&opts).unwrap_err().to_string();
    assert!(e.contains("6A82"), "{e}");
    let opts = Options {
        aid: Some("zz".into()),
        ..Default::default()
    };
    assert!(run(&opts).is_err());
}

/// 單次請求指定英文：錯誤前綴與內容都是英文，之後恢復原本語言
#[test]
fn per_request_language() {
    let spec: device::DeviceSpec = serde_json::from_str(r#"{"backend":"sim"}"#).unwrap();
    let opts = Options {
        lang: Some("en".into()),
        ..Default::default()
    };
    let req: Request = serde_json::from_str(r#"{"cmd":"iot.poll","max":0}"#).unwrap();
    let v = rlpa_api::in_lang(opts.lang.as_deref(), || {
        rlpa_api::envelope(device::execute(&spec, &opts, &req, &mut |_| {}))
    });
    assert_eq!(v["error"], "Invalid argument: max must be at least 1");
    assert_eq!(
        rlpa_core::Error::Invalid("x".into()).to_string(),
        "參數錯誤：x"
    );
}
