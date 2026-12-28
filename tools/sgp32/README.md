# SGP.32 驗證工具

兩支腳本都需要 SGP.32 的 ASN.1 定義。來源是 [onomondo-eim](https://github.com/onomondo/onomondo-eim) 的 `asn1/` 目錄，
其中 `SGP32Definitions.asn1`、`RSPDefinitions.asn1`、`PKIX1Explicit88.asn1`、`PKIX1Implicit88.asn1` 要放進同一個目錄。

asn1tools 不支援其中兩處寫法，需要先修補：

1. `PEDefinitions.asn1` 無法解析。RSPDefinitions 只用到其中的 `UICCCapability`，改用下面這個 `PEStub.asn1`：
   ```asn1
   PEDefinitions {joint-iso-itu-t(2) international-organizations(23) tca(143) euicc-profile(1) spec-version(1) version-three(3)}
   DEFINITIONS AUTOMATIC TAGS ::= BEGIN
   UICCCapability ::= BIT STRING
   END
   ```
2. `RSPDefinitions.asn1` 裡的 `OPENTYPE ::= CLASS {…}` 刪掉，並把 `OPENTYPE.&typeId` 換成 `OBJECT IDENTIFIER`、`OPENTYPE.&Type` 換成 `OCTET STRING`（這兩個欄位只出現在 VendorSpecificExtension，與 SGP.32 無關）。

```sh
# 重新產生標準編碼
uv run --with asn1tools python tools/sgp32/gen_vectors.py <asn1 目錄> crates/rlpa-core/tests/data/sgp32_vectors.rs

# 以真實 HTTP 跑一輪 IPAd ↔ eIM
uv run --with asn1tools python tools/sgp32/mini_eim.py <asn1 目錄> 8765 &
RLPA_TEST_EIM=http://127.0.0.1:8765 cargo test -p rlpa-core --features http-ureq live_eim -- --ignored --nocapture
```
