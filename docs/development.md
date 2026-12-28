# Kettrow 開發文件

`rlpa` 是 Kettrow 的開發代號，crate、指令與套件名稱都沿用它。使用說明見 [README](../README.md)。

用 Rust 寫的 eSIM 門號管理工具（GSMA SGP.22 v2.x LPA）。功能對標 lpac，從頭實作，沒有使用 lpac 的程式碼。

> 授權：[FSL-1.1-ALv2](../LICENSE.md)。原始碼公開，禁止拿來做競品商用；每個版本釋出滿 2 年後自動轉為 Apache-2.0。

## 目前進度

| 功能 | 狀態 |
|---|---|
| 晶片資訊（EID、預設 SM-DP+、版本、剩餘空間） | ✅ |
| 門號：列出／啟用／停用／刪除／改暱稱 | ✅ |
| 下載門號：啟用碼、確認碼、失敗時自動取消工作階段 | ✅ |
| 通知：列出／送出／移除；下載後自動回報安裝結果 | ✅ |
| PC/SC 讀卡機（Windows、Linux、macOS） | ✅ |
| AT 指令數據機（`AT+CCHO/CGLA/CCHC`） | ✅ |
| SM-DS 探索（電信商推送式開通） | ✅（回應格式未實機驗證） |
| QMI 模組（`-b qmi`，原生 QMUX，不需 libqmi） | ✅ 未實機 |
| MBIM 模組（`-b mbim`，MS UICC Low Level Access） | ✅ 未實機 |
| 門號操作後自動回報通知 | ✅ |
| JSON 指令層（rlpa-api，CLI／Android／GUI 共用） | ✅ |
| Android JNI 函式庫（rlpa-jni）＋ Kotlin 介面 | ✅ 可建置（給第三方 App 整合用） |
| Android App（與桌面共用 Tauri 專案，OMAPI／USB CCID／相機掃 QR） | ✅ 真機（Samsung S24 Ultra）以社群版＋LoveeSIM／SIMGeek 卡走完 OMAPI 完整流程；手機接 USB 讀卡機未實機 |
| Linux musl 靜態版（x86_64／aarch64／armv7） | ✅ |
| OpenWrt 套件（ipk/apk） | ⏳ |
| 桌面 GUI（Tauri 2＋Svelte 5，`apps/desktop`） | ✅ 已用實體讀卡機與卡片驗證 |
| 模擬卡（`simulator` 功能，GUI 的「模擬卡（展示用）」） | ✅ |
| ISD-R AID 自動探測（GSMA 標準＋5ber／eSIM.me／Xesim／LinksField／ESTKme 自訂 AID），可用 `--aid` 指定 | ✅ 模擬卡驗證；未接實體卡 |
| 錯誤與進度訊息中英雙語（CLI `--lang`／依系統語系；GUI 跟著介面語言） | ✅ |
| SGP.32 IoT eSIM：IPAd（向 eIM 輪詢、eUICC 套件、資料回報、下載觸發、eIM 設定、回滾、斷線自動退回、自動啟用） | ✅ 規格 ASN.1 交叉驗證＋本機 eIM 互通；未接真 eIM／IoT 晶片 |

**PC/SC 讀卡機與 Android 手機卡槽都已用實體卡驗證**下載、啟用、停用、刪除；4G 模組（AT／QMI／MBIM）與 SGP.32 尚未實機驗證，詳見下方「驗證狀況」。

## 建置

```sh
cargo build --release          # 產出 target/release/rlpa(.exe)
cargo test                     # 單元測試＋模擬卡完整流程

# 桌面 GUI（需要 Node 與 pnpm）
cd apps/desktop && pnpm install
pnpm tauri dev                 # 開發模式
pnpm tauri build               # 產出安裝檔（Windows：NSIS／MSI）

# Android App（需要 SDK、NDK 28、JDK 21；路徑見 apps/desktop/android-env.sh）
cd apps/desktop && source android-env.sh
pnpm tauri android build --debug --apk --target x86_64     # 模擬器
pnpm tauri android build --apk --target aarch64            # 手機

# Android JNI 函式庫（給其他 App 整合；需要 cargo-ndk）
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o target/jniLibs build --release -p rlpa-jni
```

Linux 需要 `libpcsclite-dev`；只用 AT 模式可以改用 `--no-default-features --features at` 建置，就不需要它。

## 使用

輸出一律是 JSON（`{"ok":true,"data":...}`），進度訊息寫到 stderr。

```sh
rlpa readers                                     # 列出讀卡機
rlpa chip info
rlpa profile list
rlpa profile download -a 'LPA:1$rsp.example.com$MATCHING-ID'
rlpa profile download -a '...' -c 1234           # 需要確認碼時
rlpa profile discovery                           # 問 SM-DS 有沒有等著下載的門號
rlpa profile enable 89886...
rlpa profile nickname 89886... "旅遊卡"
rlpa profile delete 89886... --yes               # 無法復原
rlpa notification list
rlpa notification process                        # 送出全部通知並從晶片移除
rlpa --lang en profile list                      # 英文訊息（預設依系統語系，或 RLPA_LANG）

# SGP.32 IoT eSIM（晶片由遠端 eIM 管理）
rlpa iot eim list                                # 晶片上的 eIM 設定
rlpa iot eim add --id eim1 --fqdn eim.example.com --signing-key eim.pem   # 只有晶片還沒有 eIM 時可用
rlpa iot poll                                    # 向 eIM 取得並執行套件，直到沒有套件
rlpa iot poll --eim eim.example.com --notify-state-change
rlpa iot poll --rollback-timeout 600             # 啟用新門號後斷線，等 10 分鐘才自動退回（預設 300 秒）
rlpa iot poll --no-auto-rollback                 # 不要自動退回
rlpa iot rollback                                # 手動退回上一個門號（eIM 允許時）

# 4G/5G 模組
rlpa -b at -d /dev/ttyUSB2 profile list
rlpa -b at -d COM5 chip info
rlpa -b qmi -d /dev/cdc-wdm0 --slot 1 profile list    # Linux；先停掉 ModemManager
rlpa -b mbim -d /dev/cdc-wdm0 chip info               # Linux
```

常用選項：
- `-r <索引|名稱>`：指定讀卡機
- `--chunk N`：STORE DATA 區塊大小，預設 120
- `--aid <hex>`（或 `RLPA_ISD_R_AID`）：指定 ISD-R AID。預設先試 GSMA 標準 AID，失敗再依序試已知廠商的自訂 AID（清單見 `KNOWN_ISD_R_AIDS`，來源 [osmocom eUICC manual](https://euicc-manual.osmocom.org/docs/lpa/applet-id-oem/)）；`chip info` 會顯示實際使用的 AID
- `--debug`：印出每個 APDU（**內含 EID、ICCID**，分享前請遮蔽）
- `--pretty`：JSON 縮排輸出

### TLS
信任清單包含公開 CA，加上**內建的 GSMA eSIM CI 根憑證**（`crates/rlpa-core/certs/`）：
- GSM Association - RSP2 Root CI1（DigiCert 營運）
- OISTE GSMA CI G1（WISeKey 營運）

兩張根憑證的 Key ID 都已和 [osmocom eUICC manual](https://euicc-manual.osmocom.org/docs/pki/ci/) 核對過。2026-12 實測 5 台 SM-DP+／SM-DS：只用公開 CA 時全部驗不過，加入 CI 根憑證後全部通過，所以**預設嚴格驗證**。

- `--ca-file x.pem`：額外信任其他 CA，例如中國的 CI 或測試用 CI。
- `--insecure-tls`：遇到不認得的伺服器時，可以關閉驗證。晶片仍會用 GSMA CI 驗證伺服器簽章，但啟用碼與 EID 可能被竊聽。

目前沒有檢查憑證撤銷（CRL）。

## 桌面 GUI

- 門號：列表、啟用／停用（自動回報通知）、改名、刪除（須勾選確認；啟用中的門號不能刪）、向 SM-DS 查詢待下載門號
- 新增門號：貼上啟用碼、**拖放或 Ctrl+V 貼上 QR 截圖**、選擇圖片檔，或手動輸入伺服器；需要時輸入確認碼；逐步顯示下載進度
- 晶片：EID 一鍵複製、預設 SM-DP+ 修改、剩餘空間、版本、信任的 GSMA CI
- 通知：列出未送出的通知，可重送或移除
- 設定：連接方式（讀卡機、AT、Linux 上另有 QMI／MBIM、模擬卡）、TLS 選項、額外 CA、繁中／英文；跟隨系統深淺色
- 沒有硬體時選「模擬卡（展示用）」即可完整操作；資料只在記憶體，關閉即重置

## Android App

與桌面版是同一個 Tauri 專案（`apps/desktop`），介面在窄螢幕自動切換為手機版（底部分頁、底部面板）。

- 讀卡通道（Kotlin 外掛 `gen/android/.../ApduPlugin.kt`）：
  - **手機 SIM 卡槽（OMAPI）**：需要 Android 9+，且卡片 ARA-M 必須有本 App 的憑證雜湊。市售可拔插 eSIM 卡通常只允許自家 App 或 EasyEUICC（實測 AIC 卡只允許 AIC 自家 App，連 EasyEUICC 也被拒），這時請改用 USB 讀卡機；要讓卡片允許 rlpa，請把 [ara-m.md](ara-m.md) 的憑證雜湊交給卡片廠商
  - **轉交給其他 App**：卡片拒絕本 App 時，新增門號畫面可以把啟用碼交給手機上能處理 `LPA:` 連結的 App（EasyEUICC、OpenEUICC、eSIM.me、Xesim、JMP SIM Manager 等）下載；確認碼由對方 App 詢問
  - **USB 讀卡機（OTG）**：CCID，第一次使用會詢問權限；邏輯通道用 MANAGE CHANNEL 開啟
  - **模擬卡**：沒有硬體時使用
- 相機掃描 QR（tauri-plugin-barcode-scanner），也可選擇截圖
- 返回鍵：先關面板 → 回門號頁 → 退到背景
- Android 15 起強制全螢幕延伸，MainActivity 會依系統 insets 把內容內縮

## SGP.32（IoT eSIM）

IoT 裝置沒有使用者介面，門號由遠端的 eIM 管理；rlpa 扮演裝置端的 IPAd（`crates/rlpa-core/src/sgp32.rs`）：

1. 以 HTTPS POST（`/gsma/rsp2/asn1`，`application/x-gsma-rsp-asn1`）向 eIM 輪詢 `GetEimPackage`
2. 依套件類型處理：
   - **eUICC 套件**（eIM 簽章的啟用／停用／刪除／列出門號、新增／刪除／列出 eIM）：原封不動交給晶片，晶片驗簽後執行
   - **IPA 資料請求**：收集 EUICCInfo、憑證、IPA 能力、裝置資訊、通知
   - **下載觸發**：直接向 SM-DP+ 下載（啟用碼／預設 SM-DP+／SM-DS），把安裝結果轉給 eIM
3. 以 `ProvideEimPackageResult` 回報，eIM 確認收到的結果再從晶片移除

### 斷線自動退回

eIM 啟用新門號時若允許回滾（`rollbackFlag`），`iot poll` 會確認新門號真的連得上 eIM（SGP.32 3.3.2）：

1. 啟用後連不上 eIM 就持續重試，期限預設 300 秒（`--rollback-timeout`）。eIM 只要有回應，即使是 HTTP 錯誤，也算連得上，不會退回。TLS 憑證驗證失敗視為連不上（例如被攔截到別的伺服器）
2. 逾時就退回上一個門號，刪掉舊結果，再用舊門號把新結果回報給 eIM。輸出的 `rolled_back` 為 `true`，並結束這一輪
3. 等待途中斷電也沒關係：結果與回滾授權都存在晶片上，下次執行 `iot poll` 會接著處理

部署時要注意：
- **要定期執行 `iot poll`**（例如 systemd timer 或 cron），開機後也要跑一次，斷電後才接得下去。排程不可重疊，也不要在期限內中止它（重新執行會重新計時）：一次輪詢通常最久約為期限的兩倍（退回前、退回後各等一次；開頭若還在補送上次的啟用結果，會再多一次），再加上 HTTP 與卡片操作的時間
- **用 `--eim` 時，主機名稱要和卡上設定的 eIM 一致**（`iot eim list`），否則不會補送上次的結果，斷電後也接不下去
- **rlpa 不負責撥號。** 切換門號後要由系統的網路管理程式自動重新連線，期限要比重新註冊網路所需的時間長
- **裝置若另有網路（乙太網路、Wi-Fi），經由它連得上 eIM 就不會退回**，即使新門號不通。要讓 eIM 的流量走行動網路才測得準
- 晶片接受退回後，數據機要重新讀卡（REFRESH）才真的切換。沒能確認切換時，`rolled_back` 仍是 `true`，但該套件的 `error` 會註明
- 卡上有尚未回報的啟用結果時，開頭連不上 eIM 也會等滿期限再要求退回；eIM 沒有允許回滾的，晶片會拒絕
- 極少數情況：eIM 已確認新門號、但卡上的結果還沒刪掉就斷電，之後又剛好斷網，仍可能退回到上一個門號
- 退回後仍連不上 eIM 時，`ok` 還是 `true`，原因在該套件的 `error`；結果留在卡上，下次再送

驗證：
- `tools/sgp32/gen_vectors.py` 用 GSMA 的 SGP.32 ASN.1 定義（asn1tools 編譯）產生標準編碼，單元測試逐位元比對（`crates/rlpa-core/tests/data/sgp32_vectors.rs`）
- `tools/sgp32/mini_eim.py` 是以 ASN.1 解碼每個請求的最小 eIM，`live_eim` 測試透過真實 HTTP 跑完一輪；加上參數 `rollback` 時會切斷第一次回報，供 `live_rollback` 測試自動退回
- 注意：`GetEimPackageResponse` 依 X.680 只有一層 BF4F，但部分 ASN.1 編譯器（Erlang asn1ct、asn1tools）會多包一層；rlpa 兩種都接受

## 架構

```
crates/
  rlpa-core   協定核心，沒有原生依賴（可以給 Android 用 JNI 重用）
    tlv        BER-TLV
    apdu       傳輸層 trait、GET RESPONSE、邏輯通道 CLA
    es10       LPA ↔ eUICC（STORE DATA），BPP 分段
    es9        LPA ↔ SM-DP+（HTTPS JSON），HttpClient trait
    lpa        下載與通知流程
    http_ureq  ureq + rustls(ring) 實作（feature http-ureq）
    fake       測試用的模擬 eUICC 與 SM-DP+
  rlpa-pcsc   PC/SC 讀卡機
  rlpa-at     AT 指令數據機
  rlpa-qmi    QMI（/dev/cdc-wdm，訊息定義依 libqmi）
  rlpa-mbim   MBIM（MS UICC Low Level Access，定義依 libmbim）
  rlpa-api    JSON 指令層：{"cmd":"profile.list"} → {"ok":true,"data":...}
  rlpa-cli    命令列（執行檔名稱 rlpa）
  rlpa-jni    Android 動態函式庫；讀卡通道由 Kotlin 實作（android/rlpa-bindings）
apps/desktop  桌面 GUI：Tauri 2（Rust 後端直接呼叫 rlpa-api）＋ Svelte 5 前端
```

設計取捨：
- **不用完整的 ASN.1 程式碼產生器。** LPA 大部分欄位只是轉送給另一端，所以只在需要讀或組裝的地方直接操作 tag。原本規劃的 `rasn-compiler` 沒有採用。
- **TLS 用 ring，不用 aws-lc。** aws-lc 需要 cmake 和 nasm，難以交叉編譯到 OpenWrt。
- **核心不直接依賴 HTTP 與硬體**，都透過 trait 存取，Android 可以換成 OkHttp 和 OMAPI。

## 驗證狀況

| 項目 | 狀態 | 驗證方式 |
|---|---|---|
| TLV、ICCID、啟用碼、BPP 分段、確認碼雜湊 | 單元測試 | `cargo test` |
| 下載、通知、門號管理的完整流程 | 模擬卡＋模擬伺服器 | `fake.rs` |
| PC/SC 讀卡機實際存取卡片 | ✅ 晶片資訊、門號／通知清單、**正式 SM-DP+ 下載**（Truphone 公開門號 `LPA:1$rsp.truphone.com$QRF-SPEEDTEST`，約 30 秒，安裝通知自動送出）、啟用／停用、刪除後重新下載（刪除通知自動送出） | 桌面版＋Windows＋CASTLES EZ100PU＋AIC（Kigen SGP.22 v2.3）卡（2026-12-22） |
| AT 模式：CCHO 回傳的 session ID 等於通道號碼 | ❌ 未驗證（沿用 lpac 的假設） | 需要 4G 模組 |
| QMI 訊息格式 | 依 libqmi 定義＋模擬數據機測試；❌ 未實機 | 需要 QMI 模組 |
| MBIM：回應 Status 即 SW1SW2、Response 不含 SW | ❌ 假設，未實機 | 需要 MBIM 模組 |
| Android JNI | ✅ cargo-ndk 建置、符號匯出；❌ 未在 App 內執行 | P3 |
| Android OMAPI 真機 | ✅ 錯誤路徑：ARA-M 拒絕（SecurityException）、普通 SIM（Samsung 丟 IOException）都能正確回報；✅ 社群版下載／啟用／停用／刪除（2026-12-28） | Samsung S24 Ultra（Android 17）；AIC 卡（被拒）、LoveeSIM 與 SIMGeek 卡（完整流程） |
| Linux 版建置與測試 | ✅ Debian 容器 | `.github/workflows/ci.yml` |
| 真實 SM-DP+ 接受我們的 DeviceInfo（TAC、能力欄位） | ✅ Truphone 正式 SM-DP+ 下載成功（2026-12-22） | 下載的門號在手機上用 AIC App 啟用後成功註冊電信網路 |
| SM-DP+／SM-DS 的 TLS（含內建 CI 根憑證） | ✅ 5 台通過 | `cargo run -p rlpa-core --example tls_probe -- <host>` |
| ES9+ initiateAuthentication 的請求與回應格式 | ✅ smdp.io 回 Executed-Success，欄位吻合 | `cargo run -p rlpa-core --example es11_probe -- es9plus smdp.io smdpAddress` |
| SM-DS 端點與 ES9+ 相同（`/es9plus/` 路徑、`smdpAddress` 欄位） | ✅ lpa.ds.gsma.com 實測；`/es11/` 回 404 | 同上，換成 lpa.ds.gsma.com |
| SM-DS 的 eventEntries 回應格式 | ✅ 與 GSMA 根 SM-DS（lpa.ds.gsma.com）雙向驗證成功、空清單；❌ 有事件時的格式仍未驗證（JSON 陣列與 ASN.1 兩種都支援） | AIC 卡＋讀卡機（2026-12-22） |
| SGP.32 ESipa 與 eUICC 套件編碼 | ✅ 與規格 ASN.1 產生的標準編碼逐位元一致 | `tools/sgp32/gen_vectors.py` |
| SGP.32 透過 HTTP 與 eIM 互通 | ✅ 本機最小 eIM（ASN.1 解碼）；❌ 未接真 eIM | `tools/sgp32/mini_eim.py` |
| SGP.32 斷線自動退回 | ✅ 模擬卡（含卡片重設、斷電續行）＋本機 eIM 切斷連線；❌ 未用真數據機驗證 REFRESH 與重新連網 | `sgp32.rs` 測試、`tools/sgp32/mini_eim.py` |
| SGP.32 晶片端（LoadEuiccPackage 等） | ❌ 只有模擬卡；需要 SGP.32 IoT 晶片 | — |

## 下一步
1. Android 手機接 USB 讀卡機的實機驗證。
2. OpenWrt 套件、QMI／MBIM 實機驗證。
3. 桌面版程式碼簽章（商用前，需購買憑證）。
4. SGP.32：接真正的 eIM（例如 onomondo-eim）與 IoT 晶片測試；ESipa 的 JSON 綁定與 CoAP 尚未實作。
