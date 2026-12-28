<p align="center"><img src="brand/icon.png" width="112" alt="Kettrow"></p>
<h1 align="center">Kettrow 社群版</h1>
<p align="center">管理可拔插 eSIM 卡的 Android App：下載、切換、刪除門號，不需要讀卡機。<br>
<a href="#english">English</a> · <a href="https://kettrow.kanovra.com">官網</a></p>

> **測試版。** 目前只在少數卡片與一支手機上實測過。刪除門號無法復原，請先確認電信商能重新發放啟用碼。

## 功能

- 下載門號：掃描 QR、選擇截圖或貼上啟用碼
- 啟用、停用、改名、刪除門號
- 查看晶片資訊（EID、剩餘空間、韌體版本）與待送通知
- 繁體中文／英文，跟隨系統深淺色
- 沒有卡片也能用「模擬卡」試用

App 沒有廣告、統計或帳號。功能上只會連線到電信商的 eSIM 下載伺服器（SM-DP+）與 GSMA 的探索伺服器（SM-DS）。相機掃碼使用 Google ML Kit，它可能依 [Google 的說明](https://developers.google.com/ml-kit/terms)回傳使用診斷資料。

## 安裝

1. 到 [Releases](../../releases) 下載 APK。大部分手機選 `arm64-v8a`；不確定就選 `universal`。
2. 核對 SHA-256 與 Release 頁的 `SHA256SUMS.txt` 相同。
3. 在手機上開啟 APK，依提示允許安裝未知應用程式。
4. 插入可拔插 eSIM 卡，開啟 Kettrow。

需要 Android 9 以上才能存取手機卡槽。

## 支援的卡片

卡片內有一份 App 簽章白名單（ARA-M）。社群版以 9eSIM 公開給社群使用的金鑰簽章，白名單收錄 `D1C0F48B370E74D4EA4770ED4C3CD70A3198D31F` 的卡片才會放行。

| 卡片 | 手機直接管理 | 狀態 |
|---|---|---|
| LoveeSIM | ✅ | 下載、啟用、停用、刪除皆已實測（Samsung S24 Ultra） |
| SIMGeek | ✅ | 下載、啟用、停用、刪除皆已實測（Samsung S24 Ultra） |
| AIC 艾卡 | ❌ | 只允許自家 App |

歡迎開 issue 回報其他卡片的使用結果，**請先遮蔽 EID 與 ICCID**。同品牌不同批次的白名單可能不同。手機內建的 eSIM 不支援，請使用系統設定。

## 安全須知

- **簽章不能證明 APK 是我們發佈的。** 社群金鑰是公開的，任何人都能簽出相同簽章的 App，並覆蓋安裝到既有的社群版上。請只從本 repo 的 Releases 下載，並核對 SHA-256。
- 社群版與正式版的套件名稱相同、簽章不同，不能互相覆蓋安裝，換版本時要先移除舊的。移除 App 不會刪掉卡片裡的門號。
- 回報問題時不要貼出 EID、ICCID、啟用碼或含有這些資料的截圖。

## 自行建置

需要 Rust、Node.js、pnpm、JDK 21、Android SDK 與 NDK 28。步驟見 [社群版建置說明](docs/community-build.md)，架構、命令列工具與桌面版見 [開發文件](docs/development.md)。

## 授權

原始碼以 [FSL-1.1-ALv2](LICENSE.md) 公開：可以使用、修改與散布，但不能拿來做競爭性的商業產品；每個版本釋出滿兩年後轉為 Apache-2.0。這是「原始碼公開」授權，不是 OSI 定義的開源授權。第三方元件見 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。

Kettrow 與 9eSIM、LoveeSIM、SIMGeek、AIC、Samsung、GSMA 沒有合作或隸屬關係，商標屬各自所有人。

---

## English

Kettrow Community Edition is an Android app for managing **removable eSIM cards** straight from the phone's SIM slot: download, enable, disable, rename and delete profiles. No card reader needed.

- **Beta.** Tested with LoveeSIM and SIMGeek cards on a Samsung S24 Ultra. Deleting a profile cannot be undone.
- **Requirements:** Android 9+, and a card whose ARA-M allow-list contains `D1C0F48B370E74D4EA4770ED4C3CD70A3198D31F` (the community key published by 9eSIM). Built-in phone eSIMs are not supported.
- **The signature does not prove origin.** The signing key is public, so anyone can produce an APK with the same signature. Download only from this repo's Releases and check the SHA-256.
- Never post your EID, ICCID or activation codes in issues.
- **License:** [FSL-1.1-ALv2](LICENSE.md), source-available. Competing commercial use is not permitted; each version becomes Apache-2.0 two years after release.
