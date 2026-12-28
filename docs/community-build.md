# 社群版建置（可拔插 eSIM 卡，手機上免讀卡機直接管理）

市售可拔插 eSIM 卡的 ARA-M 白名單通常只收錄少數幾把公開的社群／廠商簽章，不會有
Kettrow 正式版的簽章（`6472F2D7…`）。因此正式版在手機上會被卡片以「拒絕存取」擋下，
只能改走 USB 讀卡機。

**社群版**是用「某把金鑰擁有者已公開、且目標卡片 ARA-M 有收錄」的簽章來簽同一份程式，
如此卡片就會放行，手機上即可直接用 OMAPI 管理。這是 EasyEUICC（unpriv）、NekokoLPA
（社群版）一貫的做法。

> ⚠️ 社群版用的是**公開共用**的簽章，任何人都能簽出同樣簽章的 App，**無法用簽章證明
> 是 Kettrow 官方所出**。社群版只供旁載（sideload），**不要上架 Google Play**（Play 需
> 要你獨有的上傳金鑰）。App 身分、更新與正式發佈仍一律用 `rlpa-release.jks`。
> ARA-M 規則只比對簽章雜湊、不綁套件名，所以社群版沿用 `io.rlpa.desktop` 也能存取。

## 目前採用的社群金鑰

| 項目 | 值 |
|---|---|
| 來源 | 9eSIM 官方公開的社群金鑰（`9eSIM.zip`，由 9eSIM 自行公布供社群使用） |
| 憑證 SHA-1 | `D1C0F48B370E74D4EA4770ED4C3CD70A3198D31F` |
| 別名／主體 | `key0` ／ `CN=esim`，RSA，有效至 2049 |
| 適用卡片 | ARA-M 白名單含上列 SHA-1 的卡（如本專案測過的 LoveeSIM／東信和平卡） |

> 其他可選、同屬公開的社群金鑰：ShiinaSekiu（`C47350C7…`）、Sakura SIM。蚊子社群金鑰
> （`8F23EE78…`）**未公開**，不採用。要支援更多卡片時，可改簽成卡片白名單裡任一把你能
> 合法取得的公開金鑰。

## 金鑰存放（不進 repo）

```
<金鑰資料夾>/community-keystore.properties   # storeFile/storePassword/keyAlias/keyPassword
<金鑰資料夾>/9eSIMCommunityKey.jks  # 金鑰本體（公開金鑰）
```

## 建置指令

同一份程式碼，只換 `RLPA_KEYSTORE_PROPERTIES` 指向的檔案即可：

```sh
source apps/desktop/android-env.sh

# 正式版（身分版，上架／自家發佈用）
RLPA_KEYSTORE_PROPERTIES=<金鑰資料夾>/keystore.properties \
  pnpm tauri android build --apk

# 社群版（旁載版，可拔插 eSIM 卡手機直管）
RLPA_KEYSTORE_PROPERTIES=<金鑰資料夾>/community-keystore.properties \
  pnpm tauri android build --apk
```

正式發佈用 `tools/release/build-community.sh`：它會移除執行檔中的本機路徑、檢查簽章並產生 `dist/SHA256SUMS.txt`。

## 驗證產出的 APK 簽章

```sh
apksigner verify --print-certs app-universal-release.apk
# 社群版的 SHA-1 應為 D1C0F48B370E74D4EA4770ED4C3CD70A3198D31F
```

雜湊相符，才代表這個 APK 會被對應卡片的 ARA-M 放行。
