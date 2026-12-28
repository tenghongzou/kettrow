# 讓卡片允許 Kettrow 存取（ARA-M 設定）

Android 手機上，App 要透過 OMAPI 存取 SIM 卡上的 eSIM 管理程式（ISD-R），卡片的存取規則（GlobalPlatform SEAC 的 ARA-M／ARF）必須列出該 App 的簽章憑證雜湊。市售可拔插 eSIM 卡大多只列自家 App，所以 Kettrow（開發代號 rlpa）在手機上會顯示「卡片拒絕本 App 存取」。

請卡片廠商在 ARA-M 加入下列規則即可讓 Kettrow 正式版使用該卡：

| 欄位 | 值 |
|---|---|
| 套件名稱 | `io.rlpa.desktop` |
| 憑證 SHA-1（DeviceAppID，SEAC 傳統格式） | `6472F2D72B4ED098F7C111B7E4AB1CDF5E2C2A77` |
| 憑證 SHA-256（SEAC v1.1 以後可用） | `720509A8AA1285940B635FF111AD93E26D6D95F77A5CAB12D828488CDE273C71` |
| 目標 AID | ISD-R：`A0000005591010FFFFFFFF8900000100`（或廠商自訂的 ISD-R AID） |
| 權限 | APDU 全部允許（ALWAYS）；NFC 事件不需要 |

憑證主體：`CN=rlpa, O=rlpa`，RSA 4096，有效至 2056-12-14。

## 說明

- 只有用正式金鑰簽章的 APK 才符合上面的雜湊；debug 版（`pnpm tauri android build --debug`）用的是各開發者自己的 debug 金鑰，不會被允許。
- 正式版建置：設定 `RLPA_KEYSTORE_PROPERTIES` 指向 `keystore.properties`（內容 `storeFile`、`storePassword`、`keyAlias`、`keyPassword`），再執行 `pnpm tauri android build --apk`。金鑰不放在 repo。
- 驗證 APK 簽章：`apksigner verify --print-certs app-universal-release.apk`，SHA-1／SHA-256 應與上表相同。
- 卡片若同時要允許其他 LPA（例如 EasyEUICC，SHA-1 `2A2FA878BC7C3354C2CF82935A5945A3EDAE4AFA`），ARA-M 可以並列多條規則。

- 要讓 App 在**手機上免讀卡機**直接管理這類卡（簽成卡片白名單裡的公開社群金鑰），見 [community-build.md](community-build.md)。
