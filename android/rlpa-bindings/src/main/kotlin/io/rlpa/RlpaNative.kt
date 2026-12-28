// rlpa Android 綁定（P3 開 Android 專案時放進 module 使用）。
// ⚠ 此檔尚未在 Gradle 專案中編譯過；JNI 函式名稱已與 librlpa_jni.so 的匯出符號核對。
//
// 建置 .so：
//   cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o <module>/src/main/jniLibs build --release -p rlpa-jni
package io.rlpa

/** 讀卡通道，由 App 端實作（OMAPI、USB CCID…）。所有方法在呼叫 execute 的執行緒上被呼叫。 */
interface ApduChannel {
    /** 開啟邏輯通道並選取 [aid]，回傳通道號碼（0–19）；卡上沒有這個 AID（或無權存取）時回傳 -1，rlpa 會改試下一個已知 ISD-R AID。 */
    fun openLogicalChannel(aid: ByteArray): Int
    /** 傳送完整 APDU，回傳 data + SW1 SW2。 */
    fun transmit(apdu: ByteArray): ByteArray
    fun closeLogicalChannel(channel: Int)
}

/** 下載進度事件，json 例如 {"type":"step","message":"寫入晶片"}。 */
fun interface EventListener {
    fun onEvent(json: String)
}

object RlpaNative {
    init {
        System.loadLibrary("rlpa_jni")
    }

    /**
     * 執行一個指令（會阻塞，請在背景執行緒呼叫）。
     * @param requestJson 例如 {"cmd":"profile.list"}，完整清單見 rlpa-api 的 Request
     * @param optionsJson 例如 {"insecure_tls":false}，可給空字串
     * @return {"ok":true,"data":...} 或 {"ok":false,"error":"..."}
     */
    external fun execute(
        channel: ApduChannel,
        optionsJson: String,
        requestJson: String,
        listener: EventListener?,
    ): String

    external fun version(): String
}
