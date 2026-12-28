// 以 Android OMAPI（android.se.omapi，API 28+）實作的 ApduChannel。
// ⚠ 參考實作，尚未編譯與實機測試。
//
// 前提：卡片 ARA-M 必須包含本 App 簽章憑證的雜湊，否則 openLogicalChannel 會被拒
// （SecurityException）。不符合時改用 USB CCID 讀卡機。
package io.rlpa

import android.se.omapi.Channel
import android.se.omapi.Reader
import android.se.omapi.Session

class OmapiChannel(private val reader: Reader) : ApduChannel {
    private var session: Session? = null
    private var channel: Channel? = null

    override fun openLogicalChannel(aid: ByteArray): Int {
        val s = session ?: reader.openSession().also { session = it }
        channel = try {
            s.openLogicalChannel(aid, 0x00.toByte())
                ?: throw IllegalStateException("Could not open a logical channel (all channels in use, or not supported)")
        } catch (e: Throwable) {
            closeSession()
            when (e) {
                is java.util.NoSuchElementException -> return -1 // 卡上沒有這個 AID
                is SecurityException -> return -1 // ARA-M 拒絕，或手機廠商擋下這個 AID
                else -> throw e
            }
        }
        // OMAPI 不公開實際通道號碼；系統送出時會自行把通道號碼寫進 CLA，所以回傳 1 即可
        return 1
    }

    override fun transmit(apdu: ByteArray): ByteArray =
        (channel ?: throw IllegalStateException("Channel is not open")).transmit(apdu)

    private fun closeSession() {
        val s = session
        session = null
        runCatching { s?.close() } // 關閉失敗不能蓋掉原本的錯誤
    }

    override fun closeLogicalChannel(channel: Int) {
        val c = this.channel
        this.channel = null
        runCatching { c?.close() }
        closeSession()
    }
}
