// 讀卡通道外掛：Rust（src-tauri/src/android.rs）每個 APDU 呼叫一次。
//
// - OMAPI（android.se.omapi，API 28+）：手機內的 SIM 卡槽。前提是卡片 ARA-M 有本 App 的憑證雜湊，
//   否則 openLogicalChannel 會丟 SecurityException。
// - USB CCID：OTG 讀卡機。邏輯通道用 MANAGE CHANNEL 自己開。
//
// 實機（2026-12-22，Samsung S24 Ultra／Android 17）：OMAPI 列出 eSE1、SIM1、SIM2；
// ARA-M 拒絕時丟 SecurityException，普通 SIM 卡丟 IOException。尚未在允許本 App 的卡上跑完整流程；USB 未實機驗證。

package io.rlpa.desktop

import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.usb.UsbConstants
import android.net.Uri
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import android.se.omapi.Channel
import android.se.omapi.SEService
import android.se.omapi.Session
import android.util.Log
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private const val TAG = "rlpa"

@InvokeArg
class OpenArgs {
    var kind: String = "omapi"
    var reader: String? = null
    var aid: String = ""
}

@InvokeArg
class LpaHandOffArgs {
    var pkg: String = ""
    var code: String = ""
}

/** 啟用碼轉成 `LPA:1$...` URI（EasyEUICC 等 App 只接受 AC_Format 1） */
private fun lpaUri(code: String): Uri {
    val body = code.trim().removePrefix("LPA:").removePrefix("lpa:")
    require(body.startsWith("1$")) { tr("啟用碼格式錯誤", "Malformed activation code") }
    return Uri.parse("LPA:$body")
}

@InvokeArg
class LangArgs {
    var lang: String = "zh"
}

/** 訊息語言，跟著 App 介面設定（Rust 端 set_lang 會同步過來） */
@Volatile
private var english = false

private fun tr(zh: String, en: String) = if (english) en else zh

@InvokeArg
class TransmitArgs {
    var apdu: String = ""
}

private fun String.hexToBytes(): ByteArray =
    ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }

private fun ByteArray.toHex(): String = joinToString("") { "%02X".format(it) }

/** 已開啟的卡片通道 */
private interface CardChannel {
    val number: Int
    fun transmit(apdu: ByteArray): ByteArray
    fun close()
}

@TauriPlugin
class ApduPlugin(private val activity: Activity) : Plugin(activity) {
    // 所有卡片 I/O 在同一條背景執行緒，避免卡住 UI 執行緒
    private val worker = Executors.newSingleThreadExecutor()
    private var channel: CardChannel? = null
    private val omapi by lazy { Omapi(activity) }
    private val usb by lazy { UsbCcid(activity) }

    private fun runOnWorker(invoke: Invoke, block: () -> JSObject) = worker.execute {
        try {
            invoke.resolve(block())
        } catch (e: Throwable) {
            Log.w(TAG, "apdu plugin error", e)
            // AID_NOT_FOUND／ACCESS_DENIED 讓 Rust 端改試下一個已知 ISD-R AID
            val code = when (e) {
                is AidNotFound -> "AID_NOT_FOUND"
                is AccessDenied -> "ACCESS_DENIED"
                else -> null
            }
            invoke.reject(e.message ?: e.javaClass.simpleName, code)
        }
    }

    @Command
    fun setLang(invoke: Invoke) {
        english = !invoke.parseArgs(LangArgs::class.java).lang.startsWith("zh")
        invoke.resolve()
    }

    @Command
    fun listReaders(invoke: Invoke) = runOnWorker(invoke) {
        val arr = JSArray()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { omapi.readerNames() }
                .onFailure { Log.w(TAG, "OMAPI unavailable", it) }
                .getOrDefault(emptyList())
                .forEach { arr.put(JSObject().put("kind", "omapi").put("name", it)) }
        }
        usb.deviceNames().forEach { arr.put(JSObject().put("kind", "usb").put("name", it)) }
        JSObject().put("readers", arr)
    }

    @Command
    fun open(invoke: Invoke) {
        val args = invoke.parseArgs(OpenArgs::class.java)
        runOnWorker(invoke) {
            channel?.close()
            channel = null
            val aid = args.aid.hexToBytes()
            val ch = when (args.kind) {
                "usb" -> usb.open(args.reader, aid)
                else -> {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
                        throw IllegalStateException(tr("OMAPI 需要 Android 9 以上", "OMAPI requires Android 9 or later"))
                    }
                    omapi.open(args.reader, aid)
                }
            }
            channel = ch
            JSObject().put("channel", ch.number)
        }
    }

    @Command
    fun transmit(invoke: Invoke) {
        val args = invoke.parseArgs(TransmitArgs::class.java)
        runOnWorker(invoke) {
            val ch = channel ?: throw IllegalStateException(tr("通道尚未開啟", "Channel is not open"))
            JSObject().put("response", ch.transmit(args.apdu.hexToBytes()).toHex())
        }
    }

    /** 返回鍵在首頁時：退到背景而不結束（與原生 App 一致） */
    /** 能處理 `LPA:` 啟用碼的其他 App（EasyEUICC、卡片廠商 App），不含本 App */
    private fun lpaHandlers(): List<Pair<String, String>> {
        val pm = activity.packageManager
        val probe = Intent(Intent.ACTION_VIEW, lpaUri("1\$smdp.example.com\$"))
        @Suppress("DEPRECATION")
        val found = if (Build.VERSION.SDK_INT >= 33) {
            pm.queryIntentActivities(probe, PackageManager.ResolveInfoFlags.of(0))
        } else {
            pm.queryIntentActivities(probe, 0)
        }
        return found
            .map { it.activityInfo.packageName }
            .distinct()
            .filter { it != activity.packageName }
            .map { pkg ->
                val label = runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }
                    .getOrDefault(pkg)
                pkg to label
            }
    }

    @Command
    fun lpaApps(invoke: Invoke) {
        val arr = JSArray()
        for ((pkg, name) in lpaHandlers()) arr.put(JSObject().put("pkg", pkg).put("name", name))
        invoke.resolve(JSObject().put("apps", arr))
    }

    /** 把啟用碼交給指定 App 下載（確認碼不會帶過去，由對方 App 詢問） */
    @Command
    fun openLpaApp(invoke: Invoke) {
        val args = invoke.parseArgs(LpaHandOffArgs::class.java)
        try {
            // 只允許查詢得到的 LPA App，不讓前端開啟任意套件
            if (lpaHandlers().none { it.first == args.pkg }) {
                throw IllegalStateException(tr("找不到 ${args.pkg}，可能已被移除", "${args.pkg} was not found; it may have been uninstalled"))
            }
            val intent = Intent(Intent.ACTION_VIEW, lpaUri(args.code)).setPackage(args.pkg)
            activity.runOnUiThread {
                try {
                    activity.startActivity(intent)
                    invoke.resolve()
                } catch (e: ActivityNotFoundException) {
                    invoke.reject(tr("無法開啟 ${args.pkg}", "Cannot open ${args.pkg}"))
                }
            }
        } catch (e: Throwable) {
            invoke.reject(e.message ?: e.javaClass.simpleName)
        }
    }

    @Command
    fun moveToBack(invoke: Invoke) {
        activity.runOnUiThread { activity.moveTaskToBack(true) }
        invoke.resolve()
    }

    @Command
    fun close(invoke: Invoke) = runOnWorker(invoke) {
        channel?.close()
        channel = null
        JSObject()
    }
}

// ---------------------------------------------------------------- OMAPI

private class Omapi(private val context: Context) {
    private var service: SEService? = null
    private val executor = Executors.newSingleThreadExecutor()

    private fun connected(): SEService {
        service?.takeIf { it.isConnected }?.let { return it }
        val latch = CountDownLatch(1)
        val s = SEService(context, executor) { latch.countDown() }
        if (!latch.await(5, TimeUnit.SECONDS) || !s.isConnected) {
            s.shutdown()
            throw IllegalStateException(tr("無法連上 OMAPI 服務（這台裝置可能不支援）", "Cannot connect to the OMAPI service (this device may not support it)"))
        }
        service = s
        return s
    }

    fun readerNames(): List<String> = connected().readers.map { it.name }

    fun open(readerName: String?, aid: ByteArray): CardChannel {
        val readers = connected().readers
        if (readers.isEmpty()) throw IllegalStateException(tr("這台裝置沒有可用的 OMAPI 讀卡槽", "This device has no usable OMAPI reader"))
        val reader = readers.firstOrNull { it.name == readerName }
            ?: readers.firstOrNull { it.name.startsWith("SIM") }
            ?: readers.first()
        if (!reader.isSecureElementPresent) throw IllegalStateException(tr("${reader.name} 沒有插卡", "No card in ${reader.name}"))
        val session: Session = reader.openSession()
        val ch: Channel = try {
            session.openLogicalChannel(aid, 0x00)
                ?: throw IllegalStateException(tr("${reader.name} 無法開啟邏輯通道（通道已被占滿或不支援）", "Could not open a logical channel on ${reader.name} (all channels in use, or not supported)"))
        } catch (e: Throwable) {
            // 任何失敗都要關 session；關閉本身的例外不能蓋掉原本的錯誤
            runCatching { session.close() }
            Log.w(TAG, "OMAPI openLogicalChannel failed on ${reader.name}", e)
            throw when (e) {
                // 存取規則可能只限定部分 AID，Rust 端會改試下一個，全部失敗時優先回報這個原因；
                // 說明文字由 Rust 端（Error::AccessDenied）加上
                // 系統原始訊息很長（AccessControlException 堆疊字串），只留卡槽名稱，完整內容在 logcat
                is SecurityException -> AccessDenied(reader.name)
                is java.util.NoSuchElementException -> AidNotFound(tr("卡片上沒有這個 AID", "No applet with this AID on the card"))
                // 實機（Samsung，Android 17）：卡上沒有存取規則 applet（ARA）時，系統在選取 AID 之前
                // 就丟 IOException（「failed due to IOERROR」），而不是 NoSuchElementException。
                // 普通 SIM 卡就是這樣，所以當成「這個 AID 不可用」，讓 Rust 端試完其他 AID 再回報
                is java.io.IOException -> AidNotFound(
                    tr(
                        "${reader.name} 無法開啟通道（${e.message}），卡上可能沒有允許 App 存取的規則",
                        "Could not open a channel on ${reader.name} (${e.message}); the card may have no rules allowing app access"
                    )
                )
                else -> e
            }
        }
        return object : CardChannel {
            // OMAPI 不公開實際通道號碼，送出時系統會改寫 CLA 的通道位元
            override val number = 1
            override fun transmit(apdu: ByteArray): ByteArray = ch.transmit(apdu)
            override fun close() {
                runCatching { ch.close() }
                runCatching { session.close() }
            }
        }
    }
}

// ---------------------------------------------------------------- USB CCID

private class UsbCcid(private val context: Context) {
    private val manager = context.getSystemService(Context.USB_SERVICE) as UsbManager
    private val permissionAction = "${context.packageName}.USB_PERMISSION"

    private fun ccidInterface(d: UsbDevice): UsbInterface? =
        (0 until d.interfaceCount).map { d.getInterface(it) }
            .firstOrNull { it.interfaceClass == UsbConstants.USB_CLASS_CSCID }

    private fun label(d: UsbDevice) = listOfNotNull(d.manufacturerName, d.productName)
        .joinToString(" ").ifBlank { d.deviceName }

    fun deviceNames(): List<String> =
        manager.deviceList.values.filter { ccidInterface(it) != null }.map { label(it) }

    private fun requestPermission(d: UsbDevice) {
        if (manager.hasPermission(d)) return
        val latch = CountDownLatch(1)
        var granted = false
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                granted = i.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                latch.countDown()
            }
        }
        val filter = IntentFilter(permissionAction)
        if (Build.VERSION.SDK_INT >= 33) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            context.registerReceiver(receiver, filter)
        }
        try {
            val intent = Intent(permissionAction).setPackage(context.packageName)
            val flags = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
            manager.requestPermission(d, PendingIntent.getBroadcast(context, 0, intent, flags))
            latch.await(60, TimeUnit.SECONDS)
        } finally {
            context.unregisterReceiver(receiver)
        }
        if (!granted) throw IllegalStateException(tr("未取得 USB 讀卡機的使用權限", "USB reader permission was not granted"))
    }

    fun open(name: String?, aid: ByteArray): CardChannel {
        val devices = manager.deviceList.values.filter { ccidInterface(it) != null }
        val d = devices.firstOrNull { label(it) == name } ?: devices.firstOrNull()
            ?: throw IllegalStateException(tr("找不到 USB 讀卡機（請確認 OTG 已接上）", "No USB reader found (check the OTG connection)"))
        requestPermission(d)
        val reader = CcidReader.open(manager, d, ccidInterface(d)!!)
        var ch = 0
        fun release() {
            if (ch != 0) runCatching { reader.transmit(byteArrayOf(0x00, 0x70, 0x80.toByte(), ch.toByte())) }
            reader.close()
        }
        try {
            reader.powerOn()
            // 開邏輯通道；卡片不支援時退回基本通道
            val mc = reader.transmit(byteArrayOf(0x00, 0x70, 0x00, 0x00, 0x01))
            ch = if (mc.size == 3 && mc[1] == 0x90.toByte() && mc[2] == 0.toByte()) mc[0].toInt() else 0
            val cla = if (ch < 4) ch else 0x40 or (ch - 4)
            fun swOf(r: ByteArray): Int {
                if (r.size < 2) throw IllegalStateException(tr("SELECT 回應太短", "SELECT response too short"))
                return ((r[r.size - 2].toInt() and 0xFF) shl 8) or (r[r.size - 1].toInt() and 0xFF)
            }
            val select = byteArrayOf(cla.toByte(), 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid
            var sw = swOf(reader.transmit(select + byteArrayOf(0)))
            // 6Cxx：用卡片指定的 Le 重送
            if (sw shr 8 == 0x6C) sw = swOf(reader.transmit(select + byteArrayOf(sw.toByte())))
            // 61xx：取完剩下的 FCI（內容用不到，只看最後的狀態）
            var rounds = 0
            while (sw shr 8 == 0x61) {
                if (++rounds > 256) throw IllegalStateException(tr("GET RESPONSE 迴圈過多", "Too many GET RESPONSE rounds"))
                sw = swOf(reader.transmit(byteArrayOf(cla.toByte(), 0xC0.toByte(), 0, 0, sw.toByte())))
            }
            val swHex = "%04X".format(sw)
            // 成功：9000、91xx／92xx（有主動式指令待取）；與 rlpa_core::apdu::select_ok／select_error 一致
            if (sw != 0x9000 && sw shr 8 != 0x91 && sw shr 8 != 0x92) {
                val hard = sw == 0x6881 || sw == 0x6700 || sw == 0x6D00 || sw == 0x6E00 || sw == 0x6F00 || sw shr 8 == 0x6C
                if (hard) throw IllegalStateException(tr("選取應用程式失敗，SW=$swHex", "Failed to select the application, SW=$swHex"))
                throw AidNotFound("SW=$swHex")
            }
            return object : CardChannel {
                override val number = ch
                override fun transmit(apdu: ByteArray) = reader.transmit(apdu)
                override fun close() = release()
            }
        } catch (e: Throwable) {
            release() // 途中任何失敗都要關邏輯通道與讀卡機，且不蓋掉原錯誤
            throw e
        }
    }
}

/** CCID 讀卡機（USB CCID Rev 1.1）。只實作 PowerOn 與 XfrBlock。 */
private class CcidReader(
    private val conn: UsbDeviceConnection,
    private val iface: UsbInterface,
    private val epOut: UsbEndpoint,
    private val epIn: UsbEndpoint,
    /** TPDU 層級的讀卡機（T=0）不接受 case 4 的 Le，要拿掉 */
    private val tpduLevel: Boolean,
) {
    private var seq = 0

    companion object {
        fun open(m: UsbManager, d: UsbDevice, iface: UsbInterface): CcidReader {
            val conn = m.openDevice(d) ?: throw IllegalStateException(tr("無法開啟 USB 讀卡機", "Cannot open the USB reader"))
            if (!conn.claimInterface(iface, true)) {
                conn.close()
                throw IllegalStateException(tr("USB 讀卡機被其他程式占用", "The USB reader is in use by another app"))
            }
            val eps = (0 until iface.endpointCount).map { iface.getEndpoint(it) }
                .filter { it.type == UsbConstants.USB_ENDPOINT_XFER_BULK }
            val out = eps.firstOrNull { it.direction == UsbConstants.USB_DIR_OUT }
            val inn = eps.firstOrNull { it.direction == UsbConstants.USB_DIR_IN }
            if (out == null || inn == null) {
                conn.releaseInterface(iface); conn.close()
                throw IllegalStateException(tr("USB 讀卡機缺少 bulk 端點", "The USB reader has no bulk endpoints"))
            }
            return CcidReader(conn, iface, out, inn, isTpduLevel(conn.rawDescriptors))
        }

        /** 由 CCID class descriptor（type 0x21）的 dwFeatures 判斷交換層級 */
        private fun isTpduLevel(raw: ByteArray?): Boolean {
            raw ?: return false
            var i = 0
            while (i + 1 < raw.size) {
                val len = raw[i].toInt() and 0xFF
                if (len == 0) break
                if ((raw[i + 1].toInt() and 0xFF) == 0x21 && len >= 54 && i + 44 <= raw.size) {
                    val f = (raw[i + 40].toInt() and 0xFF) or ((raw[i + 41].toInt() and 0xFF) shl 8) or
                        ((raw[i + 42].toInt() and 0xFF) shl 16)
                    return (f and 0x70000) == 0x10000
                }
                i += len
            }
            return false
        }
    }

    private fun exchange(type: Int, data: ByteArray, p1: Int = 0): ByteArray {
        val s = (seq++) and 0xFF
        val msg = ByteArray(10 + data.size)
        msg[0] = type.toByte()
        val n = data.size
        msg[1] = n.toByte(); msg[2] = (n shr 8).toByte(); msg[3] = (n shr 16).toByte(); msg[4] = (n shr 24).toByte()
        msg[5] = 0; msg[6] = s.toByte(); msg[7] = p1.toByte()
        data.copyInto(msg, 10)
        if (conn.bulkTransfer(epOut, msg, msg.size, 5000) != msg.size) throw IllegalStateException(tr("USB 傳送失敗", "USB transfer failed"))
        val buf = ByteArray(65546)
        while (true) {
            val r = conn.bulkTransfer(epIn, buf, buf.size, 30000)
            if (r < 10) throw IllegalStateException(tr("USB 讀卡機沒有回應", "The USB reader did not respond"))
            if ((buf[6].toInt() and 0xFF) != s) continue // 舊的回應
            val status = buf[7].toInt() and 0xFF
            if ((status and 0xC0) == 0x80) continue // 卡片要求延長時間
            if ((status and 0xC0) == 0x40) {
                val err = buf[8].toInt() and 0xFF
                throw IllegalStateException(if ((status and 0x03) == 2) tr("讀卡機裡沒有卡片", "No card in the reader") else tr("讀卡機錯誤 0x%02X", "Reader error 0x%02X").format(err))
            }
            val len = (buf[1].toInt() and 0xFF) or ((buf[2].toInt() and 0xFF) shl 8)
            return buf.copyOfRange(10, 10 + len)
        }
    }

    fun powerOn(): ByteArray = exchange(0x62, ByteArray(0))

    fun transmit(apdu: ByteArray): ByteArray {
        var a = apdu
        // case 4（有 Lc 也有 Le）：T=0 TPDU 不能帶 Le，資料改由 61xx + GET RESPONSE 取回
        if (tpduLevel && a.size > 5 && a.size == 5 + (a[4].toInt() and 0xFF) + 1) a = a.copyOf(a.size - 1)
        return exchange(0x6F, a)
    }

    fun close() {
        runCatching { exchange(0x63, ByteArray(0)) } // PowerOff
        runCatching { conn.releaseInterface(iface) }
        runCatching { conn.close() }
    }
}

/** 卡片上沒有（或不允許存取）指定 AID 的應用程式 */
class AidNotFound(message: String) : Exception(message)

/** 系統依卡片存取規則（ARA-M）拒絕本 App */
class AccessDenied(message: String) : Exception(message)
