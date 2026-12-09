package dev.dots2dots.app

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import androidx.activity.result.ActivityResult
import androidx.core.content.ContextCompat
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

internal object VpnReplies {
    val pending = ConcurrentHashMap<String, Invoke>()
    fun complete(id: String, fd: Int) { pending.remove(id)?.resolve(JSObject().put("fd", fd)) }
    fun fail(id: String, error: String) { pending.remove(id)?.reject(error) }
}

@TauriPlugin
class VpnPlugin(private val activity: Activity) : Plugin(activity) {
    @Command
    fun shareDebug(invoke: Invoke) {
        try {
            val file = java.io.File(invoke.getArgs().getString("path")).canonicalFile
            require(file.parentFile == activity.cacheDir.canonicalFile && file.name.startsWith("Dots2Dots-debug-") && file.extension == "json")
            val uri = androidx.core.content.FileProvider.getUriForFile(activity, activity.packageName + ".fileprovider", file)
            val intent = Intent(Intent.ACTION_SEND).setType("application/json")
                .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            activity.startActivity(Intent.createChooser(intent, "导出网络调试日志"))
            invoke.resolve()
        } catch (error: Exception) { invoke.reject("导出日志失败：${error.message}") }
    }
    @Command
    fun prepare(invoke: Invoke) {
        val permission = VpnService.prepare(activity)
        if (permission != null) startActivityForResult(invoke, permission, "permissionResult")
        else startVpn(invoke)
    }

    @ActivityCallback
    fun permissionResult(invoke: Invoke, result: ActivityResult) {
        if (result.resultCode == Activity.RESULT_OK) startVpn(invoke)
        else invoke.reject("VPN 授权已取消。再次连接时可重新授权。")
    }

    private fun startVpn(invoke: Invoke) {
        val id = UUID.randomUUID().toString()
        try {
            val args = invoke.getArgs()
            val dns = args.optJSONArray("dns")
            val addresses = ArrayList<String>()
            if (dns != null) for (i in 0 until dns.length()) addresses.add(dns.getString(i))
            val intent = Intent(activity, DotsVpnService::class.java)
                .putExtra("request", id)
                .putExtra("address", args.getString("address"))
                .putExtra("cidr", args.getString("cidr"))
                .putExtra("mtu", args.optInt("mtu", 1280))
                .putExtra("ipv6_address", args.optString("ipv6_address", ""))
                .putExtra("ipv6_net", args.optString("ipv6_net", ""))
                .putExtra("ipv6_prefix", args.optInt("ipv6_prefix", 0))
                .putExtra("use_exit_node", args.optBoolean("use_exit_node", false))
                .putStringArrayListExtra("dns", addresses)
            VpnReplies.pending[id] = invoke
            ContextCompat.startForegroundService(activity, intent)
        } catch (error: Exception) {
            VpnReplies.pending.remove(id)
            invoke.reject("无法启动 VPN：${error.message}")
        }
    }

    @Command
    fun stop(invoke: Invoke) {
        DotsVpnService.stopActive(activity, notifyRust = false)
        invoke.resolve(JSObject().put("stopped", true))
    }
}
