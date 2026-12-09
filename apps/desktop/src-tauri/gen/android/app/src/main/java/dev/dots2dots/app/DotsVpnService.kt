package dev.dots2dots.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat

class DotsVpnService : VpnService() {
    private val lock = Any()
    private var tunnel: ParcelFileDescriptor? = null
    private external fun nativeOnRevoke()

    companion object {
        private const val NOTIFICATION_ID = 7701
        const val ACTION_STOP = "dev.dots2dots.STOP"

        @Volatile
        private var activeInstance: DotsVpnService? = null

        fun stopActive(context: Context, notifyRust: Boolean = false) {
            activeInstance?.shutdown(notifyRust)
            try {
                context.getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
            } catch (_: Exception) {
            }
            try {
                context.stopService(Intent(context, DotsVpnService::class.java))
            } catch (_: Exception) {
            }
        }
    }

    fun shutdown(notifyRust: Boolean) {
        val pfd = synchronized(lock) {
            val current = tunnel
            tunnel = null
            current
        }
        try {
            pfd?.close()
        } catch (_: Exception) {
        }
        if (activeInstance === this) {
            activeInstance = null
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        try {
            getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        } catch (_: Exception) {
        }
        if (notifyRust && pfd != null) {
            try {
                nativeOnRevoke()
            } catch (_: Exception) {
            }
        }
        try {
            stopSelf()
        } catch (_: Exception) {
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdown(notifyRust = true)
            return START_NOT_STICKY
        }
        val request = intent?.getStringExtra("request") ?: return START_NOT_STICKY
        try {
            val address = requireNotNull(intent.getStringExtra("address"))
            val cidr = requireNotNull(intent.getStringExtra("cidr")).split('/')
            require(cidr.size == 2)
            val prefix = cidr[1].toInt()
            require(prefix in 16..29)
            val notificationManager = getSystemService(NotificationManager::class.java)
            if (Build.VERSION.SDK_INT >= 26) notificationManager.createNotificationChannel(
                NotificationChannel("dots2dots-vpn", "虚拟网络连接", NotificationManager.IMPORTANCE_LOW)
            )
            val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            val stop = PendingIntent.getService(this, 1, Intent(this, DotsVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            val notification = NotificationCompat.Builder(this, "dots2dots-vpn")
                .setSmallIcon(R.mipmap.ic_launcher).setContentTitle("Dots2Dots 已连接")
                .setContentText("虚拟网络 · $address").setContentIntent(open).setOngoing(true)
                .addAction(0, "断开连接", stop).build()
            startForeground(NOTIFICATION_ID, notification)
            val builder = Builder().setSession("Dots2Dots").setMtu(intent.getIntExtra("mtu", 1280))
                .addAddress(address, prefix).addRoute(cidr[0], prefix).setBlocking(false)
            val ipv6Address = intent.getStringExtra("ipv6_address")?.trim().orEmpty()
            val ipv6Net = intent.getStringExtra("ipv6_net")?.trim().orEmpty()
            val ipv6Prefix = intent.getIntExtra("ipv6_prefix", 0)
            if (ipv6Address.isNotEmpty() && ipv6Net.isNotEmpty() && ipv6Prefix in 48..120) {
                builder.addAddress(ipv6Address, ipv6Prefix)
                builder.addRoute(ipv6Net, ipv6Prefix)
            }
            if (intent.getBooleanExtra("use_exit_node", false)) {
                builder.addRoute("0.0.0.0", 0)
                if (ipv6Address.isNotEmpty()) {
                    builder.addRoute("::", 0)
                }
            }
            // All application sockets stay outside this split tunnel. This prevents
            // recursive encapsulation without needing a JNI call per TCP/UDP socket.
            builder.addDisallowedApplication(packageName)
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
            for (dns in intent.getStringArrayListExtra("dns") ?: arrayListOf()) builder.addDnsServer(dns)
            val current = builder.establish() ?: error("系统未授予 VPN 权限")
            val previous = synchronized(lock) {
                val old = tunnel
                tunnel = current
                activeInstance = this
                old
            }
            previous?.close()
            // Java retains this descriptor; Rust adopts a dup() and owns only that copy.
            VpnReplies.complete(request, current.fd)
        } catch (error: Exception) {
            VpnReplies.fail(request, "创建 VPN 接口失败：${error.message}")
            shutdown(notifyRust = false)
        }
        // The password is deliberately not persisted, so do not restart unattended.
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        shutdown(notifyRust = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        // Android may destroy the service independently of the activity. Stop
        // the Rust duplicate as well, so a stale VPN cannot stay marked online.
        shutdown(notifyRust = true)
        super.onDestroy()
    }
}
