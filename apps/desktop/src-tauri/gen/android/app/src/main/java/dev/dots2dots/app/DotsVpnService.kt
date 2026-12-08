package dev.dots2dots.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat

class DotsVpnService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    private external fun nativeOnRevoke()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "dev.dots2dots.STOP") {
            nativeOnRevoke()
            stopSelf()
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
            val stop = PendingIntent.getService(this, 1, Intent(this, DotsVpnService::class.java).setAction("dev.dots2dots.STOP"), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            val notification = NotificationCompat.Builder(this, "dots2dots-vpn")
                .setSmallIcon(R.mipmap.ic_launcher).setContentTitle("Dots2Dots 已连接")
                .setContentText("虚拟网络 · $address").setContentIntent(open).setOngoing(true)
                .addAction(0, "断开连接", stop).build()
            startForeground(7701, notification)
            val builder = Builder().setSession("Dots2Dots").setMtu(intent.getIntExtra("mtu", 1280))
                .addAddress(address, prefix).addRoute(cidr[0], prefix).setBlocking(false)
            // All application sockets stay outside this split tunnel. This prevents
            // recursive encapsulation without needing a JNI call per TCP/UDP socket.
            builder.addDisallowedApplication(packageName)
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
            for (dns in intent.getStringArrayListExtra("dns") ?: arrayListOf()) builder.addDnsServer(dns)
            val previous = tunnel
            val current = builder.establish() ?: error("系统未授予 VPN 权限")
            tunnel = current
            previous?.close()
            // Java retains this descriptor; Rust adopts a dup() and owns only that copy.
            VpnReplies.complete(request, current.fd)
        } catch (error: Exception) {
            VpnReplies.fail(request, "创建 VPN 接口失败：${error.message}")
            stopSelf()
        }
        // The password is deliberately not persisted, so do not restart unattended.
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        nativeOnRevoke()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        // Android may destroy the service independently of the activity. Stop
        // the Rust duplicate as well, so a stale VPN cannot stay marked online.
        if (tunnel != null) nativeOnRevoke()
        tunnel?.close()
        tunnel = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }
}
