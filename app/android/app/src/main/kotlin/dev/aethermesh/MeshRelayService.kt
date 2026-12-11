package dev.aethermesh

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder

/**
 * Foreground service keeping the AetherMesh app process (and with it the
 * Rust mesh engine: BLE dual-role relaying, LAN QUIC, Tor v3, and I2P
 * tunnels) alive when the app moves into the background on Android 14/15+.
 *
 * The service itself hosts no radio or engine code — the engine lives in
 * the app process, and this service's job is to keep that process alive
 * via a foreground notification. That is why the old `START_STICKY` was
 * misleading: after the process was killed, the system restarted the
 * service, which re-posted "Relaying encrypted mesh traffic" forever while
 * nothing relayed. It now returns `START_NOT_STICKY` (a killed service
 * stays dead until the app restarts it) and offers an explicit stop path:
 * a "Stop" notification action, [ACTION_STOP], and [RadioBridge.stopRelayService].
 */
class MeshRelayService : Service() {
    companion object {
        private const val CHANNEL_ID = "aethermesh_relay"
        private const val NOTIFICATION_ID = 41777
        const val ACTION_STOP = "dev.aethermesh.STOP_RELAY"
    }

    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "AetherMesh Relay",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Keeps offline Bluetooth/Wi-Fi and Tor/I2P mesh links active."
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // AP-03: explicit stop path — the notification's Stop action (and
        // RadioBridge.stopRelayService) sends this intent.
        if (intent?.action == ACTION_STOP) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        val stopIntent = Intent(this, MeshRelayService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            0,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setContentTitle("AetherMesh Active")
            .setContentText("Relaying encrypted mesh traffic")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                "Stop",
                stopPending
            )
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        // AP-03: do NOT restart after a kill — a restarted service would
        // re-post the notification while no mesh engine is running.
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
