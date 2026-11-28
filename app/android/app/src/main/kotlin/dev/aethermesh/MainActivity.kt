package dev.aethermesh

import android.content.Intent
import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private var radioBridge: RadioBridge? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val bridge = RadioBridge(this)
        radioBridge = bridge

        val messenger = flutterEngine.dartExecutor.binaryMessenger
        bridge.attachChannels(
            MethodChannel(messenger, "dev.aethermesh/radio"),
            EventChannel(messenger, "dev.aethermesh/radio_events")
        )

        val svcIntent = Intent(this, MeshRelayService::class.java)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svcIntent)
            } else {
                startService(svcIntent)
            }
        }
    }

    override fun onDestroy() {
        radioBridge?.shutdown()
        radioBridge = null
        super.onDestroy()
    }
}
