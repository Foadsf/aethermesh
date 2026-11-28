package dev.aethermesh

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
    }

    override fun onDestroy() {
        radioBridge?.shutdown()
        radioBridge = null
        super.onDestroy()
    }
}
