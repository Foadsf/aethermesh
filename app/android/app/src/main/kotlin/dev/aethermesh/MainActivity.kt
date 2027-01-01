package dev.aethermesh

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import com.google.zxing.integration.android.IntentIntegrator
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream

class MainActivity : FlutterActivity() {
    companion object {
        private const val REQ_PICK_AVATAR = 41779
        private const val REQ_CAMERA_FOR_QR = 41780
        private const val REQ_SCAN_QR = IntentIntegrator.REQUEST_CODE
        private const val MAX_PICK_BYTES = 16 * 1024 * 1024
    }

    private var radioBridge: RadioBridge? = null
    private var pendingAvatarResult: MethodChannel.Result? = null
    private var pendingQrResult: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val bridge = RadioBridge(this)
        radioBridge = bridge

        val messenger = flutterEngine.dartExecutor.binaryMessenger
        bridge.attachChannels(
            MethodChannel(messenger, "dev.aethermesh/radio"),
            EventChannel(messenger, "dev.aethermesh/radio_events")
        )

        MethodChannel(messenger, "dev.aethermesh/media").setMethodCallHandler { call, result ->
            when (call.method) {
                "pickAvatarImage" -> {
                    if (pendingAvatarResult != null) {
                        result.error("BUSY", "An image picker request is already active", null)
                        return@setMethodCallHandler
                    }
                    pendingAvatarResult = result
                    val intent = Intent(Intent.ACTION_GET_CONTENT).apply {
                        type = "image/*"
                        addCategory(Intent.CATEGORY_OPENABLE)
                    }
                    @Suppress("DEPRECATION")
                    startActivityForResult(
                        Intent.createChooser(intent, "Select Profile Picture"),
                        REQ_PICK_AVATAR
                    )
                }
                "scanQrCode" -> {
                    if (pendingQrResult != null) {
                        result.error("BUSY", "A QR scan is already active", null)
                        return@setMethodCallHandler
                    }
                    pendingQrResult = result
                    if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA)
                        == PackageManager.PERMISSION_GRANTED
                    ) {
                        launchFlossQrScanner()
                    } else {
                        ActivityCompat.requestPermissions(
                            this,
                            arrayOf(Manifest.permission.CAMERA),
                            REQ_CAMERA_FOR_QR
                        )
                    }
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun launchFlossQrScanner() {
        try {
            val integrator = IntentIntegrator(this).apply {
                setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                setPrompt("Scan AetherMesh QR invite")
                setBeepEnabled(false)
                setOrientationLocked(false)
            }
            @Suppress("DEPRECATION")
            startActivityForResult(integrator.createScanIntent(), REQ_SCAN_QR)
        } catch (err: Exception) {
            val res = pendingQrResult
            pendingQrResult = null
            res?.error("SCAN_FAILED", err.message ?: "Could not launch QR scanner", null)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        if (requestCode == REQ_CAMERA_FOR_QR) {
            val granted = grantResults.isNotEmpty() &&
                grantResults[0] == PackageManager.PERMISSION_GRANTED
            if (granted) {
                launchFlossQrScanner()
            } else {
                val res = pendingQrResult
                pendingQrResult = null
                res?.error(
                    "CAMERA_DENIED",
                    "Camera permission is required to scan QR codes",
                    null
                )
            }
            return
        }
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }

    @Deprecated("Handled for FlutterActivity compatibility across Android API levels")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQ_SCAN_QR) {
            val res = pendingQrResult
            pendingQrResult = null
            if (res == null) return
            val parsed = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
            val contents = parsed?.contents?.trim()
            res.success(if (contents.isNullOrEmpty()) null else contents)
            return
        }
        if (requestCode == REQ_PICK_AVATAR) {
            val res = pendingAvatarResult
            pendingAvatarResult = null
            if (res == null) return
            if (resultCode != Activity.RESULT_OK || data?.data == null) {
                res.success(null)
                return
            }
            val uri = data.data!!
            try {
                contentResolver.openInputStream(uri)?.use { input ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(16 * 1024)
                    var total = 0
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        total += read
                        if (total > MAX_PICK_BYTES) {
                            res.error("TOO_LARGE", "Selected image exceeds 16 MiB limit", null)
                            return
                        }
                        out.write(buf, 0, read)
                    }
                    res.success(out.toByteArray())
                } ?: res.error("READ_FAILED", "Unable to open selected image", null)
            } catch (err: Exception) {
                res.error("READ_FAILED", err.message ?: "Failed to read image", null)
            }
            return
        }
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
    }

    override fun onDestroy() {
        pendingAvatarResult?.success(null)
        pendingAvatarResult = null
        pendingQrResult?.success(null)
        pendingQrResult = null
        radioBridge?.shutdown()
        radioBridge = null
        super.onDestroy()
    }
}
