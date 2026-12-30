package dev.aethermesh

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.net.wifi.aware.*
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.provider.Settings
import android.util.Log
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.util.*
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

class RadioBridge(private val ctx: Context) {
    companion object {
        private const val TAG = "AetherMesh"
        private const val EARLY_LOG_CAP = 200
        private const val WIFI_JOIN_TIMEOUT_MS = 20_000L
        val SERVICE_UUID: UUID = UUID.fromString("7A4E0001-9F1C-4B2A-8C3D-E1F2A3B4C5D6")
        val RX_CHAR_UUID: UUID = UUID.fromString("7A4E0002-9F1C-4B2A-8C3D-E1F2A3B4C5D6")
        val TX_CHAR_UUID: UUID = UUID.fromString("7A4E0003-9F1C-4B2A-8C3D-E1F2A3B4C5D6")
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val btManager = ctx.getSystemService(BluetoothManager::class.java)
    private val btAdapter: BluetoothAdapter? = btManager?.adapter
    private val gattOpQueue = ConcurrentLinkedQueue<() -> Unit>()
    private val gattBusy = AtomicBoolean(false)
    private val connectedGatts = ConcurrentHashMap<String, BluetoothGatt>()
    private val connectingGatts: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val earlyLogs = ArrayDeque<Map<String, Any?>>(EARLY_LOG_CAP)
    private var gattServer: BluetoothGattServer? = null
    private var bleAdvertiseCallback: AdvertiseCallback? = null
    private var bleScanCallback: ScanCallback? = null
    private var wifiAwareSession: WifiAwareSession? = null
    private var eventSink: EventChannel.EventSink? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var activeWifiCallback: ConnectivityManager.NetworkCallback? = null
    private var bleStarted = false
    private var relayServiceStarted = false
    @Volatile
    private var verboseLogging = true

    private fun emitEvent(payload: Map<String, Any?>) {
        mainHandler.post {
            val sink = eventSink
            if (sink != null) {
                sink.success(payload)
            } else if (payload["type"] == "log") {
                synchronized(earlyLogs) {
                    if (earlyLogs.size >= EARLY_LOG_CAP) {
                        earlyLogs.removeFirst()
                    }
                    earlyLogs.addLast(payload)
                }
            }
        }
    }

    private fun writeLogcat(level: String, source: String, msg: String) {
        val line = "[$source] $msg"
        when (level.uppercase(Locale.US)) {
            "ERROR" -> Log.e(TAG, line)
            "WARN" -> Log.w(TAG, line)
            "INFO" -> Log.i(TAG, line)
            "TRACE" -> if (verboseLogging) Log.v(TAG, line)
            else -> if (verboseLogging) Log.d(TAG, line)
        }
    }

    private fun emitLog(level: String, msg: String, source: String = "android") {
        val normalized = level.uppercase(Locale.US)
        writeLogcat(normalized, source, msg)
        if (!verboseLogging && (normalized == "DEBUG" || normalized == "TRACE")) {
            return
        }
        emitEvent(mapOf("type" to "log", "level" to normalized, "source" to source, "msg" to msg))
    }

    private fun hasPerm(permission: String): Boolean =
        ContextCompat.checkSelfPermission(ctx, permission) == PackageManager.PERMISSION_GRANTED

    private fun shouldShowRationale(permission: String): Boolean {
        val activity = ctx as? Activity ?: return false
        return runCatching {
            ActivityCompat.shouldShowRequestPermissionRationale(activity, permission)
        }.getOrDefault(false)
    }

    private fun isLocationServicesEnabled(): Boolean {
        return runCatching {
            val lm = ctx.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                lm?.isLocationEnabled == true
            } else {
                @Suppress("DEPRECATION")
                Settings.Secure.getInt(
                    ctx.contentResolver,
                    Settings.Secure.LOCATION_MODE,
                    Settings.Secure.LOCATION_MODE_OFF
                ) != Settings.Secure.LOCATION_MODE_OFF
            }
        }.getOrDefault(true)
    }

    private fun hasBlePermissions(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            hasPerm(Manifest.permission.BLUETOOTH_SCAN) &&
                hasPerm(Manifest.permission.BLUETOOTH_ADVERTISE) &&
                hasPerm(Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            hasPerm(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    private fun hasWifiP2pPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            hasPerm(Manifest.permission.NEARBY_WIFI_DEVICES)
        } else {
            hasPerm(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    private fun getPlatformInfo(): Map<String, Any?> {
        val awareAvailable = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val aware = ctx.getSystemService(Context.WIFI_AWARE_SERVICE) as? WifiAwareManager
            aware?.isAvailable == true
        } else {
            false
        }
        val perms = mutableMapOf<String, Boolean>(
            "ACCESS_FINE_LOCATION" to hasPerm(Manifest.permission.ACCESS_FINE_LOCATION),
            "ACCESS_COARSE_LOCATION" to hasPerm(Manifest.permission.ACCESS_COARSE_LOCATION)
        )
        val rationale = mutableMapOf<String, Boolean>(
            "ACCESS_FINE_LOCATION" to shouldShowRationale(Manifest.permission.ACCESS_FINE_LOCATION),
            "ACCESS_COARSE_LOCATION" to shouldShowRationale(Manifest.permission.ACCESS_COARSE_LOCATION)
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms["BLUETOOTH_SCAN"] = hasPerm(Manifest.permission.BLUETOOTH_SCAN)
            perms["BLUETOOTH_ADVERTISE"] = hasPerm(Manifest.permission.BLUETOOTH_ADVERTISE)
            perms["BLUETOOTH_CONNECT"] = hasPerm(Manifest.permission.BLUETOOTH_CONNECT)
            rationale["BLUETOOTH_SCAN"] = shouldShowRationale(Manifest.permission.BLUETOOTH_SCAN)
            rationale["BLUETOOTH_ADVERTISE"] = shouldShowRationale(Manifest.permission.BLUETOOTH_ADVERTISE)
            rationale["BLUETOOTH_CONNECT"] = shouldShowRationale(Manifest.permission.BLUETOOTH_CONNECT)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms["NEARBY_WIFI_DEVICES"] = hasPerm(Manifest.permission.NEARBY_WIFI_DEVICES)
            perms["POST_NOTIFICATIONS"] = hasPerm(Manifest.permission.POST_NOTIFICATIONS)
            rationale["NEARBY_WIFI_DEVICES"] = shouldShowRationale(Manifest.permission.NEARBY_WIFI_DEVICES)
            rationale["POST_NOTIFICATIONS"] = shouldShowRationale(Manifest.permission.POST_NOTIFICATIONS)
        }
        return mapOf(
            "sdkInt" to Build.VERSION.SDK_INT,
            "release" to Build.VERSION.RELEASE,
            "device" to "${Build.MANUFACTURER} ${Build.MODEL}",
            "btSupported" to (btAdapter != null),
            "btEnabled" to (btAdapter?.isEnabled == true),
            "locationEnabled" to isLocationServicesEnabled(),
            "blePermissionsGranted" to hasBlePermissions(),
            "wifiP2pPermissionsGranted" to hasWifiP2pPermission(),
            "bleStarted" to bleStarted,
            "relayServiceStarted" to relayServiceStarted,
            "wifiAwareAvailable" to awareAvailable,
            "multicastLockHeld" to (multicastLock?.isHeld == true),
            "permissions" to perms,
            "rationale" to rationale
        )
    }

    private fun openNativeAppSettings(): Boolean {
        return runCatching {
            val intent = Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", ctx.packageName, null)
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            ctx.startActivity(intent)
            emitLog("INFO", "Opened Android App Details Settings for ${ctx.packageName}")
            true
        }.onFailure { err ->
            emitLog("ERROR", "Failed to open Android App Settings: ${err.message}")
        }.getOrDefault(false)
    }

    @SuppressLint("MissingPermission")
    private fun openBluetoothSettings(): Boolean {
        return runCatching {
            val canRequestEnable = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                hasPerm(Manifest.permission.BLUETOOTH_CONNECT)
            } else {
                true
            }
            val intent = if (canRequestEnable && btAdapter != null && !btAdapter.isEnabled) {
                Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)
            } else {
                Intent(Settings.ACTION_BLUETOOTH_SETTINGS)
            }.apply {
                if (ctx !is Activity) addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            ctx.startActivity(intent)
            emitLog("INFO", "Opened Bluetooth settings/enable prompt (action=${intent.action})")
            true
        }.onFailure { err ->
            emitLog("WARN", "Bluetooth enable prompt failed (${err.message}); falling back to Settings")
            runCatching {
                val fallback = Intent(Settings.ACTION_BLUETOOTH_SETTINGS).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                ctx.startActivity(fallback)
            }
        }.getOrDefault(false)
    }

    private fun openLocationSettings(): Boolean {
        return runCatching {
            val intent = Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            ctx.startActivity(intent)
            emitLog("INFO", "Opened Android Location Settings")
            true
        }.onFailure { err ->
            emitLog("ERROR", "Failed to open Location Settings: ${err.message}")
        }.getOrDefault(false)
    }

    private fun enqueueGatt(op: () -> Unit) {
        gattOpQueue.add(op)
        drainGattQueue()
    }

    private fun completeGattOp() {
        gattBusy.set(false)
        drainGattQueue()
    }

    private fun drainGattQueue() {
        if (gattBusy.compareAndSet(false, true)) {
            val next = gattOpQueue.poll()
            if (next == null) gattBusy.set(false) else next()
        }
    }

    fun enableLanMulticastDiscovery(): Boolean {
        val wifi = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        if (wifi == null) {
            emitLog("WARN", "WifiManager unavailable; skipping MulticastLock")
            return false
        }
        if (multicastLock == null) {
            multicastLock = wifi.createMulticastLock("aethermesh-lan-discovery").apply {
                setReferenceCounted(false)
            }
        }
        if (multicastLock?.isHeld == false) {
            multicastLock?.acquire()
            emitLog("INFO", "Acquired Android WifiManager.MulticastLock for LAN/mDNS discovery")
        }
        return multicastLock?.isHeld == true
    }

    fun releaseLanMulticastDiscovery() {
        if (multicastLock?.isHeld == true) {
            multicastLock?.release()
            emitLog("INFO", "Released WifiManager.MulticastLock")
        }
    }

    private fun startRelayServiceIfPermitted() {
        if (relayServiceStarted) return
        if (!hasBlePermissions()) {
            emitLog("WARN", "Deferring MeshRelayService until BLE permissions are granted")
            return
        }
        val svcIntent = Intent(ctx, MeshRelayService::class.java)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(svcIntent)
            } else {
                ctx.startService(svcIntent)
            }
            relayServiceStarted = true
            emitLog("INFO", "Started MeshRelayService foreground relay")
        }.onFailure { err ->
            emitLog("WARN", "MeshRelayService start skipped (${err.javaClass.simpleName}): ${err.message}")
        }
    }

    @SuppressLint("MissingPermission")
    fun startBleDualRole(scanMode: Int = ScanSettings.SCAN_MODE_BALANCED): Boolean {
        if (bleStarted) {
            emitLog("DEBUG", "BLE dual-role already active")
            return true
        }
        val adapter = btAdapter
        if (adapter == null) {
            emitLog("WARN", "BluetoothAdapter is null on this device")
            return false
        }
        if (!adapter.isEnabled) {
            emitLog("WARN", "Bluetooth is powered off; enable Bluetooth for offline BLE mesh")
            return false
        }
        if (!hasBlePermissions()) {
            emitLog("WARN", "Missing BLE runtime permissions on API ${Build.VERSION.SDK_INT}")
            return false
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S && !isLocationServicesEnabled()) {
            emitLog("WARN", "Location Services are off on API ${Build.VERSION.SDK_INT}; Android BLE scan may find 0 peers")
        }

        // 1. Peripheral Role: GATT Server + Advertising
        gattServer = btManager?.openGattServer(ctx, object : BluetoothGattServerCallback() {
            override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
                emitLog("DEBUG", "GATT server peer ${device.address} state=$newState status=$status")
            }

            override fun onCharacteristicWriteRequest(
                device: BluetoothDevice,
                requestId: Int,
                characteristic: BluetoothGattCharacteristic,
                preparedWrite: Boolean,
                responseNeeded: Boolean,
                offset: Int,
                value: ByteArray
            ) {
                if (characteristic.uuid == RX_CHAR_UUID) {
                    emitLog("DEBUG", "BLE RX ${value.size} bytes from ${device.address}")
                    emitEvent(mapOf("type" to "ble_rx", "bytes" to value))
                }
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
                }
            }
        })

        val service = BluetoothGattService(SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY).apply {
            addCharacteristic(
                BluetoothGattCharacteristic(
                    RX_CHAR_UUID,
                    BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                    BluetoothGattCharacteristic.PERMISSION_WRITE
                )
            )
            addCharacteristic(
                BluetoothGattCharacteristic(
                    TX_CHAR_UUID,
                    BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                    BluetoothGattCharacteristic.PERMISSION_READ
                )
            )
        }
        val svcAdded = gattServer?.addService(service) == true
        emitLog("INFO", "BLE GATT server opened (serviceAdded=$svcAdded)")

        var advActive = false
        val advertiser = adapter.bluetoothLeAdvertiser
        if (advertiser == null) {
            emitLog("WARN", "BLE peripheral advertising unsupported by chipset/state")
        } else {
            val cb = object : AdvertiseCallback() {
                override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
                    emitLog("INFO", "BLE advertising started (mode=${settingsInEffect.mode})")
                }

                override fun onStartFailure(errorCode: Int) {
                    emitLog("ERROR", "BLE advertising failed (errorCode=$errorCode)")
                }
            }
            bleAdvertiseCallback = cb
            advertiser.startAdvertising(
                AdvertiseSettings.Builder()
                    .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
                    .setConnectable(true)
                    .build(),
                AdvertiseData.Builder().addServiceUuid(ParcelUuid(SERVICE_UUID)).build(),
                cb
            )
            advActive = true
        }

        // 2. Central Role: Filtered Scan + Auto-connect
        var scanActive = false
        val scanner = adapter.bluetoothLeScanner
        if (scanner == null) {
            emitLog("WARN", "BluetoothLeScanner unavailable")
        } else {
            val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build()
            val settings = ScanSettings.Builder().setScanMode(scanMode).build()
            val cb = object : ScanCallback() {
                override fun onScanResult(callbackType: Int, result: ScanResult) {
                    val addr = result.device.address
                    if (!connectedGatts.containsKey(addr) && connectingGatts.add(addr)) {
                        emitLog("INFO", "BLE discovered AetherMesh peer $addr (rssi=${result.rssi})")
                        connectPeerGatt(result.device)
                    }
                }

                override fun onScanFailed(errorCode: Int) {
                    emitLog("ERROR", "BLE scan failed (errorCode=$errorCode)")
                }
            }
            bleScanCallback = cb
            scanner.startScan(listOf(filter), settings, cb)
            emitLog("INFO", "BLE central scanner started (scanMode=$scanMode)")
            scanActive = true
        }

        bleStarted = scanActive || advActive
        return bleStarted
    }

    @SuppressLint("MissingPermission")
    private fun connectPeerGatt(device: BluetoothDevice) {
        device.connectGatt(ctx, false, object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                connectingGatts.remove(device.address)
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    emitLog("INFO", "BLE GATT connected to ${device.address}; requesting MTU 247")
                    connectedGatts[device.address] = gatt
                    enqueueGatt { gatt.requestMtu(247) }
                } else {
                    emitLog("INFO", "BLE GATT disconnected ${device.address} (status=$status)")
                    connectedGatts.remove(device.address)
                    gatt.close()
                    completeGattOp()
                }
            }

            override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
                emitLog("DEBUG", "BLE MTU changed to $mtu (status=$status) for ${device.address}")
                completeGattOp()
                enqueueGatt { gatt.discoverServices() }
            }

            override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
                emitLog("DEBUG", "BLE services discovered (status=$status) for ${device.address}")
                completeGattOp()
            }

            override fun onCharacteristicWrite(
                gatt: BluetoothGatt,
                c: BluetoothGattCharacteristic,
                status: Int
            ) = completeGattOp()
        }, BluetoothDevice.TRANSPORT_LE)
    }

    @SuppressLint("MissingPermission")
    fun broadcastBleChunk(chunk: ByteArray) {
        if (connectedGatts.isEmpty()) return
        emitLog("TRACE", "BLE TX ${chunk.size} bytes to ${connectedGatts.size} GATT peer(s)")
        connectedGatts.values.forEach { gatt ->
            val rx = gatt.getService(SERVICE_UUID)?.getCharacteristic(RX_CHAR_UUID) ?: return@forEach
            enqueueGatt {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    gatt.writeCharacteristic(
                        rx,
                        chunk,
                        BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                    )
                } else {
                    @Suppress("DEPRECATION")
                    rx.value = chunk
                    @Suppress("DEPRECATION")
                    gatt.writeCharacteristic(rx)
                }
            }
        }
    }

    /** True P2P Wi-Fi Tier 1: Wi-Fi Aware (NAN) */
    @SuppressLint("MissingPermission")
    fun startWifiAware(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return false
        val aware = ctx.getSystemService(Context.WIFI_AWARE_SERVICE) as? WifiAwareManager
        if (aware == null || !aware.isAvailable) {
            emitLog("DEBUG", "Wi-Fi Aware unavailable on this hardware/state")
            return false
        }
        if (!hasWifiP2pPermission()) {
            emitLog("DEBUG", "Skipping Wi-Fi Aware until Nearby Wi-Fi / Location permission is granted")
            return false
        }
        aware.attach(object : AttachCallback() {
            override fun onAttached(session: WifiAwareSession) {
                wifiAwareSession = session
                emitLog("INFO", "Wi-Fi Aware attached; publishing _aethermesh._udp")
                val pubCfg = PublishConfig.Builder().setServiceName("_aethermesh._udp").build()
                session.publish(pubCfg, object : DiscoverySessionCallback() {
                    override fun onMessageReceived(peerHandle: PeerHandle, message: ByteArray) {
                        emitLog("DEBUG", "Wi-Fi Aware RX ${message.size} bytes")
                        emitEvent(mapOf("type" to "aware_msg", "bytes" to message))
                    }
                }, null)
            }

            override fun onAttachFailed() {
                emitLog("WARN", "Wi-Fi Aware attach failed")
            }
        }, null)
        return true
    }

    /** True P2P Wi-Fi Tier 2: Autonomous Wi-Fi Direct Group Owner (any OS including iOS can join) */
    @SuppressLint("MissingPermission")
    fun startAutonomousWifiDirectHost(result: MethodChannel.Result) {
        if (!hasWifiP2pPermission()) {
            val missing = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                "NEARBY_WIFI_DEVICES"
            } else {
                "ACCESS_FINE_LOCATION"
            }
            emitLog("WARN", "Wi-Fi Direct GO skipped: missing $missing permission")
            result.error("P2P_PERMISSION_DENIED", "Missing $missing permission", null)
            return
        }
        val p2p = ctx.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
        if (p2p == null) {
            emitLog("WARN", "WifiP2pManager unavailable")
            result.error("P2P_UNAVAILABLE", "WifiP2pManager not available", null)
            return
        }
        val replied = AtomicBoolean(false)
        val channel = p2p.initialize(ctx, Looper.getMainLooper(), null)
        p2p.createGroup(channel, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                p2p.requestGroupInfo(channel) { group ->
                    if (!replied.compareAndSet(false, true)) return@requestGroupInfo
                    if (group != null) {
                        emitLog("INFO", "Wi-Fi Direct GO started: ssid=${group.networkName}")
                        mainHandler.post {
                            result.success(
                                mapOf(
                                    "ssid" to group.networkName,
                                    "passphrase" to group.passphrase,
                                    "host_ip" to "192.168.49.1"
                                )
                            )
                        }
                    } else {
                        emitLog("ERROR", "Wi-Fi Direct GO group info returned null")
                        mainHandler.post {
                            result.error("P2P_EMPTY", "Group info unavailable", null)
                        }
                    }
                }
            }

            override fun onFailure(reason: Int) {
                if (!replied.compareAndSet(false, true)) return
                emitLog("ERROR", "Wi-Fi Direct createGroup failed (reason=$reason)")
                mainHandler.post {
                    result.error("P2P_ERR", "Code $reason", null)
                }
            }
        })
    }

    /** Join a peer's ephemeral SoftAP or Wi-Fi Direct Legacy AP on Android 10+. */
    fun joinEphemeralWifi(ssid: String, passphrase: String, result: MethodChannel.Result) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            result.error("UNSUPPORTED", "Requires Android 10+", null)
            return
        }
        emitLog("INFO", "Joining ephemeral P2P Wi-Fi ssid=$ssid")
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        activeWifiCallback?.let { runCatching { cm.unregisterNetworkCallback(it) } }

        val spec = WifiNetworkSpecifier.Builder()
            .setSsid(ssid)
            .setWpa2Passphrase(passphrase)
            .build()
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .setNetworkSpecifier(spec)
            .build()

        val replied = AtomicBoolean(false)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                cm.bindProcessToNetwork(network)
                emitLog("INFO", "Bound process to ephemeral P2P Wi-Fi network $ssid")
                if (replied.compareAndSet(false, true)) {
                    mainHandler.post { result.success(true) }
                }
            }

            override fun onUnavailable() {
                emitLog("WARN", "Ephemeral P2P Wi-Fi join unavailable/canceled for $ssid")
                if (replied.compareAndSet(false, true)) {
                    mainHandler.post { result.success(false) }
                }
            }
        }
        activeWifiCallback = callback
        cm.requestNetwork(req, callback)
        mainHandler.postDelayed({
            if (replied.compareAndSet(false, true)) {
                emitLog("WARN", "Ephemeral P2P Wi-Fi join timed out after ${WIFI_JOIN_TIMEOUT_MS}ms for $ssid")
                runCatching { cm.unregisterNetworkCallback(callback) }
                result.success(false)
            }
        }, WIFI_JOIN_TIMEOUT_MS)
    }

    fun attachChannels(method: MethodChannel, events: EventChannel) {
        events.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(args: Any?, sink: EventChannel.EventSink?) {
                eventSink = sink
                val backlog = synchronized(earlyLogs) {
                    val copy = earlyLogs.toList()
                    earlyLogs.clear()
                    copy
                }
                for (entry in backlog) {
                    sink?.success(entry)
                }
                emitLog(
                    "INFO",
                    "Android RadioBridge attached (API ${Build.VERSION.SDK_INT}, Android ${Build.VERSION.RELEASE}, ${Build.MANUFACTURER} ${Build.MODEL})"
                )
            }

            override fun onCancel(args: Any?) {
                eventSink = null
            }
        })
        method.setMethodCallHandler { call, res ->
            when (call.method) {
                "getPlatformInfo" -> res.success(getPlatformInfo())
                "openAppSettings" -> res.success(openNativeAppSettings())
                "openBluetoothSettings" -> res.success(openBluetoothSettings())
                "openLocationSettings" -> res.success(openLocationSettings())
                "setVerboseLogging" -> {
                    verboseLogging = call.argument<Boolean>("enabled") ?: true
                    emitLog("INFO", "Android verbose logging set to $verboseLogging")
                    res.success(verboseLogging)
                }
                "logFromDart" -> {
                    val level = call.argument<String>("level") ?: "DEBUG"
                    val source = call.argument<String>("source") ?: "dart"
                    val msg = call.argument<String>("msg") ?: ""
                    writeLogcat(level, source, msg)
                    res.success(true)
                }
                "startBle" -> {
                    val errors = mutableListOf<String>()
                    val mcastOk = runCatching { enableLanMulticastDiscovery() }
                        .onFailure {
                            emitLog("WARN", "MulticastLock failed: ${it.message}")
                            errors.add("multicast: ${it.message}")
                        }
                        .getOrDefault(false)
                    val bleOk = runCatching { startBleDualRole() }
                        .onFailure {
                            emitLog("ERROR", "BLE dual-role failed: ${it.message}")
                            errors.add("ble: ${it.message}")
                        }
                        .getOrDefault(false)
                    val awareOk = runCatching { startWifiAware() }
                        .onFailure {
                            emitLog("WARN", "Wi-Fi Aware start failed: ${it.message}")
                            errors.add("aware: ${it.message}")
                        }
                        .getOrDefault(false)
                    startRelayServiceIfPermitted()
                    res.success(
                        mapOf(
                            "multicastOk" to mcastOk,
                            "bleOk" to bleOk,
                            "awareOk" to awareOk,
                            "btSupported" to (btAdapter != null),
                            "btEnabled" to (btAdapter?.isEnabled == true),
                            "locationEnabled" to isLocationServicesEnabled(),
                            "blePermissionsGranted" to hasBlePermissions(),
                            "errors" to errors
                        )
                    )
                }
                "bleBroadcast" -> {
                    val chunk = call.argument<ByteArray>("chunk")
                    if (chunk != null) {
                        broadcastBleChunk(chunk)
                    }
                    res.success(true)
                }
                "startWifiHost" -> startAutonomousWifiDirectHost(res)
                "joinWifi" -> {
                    val ssid = call.argument<String>("ssid").orEmpty()
                    val pass = call.argument<String>("passphrase").orEmpty()
                    joinEphemeralWifi(ssid, pass, res)
                }
                else -> res.notImplemented()
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun shutdown() {
        releaseLanMulticastDiscovery()
        bleScanCallback?.let { cb ->
            runCatching { btAdapter?.bluetoothLeScanner?.stopScan(cb) }
        }
        bleScanCallback = null
        bleAdvertiseCallback?.let { cb ->
            runCatching { btAdapter?.bluetoothLeAdvertiser?.stopAdvertising(cb) }
        }
        bleAdvertiseCallback = null
        runCatching { wifiAwareSession?.close() }
        wifiAwareSession = null
        activeWifiCallback?.let { cb ->
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        activeWifiCallback = null
        connectedGatts.values.forEach { runCatching { it.close() } }
        connectedGatts.clear()
        connectingGatts.clear()
        runCatching { gattServer?.close() }
        gattServer = null
        bleStarted = false
    }
}
