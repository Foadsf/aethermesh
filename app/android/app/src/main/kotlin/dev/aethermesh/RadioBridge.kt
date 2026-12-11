package dev.aethermesh

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.net.wifi.aware.*
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.util.Log
import androidx.core.content.ContextCompat
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.net.NetworkInterface
import java.util.*
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

class RadioBridge(private val ctx: Context) {
    companion object {
        private const val TAG = "AetherMesh"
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
    // AP-14: addresses with a connectGatt still in flight. The old code only
    // deduped on connectedGatts (populated after connect succeeds), so
    // repeated scan results spawned duplicate GATT objects for one peer.
    private val connectingAddrs = ConcurrentHashMap.newKeySet<String>()
    private var gattServer: BluetoothGattServer? = null
    // AP-04: scanner/advertiser and their callbacks are retained as fields
    // so shutdown() can actually stop them. They used to be anonymous
    // locals that could never be stopped.
    private var bleScanner: BluetoothLeScanner? = null
    private var bleAdvertiser: BluetoothLeAdvertiser? = null
    private var scanCallback: ScanCallback? = null
    private var advertiseCallback: AdvertiseCallback? = null
    private var wifiAwareSession: WifiAwareSession? = null
    private var eventSink: EventChannel.EventSink? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var activeWifiCallback: ConnectivityManager.NetworkCallback? = null
    private var bleStarted = false
    private var relayServiceStarted = false
    // AP-28: last foreground-service start failure, surfaced to Dart in the
    // startBle result map so the UI can show it and retry on foreground.
    private var relayServiceError: String? = null
    // AP-05: last requested power mode; scan/advertise cadence follows it.
    private var powerMode: String = "Balanced"

    private fun scanModeForPowerMode(): Int = when (powerMode) {
        "Eco" -> ScanSettings.SCAN_MODE_LOW_POWER
        "Boost" -> ScanSettings.SCAN_MODE_LOW_LATENCY
        else -> ScanSettings.SCAN_MODE_BALANCED
    }

    private fun advertiseModeForPowerMode(): Int = when (powerMode) {
        "Eco" -> AdvertiseSettings.ADVERTISE_MODE_LOW_POWER
        "Boost" -> AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY
        else -> AdvertiseSettings.ADVERTISE_MODE_BALANCED
    }

    /** AP-05: applies a power mode, restarting the scan/advertise with the
     * matching cadence when the radios are already running. */
    @SuppressLint("MissingPermission")
    fun setPowerMode(mode: String) {
        powerMode = mode
        emitLog("INFO", "Applied power mode $mode (scanMode=${scanModeForPowerMode()})")
        if (!bleStarted) return
        scanCallback?.let { cb -> runCatching { bleScanner?.stopScan(cb) } }
        advertiseCallback?.let { cb -> runCatching { bleAdvertiser?.stopAdvertising(cb) } }
        runCatching { startBleScanAndAdvertise() }
            .onFailure { emitLog("WARN", "Could not restart BLE scan/advertise for power mode $mode: ${it.message}") }
    }

    private fun emitEvent(payload: Map<String, Any?>) {
        mainHandler.post { eventSink?.success(payload) }
    }

    private fun emitLog(level: String, msg: String) {
        when (level) {
            "ERROR" -> Log.e(TAG, msg)
            "WARN" -> Log.w(TAG, msg)
            else -> Log.d(TAG, msg)
        }
        emitEvent(mapOf("type" to "log", "level" to level, "source" to "android", "msg" to msg))
    }

    private fun hasPerm(permission: String): Boolean =
        ContextCompat.checkSelfPermission(ctx, permission) == PackageManager.PERMISSION_GRANTED

    private fun hasBlePermissions(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            hasPerm(Manifest.permission.BLUETOOTH_SCAN) &&
                hasPerm(Manifest.permission.BLUETOOTH_ADVERTISE) &&
                hasPerm(Manifest.permission.BLUETOOTH_CONNECT)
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
            "ACCESS_FINE_LOCATION" to hasPerm(Manifest.permission.ACCESS_FINE_LOCATION)
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms["BLUETOOTH_SCAN"] = hasPerm(Manifest.permission.BLUETOOTH_SCAN)
            perms["BLUETOOTH_ADVERTISE"] = hasPerm(Manifest.permission.BLUETOOTH_ADVERTISE)
            perms["BLUETOOTH_CONNECT"] = hasPerm(Manifest.permission.BLUETOOTH_CONNECT)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms["NEARBY_WIFI_DEVICES"] = hasPerm(Manifest.permission.NEARBY_WIFI_DEVICES)
            perms["POST_NOTIFICATIONS"] = hasPerm(Manifest.permission.POST_NOTIFICATIONS)
        }
        return mapOf(
            "sdkInt" to Build.VERSION.SDK_INT,
            "release" to Build.VERSION.RELEASE,
            "device" to "${Build.MANUFACTURER} ${Build.MODEL}",
            "btSupported" to (btAdapter != null),
            "btEnabled" to (btAdapter?.isEnabled == true),
            "blePermissionsGranted" to hasBlePermissions(),
            "wifiAwareAvailable" to awareAvailable,
            "multicastLockHeld" to (multicastLock?.isHeld == true),
            "permissions" to perms
        )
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
            relayServiceError = null
            emitLog("INFO", "Started MeshRelayService foreground relay")
        }.onFailure { err ->
            // AP-28: remember the failure so Dart can surface it in the
            // startBle result and retry when the app returns to foreground.
            // (On Android 14+, starting an FGS from the background throws
            // ForegroundServiceStartNotAllowedException.)
            relayServiceError = err.message
            emitLog("WARN", "MeshRelayService start skipped: ${err.message}")
        }
    }

    /** AP-03: explicit stop path for the relay service. */
    fun stopRelayService() {
        if (!relayServiceStarted) return
        runCatching { ctx.stopService(Intent(ctx, MeshRelayService::class.java)) }
        relayServiceStarted = false
        emitLog("INFO", "Stopped MeshRelayService")
    }

    /** AP-08: unbinds the process from the ephemeral P2P Wi-Fi network and
     * unregisters its callback, restoring default routing. Called before a
     * new join, when a join fails, and on shutdown. */
    fun releaseEphemeralWifi() {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm != null) {
            runCatching { cm.bindProcessToNetwork(null) }
            activeWifiCallback?.let { cb ->
                runCatching { cm.unregisterNetworkCallback(cb) }
            }
        }
        activeWifiCallback = null
        emitLog("INFO", "Unbound process from ephemeral P2P Wi-Fi network")
    }

    @SuppressLint("MissingPermission")
    fun startBleDualRole(): Boolean {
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

        startBleScanAndAdvertise()

        bleStarted = true
        return true
    }

    /** (Re)starts BLE advertising + filtered scanning with the cadence of
     * the current power mode. Scanner/advertiser and callbacks are retained
     * in fields (AP-04) so they can be stopped and restarted. */
    @SuppressLint("MissingPermission")
    private fun startBleScanAndAdvertise() {
        val adapter = btAdapter ?: return
        // 1. Peripheral Role: Advertising
        val advertiser = adapter.bluetoothLeAdvertiser
        bleAdvertiser = advertiser
        if (advertiser == null) {
            emitLog("WARN", "BLE peripheral advertising unsupported by chipset/state")
        } else {
            val advertiseCallback = object : AdvertiseCallback() {
                override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
                    emitLog("INFO", "BLE advertising started (mode=${settingsInEffect.mode})")
                }

                override fun onStartFailure(errorCode: Int) {
                    emitLog("ERROR", "BLE advertising failed (errorCode=$errorCode)")
                }
            }
            this.advertiseCallback = advertiseCallback
            advertiser.startAdvertising(
                AdvertiseSettings.Builder()
                    .setAdvertiseMode(advertiseModeForPowerMode())
                    .setConnectable(true)
                    .build(),
                AdvertiseData.Builder().addServiceUuid(ParcelUuid(SERVICE_UUID)).build(),
                advertiseCallback
            )
        }

        // 2. Central Role: Filtered Scan + Auto-connect
        val scanner = adapter.bluetoothLeScanner
        bleScanner = scanner
        if (scanner == null) {
            emitLog("WARN", "BluetoothLeScanner unavailable")
        } else {
            val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build()
            val scanMode = scanModeForPowerMode()
            val settings = ScanSettings.Builder().setScanMode(scanMode).build()
            val scanCallback = object : ScanCallback() {
                override fun onScanResult(callbackType: Int, result: ScanResult) {
                    val addr = result.device.address
                    // AP-14: only one in-flight connect per address.
                    if (connectedGatts.containsKey(addr) || !connectingAddrs.add(addr)) {
                        return
                    }
                    emitLog("INFO", "BLE discovered AetherMesh peer $addr (rssi=${result.rssi})")
                    connectPeerGatt(result.device)
                }

                override fun onScanFailed(errorCode: Int) {
                    emitLog("ERROR", "BLE scan failed (errorCode=$errorCode)")
                }
            }
            this.scanCallback = scanCallback
            scanner.startScan(listOf(filter), settings, scanCallback)
            emitLog("INFO", "BLE central scanner started (scanMode=$scanMode)")
        }
    }

    @SuppressLint("MissingPermission")
    private fun connectPeerGatt(device: BluetoothDevice) {
        device.connectGatt(ctx, false, object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    emitLog("INFO", "BLE GATT connected to ${device.address}; requesting MTU 247")
                    // AP-14: connect finished — the address is now tracked
                    // in connectedGatts instead of the in-flight set.
                    connectingAddrs.remove(device.address)
                    connectedGatts[device.address] = gatt
                    enqueueGatt { gatt.requestMtu(247) }
                } else {
                    emitLog("INFO", "BLE GATT disconnected ${device.address} (status=$status)")
                    // AP-14: clear the in-flight mark so a later scan result
                    // can retry the peer.
                    connectingAddrs.remove(device.address)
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
        val hasWifiPerm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            hasPerm(Manifest.permission.NEARBY_WIFI_DEVICES)
        } else {
            hasPerm(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        if (!hasWifiPerm) {
            emitLog("DEBUG", "Skipping Wi-Fi Aware until Wi-Fi/Location permission is granted")
            return false
        }
        aware.attach(object : AttachCallback() {
            override fun onAttached(session: WifiAwareSession) {
                // AP-04: retain the session so shutdown() can close it.
                wifiAwareSession = session
                emitLog("INFO", "Wi-Fi Aware attached; publishing _aethermesh._udp")
                val pubCfg = PublishConfig.Builder().setServiceName("_aethermesh._udp").build()
                session.publish(pubCfg, object : DiscoverySessionCallback() {
                    override fun onMessageReceived(peerHandle: PeerHandle, message: ByteArray) {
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
        val p2p = ctx.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
        if (p2p == null) {
            emitLog("WARN", "WifiP2pManager unavailable")
            result.error("P2P_UNAVAILABLE", "WifiP2pManager not available", null)
            return
        }
        val channel = p2p.initialize(ctx, Looper.getMainLooper(), null)
        p2p.createGroup(channel, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                p2p.requestGroupInfo(channel) { group ->
                    if (group != null) {
                        // AP-21: a null SSID/passphrase must error out instead
                        // of handing Rust empty credentials that can never
                        // authenticate a joiner.
                        val ssid = group.networkName
                        val passphrase = group.passphrase
                        if (ssid.isNullOrEmpty() || passphrase.isNullOrEmpty()) {
                            emitLog("ERROR", "Wi-Fi Direct GO group has no SSID/passphrase")
                            result.error(
                                "P2P_NO_CREDS",
                                "Wi-Fi Direct group has no SSID/passphrase",
                                null
                            )
                            return@requestGroupInfo
                        }
                        // AP-21: derive the group-owner address from the
                        // P2P interface instead of assuming 192.168.49.1.
                        val hostIp = p2pGroupOwnerIp()
                        if (hostIp == null) {
                            emitLog("ERROR", "Wi-Fi Direct GO interface address unavailable")
                            result.error(
                                "P2P_NO_HOST_IP",
                                "Wi-Fi Direct group-owner address unavailable; retry",
                                null
                            )
                            return@requestGroupInfo
                        }
                        emitLog("INFO", "Wi-Fi Direct GO started: ssid=$ssid hostIp=$hostIp")
                        result.success(
                            mapOf(
                                "ssid" to ssid,
                                "passphrase" to passphrase,
                                "host_ip" to hostIp
                            )
                        )
                    } else {
                        emitLog("ERROR", "Wi-Fi Direct GO group info returned null")
                        result.error("P2P_EMPTY", "Group info unavailable", null)
                    }
                }
            }

            override fun onFailure(reason: Int) {
                emitLog("ERROR", "Wi-Fi Direct createGroup failed (reason=$reason)")
                result.error("P2P_ERR", "Code $reason", null)
            }
        })
    }

    /** AP-21: IPv4 address of the local Wi-Fi Direct (p2p) interface, i.e.
     * the real group-owner address peers must dial. Returns null when no
     * P2P interface with an IPv4 address exists yet. */
    private fun p2pGroupOwnerIp(): String? {
        return try {
            Collections.list(NetworkInterface.getNetworkInterfaces())
                .firstOrNull { it.name.contains("p2p", ignoreCase = true) }
                ?.inetAddresses
                ?.toList()
                ?.firstOrNull {
                    it is java.net.Inet4Address && !it.isLoopbackAddress
                }
                ?.hostAddress
        } catch (e: Exception) {
            emitLog("WARN", "GO interface lookup failed: ${e.message}")
            null
        }
    }

    /** Join a peer's ephemeral SoftAP or Wi-Fi Direct Legacy AP on Android 10+. */
    fun joinEphemeralWifi(ssid: String, passphrase: String, result: MethodChannel.Result) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            result.error("UNSUPPORTED", "Requires Android 10+", null)
            return
        }
        emitLog("INFO", "Joining ephemeral P2P Wi-Fi ssid=$ssid")
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        // AP-08: release any previous P2P binding before joining a new
        // network, so the process never stays bound to a dead network.
        releaseEphemeralWifi()

        val spec = WifiNetworkSpecifier.Builder()
            .setSsid(ssid)
            .setWpa2Passphrase(passphrase)
            .build()
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .setNetworkSpecifier(spec)
            .build()

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                cm.bindProcessToNetwork(network)
                emitLog("INFO", "Bound process to ephemeral P2P Wi-Fi network $ssid")
                mainHandler.post { result.success(true) }
            }

            override fun onUnavailable() {
                emitLog("WARN", "Ephemeral P2P Wi-Fi join unavailable/canceled for $ssid")
                // AP-08: the join failed — unbind/unregister so later
                // traffic does not route into a half-joined network.
                releaseEphemeralWifi()
                mainHandler.post { result.success(false) }
            }
        }
        activeWifiCallback = callback
        cm.requestNetwork(req, callback)
    }

    fun attachChannels(method: MethodChannel, events: EventChannel) {
        events.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(args: Any?, sink: EventChannel.EventSink?) {
                eventSink = sink
                emitLog(
                    "INFO",
                    "Android RadioBridge attached (API ${Build.VERSION.SDK_INT}, ${Build.MANUFACTURER} ${Build.MODEL})"
                )
            }

            override fun onCancel(args: Any?) {
                eventSink = null
            }
        })
        method.setMethodCallHandler { call, res ->
            when (call.method) {
                "getPlatformInfo" -> res.success(getPlatformInfo())
                "startBle" -> {
                    val errors = mutableListOf<String>()
                    val mcastOk = runCatching { enableLanMulticastDiscovery() }
                        .onFailure { errors.add("multicast: ${it.message}") }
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
                            // AP-28: foreground-service outcome, so Dart can
                            // surface a start failure and retry on foreground.
                            "relayServiceOk" to relayServiceStarted,
                            "relayServiceError" to relayServiceError,
                            "errors" to errors
                        )
                    )
                }
                "setPowerMode" -> {
                    // AP-05: apply the requested scan/advertise cadence.
                    val mode = call.argument<String>("mode") ?: "Balanced"
                    runCatching { setPowerMode(mode) }
                        .onFailure { emitLog("WARN", "setPowerMode failed: ${it.message}") }
                    res.success(true)
                }
                "stopRelayService" -> {
                    // AP-03: explicit stop path for the relay service.
                    stopRelayService()
                    res.success(true)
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

    fun shutdown() {
        // AP-04: stop everything startBleDualRole started. The old shutdown
        // never stopped the scan/advertising (and could not — the
        // scanner/advertiser/callbacks were anonymous locals), so BLE kept
        // running after the activity was destroyed and a restart opened a
        // second GATT server + scanner alongside the first.
        scanCallback?.let { cb -> runCatching { bleScanner?.stopScan(cb) } }
        advertiseCallback?.let { cb -> runCatching { bleAdvertiser?.stopAdvertising(cb) } }
        bleScanner = null
        bleAdvertiser = null
        scanCallback = null
        advertiseCallback = null
        connectingAddrs.clear()
        runCatching { wifiAwareSession?.close() }
        wifiAwareSession = null
        // AP-08: unbind the process from any ephemeral P2P Wi-Fi network.
        releaseEphemeralWifi()
        // AP-03: stop the relay foreground service.
        stopRelayService()
        releaseLanMulticastDiscovery()
        connectedGatts.values.forEach { runCatching { it.close() } }
        connectedGatts.clear()
        runCatching { gattServer?.close() }
        gattServer = null
        bleStarted = false
    }
}
