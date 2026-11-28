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
    private var gattServer: BluetoothGattServer? = null
    private var eventSink: EventChannel.EventSink? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var activeWifiCallback: ConnectivityManager.NetworkCallback? = null
    private var bleStarted = false
    private var relayServiceStarted = false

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
            emitLog("INFO", "Started MeshRelayService foreground relay")
        }.onFailure { err ->
            emitLog("WARN", "MeshRelayService start skipped: ${err.message}")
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

        val advertiser = adapter.bluetoothLeAdvertiser
        if (advertiser == null) {
            emitLog("WARN", "BLE peripheral advertising unsupported by chipset/state")
        } else {
            advertiser.startAdvertising(
                AdvertiseSettings.Builder()
                    .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
                    .setConnectable(true)
                    .build(),
                AdvertiseData.Builder().addServiceUuid(ParcelUuid(SERVICE_UUID)).build(),
                object : AdvertiseCallback() {
                    override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
                        emitLog("INFO", "BLE advertising started (mode=${settingsInEffect.mode})")
                    }

                    override fun onStartFailure(errorCode: Int) {
                        emitLog("ERROR", "BLE advertising failed (errorCode=$errorCode)")
                    }
                }
            )
        }

        // 2. Central Role: Filtered Scan + Auto-connect
        val scanner = adapter.bluetoothLeScanner
        if (scanner == null) {
            emitLog("WARN", "BluetoothLeScanner unavailable")
        } else {
            val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build()
            val settings = ScanSettings.Builder().setScanMode(scanMode).build()
            scanner.startScan(listOf(filter), settings, object : ScanCallback() {
                override fun onScanResult(callbackType: Int, result: ScanResult) {
                    val addr = result.device.address
                    if (!connectedGatts.containsKey(addr)) {
                        emitLog("INFO", "BLE discovered AetherMesh peer $addr (rssi=${result.rssi})")
                        connectPeerGatt(result.device)
                    }
                }

                override fun onScanFailed(errorCode: Int) {
                    emitLog("ERROR", "BLE scan failed (errorCode=$errorCode)")
                }
            })
            emitLog("INFO", "BLE central scanner started (scanMode=$scanMode)")
        }

        bleStarted = true
        return true
    }

    @SuppressLint("MissingPermission")
    private fun connectPeerGatt(device: BluetoothDevice) {
        device.connectGatt(ctx, false, object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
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
                        emitLog("INFO", "Wi-Fi Direct GO started: ssid=${group.networkName}")
                        result.success(
                            mapOf(
                                "ssid" to group.networkName,
                                "passphrase" to group.passphrase,
                                "host_ip" to "192.168.49.1"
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

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                cm.bindProcessToNetwork(network)
                emitLog("INFO", "Bound process to ephemeral P2P Wi-Fi network $ssid")
                mainHandler.post { result.success(true) }
            }

            override fun onUnavailable() {
                emitLog("WARN", "Ephemeral P2P Wi-Fi join unavailable/canceled for $ssid")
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

    fun shutdown() {
        releaseLanMulticastDiscovery()
        connectedGatts.values.forEach { runCatching { it.close() } }
        connectedGatts.clear()
        runCatching { gattServer?.close() }
        gattServer = null
        bleStarted = false
    }
}
