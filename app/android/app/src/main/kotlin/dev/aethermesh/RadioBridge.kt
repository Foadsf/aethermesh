package dev.aethermesh

import android.annotation.SuppressLint
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.Context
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
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.util.*
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

class RadioBridge(private val ctx: Context) {
    companion object {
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

    private fun emitEvent(payload: Map<String, Any?>) {
        mainHandler.post { eventSink?.success(payload) }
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

    fun enableLanMulticastDiscovery() {
        val wifi = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return
        if (multicastLock == null) {
            multicastLock = wifi.createMulticastLock("aethermesh-lan-discovery").apply {
                setReferenceCounted(false)
            }
        }
        if (multicastLock?.isHeld == false) {
            multicastLock?.acquire()
        }
    }

    fun releaseLanMulticastDiscovery() {
        if (multicastLock?.isHeld == true) {
            multicastLock?.release()
        }
    }

    @SuppressLint("MissingPermission")
    fun startBleDualRole(scanMode: Int = ScanSettings.SCAN_MODE_BALANCED) {
        val adapter = btAdapter ?: return
        if (!adapter.isEnabled) return

        // 1. Peripheral Role: GATT Server + Advertising
        gattServer = btManager?.openGattServer(ctx, object : BluetoothGattServerCallback() {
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
        gattServer?.addService(service)

        adapter.bluetoothLeAdvertiser?.startAdvertising(
            AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
                .setConnectable(true)
                .build(),
            AdvertiseData.Builder().addServiceUuid(ParcelUuid(SERVICE_UUID)).build(),
            object : AdvertiseCallback() {}
        )

        // 2. Central Role: Filtered Scan + Auto-connect
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build()
        val settings = ScanSettings.Builder().setScanMode(scanMode).build()
        adapter.bluetoothLeScanner?.startScan(listOf(filter), settings, object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val addr = result.device.address
                if (!connectedGatts.containsKey(addr)) {
                    connectPeerGatt(result.device)
                }
            }
        })
    }

    @SuppressLint("MissingPermission")
    private fun connectPeerGatt(device: BluetoothDevice) {
        device.connectGatt(ctx, false, object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    connectedGatts[device.address] = gatt
                    enqueueGatt { gatt.requestMtu(247) }
                } else {
                    connectedGatts.remove(device.address)
                    gatt.close()
                    completeGattOp()
                }
            }

            override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
                completeGattOp()
                enqueueGatt { gatt.discoverServices() }
            }

            override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) = completeGattOp()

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
    fun startWifiAware() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val aware = ctx.getSystemService(Context.WIFI_AWARE_SERVICE) as? WifiAwareManager ?: return
        if (!aware.isAvailable) return
        aware.attach(object : AttachCallback() {
            override fun onAttached(session: WifiAwareSession) {
                val pubCfg = PublishConfig.Builder().setServiceName("_aethermesh._udp").build()
                session.publish(pubCfg, object : DiscoverySessionCallback() {
                    override fun onMessageReceived(peerHandle: PeerHandle, message: ByteArray) {
                        emitEvent(mapOf("type" to "aware_msg", "bytes" to message))
                    }
                }, null)
            }
        }, null)
    }

    /** True P2P Wi-Fi Tier 2: Autonomous Wi-Fi Direct Group Owner (any OS including iOS can join) */
    @SuppressLint("MissingPermission")
    fun startAutonomousWifiDirectHost(result: MethodChannel.Result) {
        val p2p = ctx.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
        if (p2p == null) {
            result.error("P2P_UNAVAILABLE", "WifiP2pManager not available", null)
            return
        }
        val channel = p2p.initialize(ctx, Looper.getMainLooper(), null)
        p2p.createGroup(channel, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                p2p.requestGroupInfo(channel) { group ->
                    if (group != null) {
                        result.success(
                            mapOf(
                                "ssid" to group.networkName,
                                "passphrase" to group.passphrase,
                                "host_ip" to "192.168.49.1"
                            )
                        )
                    } else {
                        result.error("P2P_EMPTY", "Group info unavailable", null)
                    }
                }
            }

            override fun onFailure(reason: Int) = result.error("P2P_ERR", "Code $reason", null)
        })
    }

    /** Join a peer's ephemeral SoftAP or Wi-Fi Direct Legacy AP on Android 10+. */
    fun joinEphemeralWifi(ssid: String, passphrase: String, result: MethodChannel.Result) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            result.error("UNSUPPORTED", "Requires Android 10+", null)
            return
        }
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
                mainHandler.post { result.success(true) }
            }

            override fun onUnavailable() {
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
            }

            override fun onCancel(args: Any?) {
                eventSink = null
            }
        })
        method.setMethodCallHandler { call, res ->
            when (call.method) {
                "startBle" -> {
                    enableLanMulticastDiscovery()
                    startBleDualRole()
                    startWifiAware()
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
        releaseLanMulticastDiscovery()
        connectedGatts.values.forEach { runCatching { it.close() } }
        connectedGatts.clear()
        runCatching { gattServer?.close() }
        gattServer = null
    }
}
