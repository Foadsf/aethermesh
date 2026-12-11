import CoreBluetooth
import Flutter
import NetworkExtension

final class RadioBridge: NSObject, CBCentralManagerDelegate, CBPeripheralManagerDelegate, CBPeripheralDelegate, FlutterStreamHandler {
    static let serviceUUID = CBUUID(string: "7A4E0001-9F1C-4B2A-8C3D-E1F2A3B4C5D6")
    static let rxCharUUID  = CBUUID(string: "7A4E0002-9F1C-4B2A-8C3D-E1F2A3B4C5D6")
    static let txCharUUID  = CBUUID(string: "7A4E0003-9F1C-4B2A-8C3D-E1F2A3B4C5D6")

    private var central: CBCentralManager?
    private var peripheral: CBPeripheralManager?
    private var discovered: [UUID: CBPeripheral] = [:]
    private var rxChars: [UUID: CBCharacteristic] = [:]
    // AP-16: peers whose last connect failed, with the failure time, so a
    // transient failure does not blacklist the peer forever but is not
    // retried in a tight loop either.
    private var failedPeers: [UUID: Date] = [:]
    private let connectBackoff: TimeInterval = 10
    private var eventSink: FlutterEventSink?
    // AP-05: last requested power mode. CoreBluetooth exposes no scan
    // interval/mode API, so on iOS the mode is retained and the scan +
    // advertising are restarted when it changes; the scan-cadence effect
    // itself is Android-only (see RadioBridge.kt).
    private var powerMode: String = "Balanced"

    func attachChannels(messenger: FlutterBinaryMessenger) {
        let method = FlutterMethodChannel(name: "dev.aethermesh/radio", binaryMessenger: messenger)
        let events = FlutterEventChannel(name: "dev.aethermesh/radio_events", binaryMessenger: messenger)
        events.setStreamHandler(self)

        method.setMethodCallHandler { [weak self] call, result in
            guard let self else {
                result(FlutterMethodNotImplemented)
                return
            }
            switch call.method {
            case "startBle":
                // Same result shape as Android: {multicastOk, bleOk,
                // awareOk, relayServiceOk, relayServiceError, errors}.
                // iOS has no multicast lock / relay service; Wi-Fi Aware
                // was deleted as dead code (AP-17), so awareOk is false.
                let bleOk = self.startBleDualRole()
                result([
                    "multicastOk": true,
                    "bleOk": bleOk,
                    "awareOk": false,
                    "relayServiceOk": true,
                    "relayServiceError": NSNull(),
                    "errors": bleOk ? [] : ["bluetooth: failed to start BLE dual-role"],
                ] as [String: Any])
            case "stopBle":
                self.stopBle()
                result(true)
            case "setPowerMode":
                if let args = call.arguments as? [String: Any],
                   let mode = args["mode"] as? String {
                    self.setPowerMode(mode)
                }
                result(true)
            case "startWifiHost":
                // AP-18: no iOS Wi-Fi Direct host path exists; fail fast
                // instead of letting Rust wait out its 10 s timeout.
                result(FlutterError(
                    code: "UNSUPPORTED",
                    message: "Wi-Fi Direct hosting is not supported on iOS; join a peer-hosted link instead",
                    details: nil
                ))
            case "bleBroadcast":
                if let args = call.arguments as? [String: Any],
                   let typed = args["chunk"] as? FlutterStandardTypedData {
                    self.broadcastBleChunk(typed.data)
                }
                result(true)
            case "joinWifi":
                if let args = call.arguments as? [String: Any],
                   let ssid = args["ssid"] as? String,
                   let pass = args["passphrase"] as? String {
                    self.joinEphemeralWifi(ssid: ssid, passphrase: pass) { ok in
                        result(ok)
                    }
                } else {
                    result(false)
                }
            default:
                result(FlutterMethodNotImplemented)
            }
        }
    }

    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        self.eventSink = events
        return nil
    }

    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        self.eventSink = nil
        return nil
    }

    private func emitLog(_ level: String, _ msg: String) {
        DispatchQueue.main.async {
            self.eventSink?(["type": "log", "level": level, "source": "ios", "msg": msg])
        }
    }

    /// AP-15: re-entry guard — a second call while the managers exist is a
    /// no-op instead of leaking a second central+peripheral pair that keeps
    /// scanning/advertising.
    @discardableResult
    func startBleDualRole() -> Bool {
        if central != nil || peripheral != nil {
            emitLog("DEBUG", "BLE dual-role already active")
            return true
        }
        central = CBCentralManager(delegate: self, queue: .global(qos: .userInitiated))
        peripheral = CBPeripheralManager(delegate: self, queue: .global(qos: .userInitiated))
        return true
    }

    /// AP-15: stops scanning/advertising and releases the managers, so a
    /// later startBle creates exactly one pair.
    func stopBle() {
        central?.stopScan()
        if let pm = peripheral, pm.isAdvertising {
            pm.stopAdvertising()
        }
        central = nil
        peripheral = nil
        discovered.removeAll()
        rxChars.removeAll()
        failedPeers.removeAll()
    }

    /// AP-05: retains the requested mode and restarts scan/advertising so
    /// any future cadence handling picks it up. (CoreBluetooth has no
    /// scan-mode API; see the powerMode comment above.)
    func setPowerMode(_ mode: String) {
        powerMode = mode
        emitLog("INFO", "Applied power mode \(mode)")
        guard central != nil || peripheral != nil else { return }
        central?.stopScan()
        if let pm = peripheral, pm.isAdvertising {
            pm.stopAdvertising()
        }
        if let c = central, c.state == .poweredOn {
            c.scanForPeripherals(withServices: [Self.serviceUUID], options: [
                CBCentralManagerScanOptionAllowDuplicatesKey: false
            ])
        }
        if let pm = peripheral, pm.state == .poweredOn {
            pm.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [Self.serviceUUID]])
        }
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central.state == .poweredOn else {
            if central.state == .poweredOff {
                emitLog("ERROR", "Bluetooth is powered off; enable Bluetooth for offline BLE mesh")
            }
            return
        }
        central.scanForPeripherals(withServices: [Self.serviceUUID], options: [
            CBCentralManagerScanOptionAllowDuplicatesKey: false
        ])
    }

    func centralManager(
        _ central: CBCentralManager,
        didDiscover p: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        guard discovered[p.identifier] == nil else { return }
        // AP-16: honour the post-failure backoff, then allow a retry.
        if let failedAt = failedPeers[p.identifier],
           Date().timeIntervalSince(failedAt) < connectBackoff {
            return
        }
        failedPeers.removeValue(forKey: p.identifier)
        discovered[p.identifier] = p
        p.delegate = self
        central.connect(p, options: nil)
    }

    func centralManager(_ central: CBCentralManager, didConnect p: CBPeripheral) {
        failedPeers.removeValue(forKey: p.identifier)
        p.discoverServices([Self.serviceUUID])
    }

    /// AP-16: a failed connect used to leave the peer in `discovered`
    /// forever, suppressing every later rediscovery. Now the peer is
    /// removed (with a short backoff) so it can be retried.
    func centralManager(_ central: CBCentralManager, didFailToConnect p: CBPeripheral, error: Error?) {
        discovered.removeValue(forKey: p.identifier)
        rxChars.removeValue(forKey: p.identifier)
        failedPeers[p.identifier] = Date()
        emitLog("WARN", "BLE connect failed for \(p.identifier): \(error?.localizedDescription ?? "unknown error"); will retry after backoff")
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error: Error?) {
        discovered.removeValue(forKey: p.identifier)
        rxChars.removeValue(forKey: p.identifier)
    }

    func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
        p.services?.forEach { p.discoverCharacteristics([Self.rxCharUUID, Self.txCharUUID], for: $0) }
    }

    func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        service.characteristics?.forEach { c in
            if c.uuid == Self.rxCharUUID {
                rxChars[p.identifier] = c
            }
        }
    }

    func peripheralManagerDidUpdateState(_ pm: CBPeripheralManager) {
        guard pm.state == .poweredOn else { return }
        let service = CBMutableService(type: Self.serviceUUID, primary: true)
        service.characteristics = [
            CBMutableCharacteristic(
                type: Self.rxCharUUID,
                properties: [.writeWithoutResponse],
                value: nil,
                permissions: [.writeable]
            )
        ]
        pm.add(service)
        pm.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [Self.serviceUUID]])
    }

    func peripheralManager(_ pm: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        for req in requests {
            if let data = req.value {
                DispatchQueue.main.async {
                    self.eventSink?([
                        "type": "ble_rx",
                        "bytes": FlutterStandardTypedData(bytes: data)
                    ])
                }
            }
            pm.respond(to: req, withResult: .success)
        }
    }

    func broadcastBleChunk(_ data: Data) {
        for (id, p) in discovered {
            if let rx = rxChars[id], p.state == .connected {
                p.writeValue(data, for: rx, type: .withoutResponse)
            }
        }
    }

    /// True P2P Wi-Fi Tier 2 (All iOS versions): Ephemeral join to Android/Windows/Linux SoftAP.
    func joinEphemeralWifi(ssid: String, passphrase: String, completion: @escaping (Bool) -> Void) {
        let cfg = NEHotspotConfiguration(ssid: ssid, passphrase: passphrase, isWEP: false)
        cfg.joinOnce = true
        NEHotspotConfigurationManager.shared.apply(cfg) { err in
            completion(err == nil)
        }
    }
}
