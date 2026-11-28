import CoreBluetooth
import Flutter
import Network
import NetworkExtension
#if canImport(WiFiAware)
import WiFiAware
#endif

final class RadioBridge: NSObject, CBCentralManagerDelegate, CBPeripheralManagerDelegate, CBPeripheralDelegate, FlutterStreamHandler {
    static let serviceUUID = CBUUID(string: "7A4E0001-9F1C-4B2A-8C3D-E1F2A3B4C5D6")
    static let rxCharUUID  = CBUUID(string: "7A4E0002-9F1C-4B2A-8C3D-E1F2A3B4C5D6")
    static let txCharUUID  = CBUUID(string: "7A4E0003-9F1C-4B2A-8C3D-E1F2A3B4C5D6")

    private var central: CBCentralManager?
    private var peripheral: CBPeripheralManager?
    private var discovered: [UUID: CBPeripheral] = [:]
    private var rxChars: [UUID: CBCharacteristic] = [:]
    private var eventSink: FlutterEventSink?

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
                self.startBleDualRole()
                result(true)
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

    func startBleDualRole() {
        central = CBCentralManager(delegate: self, queue: .global(qos: .userInitiated))
        peripheral = CBPeripheralManager(delegate: self, queue: .global(qos: .userInitiated))
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central.state == .poweredOn else { return }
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
        discovered[p.identifier] = p
        p.delegate = self
        central.connect(p, options: nil)
    }

    func centralManager(_ central: CBCentralManager, didConnect p: CBPeripheral) {
        p.discoverServices([Self.serviceUUID])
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

    /// True P2P Wi-Fi Tier 1 (iOS 26+): Native Wi-Fi Aware via NetworkBrowser.
    /// Requires `com.apple.developer.wifi-aware` entitlement + `_aethermesh._udp` in Info.plist.
    @available(iOS 26.0, macCatalyst 26.0, *)
    func startWifiAwareSubscriber(pairedDevices: [WAPairedDevice]) {
        #if canImport(WiFiAware)
        guard let service = WASubscribableService.allServices["_aethermesh._udp"] else { return }
        let browser = NetworkBrowser(
            for: .wifiAware(.connecting(to: .selected(pairedDevices), from: service))
        )
        Task {
            try? await browser.run { endpoints in
                DispatchQueue.main.async {
                    self.eventSink?(["type": "aware_endpoints", "count": endpoints.count])
                }
            }
        }
        #endif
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
