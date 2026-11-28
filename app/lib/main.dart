import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:permission_handler/permission_handler.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'src/rust/api.dart';
import 'src/rust/frb_generated.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  SystemChrome.setSystemUIOverlayStyle(
    const SystemUiOverlayStyle(
      statusBarColor: Colors.transparent,
      statusBarIconBrightness: Brightness.light,
      systemNavigationBarColor: Color(0xFF0B0F14),
      systemNavigationBarIconBrightness: Brightness.light,
    ),
  );
  await RustLib.init();
  runApp(const AetherMeshApp());
}

class AetherPalette {
  static const bg = Color(0xFF0B0F14);
  static const surface = Color(0xFF121821);
  static const surfaceElevated = Color(0xFF1A2330);
  static const border = Color(0xFF243040);
  static const bleTeal = Color(0xFF2DD4BF);
  static const wifiAmber = Color(0xFFF59E0B);
  static const lanSky = Color(0xFF38BDF8);
  static const torAmethyst = Color(0xFFA855F7);
  static const i2pIndigo = Color(0xFF818CF8);
  static const textPrimary = Color(0xFFF1F5F9);
  static const textMuted = Color(0xFF8B9BB0);
}

/// Maps transport tier (0=BLE, 1=P2P Wi-Fi, 2=LAN, 3=Tor, 4=I2P) to visual badge metadata.
(Color, IconData, String) linkVisualForTier(int tier) => switch (tier) {
      4 => (
          AetherPalette.i2pIndigo,
          Icons.layers_rounded,
          'I2P Garlic · Anonymous',
        ),
      3 => (
          AetherPalette.torAmethyst,
          Icons.security_rounded,
          'Tor v3 · Anonymous',
        ),
      2 => (
          AetherPalette.lanSky,
          Icons.wifi_rounded,
          'Local Wi-Fi · High speed',
        ),
      1 => (
          AetherPalette.wifiAmber,
          Icons.bolt_rounded,
          'Direct P2P Wi-Fi · Routerless',
        ),
      _ => (
          AetherPalette.bleTeal,
          Icons.bluetooth_rounded,
          'Bluetooth LE · Mesh',
        ),
    };

class AetherMeshApp extends StatelessWidget {
  final bool autoBoot;

  const AetherMeshApp({super.key, this.autoBoot = true});

  @override
  Widget build(BuildContext context) {
    final scheme = ColorScheme.fromSeed(
      seedColor: AetherPalette.bleTeal,
      brightness: Brightness.dark,
      surface: AetherPalette.surface,
    );

    return MaterialApp(
      title: 'AetherMesh',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: scheme,
        scaffoldBackgroundColor: AetherPalette.bg,
        splashFactory: InkSparkle.splashFactory,
        dividerColor: AetherPalette.border,
        cardTheme: CardThemeData(
          color: AetherPalette.surface,
          elevation: 0,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(18),
            side: const BorderSide(color: AetherPalette.border, width: 1),
          ),
        ),
        navigationBarTheme: NavigationBarThemeData(
          backgroundColor: AetherPalette.surface,
          indicatorColor: AetherPalette.bleTeal.withValues(alpha: 0.16),
          height: 68,
          labelBehavior: NavigationDestinationLabelBehavior.alwaysShow,
        ),
      ),
      home: MeshShell(autoBoot: autoBoot),
    );
  }
}

class _ChatItem {
  final String from;
  final String channel;
  final String text;
  final int linkTier;
  final DateTime at;
  final bool isMe;

  const _ChatItem({
    required this.from,
    required this.channel,
    required this.text,
    required this.linkTier,
    required this.at,
    required this.isMe,
  });
}

class MeshShell extends StatefulWidget {
  final bool autoBoot;

  const MeshShell({super.key, this.autoBoot = true});

  @override
  State<MeshShell> createState() => _MeshShellState();
}

class _MeshShellState extends State<MeshShell>
    with SingleTickerProviderStateMixin {
  static const _radioMethod = MethodChannel('dev.aethermesh/radio');
  static const _radioEvents = EventChannel('dev.aethermesh/radio_events');

  final _msgController = TextEditingController();
  final _manualIpCtrl = TextEditingController();
  final _scrollController = ScrollController();
  final _messages = <_ChatItem>[];
  final _peers = <String, UiPeer>{};

  late final AnimationController _pulseCtrl;
  StreamSubscription<dynamic>? _radioSub;
  StreamSubscription<UiEvent>? _meshSub;

  int _mobileTab = 0; // 0 = Mesh Chat, 1 = Nearby Peers
  int _peerCount = 0;
  int _lanLinks = 0;
  int _wifiP2pLinks = 0;
  int _torLinks = 0;
  int _i2pLinks = 0;
  int _queuedBundles = 0;

  String _powerMode = 'Balanced';
  String _myAlias = '';
  String? _activePeerId; // null = Nearby Mesh (mesh-wide room)
  String? _statusToast;
  bool _needsRadioPermissions = false;

  bool _torEnabled = true;
  bool _i2pEnabled = false;
  String _torStatusText = 'Starting Tor v3...';
  String _i2pStatusText = 'Disabled · Tap to enable';

  @override
  void initState() {
    super.initState();
    _pulseCtrl = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 3),
    )..repeat();
    _myAlias = 'node-${DateTime.now().millisecondsSinceEpoch % 9000 + 1000}';
    if (widget.autoBoot) {
      unawaited(_bootMesh());
    }
  }

  @override
  void dispose() {
    _radioSub?.cancel();
    _meshSub?.cancel();
    _pulseCtrl.dispose();
    _msgController.dispose();
    _manualIpCtrl.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  Future<String> _resolveDataDir() async {
    if (Platform.isLinux) {
      final xdg = Platform.environment['XDG_DATA_HOME'];
      final home = Platform.environment['HOME'] ?? '.';
      final base = (xdg != null && xdg.isNotEmpty) ? xdg : '$home/.local/share';
      final dir = Directory('$base/aethermesh');
      if (!dir.existsSync()) {
        dir.createSync(recursive: true);
      }
      return dir.path;
    }
    final dir = await getApplicationSupportDirectory();
    return dir.path;
  }

  Future<bool> _ensureMobilePermissions() async {
    if (!Platform.isAndroid) return true;
    final statuses = await <Permission>[
      Permission.bluetoothScan,
      Permission.bluetoothAdvertise,
      Permission.bluetoothConnect,
      Permission.nearbyWifiDevices,
    ].request();
    final granted = statuses.values.every(
      (s) => s.isGranted || s.isLimited,
    );
    if (mounted) {
      setState(() => _needsRadioPermissions = !granted);
    }
    return granted;
  }

  Future<void> _startNativeMobileRadios() async {
    if (!(Platform.isAndroid || Platform.isIOS)) return;
    _radioSub ??= _radioEvents.receiveBroadcastStream().listen((event) {
      if (event is Map && event['type'] == 'ble_rx') {
        final raw = event['bytes'];
        if (raw is Uint8List) {
          unawaited(ingestBleChunk(bytes: raw));
        }
      }
    });
    try {
      await _radioMethod.invokeMethod<bool>('startBle');
      if (mounted) setState(() => _needsRadioPermissions = false);
    } catch (_) {
      if (mounted) setState(() => _needsRadioPermissions = true);
    }
  }

  Future<void> _bootMesh() async {
    final permsOk = await _ensureMobilePermissions();
    if (permsOk) {
      await _startNativeMobileRadios();
    }

    final dataDir = await _resolveDataDir();
    _meshSub = startMesh(
      alias: _myAlias,
      dataDir: dataDir,
      wifiAware: Platform.isAndroid || Platform.isIOS,
      wifiDirectGo:
          Platform.isAndroid || Platform.isWindows || Platform.isLinux,
      enableTor: _torEnabled,
      enableGarlic: _i2pEnabled,
    ).listen((event) async {
      if (!mounted) return;
      switch (event) {
        case UiEvent_PeerUpdated(:final field0):
          setState(() => _peers[field0.idHex] = field0);
        case UiEvent_Message(
            :final fromAlias,
            :final channel,
            :final text,
            :final linkTier,
          ):
          setState(() {
            _messages.add(
              _ChatItem(
                from: fromAlias,
                channel: channel,
                text: text,
                linkTier: linkTier,
                at: DateTime.now(),
                isMe: false,
              ),
            );
          });
          _scrollToBottom();
        case UiEvent_Status(
            :final peers,
            :final lanLinks,
            :final directWifiLinks,
            :final torLinks,
            :final garlicLinks,
            :final queued,
          ):
          setState(() {
            _peerCount = peers;
            _lanLinks = lanLinks;
            _wifiP2pLinks = directWifiLinks;
            _torLinks = torLinks;
            _i2pLinks = garlicLinks;
            _queuedBundles = queued;
          });
        case UiEvent_TorStatus(
            :final ready,
            :final progressPct,
            :final message,
          ):
          setState(() {
            _torStatusText = ready
                ? 'Ready · $_torLinks onion peers'
                : 'Bootstrapping $progressPct% · $message';
          });
        case UiEvent_GarlicStatus(:final ready, :final message):
          setState(() {
            _i2pStatusText =
                ready ? 'Tunnels ready · $_i2pLinks I2P peers' : message;
          });
        case UiEvent_BleOutboundChunk(:final bytes):
          if (Platform.isAndroid || Platform.isIOS) {
            try {
              await _radioMethod.invokeMethod<bool>(
                'bleBroadcast',
                {'chunk': bytes},
              );
            } catch (_) {}
          }
        case UiEvent_WifiJoinCommand(:final ssid, :final passphrase):
          setState(
            () => _statusToast = 'Joining direct Wi-Fi link ($ssid)...',
          );
          try {
            await _radioMethod.invokeMethod<bool>('joinWifi', {
              'ssid': ssid,
              'passphrase': passphrase,
            });
          } catch (_) {}
          if (mounted) setState(() => _statusToast = null);
        case UiEvent_WifiHostCommand():
          if (Platform.isAndroid) {
            try {
              final creds = await _radioMethod
                  .invokeMapMethod<String, dynamic>('startWifiHost');
              if (creds != null) {
                await notifyWifiHostReady(
                  ssid: creds['ssid'] as String? ?? '',
                  passphrase: creds['passphrase'] as String? ?? '',
                  hostIp: creds['host_ip'] as String? ?? '192.168.49.1',
                );
              }
            } catch (_) {}
          }
      }
    });
  }

  int get _activeHeaderTier {
    if (_lanLinks > 0) return 2;
    if (_wifiP2pLinks > 0) return 1;
    if (_torLinks > 0) return 3;
    if (_i2pLinks > 0) return 4;
    return 0;
  }

  String get _headerSubtitle {
    if (_lanLinks > 0) return '$_peerCount nearby · Local Wi-Fi';
    if (_wifiP2pLinks > 0) return '$_peerCount nearby · Direct P2P Wi-Fi';
    if (_torLinks > 0 || _i2pLinks > 0) {
      return '$_peerCount peers · Anonymous Mesh';
    }
    return '$_peerCount nearby · BLE Mesh · $_powerMode';
  }

  void _scrollToBottom() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scrollController.hasClients) {
        unawaited(
          _scrollController.animateTo(
            _scrollController.position.maxScrollExtent,
            duration: const Duration(milliseconds: 220),
            curve: Curves.easeOutCubic,
          ),
        );
      }
    });
  }

  Future<void> _send() async {
    final text = _msgController.text.trim();
    if (text.isEmpty) return;
    HapticFeedback.lightImpact();
    _msgController.clear();
    final targetPeer = _activePeerId;
    final channel = targetPeer ?? 'nearby';

    setState(() {
      _messages.add(
        _ChatItem(
          from: 'You',
          channel: channel,
          text: text,
          linkTier: _activeHeaderTier,
          at: DateTime.now(),
          isMe: true,
        ),
      );
    });
    _scrollToBottom();

    if (!widget.autoBoot) return;
    try {
      if (targetPeer != null) {
        await sendDirectMessage(peerIdHex: targetPeer, text: text);
      } else {
        await sendBroadcast(channel: 'nearby', text: text);
      }
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Queued locally ($e)')),
      );
    }
  }

  Future<void> _showMyInviteQrDialog() async {
    String uri;
    try {
      uri = widget.autoBoot
          ? await getMyInviteUri()
          : 'aether://0000000000000000000000000000000000000000000000000000000000000000?alias=$_myAlias';
    } catch (e) {
      uri = 'Unavailable: $e';
    }
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AetherPalette.surface,
        title: const Text('My Mesh Card'),
        content: SizedBox(
          width: 280,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: Colors.white,
                  borderRadius: BorderRadius.circular(18),
                ),
                child: QrImageView(
                  data: uri,
                  size: 210,
                  backgroundColor: Colors.white,
                ),
              ),
              const SizedBox(height: 14),
              Text(
                uri,
                maxLines: 3,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 11,
                  fontFamily: 'monospace',
                  color: AetherPalette.textMuted,
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Close'),
          ),
          FilledButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: uri));
              if (ctx.mounted) Navigator.pop(ctx);
              if (mounted) {
                ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('Mesh invite URI copied')),
                );
              }
            },
            icon: const Icon(Icons.copy_rounded, size: 18),
            label: const Text('Copy URI'),
          ),
        ],
      ),
    );
  }

  Future<void> _openAddRemotePeerDialog() async {
    final ctrl = TextEditingController();
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AetherPalette.surface,
        title: const Text('Add Remote Peer'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Paste an aether:// invite card, a Tor v3 .onion address, or an I2P .b32.i2p address.',
              style: TextStyle(fontSize: 13, color: AetherPalette.textMuted),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: ctrl,
              minLines: 2,
              maxLines: 4,
              decoration: InputDecoration(
                hintText: 'aether://... or xyz.onion',
                filled: true,
                fillColor: AetherPalette.surfaceElevated,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(14),
                  borderSide: BorderSide.none,
                ),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: AetherPalette.torAmethyst,
              foregroundColor: Colors.white,
            ),
            onPressed: () async {
              final input = ctrl.text.trim();
              if (input.isEmpty) return;
              if (widget.autoBoot) {
                try {
                  await addInternetPeer(uriOrAddress: input);
                } catch (e) {
                  if (mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('Could not add peer: $e')),
                    );
                  }
                }
              }
              if (ctx.mounted) Navigator.pop(ctx);
            },
            child: const Text('Connect'),
          ),
        ],
      ),
    );
    ctrl.dispose();
  }

  void _openRadioSheet() {
    HapticFeedback.selectionClick();
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: AetherPalette.surface,
      showDragHandle: true,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(26)),
      ),
      builder: (ctx) {
        return StatefulBuilder(
          builder: (ctx, setSheetState) {
            return SafeArea(
              child: SingleChildScrollView(
                padding: EdgeInsets.fromLTRB(
                  20,
                  4,
                  20,
                  24 + MediaQuery.viewInsetsOf(ctx).bottom,
                ),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Radio Power & Overlays',
                      style:
                          TextStyle(fontSize: 18, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    const Text(
                      'Balances Bluetooth discovery cadence, router LAN speed, and anonymous internet relays.',
                      style: TextStyle(
                        color: AetherPalette.textMuted,
                        fontSize: 13,
                      ),
                    ),
                    const SizedBox(height: 16),
                    for (final option in const [
                      ('Eco', 'Low battery · Slow BLE scan', Icons.eco_rounded),
                      (
                        'Balanced',
                        'Smart BLE + on-demand P2P Wi-Fi',
                        Icons.tune_rounded,
                      ),
                      (
                        'Boost',
                        'Continuous scan + fast relay hopping',
                        Icons.bolt_rounded,
                      ),
                    ])
                      Padding(
                        padding: const EdgeInsets.only(bottom: 10),
                        child: _TouchOptionTile(
                          title: option.$1,
                          subtitle: option.$2,
                          icon: option.$3,
                          selected: _powerMode == option.$1,
                          onTap: () {
                            HapticFeedback.selectionClick();
                            setState(() => _powerMode = option.$1);
                            setSheetState(() {});
                            if (widget.autoBoot) {
                              unawaited(setPowerMode(mode: option.$1));
                            }
                          },
                        ),
                      ),
                    const Divider(height: 24),
                    const Text(
                      'Internet Mesh Overlays',
                      style:
                          TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 10),
                    SwitchListTile(
                      contentPadding:
                          const EdgeInsets.symmetric(horizontal: 12),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                      tileColor: AetherPalette.surfaceElevated,
                      secondary: const Icon(
                        Icons.security_rounded,
                        color: AetherPalette.torAmethyst,
                      ),
                      title: const Text(
                        'Tor v3 Network',
                        style: TextStyle(fontWeight: FontWeight.w600),
                      ),
                      subtitle: Text(
                        _torStatusText,
                        style: const TextStyle(
                          fontSize: 12,
                          color: AetherPalette.textMuted,
                        ),
                      ),
                      value: _torEnabled,
                      onChanged: (v) {
                        HapticFeedback.selectionClick();
                        setState(() {
                          _torEnabled = v;
                          _torStatusText = v
                              ? 'Bootstrapping Tor v3...'
                              : 'Disabled · Local only';
                        });
                        setSheetState(() {});
                        if (widget.autoBoot) {
                          unawaited(setTorEnabled(enabled: v));
                        }
                      },
                    ),
                    const SizedBox(height: 8),
                    SwitchListTile(
                      contentPadding:
                          const EdgeInsets.symmetric(horizontal: 12),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                      tileColor: AetherPalette.surfaceElevated,
                      secondary: const Icon(
                        Icons.layers_rounded,
                        color: AetherPalette.i2pIndigo,
                      ),
                      title: const Text(
                        'I2P Garlic Network',
                        style: TextStyle(fontWeight: FontWeight.w600),
                      ),
                      subtitle: Text(
                        _i2pStatusText,
                        style: const TextStyle(
                          fontSize: 12,
                          color: AetherPalette.textMuted,
                        ),
                      ),
                      value: _i2pEnabled,
                      onChanged: (v) {
                        HapticFeedback.selectionClick();
                        setState(() {
                          _i2pEnabled = v;
                          _i2pStatusText = v
                              ? 'Bootstrapping I2P tunnels...'
                              : 'Disabled · Tap to enable';
                        });
                        setSheetState(() {});
                        if (widget.autoBoot) {
                          unawaited(setGarlicEnabled(enabled: v));
                        }
                      },
                    ),
                    const SizedBox(height: 12),
                    Row(
                      children: [
                        Expanded(
                          child: FilledButton.tonalIcon(
                            style: FilledButton.styleFrom(
                              minimumSize: const Size.fromHeight(52),
                            ),
                            onPressed: _showMyInviteQrDialog,
                            icon: const Icon(Icons.qr_code_2_rounded),
                            label: const Text('My Mesh Card'),
                          ),
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: FilledButton.icon(
                            style: FilledButton.styleFrom(
                              minimumSize: const Size.fromHeight(52),
                              backgroundColor: AetherPalette.torAmethyst,
                              foregroundColor: Colors.white,
                            ),
                            onPressed: _openAddRemotePeerDialog,
                            icon: const Icon(Icons.person_add_alt_1_rounded),
                            label: const Text('Add Peer'),
                          ),
                        ),
                      ],
                    ),
                    const Divider(height: 24),
                    Row(
                      children: [
                        Expanded(
                          child: TextField(
                            controller: _manualIpCtrl,
                            keyboardType: TextInputType.url,
                            decoration: InputDecoration(
                              hintText: 'Direct LAN IP (e.g. 192.168.1.42)',
                              isDense: true,
                              filled: true,
                              fillColor: AetherPalette.surfaceElevated,
                              border: OutlineInputBorder(
                                borderRadius: BorderRadius.circular(14),
                                borderSide: BorderSide.none,
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        FilledButton.tonal(
                          style: FilledButton.styleFrom(
                            minimumSize: const Size(64, 48),
                          ),
                          onPressed: () async {
                            final ip = _manualIpCtrl.text.trim();
                            if (ip.isEmpty) return;
                            HapticFeedback.selectionClick();
                            if (widget.autoBoot) {
                              await connectManualPeer(addr: ip);
                            }
                            _manualIpCtrl.clear();
                            if (ctx.mounted) Navigator.pop(ctx);
                          },
                          child: const Text('Join'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 14),
                    Row(
                      children: [
                        const Icon(
                          Icons.fingerprint_rounded,
                          size: 16,
                          color: AetherPalette.textMuted,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            'Local identity: $_myAlias · $_queuedBundles queued relays',
                            style: const TextStyle(
                              color: AetherPalette.textMuted,
                              fontSize: 12,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            );
          },
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final isDesktop = MediaQuery.sizeOf(context).width >= 760;
    final (headerColor, headerIcon, _) = linkVisualForTier(_activeHeaderTier);

    return Scaffold(
      appBar: AppBar(
        backgroundColor: AetherPalette.bg,
        surfaceTintColor: Colors.transparent,
        toolbarHeight: 64,
        titleSpacing: 16,
        title: Row(
          children: [
            _AmbientMeshPulse(controller: _pulseCtrl, color: headerColor),
            const SizedBox(width: 12),
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  _activePeerId == null
                      ? 'Nearby Mesh'
                      : (_peers[_activePeerId]?.alias ?? 'Peer'),
                  style: const TextStyle(
                    fontSize: 17,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Text(
                  _headerSubtitle,
                  style: const TextStyle(
                    fontSize: 12,
                    color: AetherPalette.textMuted,
                  ),
                ),
              ],
            ),
          ],
        ),
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: IconButton.filledTonal(
              tooltip: 'Radio power & overlays',
              style: IconButton.styleFrom(
                minimumSize: const Size(48, 48),
                backgroundColor: AetherPalette.surfaceElevated,
              ),
              onPressed: _openRadioSheet,
              icon: Icon(headerIcon, color: headerColor),
            ),
          ),
        ],
      ),
      body: Column(
        children: [
          if (_needsRadioPermissions)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
              color: AetherPalette.bleTeal.withValues(alpha: 0.14),
              child: Row(
                children: [
                  const Icon(
                    Icons.bluetooth_rounded,
                    color: AetherPalette.bleTeal,
                  ),
                  const SizedBox(width: 12),
                  const Expanded(
                    child: Text(
                      'Allow Bluetooth & Nearby Wi-Fi so AetherMesh can discover devices offline. No GPS data is collected.',
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton.tonal(
                    onPressed: () async {
                      if (await _ensureMobilePermissions()) {
                        await _startNativeMobileRadios();
                      }
                    },
                    child: const Text('Allow'),
                  ),
                ],
              ),
            ),
          if (_statusToast != null)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              color: AetherPalette.wifiAmber.withValues(alpha: 0.14),
              child: Row(
                children: [
                  const SizedBox(
                    width: 14,
                    height: 14,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: AetherPalette.wifiAmber,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      _statusToast!,
                      style: const TextStyle(
                        fontSize: 13,
                        color: AetherPalette.wifiAmber,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          Expanded(
            child: isDesktop
                ? Row(
                    children: [
                      SizedBox(
                        width: 300,
                        child: Container(
                          decoration: const BoxDecoration(
                            border: Border(
                              right: BorderSide(color: AetherPalette.border),
                            ),
                          ),
                          child: _buildPeerList(isDesktop: true),
                        ),
                      ),
                      Expanded(child: _buildChatPane()),
                    ],
                  )
                : AnimatedSwitcher(
                    duration: const Duration(milliseconds: 220),
                    child: _mobileTab == 0
                        ? _buildChatPane()
                        : _buildPeerList(isDesktop: false),
                  ),
          ),
        ],
      ),
      bottomNavigationBar: isDesktop
          ? null
          : NavigationBar(
              selectedIndex: _mobileTab,
              onDestinationSelected: (idx) {
                HapticFeedback.selectionClick();
                setState(() => _mobileTab = idx);
              },
              destinations: [
                const NavigationDestination(
                  icon: Icon(Icons.forum_outlined),
                  selectedIcon: Icon(Icons.forum_rounded),
                  label: 'Mesh',
                ),
                NavigationDestination(
                  icon: Badge(
                    isLabelVisible: _peerCount > 0,
                    label: Text('$_peerCount'),
                    child: const Icon(Icons.hub_outlined),
                  ),
                  selectedIcon: Badge(
                    isLabelVisible: _peerCount > 0,
                    label: Text('$_peerCount'),
                    child: const Icon(Icons.hub_rounded),
                  ),
                  label: 'Nearby',
                ),
              ],
            ),
    );
  }

  Widget _buildPeerList({required bool isDesktop}) {
    final peers = _peers.values.toList();
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        _PeerCard(
          title: 'Nearby Mesh',
          subtitle: 'All reachable peers (multi-hop)',
          accent: linkVisualForTier(_activeHeaderTier).$1,
          selected: _activePeerId == null,
          leadingIcon: Icons.public_rounded,
          onTap: () {
            HapticFeedback.selectionClick();
            setState(() {
              _activePeerId = null;
              if (!isDesktop) _mobileTab = 0;
            });
          },
        ),
        const SizedBox(height: 16),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
          child: Text(
            'PEERS (${peers.length})',
            style: const TextStyle(
              fontSize: 11,
              letterSpacing: 1.1,
              fontWeight: FontWeight.w600,
              color: AetherPalette.textMuted,
            ),
          ),
        ),
        if (peers.isEmpty)
          Container(
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              color: AetherPalette.surface,
              borderRadius: BorderRadius.circular(18),
              border: Border.all(color: AetherPalette.border),
            ),
            child: const Column(
              children: [
                Icon(
                  Icons.bluetooth_searching_rounded,
                  size: 32,
                  color: AetherPalette.textMuted,
                ),
                SizedBox(height: 10),
                Text(
                  'Listening for nearby devices',
                  style: TextStyle(fontWeight: FontWeight.w500),
                ),
                SizedBox(height: 4),
                Text(
                  'Open AetherMesh on another phone or PC — works offline over BLE/Wi-Fi, on any router, or globally over Tor & I2P.',
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 12,
                    color: AetherPalette.textMuted,
                  ),
                ),
              ],
            ),
          ),
        for (final peer in peers)
          Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: _buildPeerTile(peer, isDesktop),
          ),
      ],
    );
  }

  Widget _buildPeerTile(UiPeer peer, bool isDesktop) {
    final (accent, icon, label) = linkVisualForTier(peer.linkTier);
    return _PeerCard(
      title: peer.alias,
      subtitle: label,
      accent: accent,
      selected: _activePeerId == peer.idHex,
      leadingIcon: icon,
      trailing: peer.linkTier == 0
          ? IconButton(
              tooltip: 'Fast Transfer (Direct Wi-Fi)',
              onPressed: () async {
                HapticFeedback.selectionClick();
                if (widget.autoBoot) {
                  await requestWifiUpgrade(peerIdHex: peer.idHex);
                }
              },
              icon: const Icon(
                Icons.bolt_rounded,
                color: AetherPalette.wifiAmber,
              ),
            )
          : null,
      onTap: () {
        HapticFeedback.selectionClick();
        setState(() {
          _activePeerId = peer.idHex;
          if (!isDesktop) _mobileTab = 0;
        });
      },
    );
  }

  Widget _buildChatPane() {
    final activeChannel = _activePeerId ?? 'nearby';
    final visible = _messages
        .where(
          (m) => _activePeerId == null
              ? m.channel == 'nearby'
              : m.channel == activeChannel,
        )
        .toList();

    return Column(
      children: [
        Expanded(
          child: visible.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(32),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Container(
                          width: 68,
                          height: 68,
                          decoration: BoxDecoration(
                            color:
                                AetherPalette.bleTeal.withValues(alpha: 0.12),
                            shape: BoxShape.circle,
                          ),
                          child: const Icon(
                            Icons.offline_bolt_rounded,
                            size: 34,
                            color: AetherPalette.bleTeal,
                          ),
                        ),
                        const SizedBox(height: 16),
                        const Text(
                          'Zero-infrastructure mesh ready',
                          style: TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 6),
                        const Text(
                          'Messages hop across BLE, direct P2P Wi-Fi, local routers, and anonymous Tor / I2P overlays automatically.',
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            fontSize: 13,
                            color: AetherPalette.textMuted,
                          ),
                        ),
                      ],
                    ),
                  ),
                )
              : ListView.builder(
                  controller: _scrollController,
                  padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
                  itemCount: visible.length,
                  itemBuilder: (_, i) => _MessageBubble(item: visible[i]),
                ),
        ),
        SafeArea(
          top: false,
          child: Container(
            padding: const EdgeInsets.fromLTRB(14, 10, 14, 12),
            decoration: const BoxDecoration(
              color: AetherPalette.surface,
              border: Border(top: BorderSide(color: AetherPalette.border)),
            ),
            child: Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _msgController,
                    textInputAction: TextInputAction.send,
                    onSubmitted: (_) => _send(),
                    minLines: 1,
                    maxLines: 4,
                    style: const TextStyle(fontSize: 15),
                    decoration: InputDecoration(
                      hintText: _activePeerId == null
                          ? 'Message nearby mesh...'
                          : 'Encrypted direct message...',
                      hintStyle:
                          const TextStyle(color: AetherPalette.textMuted),
                      filled: true,
                      fillColor: AetherPalette.surfaceElevated,
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 18,
                        vertical: 14,
                      ),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(26),
                        borderSide: BorderSide.none,
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                SizedBox(
                  width: 52,
                  height: 52,
                  child: FilledButton(
                    style: FilledButton.styleFrom(
                      padding: EdgeInsets.zero,
                      shape: const CircleBorder(),
                      backgroundColor: AetherPalette.bleTeal,
                      foregroundColor: AetherPalette.bg,
                    ),
                    onPressed: _send,
                    child: const Icon(Icons.arrow_upward_rounded, size: 24),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _MessageBubble extends StatelessWidget {
  final _ChatItem item;

  const _MessageBubble({required this.item});

  @override
  Widget build(BuildContext context) {
    final (accent, icon, _) = linkVisualForTier(item.linkTier);
    final bg =
        item.isMe ? const Color(0xFF0F3D3E) : AetherPalette.surfaceElevated;
    final border = item.isMe
        ? AetherPalette.bleTeal.withValues(alpha: 0.35)
        : AetherPalette.border;

    return Align(
      alignment: item.isMe ? Alignment.centerRight : Alignment.centerLeft,
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxWidth: math.min(MediaQuery.sizeOf(context).width * 0.78, 520),
        ),
        child: Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.symmetric(horizontal: 15, vertical: 11),
          decoration: BoxDecoration(
            color: bg,
            borderRadius: BorderRadius.only(
              topLeft: const Radius.circular(18),
              topRight: const Radius.circular(18),
              bottomLeft: Radius.circular(item.isMe ? 18 : 6),
              bottomRight: Radius.circular(item.isMe ? 6 : 18),
            ),
            border: Border.all(color: border),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    item.from,
                    style: const TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                      color: AetherPalette.textMuted,
                    ),
                  ),
                  const SizedBox(width: 6),
                  Icon(icon, size: 12, color: accent),
                ],
              ),
              const SizedBox(height: 4),
              Text(
                item.text,
                style: const TextStyle(fontSize: 15, height: 1.35),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _PeerCard extends StatelessWidget {
  final String title;
  final String subtitle;
  final Color accent;
  final bool selected;
  final IconData leadingIcon;
  final Widget? trailing;
  final VoidCallback onTap;

  const _PeerCard({
    required this.title,
    required this.subtitle,
    required this.accent,
    required this.selected,
    required this.leadingIcon,
    required this.onTap,
    this.trailing,
  });

  @override
  Widget build(BuildContext context) {
    return Material(
      color: selected ? accent.withValues(alpha: 0.14) : AetherPalette.surface,
      borderRadius: BorderRadius.circular(18),
      child: InkWell(
        borderRadius: BorderRadius.circular(18),
        onTap: onTap,
        child: Container(
          constraints: const BoxConstraints(minHeight: 64),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(18),
            border: Border.all(
              color: selected
                  ? accent.withValues(alpha: 0.6)
                  : AetherPalette.border,
            ),
          ),
          child: Row(
            children: [
              CircleAvatar(
                radius: 20,
                backgroundColor: accent.withValues(alpha: 0.15),
                child: Icon(leadingIcon, color: accent, size: 20),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      style: const TextStyle(
                        fontWeight: FontWeight.w600,
                        fontSize: 15,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      subtitle,
                      style: const TextStyle(
                        fontSize: 12,
                        color: AetherPalette.textMuted,
                      ),
                    ),
                  ],
                ),
              ),
              if (trailing != null) trailing!,
            ],
          ),
        ),
      ),
    );
  }
}

class _TouchOptionTile extends StatelessWidget {
  final String title;
  final String subtitle;
  final IconData icon;
  final bool selected;
  final VoidCallback onTap;

  const _TouchOptionTile({
    required this.title,
    required this.subtitle,
    required this.icon,
    required this.selected,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return Material(
      color: selected
          ? AetherPalette.bleTeal.withValues(alpha: 0.14)
          : AetherPalette.surfaceElevated,
      borderRadius: BorderRadius.circular(16),
      child: InkWell(
        borderRadius: BorderRadius.circular(16),
        onTap: onTap,
        child: Container(
          constraints: const BoxConstraints(minHeight: 60),
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(16),
            border: Border.all(
              color: selected ? AetherPalette.bleTeal : AetherPalette.border,
            ),
          ),
          child: Row(
            children: [
              Icon(
                icon,
                color:
                    selected ? AetherPalette.bleTeal : AetherPalette.textMuted,
              ),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      style: const TextStyle(
                        fontWeight: FontWeight.w600,
                        fontSize: 15,
                      ),
                    ),
                    Text(
                      subtitle,
                      style: const TextStyle(
                        fontSize: 12,
                        color: AetherPalette.textMuted,
                      ),
                    ),
                  ],
                ),
              ),
              if (selected)
                const Icon(
                  Icons.check_circle_rounded,
                  color: AetherPalette.bleTeal,
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class _AmbientMeshPulse extends StatelessWidget {
  final AnimationController controller;
  final Color color;

  const _AmbientMeshPulse({required this.controller, required this.color});

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: 28,
      height: 28,
      child: AnimatedBuilder(
        animation: controller,
        builder: (_, __) {
          final t = controller.value;
          return Stack(
            alignment: Alignment.center,
            children: [
              Container(
                width: 10 + 18 * t,
                height: 10 + 18 * t,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  border: Border.all(
                    color: color.withValues(alpha: (1 - t) * 0.7),
                    width: 1.8,
                  ),
                ),
              ),
              Container(
                width: 10,
                height: 10,
                decoration: BoxDecoration(color: color, shape: BoxShape.circle),
              ),
            ],
          );
        },
      ),
    );
  }
}
