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

/// Outcome of evaluating Android runtime permissions after a check or OS request.
class AndroidPermissionOutcome {
  final bool granted;
  final bool shouldOpenSettings;
  final List<Permission> missingRequired;
  final String? detail;

  const AndroidPermissionOutcome({
    required this.granted,
    required this.shouldOpenSettings,
    required this.missingRequired,
    this.detail,
  });
}

/// Maps a Flutter `Permission` to the Android manifest permission key reported by `RadioBridge`.
String androidManifestNameForPermission(Permission p) {
  if (p == Permission.bluetoothScan) return 'BLUETOOTH_SCAN';
  if (p == Permission.bluetoothAdvertise) return 'BLUETOOTH_ADVERTISE';
  if (p == Permission.bluetoothConnect) return 'BLUETOOTH_CONNECT';
  if (p == Permission.nearbyWifiDevices) return 'NEARBY_WIFI_DEVICES';
  if (p == Permission.notification) return 'POST_NOTIFICATIONS';
  if (p == Permission.locationWhenInUse) return 'ACCESS_FINE_LOCATION';
  return p.toString().replaceFirst('Permission.', '');
}

/// Pure, deterministic resolver for Android runtime permission results.
///
/// Prevents the "Allow button does nothing" silent no-op trap: if an OS permission
/// request returns denied immediately (< 250 ms) with no rationale available, or after
/// repeated denied attempts, escalates directly to App Settings instead of silently looping.
AndroidPermissionOutcome resolveAndroidPermissionOutcome({
  required int sdkInt,
  required List<Permission> requiredPermissions,
  required Map<Permission, PermissionStatus> statuses,
  required bool requestedFromOs,
  int elapsedMs = 0,
  int requestAttempts = 0,
  Map<String, bool> nativeRationale = const {},
}) {
  final missing = <Permission>[];
  var anyPermDenied = false;
  var anyRationale = false;

  for (final p in requiredPermissions) {
    final st = statuses[p] ?? PermissionStatus.denied;
    if (!(st.isGranted || st.isLimited)) {
      missing.add(p);
      if (st.isPermanentlyDenied || st.isRestricted) {
        anyPermDenied = true;
      }
      final key = androidManifestNameForPermission(p);
      if (nativeRationale[key] == true) {
        anyRationale = true;
      }
    }
  }

  final granted = missing.isEmpty;
  final silentOsSuppression = requestedFromOs &&
      !granted &&
      !anyRationale &&
      (elapsedMs < 250 || requestAttempts >= 2);
  final shouldOpenSettings = !granted && (anyPermDenied || silentOsSuppression);

  final detail = granted
      ? null
      : 'Missing (API $sdkInt): '
          '${missing.map((p) => p.toString().replaceFirst('Permission.', '')).join(', ')}'
          '${shouldOpenSettings ? ' · open App Settings to grant' : ''}';

  return AndroidPermissionOutcome(
    granted: granted,
    shouldOpenSettings: shouldOpenSettings,
    missingRequired: missing,
    detail: detail,
  );
}

/// Returns the required and optional Android runtime permissions for a given API level (`Build.VERSION.SDK_INT`).
///
/// Prevents requesting API-33+ permissions (such as `NEARBY_WIFI_DEVICES`) on Android 12 (API 31/32)
/// or API-31+ Bluetooth runtime permissions on Android <= 11, where `permission_handler` otherwise
/// returns `denied` without displaying a system dialog.
({List<Permission> required, List<Permission> optional})
    androidPermissionSpecForSdk(int sdkInt) {
  if (sdkInt >= 33) {
    return (
      required: const [
        Permission.bluetoothScan,
        Permission.bluetoothAdvertise,
        Permission.bluetoothConnect,
      ],
      optional: const [
        Permission.nearbyWifiDevices,
        Permission.notification,
      ],
    );
  }
  if (sdkInt >= 31) {
    return (
      required: const [
        Permission.bluetoothScan,
        Permission.bluetoothAdvertise,
        Permission.bluetoothConnect,
      ],
      optional: const [
        Permission.locationWhenInUse,
      ],
    );
  }
  return (
    required: const [Permission.locationWhenInUse],
    optional: const [],
  );
}

/// Maps a seed string (peer id, alias, or profile name) to a stable, legible accent color.
Color avatarColorForSeed(String seed) {
  const palette = <Color>[
    Color(0xFF0D9488), // teal
    Color(0xFF0284C7), // sky
    Color(0xFF7C3AED), // violet
    Color(0xFFD97706), // amber
    Color(0xFFDB2777), // rose
    Color(0xFF059669), // emerald
    Color(0xFF4F46E5), // indigo
    Color(0xFFEA580C), // orange
  ];
  var hash = 2166136261;
  for (final code in seed.codeUnits) {
    hash ^= code;
    hash = (hash * 16777619) & 0x7fffffff;
  }
  return palette[hash % palette.length];
}

/// Computes 1-2 uppercase initials for an avatar fallback badge.
String avatarInitials(String label) {
  final trimmed = label.trim();
  if (trimmed.isEmpty) return '?';
  final parts =
      trimmed.split(RegExp(r'[\s_\-]+')).where((p) => p.isNotEmpty).toList();
  if (parts.length >= 2) {
    return '${parts[0][0]}${parts[1][0]}'.toUpperCase();
  }
  final clean = parts.isNotEmpty ? parts[0] : trimmed;
  return clean.substring(0, math.min(2, clean.length)).toUpperCase();
}

/// Validates a local profile slug (`[a-zA-Z0-9_-]{1,48}`).
bool isValidProfileSlug(String slug) =>
    RegExp(r'^[a-zA-Z0-9_-]{1,48}$').hasMatch(slug);

/// Normalizes incoming message channels so Noise-XX direct messages ALWAYS route into the
/// sender's DM conversation thread (`fromIdHex`), even if a peer sends our own NodeId or `'dm'`.
String resolveIncomingMessageChannel({
  required String fromIdHex,
  required String channel,
  String? myNodeIdHex,
}) {
  final ch = channel.trim();
  final sender = fromIdHex.trim();
  if (sender.isEmpty) return ch.isEmpty ? 'nearby' : ch;
  if (ch == 'dm' || ch == sender) return sender;
  if (myNodeIdHex != null &&
      myNodeIdHex.isNotEmpty &&
      ch.toLowerCase() == myNodeIdHex.toLowerCase()) {
    return sender;
  }
  if (RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(ch)) {
    return sender;
  }
  return ch.isEmpty ? 'nearby' : ch;
}

class _LogEntry {
  final DateTime at;
  final String level;
  final String source;
  final String message;

  const _LogEntry({
    required this.at,
    required this.level,
    required this.source,
    required this.message,
  });

  String formatLine() {
    final hh = at.hour.toString().padLeft(2, '0');
    final mm = at.minute.toString().padLeft(2, '0');
    final ss = at.second.toString().padLeft(2, '0');
    final ms = at.millisecond.toString().padLeft(3, '0');
    return '[$hh:$mm:$ss.$ms] [$level] [$source] $message';
  }
}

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
  final String? senderIdHex;
  final String channel;
  final String text;
  final int linkTier;
  final DateTime at;
  final bool isMe;

  const _ChatItem({
    required this.from,
    this.senderIdHex,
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
    with SingleTickerProviderStateMixin, WidgetsBindingObserver {
  static const _radioMethod = MethodChannel('dev.aethermesh/radio');
  static const _radioEvents = EventChannel('dev.aethermesh/radio_events');
  static const _mediaMethod = MethodChannel('dev.aethermesh/media');
  static const _maxLogs = 1000;

  final _msgController = TextEditingController();
  final _manualIpCtrl = TextEditingController();
  final _scrollController = ScrollController();
  final _messages = <_ChatItem>[];
  final _peers = <String, UiPeer>{};
  final _savedPeerAliases = <String, String>{};
  final _unreadCounts = <String, int>{};
  final _avatarCache = <String, MemoryImage>{};
  final _peerAvatarHashes = <String, String>{};
  final _logs = <_LogEntry>[];
  final _logVersion = ValueNotifier<int>(0);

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
  String? _myNodeIdHex;
  String? _baseDataDir;
  String? _dataDir;
  String? _activeProfileName;
  String? _ownAvatarHash;
  MemoryImage? _ownAvatarImage;
  List<UiProfile> _profiles = const [];
  String? _activePeerId; // null = Nearby Mesh (mesh-wide room)
  String? _statusToast;
  bool _needsRadioPermissions = false;
  bool _permissionsPermanentlyDenied = false;
  bool _requestingPermissions = false;
  int _permissionRequestAttempts = 0;
  String? _permissionDetail;
  int _androidSdkInt = 31;
  bool _btSupported = true;
  bool _btEnabled = true;
  bool _locationEnabled = true;
  bool _verboseLogs = true;
  String _logLevelFilter = 'ALL';
  Map<String, bool> _nativeRationale = const {};
  String _platformSummary = '';

  bool _torEnabled = true;
  bool _i2pEnabled = false;
  String _torStatusText = 'Starting Tor v3...';
  String _i2pStatusText = 'Disabled · Tap to enable';

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _pulseCtrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1200),
      value: 1, // at rest: only the solid dot is painted
    );
    _myAlias = 'node-${DateTime.now().millisecondsSinceEpoch % 9000 + 1000}';
    _addLog('INFO', 'ui', 'AetherMesh UI initialized (alias=$_myAlias)');
    if (widget.autoBoot) {
      unawaited(_bootMesh());
    }
  }

  /// One ripple per real mesh event. A perpetual `repeat()` here forces a full-rate redraw of
  /// the screen for as long as the app is open, which is a whole core and the battery.
  void _pulse() => unawaited(_pulseCtrl.forward(from: 0));

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && widget.autoBoot) {
      unawaited(triggerBeacon().catchError((_) {}));
      if (Platform.isAndroid) {
        if (_needsRadioPermissions || !_btEnabled || !_locationEnabled) {
          _addLog(
            'INFO',
            'perms',
            'App resumed; re-checking Android permissions & radio toggles',
          );
          unawaited(_recheckPermissionsAfterResume());
        } else {
          unawaited(
            _radioMethod
                .invokeMethod<dynamic>('startBle')
                .catchError((_) => null),
          );
        }
      }
    }
  }

  Future<void> _recheckPermissionsAfterResume() async {
    final granted = await _ensureMobilePermissions(requestFromOs: false);
    if (granted) {
      await _startNativeMobileRadios();
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _radioSub?.cancel();
    _meshSub?.cancel();
    _pulseCtrl.dispose();
    _msgController.dispose();
    _manualIpCtrl.dispose();
    _scrollController.dispose();
    _logVersion.dispose();
    super.dispose();
  }

  void _addLog(
    String level,
    String source,
    String message, {
    bool forwardToNative = true,
  }) {
    final normalized = level.toUpperCase();
    if (!_verboseLogs && (normalized == 'DEBUG' || normalized == 'TRACE')) {
      return;
    }
    final entry = _LogEntry(
      at: DateTime.now(),
      level: normalized,
      source: source,
      message: message,
    );
    _logs.add(entry);
    if (_logs.length > _maxLogs) {
      _logs.removeAt(0);
    }
    _logVersion.value++;
    debugPrint('AetherMesh ${entry.formatLine()}');
    if (forwardToNative && Platform.isAndroid && source != 'android') {
      unawaited(
        _radioMethod.invokeMethod<bool>('logFromDart', {
          'level': normalized,
          'source': source,
          'msg': message,
        }).catchError((_) => false),
      );
    }
  }

  /// Keeps the human-readable alias stable across launches. It used to be re-rolled from the
  /// clock on every start, so one persistent identity appeared under a new name after each restart.
  String _loadOrCreateAlias(String dataDir) {
    try {
      final file = File('$dataDir/alias.txt');
      if (file.existsSync()) {
        final saved = file.readAsStringSync().trim();
        if (saved.isNotEmpty) return saved;
      }
      file.writeAsStringSync(_myAlias);
    } catch (e) {
      _addLog('WARN', 'ui', 'Could not persist alias: $e');
    }
    return _myAlias;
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

  Future<void> _probeAndroidPlatform() async {
    if (!Platform.isAndroid) {
      _platformSummary = Platform.operatingSystem;
      return;
    }
    try {
      final info = await _radioMethod
          .invokeMapMethod<String, dynamic>('getPlatformInfo');
      if (info != null) {
        _androidSdkInt = (info['sdkInt'] as int?) ?? 31;
        final device = info['device'] as String? ?? 'Android';
        final release = info['release'] as String? ?? '?';
        final btSupported = info['btSupported'] != false;
        final btEnabled = info['btEnabled'] == true;
        final locationEnabled = info['locationEnabled'] != false;
        final aware = info['wifiAwareAvailable'] == true;
        final rawRationale = info['rationale'];
        final rationaleMap = <String, bool>{};
        if (rawRationale is Map) {
          for (final entry in rawRationale.entries) {
            rationaleMap[entry.key.toString()] = entry.value == true;
          }
        }
        _nativeRationale = rationaleMap;
        _platformSummary =
            '$device · Android $release (API $_androidSdkInt) · BT=${btEnabled ? "on" : "off"} · Loc=${locationEnabled ? "on" : "off"} · Aware=$aware';
        if (mounted) {
          setState(() {
            _btSupported = btSupported;
            _btEnabled = btEnabled;
            _locationEnabled = locationEnabled;
          });
        } else {
          _btSupported = btSupported;
          _btEnabled = btEnabled;
          _locationEnabled = locationEnabled;
        }
        _addLog('INFO', 'android', 'Platform probe: $_platformSummary');
        _addLog('DEBUG', 'perms',
            'Native checkSelfPermission: ${info['permissions']}');
        _addLog('DEBUG', 'perms', 'Native rationale: $rationaleMap');
      }
    } catch (e) {
      _addLog('WARN', 'android', 'getPlatformInfo failed: $e');
    }
  }

  Future<bool> _ensureMobilePermissions({bool requestFromOs = true}) async {
    if (!Platform.isAndroid) return true;
    await _probeAndroidPlatform();
    final spec = androidPermissionSpecForSdk(_androidSdkInt);
    final all = [...spec.required, ...spec.optional];

    final sw = Stopwatch()..start();
    Map<Permission, PermissionStatus> statuses;
    try {
      if (requestFromOs) {
        _permissionRequestAttempts++;
        _addLog(
          'INFO',
          'perms',
          'Requesting API-$_androidSdkInt permissions (attempt #$_permissionRequestAttempts): ${all.map((p) => p.toString()).join(', ')}',
        );
        statuses = await all.request();
      } else {
        statuses = <Permission, PermissionStatus>{};
        for (final p in all) {
          statuses[p] = await p.status;
        }
      }
    } catch (e, st) {
      _addLog('ERROR', 'perms', 'Permission request threw: $e\n$st');
      if (mounted) {
        setState(() {
          _needsRadioPermissions = true;
          _permissionsPermanentlyDenied = true;
          _permissionDetail =
              'Permission dialog failed ($e) · tap Settings to grant manually';
        });
      }
      return false;
    }
    sw.stop();

    if (requestFromOs) {
      // Refresh native rationale flags after the OS request finishes.
      await _probeAndroidPlatform();
    }

    for (final entry in statuses.entries) {
      _addLog('DEBUG', 'perms', '${entry.key} -> ${entry.value}');
    }

    final outcome = resolveAndroidPermissionOutcome(
      sdkInt: _androidSdkInt,
      requiredPermissions: spec.required,
      statuses: statuses,
      requestedFromOs: requestFromOs,
      elapsedMs: sw.elapsedMilliseconds,
      requestAttempts: _permissionRequestAttempts,
      nativeRationale: _nativeRationale,
    );

    if (mounted) {
      setState(() {
        _needsRadioPermissions = !outcome.granted;
        _permissionsPermanentlyDenied = outcome.shouldOpenSettings;
        _permissionDetail = outcome.detail;
      });
    }
    _addLog(
      outcome.granted ? 'INFO' : 'WARN',
      'perms',
      outcome.granted
          ? 'All required Android radio permissions granted'
          : 'Required permissions missing: ${outcome.missingRequired} (elapsed=${sw.elapsedMilliseconds}ms, openSettings=${outcome.shouldOpenSettings}, attempts=$_permissionRequestAttempts)',
    );
    return outcome.granted;
  }

  Future<void> _openAndroidAppSettings() async {
    _addLog('INFO', 'perms', 'Opening Android App Settings');
    var opened = false;
    try {
      opened = await openAppSettings();
    } catch (e) {
      _addLog('WARN', 'perms', 'permission_handler.openAppSettings threw: $e');
    }
    if (!opened && Platform.isAndroid) {
      try {
        opened =
            await _radioMethod.invokeMethod<bool>('openAppSettings') ?? false;
      } catch (e) {
        _addLog('ERROR', 'perms', 'Native openAppSettings failed: $e');
      }
    }
    if (!opened && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Open Android Settings > Apps > AetherMesh > Permissions and allow Nearby Devices / Bluetooth.',
          ),
        ),
      );
    }
  }

  Future<void> _handleAllowButtonPressed() async {
    if (_requestingPermissions) {
      _addLog('DEBUG', 'perms', 'Ignored duplicate Allow tap while busy');
      return;
    }
    HapticFeedback.selectionClick();
    if (_permissionsPermanentlyDenied) {
      await _openAndroidAppSettings();
      return;
    }
    if (mounted) setState(() => _requestingPermissions = true);
    try {
      final ok = await _ensureMobilePermissions(requestFromOs: true);
      if (ok) {
        await _startNativeMobileRadios();
      } else if (mounted) {
        final goSettings = _permissionsPermanentlyDenied;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              goSettings
                  ? 'Android did not show a prompt — open App Settings to allow Nearby Devices / Bluetooth.'
                  : (_permissionDetail ??
                      'Bluetooth / Nearby permission is still required for offline discovery.'),
            ),
            action: SnackBarAction(
              label: 'Settings',
              onPressed: () => unawaited(_openAndroidAppSettings()),
            ),
          ),
        );
      }
    } finally {
      if (mounted) setState(() => _requestingPermissions = false);
    }
  }

  void _attachMobileRadioEventStream() {
    if (!(Platform.isAndroid || Platform.isIOS)) return;
    _radioSub ??= _radioEvents.receiveBroadcastStream().listen((event) {
      if (event is Map) {
        final type = event['type'];
        if (type == 'ble_rx') {
          final raw = event['bytes'];
          if (raw is Uint8List) {
            unawaited(ingestBleChunk(bytes: raw));
          }
        } else if (type == 'aware_msg') {
          final raw = event['bytes'];
          _addLog(
            'DEBUG',
            'wifi',
            'Wi-Fi Aware frame received (${raw is Uint8List ? raw.length : 0} bytes)',
          );
        } else if (type == 'log') {
          _addLog(
            event['level'] as String? ?? 'DEBUG',
            event['source'] as String? ?? 'android',
            event['msg'] as String? ?? '',
            forwardToNative: false,
          );
        }
      }
    });
  }

  Future<void> _startNativeMobileRadios() async {
    if (!(Platform.isAndroid || Platform.isIOS)) return;
    _attachMobileRadioEventStream();
    try {
      final res = await _radioMethod.invokeMethod<dynamic>('startBle');
      _addLog('INFO', 'radio', 'Native startBle result: $res');
      if (res is Map && mounted) {
        final blePerms = res['blePermissionsGranted'] != false;
        final btSupported = res['btSupported'] != false;
        final btEnabled = res['btEnabled'] != false;
        final locationEnabled = res['locationEnabled'] != false;
        final errors = (res['errors'] as List?)?.cast<Object?>() ?? const [];
        setState(() {
          _btSupported = btSupported;
          _btEnabled = btEnabled;
          _locationEnabled = locationEnabled;
          _needsRadioPermissions = !blePerms;
          if (blePerms) {
            _permissionsPermanentlyDenied = false;
            _permissionDetail = errors.isEmpty ? null : 'Radio notice: $errors';
          }
        });
      } else if (mounted) {
        setState(() {
          _needsRadioPermissions = false;
          _permissionsPermanentlyDenied = false;
          _permissionDetail = null;
        });
      }
    } catch (e) {
      _addLog('ERROR', 'radio', 'Native startBle threw: $e');
      if (mounted) {
        setState(() {
          _needsRadioPermissions = true;
          _permissionDetail = 'Radio start error: $e';
        });
      }
    }
  }

  Future<void> _bootMesh() async {
    _attachMobileRadioEventStream();
    final permsOk = await _ensureMobilePermissions(requestFromOs: true);
    if (permsOk) {
      await _startNativeMobileRadios();
    } else if (Platform.isAndroid) {
      // Even before BLE permissions are granted, still enable LAN MulticastLock via startBle
      // (RadioBridge starts each radio independently without failing).
      _addLog('INFO', 'radio',
          'Starting LAN multicast discovery while awaiting BLE grant');
      try {
        await _radioMethod.invokeMethod<dynamic>('startBle');
      } catch (e) {
        _addLog('WARN', 'radio', 'Deferred radio init notice: $e');
      }
    }

    final baseDataDir = await _resolveDataDir();
    _baseDataDir = baseDataDir;
    String? activeProfile;
    try {
      activeProfile = await getActiveProfile(baseDataDir: baseDataDir);
    } catch (e) {
      _addLog('WARN', 'profile', 'Could not read active profile: $e');
    }
    final profileDir = activeProfile == null
        ? baseDataDir
        : '$baseDataDir/profiles/$activeProfile';
    await _startMeshForProfile(
      profileName: activeProfile,
      profileDataDir: profileDir,
    );
    unawaited(_refreshProfiles());
  }

  Future<void> _startMeshForProfile({
    required String? profileName,
    required String profileDataDir,
  }) async {
    final dir = Directory(profileDataDir);
    if (!dir.existsSync()) {
      dir.createSync(recursive: true);
    }
    _activeProfileName = profileName;
    _dataDir = profileDataDir;
    final alias = _loadOrCreateAlias(profileDataDir);
    if (mounted) {
      setState(() => _myAlias = alias);
    } else {
      _myAlias = alias;
    }
    // Immediately hydrate persisted chat history from per-profile SQLite `mesh.db`
    // before network overlays finish bootstrapping so history never disappears on restart.
    await _loadChatHistory(profileDataDir);
    _addLog(
      'INFO',
      'core',
      'Starting Rust MeshEngine (profile=${profileName ?? "default"}, dataDir=$profileDataDir)',
    );
    await _meshSub?.cancel();
    _meshSub = startMesh(
      alias: _myAlias,
      dataDir: profileDataDir,
      wifiAware: Platform.isAndroid || Platform.isIOS,
      wifiDirectGo:
          Platform.isAndroid || Platform.isWindows || Platform.isLinux,
      enableTor: _torEnabled,
      enableGarlic: _i2pEnabled,
    ).listen((event) async {
      if (!mounted) return;
      switch (event) {
        case UiEvent_PeerUpdated(:final field0):
          if (!_peers.containsKey(field0.idHex)) _pulse();
          _addLog(
            'INFO',
            'mesh',
            'Peer updated: ${field0.alias} (tier=${field0.linkTier})',
          );
          final avHash = field0.avatarHash;
          setState(() {
            _peers[field0.idHex] = field0;
            _savedPeerAliases[field0.idHex] = field0.alias;
            if (avHash != null && avHash.isNotEmpty) {
              _peerAvatarHashes[field0.idHex] = avHash;
            } else {
              _peerAvatarHashes.remove(field0.idHex);
            }
          });
          if (avHash != null &&
              avHash.isNotEmpty &&
              !_avatarCache.containsKey(avHash)) {
            unawaited(_fetchPeerAvatar(field0.idHex, avHash));
          }
        case UiEvent_PeerLost(:final idHex):
          final gone = _peers[idHex];
          _addLog(
            'INFO',
            'mesh',
            'Peer lost: ${gone?.alias ?? idHex.substring(0, 8)}',
          );
          setState(() => _peers.remove(idHex));
        case UiEvent_PeerAvatarUpdated(
            :final idHex,
            :final avatarHash,
            :final mimeType,
          ):
          _addLog(
            'INFO',
            'avatar',
            'Peer avatar synced: ${idHex.substring(0, math.min(12, idHex.length))} ($mimeType)',
          );
          if (mounted) {
            setState(() => _peerAvatarHashes[idHex] = avatarHash);
          }
          unawaited(_fetchPeerAvatar(idHex, avatarHash));
        case UiEvent_Message(
            :final fromAlias,
            :final fromIdHex,
            :final channel,
            :final text,
            :final linkTier,
          ):
          final routedChannel = resolveIncomingMessageChannel(
            fromIdHex: fromIdHex,
            channel: channel,
            myNodeIdHex: _myNodeIdHex,
          );
          final isDirect = routedChannel == fromIdHex && fromIdHex.isNotEmpty;
          _addLog(
            'INFO',
            'mesh',
            'Message from $fromAlias (${isDirect ? "DM" : "#$routedChannel"}, tier=$linkTier, ${text.length}B)',
          );
          _pulse();
          final activeChannel = _activePeerId ?? 'nearby';
          final isDesktop = MediaQuery.sizeOf(context).width >= 760;
          final viewingThread =
              activeChannel == routedChannel && (isDesktop || _mobileTab == 0);
          setState(() {
            if (isDirect && fromAlias.isNotEmpty) {
              _savedPeerAliases[routedChannel] = fromAlias;
            }
            _messages.add(
              _ChatItem(
                from: fromAlias,
                senderIdHex: fromIdHex,
                channel: routedChannel,
                text: text,
                linkTier: linkTier,
                at: DateTime.now(),
                isMe: false,
              ),
            );
            if (!viewingThread) {
              _unreadCounts[routedChannel] =
                  (_unreadCounts[routedChannel] ?? 0) + 1;
            }
          });
          if (viewingThread) {
            _scrollToBottom();
          } else if (isDirect) {
            final preview =
                text.length > 48 ? '${text.substring(0, 48)}...' : text;
            ScaffoldMessenger.of(context).showSnackBar(
              SnackBar(
                content: Text('DM from $fromAlias: $preview'),
                action: SnackBarAction(
                  label: 'Open',
                  onPressed: () {
                    setState(() {
                      _activePeerId = fromIdHex;
                      _unreadCounts.remove(fromIdHex);
                      if (!isDesktop) _mobileTab = 0;
                    });
                    _saveLastChannel(fromIdHex);
                    _scrollToBottom();
                  },
                ),
              ),
            );
          }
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
            :final onionAddress,
          ):
          _addLog(
            'INFO',
            'tor',
            'Tor ready=$ready pct=$progressPct% msg=$message onion=${onionAddress ?? "-"}',
          );
          setState(() {
            _torStatusText = ready
                ? 'Ready · $_torLinks onion peers'
                : 'Bootstrapping $progressPct% · $message';
          });
        case UiEvent_GarlicStatus(:final ready, :final message):
          _addLog('INFO', 'i2p', 'I2P ready=$ready msg=$message');
          setState(() {
            _i2pStatusText =
                ready ? 'Tunnels ready · $_i2pLinks I2P peers' : message;
          });
        case UiEvent_DebugLog(:final level, :final target, :final message):
          _addLog(level, target, message);
        case UiEvent_BleOutboundChunk(:final bytes):
          if (Platform.isAndroid || Platform.isIOS) {
            try {
              await _radioMethod.invokeMethod<bool>(
                'bleBroadcast',
                {'chunk': bytes},
              );
            } catch (e) {
              _addLog('WARN', 'ble', 'bleBroadcast failed: $e');
            }
          }
        case UiEvent_WifiJoinCommand(:final ssid, :final passphrase):
          _addLog('INFO', 'wifi', 'Joining direct Wi-Fi SSID=$ssid');
          setState(
            () => _statusToast = 'Joining direct Wi-Fi link ($ssid)...',
          );
          try {
            await _radioMethod.invokeMethod<bool>('joinWifi', {
              'ssid': ssid,
              'passphrase': passphrase,
            });
          } catch (e) {
            _addLog('ERROR', 'wifi', 'joinWifi failed: $e');
          }
          if (mounted) setState(() => _statusToast = null);
        case UiEvent_WifiHostCommand():
          if (Platform.isAndroid) {
            _addLog(
                'INFO', 'wifi', 'Starting Android Wi-Fi Direct Group Owner');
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
            } catch (e) {
              _addLog('ERROR', 'wifi', 'startWifiHost failed: $e');
            }
          }
      }
    });
    unawaited(_refreshOwnNodeId());
    unawaited(_refreshOwnAvatar());
  }

  Future<void> _loadChatHistory(String profileDataDir) async {
    if (!widget.autoBoot) return;
    try {
      final saved = await getChatHistory(
        dataDir: profileDataDir,
        limit: 1000,
      );
      String? restoredChannel;
      try {
        final f =
            File('$profileDataDir${Platform.pathSeparator}last_channel.txt');
        if (f.existsSync()) {
          final v = f.readAsStringSync().trim();
          if (RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(v)) {
            restoredChannel = v.toLowerCase();
          }
        }
      } catch (_) {}

      final loadedItems = <_ChatItem>[];
      final discoveredAliases = <String, String>{};
      final dmPeerIds = <String>{};
      for (final m in saved) {
        final tsMs = m.timestampMs.toInt();
        final at = tsMs > 0
            ? DateTime.fromMillisecondsSinceEpoch(tsMs)
            : DateTime.now();
        final ch = m.channel;
        if (!m.isMe && ch != 'nearby' && m.fromAlias.isNotEmpty) {
          discoveredAliases[ch] = m.fromAlias;
        }
        if (RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(ch)) {
          dmPeerIds.add(ch.toLowerCase());
        }
        loadedItems.add(
          _ChatItem(
            from: m.isMe ? 'You' : m.fromAlias,
            senderIdHex: m.senderIdHex,
            channel: ch,
            text: m.text,
            linkTier: m.linkTier,
            at: at,
            isMe: m.isMe,
          ),
        );
      }

      if (!mounted) return;
      setState(() {
        _savedPeerAliases.addAll(discoveredAliases);
        // Preserve any live messages that arrived while SQLite load was in flight
        final existingLive = List<_ChatItem>.from(_messages);
        _messages
          ..clear()
          ..addAll(loadedItems);
        for (final live in existingLive) {
          final dup = _messages.any(
            (h) =>
                h.channel == live.channel &&
                h.isMe == live.isMe &&
                h.text == live.text &&
                (h.at.difference(live.at).inSeconds).abs() <= 5,
          );
          if (!dup) _messages.add(live);
        }
        if (_activePeerId == null && restoredChannel != null) {
          _activePeerId = restoredChannel;
        }
      });
      _addLog(
        'INFO',
        'storage',
        'Loaded ${loadedItems.length} persisted chat messages from mesh.db',
      );
      if (loadedItems.isNotEmpty) {
        _scrollToBottom();
      }
      // Pre-warm cached avatars from SQLite for offline history threads
      for (final peerId in dmPeerIds) {
        unawaited(_fetchPeerAvatar(peerId, ''));
      }
    } catch (e) {
      _addLog('WARN', 'storage', 'Failed to load chat history: $e');
    }
  }

  void _saveLastChannel(String? peerIdHex) {
    final dir = _dataDir;
    if (!widget.autoBoot || dir == null || dir.isEmpty) return;
    try {
      final f = File('$dir${Platform.pathSeparator}last_channel.txt');
      f.writeAsStringSync(peerIdHex ?? 'nearby');
    } catch (_) {}
  }

  Future<void> _refreshOwnNodeId() async {
    try {
      final uri = await getMyInviteUri();
      final match = RegExp(r'^aether://([0-9a-fA-F]{64})').firstMatch(uri);
      if (match != null) {
        if (mounted) {
          setState(() => _myNodeIdHex = match.group(1)!.toLowerCase());
        } else {
          _myNodeIdHex = match.group(1)!.toLowerCase();
        }
      }
    } catch (_) {}
  }

  Future<void> _refreshOwnAvatar() async {
    if (!widget.autoBoot) return;
    try {
      final av = await getOwnAvatar();
      if (!mounted) return;
      if (av == null || av.bytes.isEmpty) {
        setState(() {
          _ownAvatarHash = null;
          _ownAvatarImage = null;
        });
      } else {
        final img = _avatarCache.putIfAbsent(
          av.avatarHash,
          () => MemoryImage(av.bytes),
        );
        setState(() {
          _ownAvatarHash = av.avatarHash;
          _ownAvatarImage = img;
        });
      }
    } catch (e) {
      _addLog('WARN', 'avatar', 'getOwnAvatar failed: $e');
    }
  }

  Future<void> _fetchPeerAvatar(String peerIdHex, String expectedHash) async {
    if (!widget.autoBoot) return;
    try {
      final av = await getPeerAvatar(peerIdHex: peerIdHex);
      if (av == null || av.bytes.isEmpty) return;
      final img = _avatarCache.putIfAbsent(
        av.avatarHash,
        () => MemoryImage(av.bytes),
      );
      if (expectedHash.isNotEmpty && expectedHash != av.avatarHash) {
        _avatarCache[expectedHash] = img;
      }
      if (mounted) {
        setState(() {
          _peerAvatarHashes[peerIdHex] = av.avatarHash;
        });
      }
    } catch (e) {
      _addLog('DEBUG', 'avatar', 'getPeerAvatar failed for $peerIdHex: $e');
    }
  }

  MemoryImage? _imageForPeer(String? peerIdHex) {
    if (peerIdHex == null || peerIdHex.isEmpty) return null;
    final hash = _peerAvatarHashes[peerIdHex] ?? _peers[peerIdHex]?.avatarHash;
    if (hash == null || hash.isEmpty) return null;
    final cached = _avatarCache[hash];
    if (cached == null && widget.autoBoot) {
      unawaited(_fetchPeerAvatar(peerIdHex, hash));
    }
    return cached;
  }

  Future<void> _refreshProfiles() async {
    if (!widget.autoBoot) return;
    try {
      final base = _baseDataDir ?? await _resolveDataDir();
      _baseDataDir = base;
      final list = await listProfiles(baseDataDir: base);
      if (mounted) {
        setState(() => _profiles = list);
      }
    } catch (e) {
      _addLog('WARN', 'profile', 'listProfiles failed: $e');
    }
  }

  Future<void> _switchToProfile(String? profileName) async {
    if (!widget.autoBoot) {
      if (mounted) {
        setState(() => _activeProfileName = profileName);
      }
      return;
    }
    try {
      final base = _baseDataDir ?? await _resolveDataDir();
      _baseDataDir = base;
      final newDir = await setActiveProfile(
        baseDataDir: base,
        name: profileName,
      );
      await _meshSub?.cancel();
      _meshSub = null;
      await stopMesh();
      if (mounted) {
        setState(() {
          _peers.clear();
          _savedPeerAliases.clear();
          _peerAvatarHashes.clear();
          _messages.clear();
          _unreadCounts.clear();
          _activePeerId = null;
          _peerCount = 0;
          _lanLinks = 0;
          _wifiP2pLinks = 0;
          _torLinks = 0;
          _i2pLinks = 0;
          _queuedBundles = 0;
          _myNodeIdHex = null;
          _ownAvatarHash = null;
          _ownAvatarImage = null;
        });
      }
      await _startMeshForProfile(
        profileName: profileName,
        profileDataDir: newDir,
      );
      await _refreshProfiles();
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              'Switched to profile "${profileName ?? "default"}"',
            ),
          ),
        );
      }
    } catch (e) {
      _addLog('ERROR', 'profile', 'Profile switch failed: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Profile switch failed: $e')),
        );
      }
    }
  }

  Future<Uint8List?> _pickAvatarBytes() async {
    if (Platform.isAndroid) {
      final raw = await _mediaMethod.invokeMethod<dynamic>('pickAvatarImage');
      if (raw is Uint8List && raw.isNotEmpty) return raw;
      return null;
    }
    // Desktop: try zenity on Linux first, otherwise show a file path input dialog.
    if (Platform.isLinux) {
      try {
        final proc = await Process.run('zenity', const [
          '--file-selection',
          '--title=Select Profile Picture',
          '--file-filter=Images (PNG, JPEG, WebP) | *.png *.jpg *.jpeg *.webp',
        ]);
        if (proc.exitCode == 0) {
          final picked = (proc.stdout as String).trim();
          if (picked.isNotEmpty && File(picked).existsSync()) {
            return await File(picked).readAsBytes();
          }
          return null;
        }
        if (proc.exitCode == 1) {
          return null; // User cancelled dialog.
        }
      } catch (_) {
        // Fall through to manual file path prompt when zenity is not installed.
      }
    }
    if (!mounted) return null;
    final ctrl = TextEditingController();
    final path = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AetherPalette.surface,
        title: const Text('Select Avatar Image Path'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: InputDecoration(
            hintText: '/path/to/avatar.png',
            filled: true,
            fillColor: AetherPalette.surfaceElevated,
            border: OutlineInputBorder(
              borderRadius: BorderRadius.circular(14),
              borderSide: BorderSide.none,
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: const Text('Load'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    if (path == null || path.isEmpty) return null;
    final file = File(path);
    if (!file.existsSync()) {
      throw Exception('File not found: $path');
    }
    return await file.readAsBytes();
  }

  Future<void> _handlePickAndSetAvatar() async {
    try {
      final bytes = await _pickAvatarBytes();
      if (bytes == null || bytes.isEmpty) return;
      if (!widget.autoBoot) return;
      final saved = await setOwnAvatar(bytes: bytes);
      final img = MemoryImage(saved.bytes);
      _avatarCache[saved.avatarHash] = img;
      if (mounted) {
        setState(() {
          _ownAvatarHash = saved.avatarHash;
          _ownAvatarImage = img;
        });
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              'Profile picture updated (${(saved.bytes.length / 1024).toStringAsFixed(1)} KB)',
            ),
          ),
        );
      }
      await _refreshProfiles();
    } catch (e) {
      _addLog('ERROR', 'avatar', 'Failed to set avatar: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Avatar error: $e')),
        );
      }
    }
  }

  Future<void> _handleClearAvatar() async {
    try {
      if (widget.autoBoot) {
        await clearOwnAvatar();
      }
      if (mounted) {
        setState(() {
          _ownAvatarHash = null;
          _ownAvatarImage = null;
        });
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Profile picture cleared')),
        );
      }
      await _refreshProfiles();
    } catch (e) {
      _addLog('ERROR', 'avatar', 'Failed to clear avatar: $e');
    }
  }

  Future<void> _openCreateProfileDialog(VoidCallback onUpdated) async {
    final nameCtrl = TextEditingController();
    final aliasCtrl = TextEditingController();
    final portCtrl = TextEditingController();
    String? errorText;

    final createdName = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          backgroundColor: AetherPalette.surface,
          title: const Text('New Local Profile'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: nameCtrl,
                autofocus: true,
                maxLength: 48,
                decoration: InputDecoration(
                  labelText: 'Profile slug',
                  hintText: 'e.g. work, personal, node-2',
                  errorText: errorText,
                  filled: true,
                  fillColor: AetherPalette.surfaceElevated,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(14),
                    borderSide: BorderSide.none,
                  ),
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: aliasCtrl,
                maxLength: 32,
                decoration: InputDecoration(
                  labelText: 'Display alias (optional)',
                  hintText: 'Defaults to profile slug',
                  filled: true,
                  fillColor: AetherPalette.surfaceElevated,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(14),
                    borderSide: BorderSide.none,
                  ),
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: portCtrl,
                keyboardType: TextInputType.number,
                decoration: InputDecoration(
                  labelText: 'QUIC port (optional)',
                  hintText: 'Leave blank for auto',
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
              onPressed: () async {
                final slug = nameCtrl.text.trim();
                if (!isValidProfileSlug(slug)) {
                  setDialogState(() {
                    errorText = 'Use 1-48 chars: letters, digits, _ or -';
                  });
                  return;
                }
                int? parsedPort;
                final portRaw = portCtrl.text.trim();
                if (portRaw.isNotEmpty) {
                  parsedPort = int.tryParse(portRaw);
                  if (parsedPort == null ||
                      parsedPort < 0 ||
                      parsedPort > 65535) {
                    setDialogState(() {
                      errorText = 'Port must be 0..65535';
                    });
                    return;
                  }
                }
                final aliasVal = aliasCtrl.text.trim();
                if (widget.autoBoot) {
                  try {
                    final base = _baseDataDir ?? await _resolveDataDir();
                    _baseDataDir = base;
                    await createProfile(
                      baseDataDir: base,
                      name: slug,
                      alias: aliasVal.isEmpty ? null : aliasVal,
                      quicPort: parsedPort,
                    );
                  } catch (e) {
                    setDialogState(() => errorText = '$e');
                    return;
                  }
                }
                if (ctx.mounted) Navigator.pop(ctx, slug);
              },
              child: const Text('Create'),
            ),
          ],
        ),
      ),
    );
    nameCtrl.dispose();
    aliasCtrl.dispose();
    portCtrl.dispose();
    if (createdName != null && createdName.isNotEmpty) {
      await _refreshProfiles();
      onUpdated();
      await _switchToProfile(createdName);
      onUpdated();
    }
  }

  Future<void> _confirmDeleteProfile(
    UiProfile profile,
    VoidCallback onUpdated,
  ) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AetherPalette.surface,
        title: Text('Delete profile "${profile.name}"?'),
        content: const Text(
          'This permanently deletes its Ed25519 identity, Noise keys, avatar, and local peer database.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: Colors.redAccent),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      final wasActive = _activeProfileName == profile.name;
      if (widget.autoBoot) {
        final base = _baseDataDir ?? await _resolveDataDir();
        _baseDataDir = base;
        await deleteProfile(baseDataDir: base, name: profile.name);
      }
      await _refreshProfiles();
      if (wasActive) {
        await _switchToProfile(null);
      }
      onUpdated();
    } catch (e) {
      _addLog('ERROR', 'profile', 'Delete profile failed: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Delete failed: $e')),
        );
      }
    }
  }

  void _openProfileSheet() {
    HapticFeedback.selectionClick();
    unawaited(_refreshProfiles());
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
            void refreshSheet() {
              if (ctx.mounted) setSheetState(() {});
            }

            final activeLabel = _activeProfileName ?? 'default';
            final shortId = _myNodeIdHex != null && _myNodeIdHex!.length >= 12
                ? '${_myNodeIdHex!.substring(0, 12)}...'
                : 'initializing...';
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
                      'Profile & Avatar',
                      style:
                          TextStyle(fontSize: 18, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 14),
                    Container(
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        color: AetherPalette.surfaceElevated,
                        borderRadius: BorderRadius.circular(18),
                        border: Border.all(color: AetherPalette.border),
                      ),
                      child: Column(
                        children: [
                          Row(
                            children: [
                              _PeerAvatar(
                                label: _myAlias,
                                seed: _myNodeIdHex ?? _myAlias,
                                image: _ownAvatarImage,
                                radius: 28,
                              ),
                              const SizedBox(width: 14),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      _myAlias,
                                      style: const TextStyle(
                                        fontSize: 16,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    const SizedBox(height: 2),
                                    Text(
                                      'Profile: $activeLabel · ID: $shortId',
                                      style: const TextStyle(
                                        fontSize: 12,
                                        color: AetherPalette.textMuted,
                                        fontFamily: 'monospace',
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              IconButton(
                                tooltip: 'Rename alias',
                                onPressed: () async {
                                  await _openEditAliasDialog();
                                  refreshSheet();
                                },
                                icon: const Icon(Icons.edit_rounded, size: 20),
                              ),
                            ],
                          ),
                          const SizedBox(height: 12),
                          Row(
                            children: [
                              Expanded(
                                child: FilledButton.tonalIcon(
                                  onPressed: () async {
                                    await _handlePickAndSetAvatar();
                                    refreshSheet();
                                  },
                                  icon: const Icon(
                                    Icons.photo_camera_rounded,
                                    size: 18,
                                  ),
                                  label: const Text('Set Picture'),
                                ),
                              ),
                              if (_ownAvatarHash != null) ...[
                                const SizedBox(width: 8),
                                OutlinedButton.icon(
                                  onPressed: () async {
                                    await _handleClearAvatar();
                                    refreshSheet();
                                  },
                                  icon: const Icon(
                                    Icons.delete_outline_rounded,
                                    size: 18,
                                  ),
                                  label: const Text('Clear'),
                                ),
                              ],
                            ],
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 18),
                    Row(
                      children: [
                        const Expanded(
                          child: Text(
                            'LOCAL PROFILES',
                            style: TextStyle(
                              fontSize: 11,
                              letterSpacing: 1.1,
                              fontWeight: FontWeight.w600,
                              color: AetherPalette.textMuted,
                            ),
                          ),
                        ),
                        TextButton.icon(
                          onPressed: () =>
                              _openCreateProfileDialog(refreshSheet),
                          icon: const Icon(Icons.add_rounded, size: 18),
                          label: const Text('New Profile'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 6),
                    if (_profiles.isEmpty)
                      ListTile(
                        contentPadding:
                            const EdgeInsets.symmetric(horizontal: 12),
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(14),
                        ),
                        tileColor: AetherPalette.surfaceElevated,
                        leading: _PeerAvatar(
                          label: _myAlias,
                          seed: _myNodeIdHex ?? _myAlias,
                          image: _ownAvatarImage,
                          radius: 18,
                        ),
                        title: Text(_myAlias),
                        subtitle: const Text('default (active)'),
                        trailing: const Icon(
                          Icons.check_circle_rounded,
                          color: AetherPalette.bleTeal,
                        ),
                      )
                    else
                      for (final prof in _profiles)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: ListTile(
                            contentPadding:
                                const EdgeInsets.symmetric(horizontal: 12),
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(14),
                              side: BorderSide(
                                color: prof.isActive
                                    ? AetherPalette.bleTeal
                                        .withValues(alpha: 0.6)
                                    : AetherPalette.border,
                              ),
                            ),
                            tileColor: prof.isActive
                                ? AetherPalette.bleTeal.withValues(alpha: 0.12)
                                : AetherPalette.surfaceElevated,
                            leading: _PeerAvatar(
                              label: prof.alias ?? prof.name,
                              seed: prof.nodeIdHex ?? prof.name,
                              image: prof.avatarHash != null
                                  ? _avatarCache[prof.avatarHash!]
                                  : null,
                              radius: 18,
                            ),
                            title: Text(
                              prof.alias ?? prof.name,
                              style:
                                  const TextStyle(fontWeight: FontWeight.w600),
                            ),
                            subtitle: Text(
                              '${prof.isDefault ? "default" : prof.name}'
                              '${prof.quicPort != null ? " · UDP ${prof.quicPort}" : ""}',
                              style: const TextStyle(
                                fontSize: 12,
                                color: AetherPalette.textMuted,
                              ),
                            ),
                            trailing: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                if (prof.isActive)
                                  const Icon(
                                    Icons.check_circle_rounded,
                                    color: AetherPalette.bleTeal,
                                  ),
                                if (!prof.isDefault)
                                  IconButton(
                                    tooltip: 'Delete profile',
                                    onPressed: () => _confirmDeleteProfile(
                                      prof,
                                      refreshSheet,
                                    ),
                                    icon: const Icon(
                                      Icons.delete_outline_rounded,
                                      size: 20,
                                      color: AetherPalette.textMuted,
                                    ),
                                  ),
                              ],
                            ),
                            onTap: prof.isActive
                                ? null
                                : () async {
                                    Navigator.pop(ctx);
                                    await _switchToProfile(
                                      prof.isDefault ? null : prof.name,
                                    );
                                  },
                          ),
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

  int get _totalUnreadDms => _unreadCounts.entries
      .where((e) => e.key != 'nearby')
      .fold(0, (sum, e) => sum + e.value);

  int get _activeHeaderTier {
    if (_lanLinks > 0) return 2;
    if (_wifiP2pLinks > 0) return 1;
    if (_torLinks > 0) return 3;
    if (_i2pLinks > 0) return 4;
    return 0;
  }

  String get _headerSubtitle {
    if (_activePeerId != null) {
      final peer = _peers[_activePeerId];
      if (peer != null) {
        return 'Encrypted DM · ${linkVisualForTier(peer.linkTier).$3}';
      }
      return 'Encrypted direct message';
    }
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
          senderIdHex: _myNodeIdHex,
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
      _addLog('WARN', 'mesh', 'Send failed ($channel): $e');
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Send error ($e)')),
      );
    }
  }

  Future<void> _openEditAliasDialog() async {
    final ctrl = TextEditingController(text: _myAlias);
    final updated = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AetherPalette.surface,
        title: const Text('Node Alias'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          maxLength: 32,
          decoration: InputDecoration(
            hintText: 'e.g. foad-s9',
            filled: true,
            fillColor: AetherPalette.surfaceElevated,
            border: OutlineInputBorder(
              borderRadius: BorderRadius.circular(14),
              borderSide: BorderSide.none,
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: const Text('Save'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    if (updated == null || updated.isEmpty || updated == _myAlias) return;
    setState(() => _myAlias = updated);
    if (_dataDir != null) {
      try {
        File('$_dataDir/alias.txt').writeAsStringSync(updated);
      } catch (e) {
        _addLog('WARN', 'ui', 'Could not save alias: $e');
      }
    }
    if (widget.autoBoot) {
      try {
        await setAlias(alias: updated);
      } catch (e) {
        _addLog('WARN', 'core', 'setAlias failed: $e');
      }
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

  Future<String?> _scanQrCodeNative() async {
    if (!Platform.isAndroid) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text(
              'Camera QR scanning is available on Android. Paste an invite URI or ip:port instead.',
            ),
          ),
        );
      }
      return null;
    }
    try {
      final scanned = await _mediaMethod.invokeMethod<String>('scanQrCode');
      final trimmed = scanned?.trim();
      if (trimmed == null || trimmed.isEmpty) return null;
      return trimmed;
    } on PlatformException catch (e) {
      _addLog('WARN', 'qr', 'QR scan error (${e.code}): ${e.message}');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(e.message ?? 'QR scan failed (${e.code})')),
        );
      }
      return null;
    } catch (e) {
      _addLog('ERROR', 'qr', 'QR scan threw: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('QR scan failed: $e')),
        );
      }
      return null;
    }
  }

  Future<bool> _connectUnifiedPeer(String rawInput) async {
    final input = rawInput.trim();
    if (input.isEmpty) return false;
    if (!widget.autoBoot) return true;
    try {
      await addInternetPeer(uriOrAddress: input);
      _addLog('INFO', 'mesh', 'Connecting to remote peer target: $input');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Connecting to $input')),
        );
      }
      return true;
    } catch (e) {
      _addLog('ERROR', 'mesh', 'Could not add peer ($input): $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Could not add peer: $e')),
        );
      }
      return false;
    }
  }

  Future<void> _handleDirectScanQr() async {
    HapticFeedback.selectionClick();
    if (!Platform.isAndroid) {
      await _openAddRemotePeerDialog();
      return;
    }
    final scanned = await _scanQrCodeNative();
    if (scanned != null && scanned.isNotEmpty) {
      await _connectUnifiedPeer(scanned);
    }
  }

  Future<void> _openAddRemotePeerDialog({String? initialText}) async {
    final ctrl = TextEditingController(text: initialText ?? '');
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
              'Scan a QR code or paste an aether:// invite, Tor .onion, I2P .b32.i2p, or direct LAN ip:port.',
              style: TextStyle(fontSize: 13, color: AetherPalette.textMuted),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: FilledButton.tonalIcon(
                    onPressed: () async {
                      final scanned = await _scanQrCodeNative();
                      if (scanned != null && scanned.isNotEmpty) {
                        ctrl.text = scanned;
                        final ok = await _connectUnifiedPeer(scanned);
                        if (ok && ctx.mounted) Navigator.pop(ctx);
                      }
                    },
                    icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
                    label: const Text('Scan QR'),
                  ),
                ),
                const SizedBox(width: 8),
                OutlinedButton.icon(
                  onPressed: () async {
                    final data = await Clipboard.getData(Clipboard.kTextPlain);
                    final text = data?.text?.trim();
                    if (text != null && text.isNotEmpty) {
                      ctrl.text = text;
                    }
                  },
                  icon: const Icon(Icons.content_paste_rounded, size: 17),
                  label: const Text('Paste'),
                ),
              ],
            ),
            const SizedBox(height: 12),
            TextField(
              controller: ctrl,
              minLines: 2,
              maxLines: 4,
              decoration: InputDecoration(
                hintText: 'aether://..., xyz.onion, or 192.168.1.42:41802',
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
              final ok = await _connectUnifiedPeer(input);
              if (ok && ctx.mounted) Navigator.pop(ctx);
            },
            child: const Text('Connect'),
          ),
        ],
      ),
    );
    ctrl.dispose();
  }

  Future<void> _exportDebugLogsToFile() async {
    try {
      final dir = await _resolveDataDir();
      final ts = DateTime.now()
          .toIso8601String()
          .replaceAll(':', '-')
          .split('.')
          .first;
      final file = File('$dir/aethermesh-debug-$ts.log');
      final header = _platformSummary.isEmpty
          ? 'Platform: ${Platform.operatingSystem}\n'
          : 'Platform: $_platformSummary\n';
      final body = _logs.map((e) => e.formatLine()).join('\n');
      await file.writeAsString('$header$body\n');
      _addLog('INFO', 'ui', 'Exported verbose debug log to ${file.path}');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Saved log to ${file.path}')),
        );
      }
    } catch (e) {
      _addLog('ERROR', 'ui', 'Failed to export debug logs: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Log export failed: $e')),
        );
      }
    }
  }

  void _openDebugLogsSheet() {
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
              child: SizedBox(
                height: MediaQuery.sizeOf(ctx).height * 0.78,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          const Expanded(
                            child: Text(
                              'Verbose Debug Logs',
                              style: TextStyle(
                                fontSize: 17,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ),
                          TextButton.icon(
                            onPressed: () async {
                              final header = _platformSummary.isEmpty
                                  ? 'Platform: ${Platform.operatingSystem}\n'
                                  : 'Platform: $_platformSummary\n';
                              final body =
                                  _logs.map((e) => e.formatLine()).join('\n');
                              await Clipboard.setData(
                                ClipboardData(text: '$header$body'),
                              );
                              if (mounted) {
                                ScaffoldMessenger.of(context).showSnackBar(
                                  const SnackBar(
                                    content: Text('Copied verbose logs'),
                                  ),
                                );
                              }
                            },
                            icon: const Icon(Icons.copy_rounded, size: 16),
                            label: const Text('Copy'),
                          ),
                          TextButton.icon(
                            onPressed: _exportDebugLogsToFile,
                            icon: const Icon(Icons.save_alt_rounded, size: 16),
                            label: const Text('Export'),
                          ),
                          TextButton(
                            onPressed: () {
                              _logs.clear();
                              _logVersion.value++;
                            },
                            child: const Text('Clear'),
                          ),
                        ],
                      ),
                      Row(
                        children: [
                          Expanded(
                            child: SingleChildScrollView(
                              scrollDirection: Axis.horizontal,
                              child: Row(
                                children: [
                                  for (final lvl in const [
                                    'ALL',
                                    'DEBUG',
                                    'INFO',
                                    'WARN',
                                    'ERROR',
                                  ])
                                    Padding(
                                      padding: const EdgeInsets.only(right: 6),
                                      child: ChoiceChip(
                                        label: Text(
                                          lvl,
                                          style: const TextStyle(fontSize: 11),
                                        ),
                                        selected: _logLevelFilter == lvl,
                                        onSelected: (_) {
                                          setState(
                                            () => _logLevelFilter = lvl,
                                          );
                                          setSheetState(() {});
                                        },
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          ),
                          Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Text(
                                'Verbose',
                                style: TextStyle(
                                  fontSize: 11,
                                  color: AetherPalette.textMuted,
                                ),
                              ),
                              Switch(
                                value: _verboseLogs,
                                onChanged: (v) {
                                  setState(() => _verboseLogs = v);
                                  setSheetState(() {});
                                  if (Platform.isAndroid) {
                                    unawaited(
                                      _radioMethod.invokeMethod<bool>(
                                        'setVerboseLogging',
                                        {'enabled': v},
                                      ).catchError((_) => v),
                                    );
                                  }
                                },
                              ),
                            ],
                          ),
                        ],
                      ),
                      if (_platformSummary.isNotEmpty)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: Text(
                            _platformSummary,
                            style: const TextStyle(
                              fontSize: 11,
                              fontFamily: 'monospace',
                              color: AetherPalette.bleTeal,
                            ),
                          ),
                        ),
                      Expanded(
                        child: Container(
                          width: double.infinity,
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: AetherPalette.bg,
                            borderRadius: BorderRadius.circular(14),
                            border: Border.all(color: AetherPalette.border),
                          ),
                          child: ValueListenableBuilder<int>(
                            valueListenable: _logVersion,
                            builder: (_, __, ___) {
                              final filtered = _logLevelFilter == 'ALL'
                                  ? _logs
                                  : _logs
                                      .where((e) => e.level == _logLevelFilter)
                                      .toList();
                              if (filtered.isEmpty) {
                                return const Center(
                                  child: Text(
                                    'No matching logs captured yet',
                                    style: TextStyle(
                                      color: AetherPalette.textMuted,
                                      fontSize: 12,
                                    ),
                                  ),
                                );
                              }
                              return ListView.builder(
                                itemCount: filtered.length,
                                itemBuilder: (_, idx) {
                                  final entry =
                                      filtered[filtered.length - 1 - idx];
                                  final color = switch (entry.level) {
                                    'ERROR' => Colors.redAccent,
                                    'WARN' => AetherPalette.wifiAmber,
                                    'INFO' => AetherPalette.textPrimary,
                                    _ => AetherPalette.textMuted,
                                  };
                                  return Padding(
                                    padding: const EdgeInsets.only(bottom: 4),
                                    child: SelectableText(
                                      entry.formatLine(),
                                      style: TextStyle(
                                        fontSize: 11,
                                        fontFamily: 'monospace',
                                        color: color,
                                      ),
                                    ),
                                  );
                                },
                              );
                            },
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            );
          },
        );
      },
    );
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
                              try {
                                await connectManualPeer(addr: ip);
                                if (mounted) {
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    SnackBar(
                                      content: Text('Connected to $ip'),
                                    ),
                                  );
                                }
                              } catch (e) {
                                _addLog(
                                  'ERROR',
                                  'lan',
                                  'Manual join $ip failed: $e',
                                );
                                if (mounted) {
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    SnackBar(
                                      content: Text('Join $ip failed: $e'),
                                    ),
                                  );
                                }
                              }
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
                        TextButton.icon(
                          onPressed: () async {
                            await _openEditAliasDialog();
                            setSheetState(() {});
                          },
                          icon: const Icon(Icons.edit_rounded, size: 15),
                          label: const Text('Rename'),
                        ),
                        TextButton.icon(
                          onPressed: () {
                            Navigator.pop(ctx);
                            _openDebugLogsSheet();
                          },
                          icon: const Icon(Icons.terminal_rounded, size: 16),
                          label: const Text('Logs'),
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
            if (_activePeerId != null)
              _PeerAvatar(
                label: _peers[_activePeerId]?.alias ??
                    _savedPeerAliases[_activePeerId] ??
                    'Peer',
                seed: _activePeerId!,
                image: _imageForPeer(_activePeerId),
                radius: 18,
                badgeColor: _peers[_activePeerId] != null
                    ? linkVisualForTier(_peers[_activePeerId]!.linkTier).$1
                    : headerColor,
              )
            else
              _AmbientMeshPulse(controller: _pulseCtrl, color: headerColor),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    _activePeerId == null
                        ? 'Nearby Mesh'
                        : (_peers[_activePeerId]?.alias ??
                            _savedPeerAliases[_activePeerId] ??
                            'Peer'),
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 17,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  Text(
                    _headerSubtitle,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 12,
                      color: AetherPalette.textMuted,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Add remote peer',
            onPressed: _openAddRemotePeerDialog,
            icon: const Icon(
              Icons.qr_code_scanner_rounded,
              color: AetherPalette.bleTeal,
            ),
          ),
          IconButton(
            tooltip: 'Profiles & Avatar',
            onPressed: _openProfileSheet,
            icon: _PeerAvatar(
              label: _myAlias,
              seed: _myNodeIdHex ?? _myAlias,
              image: _ownAvatarImage,
              radius: 15,
            ),
          ),
          IconButton(
            tooltip: 'Verbose debug logs',
            onPressed: _openDebugLogsSheet,
            icon: const Icon(
              Icons.terminal_rounded,
              color: AetherPalette.textMuted,
            ),
          ),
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
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'Allow Bluetooth & Nearby Devices so AetherMesh can discover peers offline. No GPS data is collected.',
                          style: TextStyle(fontSize: 12),
                        ),
                        if (_permissionDetail != null) ...[
                          const SizedBox(height: 4),
                          Text(
                            _permissionDetail!,
                            style: const TextStyle(
                              fontSize: 11,
                              color: AetherPalette.wifiAmber,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                  IconButton(
                    tooltip: 'Verbose debug logs',
                    onPressed: _openDebugLogsSheet,
                    icon: const Icon(Icons.terminal_rounded, size: 18),
                  ),
                  FilledButton.tonal(
                    onPressed: _requestingPermissions
                        ? null
                        : _handleAllowButtonPressed,
                    child: _requestingPermissions
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : Text(
                            _permissionsPermanentlyDenied
                                ? 'Settings'
                                : 'Allow',
                          ),
                  ),
                ],
              ),
            ),
          if (!_needsRadioPermissions &&
              Platform.isAndroid &&
              _btSupported &&
              !_btEnabled)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              color: AetherPalette.wifiAmber.withValues(alpha: 0.14),
              child: Row(
                children: [
                  const Icon(
                    Icons.bluetooth_disabled_rounded,
                    color: AetherPalette.wifiAmber,
                  ),
                  const SizedBox(width: 12),
                  const Expanded(
                    child: Text(
                      'Bluetooth is turned off. Enable Bluetooth for offline BLE peer discovery.',
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                  FilledButton.tonal(
                    onPressed: () {
                      unawaited(
                        _radioMethod
                            .invokeMethod<bool>('openBluetoothSettings')
                            .catchError((_) => false),
                      );
                    },
                    child: const Text('Enable'),
                  ),
                ],
              ),
            ),
          if (!_needsRadioPermissions &&
              Platform.isAndroid &&
              _androidSdkInt < 31 &&
              !_locationEnabled)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              color: AetherPalette.wifiAmber.withValues(alpha: 0.14),
              child: Row(
                children: [
                  const Icon(
                    Icons.location_off_rounded,
                    color: AetherPalette.wifiAmber,
                  ),
                  const SizedBox(width: 12),
                  const Expanded(
                    child: Text(
                      'Android 11 and earlier require Location Services enabled for BLE scanning. No GPS data is collected.',
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                  FilledButton.tonal(
                    onPressed: () {
                      unawaited(
                        _radioMethod
                            .invokeMethod<bool>('openLocationSettings')
                            .catchError((_) => false),
                      );
                    },
                    child: const Text('Location'),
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
                    isLabelVisible: _totalUnreadDms > 0 || _peerCount > 0,
                    backgroundColor:
                        _totalUnreadDms > 0 ? AetherPalette.wifiAmber : null,
                    label: Text(
                      _totalUnreadDms > 0 ? '$_totalUnreadDms' : '$_peerCount',
                    ),
                    child: const Icon(Icons.hub_outlined),
                  ),
                  selectedIcon: Badge(
                    isLabelVisible: _totalUnreadDms > 0 || _peerCount > 0,
                    backgroundColor:
                        _totalUnreadDms > 0 ? AetherPalette.wifiAmber : null,
                    label: Text(
                      _totalUnreadDms > 0 ? '$_totalUnreadDms' : '$_peerCount',
                    ),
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
          unreadCount: _unreadCounts['nearby'] ?? 0,
          onTap: () {
            HapticFeedback.selectionClick();
            setState(() {
              _activePeerId = null;
              _unreadCounts.remove('nearby');
              if (!isDesktop) _mobileTab = 0;
            });
            _saveLastChannel(null);
            _scrollToBottom();
          },
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: FilledButton.icon(
                style: FilledButton.styleFrom(
                  minimumSize: const Size.fromHeight(44),
                  backgroundColor: AetherPalette.torAmethyst,
                  foregroundColor: Colors.white,
                  padding: const EdgeInsets.symmetric(horizontal: 10),
                ),
                onPressed: _openAddRemotePeerDialog,
                icon: const Icon(Icons.person_add_alt_1_rounded, size: 18),
                label: const Text('Add Peer'),
              ),
            ),
            const SizedBox(width: 8),
            FilledButton.tonalIcon(
              style: FilledButton.styleFrom(
                minimumSize: const Size(0, 44),
                padding: const EdgeInsets.symmetric(horizontal: 12),
              ),
              onPressed: _handleDirectScanQr,
              icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
              label: const Text('Scan QR'),
            ),
            const SizedBox(width: 8),
            IconButton.filledTonal(
              tooltip: 'My QR Card',
              style: IconButton.styleFrom(
                minimumSize: const Size(44, 44),
                backgroundColor: AetherPalette.surfaceElevated,
              ),
              onPressed: _showMyInviteQrDialog,
              icon: const Icon(Icons.qr_code_2_rounded, size: 20),
            ),
          ],
        ),
        const SizedBox(height: 14),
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
            child: Column(
              children: [
                const Icon(
                  Icons.bluetooth_searching_rounded,
                  size: 32,
                  color: AetherPalette.textMuted,
                ),
                const SizedBox(height: 10),
                const Text(
                  'Listening for nearby devices',
                  style: TextStyle(fontWeight: FontWeight.w500),
                ),
                const SizedBox(height: 4),
                const Text(
                  'Open AetherMesh on another phone or PC, or connect directly over Tor, I2P, or LAN IP.',
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 12,
                    color: AetherPalette.textMuted,
                  ),
                ),
                const SizedBox(height: 14),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  alignment: WrapAlignment.center,
                  children: [
                    FilledButton.icon(
                      style: FilledButton.styleFrom(
                        backgroundColor: AetherPalette.torAmethyst,
                        foregroundColor: Colors.white,
                      ),
                      onPressed: _openAddRemotePeerDialog,
                      icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
                      label: const Text('Add Remote Peer'),
                    ),
                    FilledButton.tonalIcon(
                      onPressed: _showMyInviteQrDialog,
                      icon: const Icon(Icons.qr_code_2_rounded, size: 18),
                      label: const Text('My QR Card'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        for (final peer in peers)
          Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: _buildPeerTile(peer, isDesktop),
          ),
        ..._buildOfflineHistoryPeerTiles(isDesktop),
      ],
    );
  }

  List<Widget> _buildOfflineHistoryPeerTiles(bool isDesktop) {
    final offlineIds = <String>{};
    for (final m in _messages) {
      if (RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(m.channel) &&
          !_peers.containsKey(m.channel)) {
        offlineIds.add(m.channel);
      }
    }
    if (offlineIds.isEmpty) return const [];
    final widgets = <Widget>[
      const SizedBox(height: 8),
      Padding(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
        child: Text(
          'SAVED CHATS (${offlineIds.length})',
          style: const TextStyle(
            fontSize: 11,
            letterSpacing: 1.1,
            fontWeight: FontWeight.w600,
            color: AetherPalette.textMuted,
          ),
        ),
      ),
    ];
    for (final idHex in offlineIds) {
      final alias = _savedPeerAliases[idHex] ?? 'Peer ${idHex.substring(0, 8)}';
      widgets.add(
        Padding(
          padding: const EdgeInsets.only(bottom: 10),
          child: _PeerCard(
            title: alias,
            subtitle: 'Saved history · Reconnecting...',
            accent: AetherPalette.textMuted,
            selected: _activePeerId == idHex,
            leadingIcon: Icons.history_rounded,
            leadingWidget: _PeerAvatar(
              label: alias,
              seed: idHex,
              image: _imageForPeer(idHex),
              radius: 20,
              badgeColor: AetherPalette.textMuted,
            ),
            unreadCount: _unreadCounts[idHex] ?? 0,
            onTap: () {
              HapticFeedback.selectionClick();
              setState(() {
                _activePeerId = idHex;
                _unreadCounts.remove(idHex);
                if (!isDesktop) _mobileTab = 0;
              });
              _saveLastChannel(idHex);
              _scrollToBottom();
            },
          ),
        ),
      );
    }
    return widgets;
  }

  Widget _buildPeerTile(UiPeer peer, bool isDesktop) {
    final (accent, icon, label) = linkVisualForTier(peer.linkTier);
    return _PeerCard(
      title: peer.alias,
      subtitle: label,
      accent: accent,
      selected: _activePeerId == peer.idHex,
      leadingIcon: icon,
      leadingWidget: _PeerAvatar(
        label: peer.alias,
        seed: peer.idHex,
        image: _imageForPeer(peer.idHex),
        radius: 20,
        badgeColor: accent,
      ),
      unreadCount: _unreadCounts[peer.idHex] ?? 0,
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
          _unreadCounts.remove(peer.idHex);
          if (!isDesktop) _mobileTab = 0;
        });
        _saveLastChannel(peer.idHex);
        _scrollToBottom();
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
                  itemBuilder: (_, i) {
                    final msg = visible[i];
                    final avatarImg = msg.isMe
                        ? _ownAvatarImage
                        : _imageForPeer(msg.senderIdHex);
                    return _MessageBubble(
                      item: msg,
                      avatarImage: avatarImg,
                      avatarLabel: msg.isMe ? _myAlias : msg.from,
                      avatarSeed: msg.isMe
                          ? (_myNodeIdHex ?? _myAlias)
                          : (msg.senderIdHex ?? msg.from),
                    );
                  },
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

class _PeerAvatar extends StatelessWidget {
  final String label;
  final String seed;
  final MemoryImage? image;
  final double radius;
  final Color? badgeColor;

  const _PeerAvatar({
    required this.label,
    required this.seed,
    this.image,
    this.radius = 20,
    this.badgeColor,
  });

  @override
  Widget build(BuildContext context) {
    final bg = avatarColorForSeed(seed);
    final avatar = CircleAvatar(
      radius: radius,
      backgroundColor: bg.withValues(alpha: 0.28),
      foregroundImage: image,
      child: Text(
        avatarInitials(label),
        style: TextStyle(
          fontSize: radius * 0.72,
          fontWeight: FontWeight.w700,
          color: AetherPalette.textPrimary,
        ),
      ),
    );
    if (badgeColor == null) return avatar;
    return Stack(
      clipBehavior: Clip.none,
      children: [
        avatar,
        Positioned(
          right: -1,
          bottom: -1,
          child: Container(
            width: radius * 0.56,
            height: radius * 0.56,
            decoration: BoxDecoration(
              color: badgeColor,
              shape: BoxShape.circle,
              border: Border.all(color: AetherPalette.surface, width: 1.8),
            ),
          ),
        ),
      ],
    );
  }
}

class _MessageBubble extends StatelessWidget {
  final _ChatItem item;
  final MemoryImage? avatarImage;
  final String avatarLabel;
  final String avatarSeed;

  const _MessageBubble({
    required this.item,
    this.avatarImage,
    required this.avatarLabel,
    required this.avatarSeed,
  });

  @override
  Widget build(BuildContext context) {
    final (accent, icon, _) = linkVisualForTier(item.linkTier);
    final bg =
        item.isMe ? const Color(0xFF0F3D3E) : AetherPalette.surfaceElevated;
    final border = item.isMe
        ? AetherPalette.bleTeal.withValues(alpha: 0.35)
        : AetherPalette.border;

    final bubble = ConstrainedBox(
      constraints: BoxConstraints(
        maxWidth: math.min(MediaQuery.sizeOf(context).width * 0.72, 500),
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
    );

    final miniAvatar = Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: _PeerAvatar(
        label: avatarLabel,
        seed: avatarSeed,
        image: avatarImage,
        radius: 14,
      ),
    );

    return Row(
      mainAxisAlignment:
          item.isMe ? MainAxisAlignment.end : MainAxisAlignment.start,
      crossAxisAlignment: CrossAxisAlignment.end,
      children: item.isMe
          ? [bubble, const SizedBox(width: 8), miniAvatar]
          : [miniAvatar, const SizedBox(width: 8), bubble],
    );
  }
}

class _PeerCard extends StatelessWidget {
  final String title;
  final String subtitle;
  final Color accent;
  final bool selected;
  final IconData leadingIcon;
  final Widget? leadingWidget;
  final int unreadCount;
  final Widget? trailing;
  final VoidCallback onTap;

  const _PeerCard({
    required this.title,
    required this.subtitle,
    required this.accent,
    required this.selected,
    required this.leadingIcon,
    required this.onTap,
    this.leadingWidget,
    this.unreadCount = 0,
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
              leadingWidget ??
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
              if (unreadCount > 0)
                Container(
                  margin: const EdgeInsets.only(right: 6),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 3,
                  ),
                  decoration: BoxDecoration(
                    color: AetherPalette.wifiAmber,
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Text(
                    '$unreadCount',
                    style: const TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                      color: AetherPalette.bg,
                    ),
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
    return RepaintBoundary(
      child: SizedBox(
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
                  decoration:
                      BoxDecoration(color: color, shape: BoxShape.circle),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}
