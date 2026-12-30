import 'package:aethermesh/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:permission_handler/permission_handler.dart';

void main() {
  test('linkVisualForTier maps all 5 transport tiers distinctly', () {
    expect(linkVisualForTier(0).$1, AetherPalette.bleTeal);
    expect(linkVisualForTier(1).$1, AetherPalette.wifiAmber);
    expect(linkVisualForTier(2).$1, AetherPalette.lanSky);
    expect(linkVisualForTier(3).$1, AetherPalette.torAmethyst);
    expect(linkVisualForTier(4).$1, AetherPalette.i2pIndigo);
  });

  test(
    'androidPermissionSpecForSdk never requests API-33 permissions on Android 12 or API-31 permissions on Android <= 11',
    () {
      // Android 9, 10 & 11 (API 28-30): legacy BT is install-time; only locationWhenInUse is runtime.
      for (final sdk in [28, 29, 30]) {
        final spec = androidPermissionSpecForSdk(sdk);
        expect(spec.required, contains(Permission.locationWhenInUse));
        expect(spec.required, isNot(contains(Permission.bluetoothScan)));
        expect(spec.optional, isNot(contains(Permission.nearbyWifiDevices)));
      }

      // Android 12 / 12L (API 31-32, e.g. SM-N970F/DS): BLE runtime permissions required,
      // NEARBY_WIFI_DEVICES must NOT be requested because it only exists on API 33+.
      for (final sdk in [31, 32]) {
        final spec = androidPermissionSpecForSdk(sdk);
        expect(
          spec.required,
          containsAll([
            Permission.bluetoothScan,
            Permission.bluetoothAdvertise,
            Permission.bluetoothConnect,
          ]),
        );
        expect(spec.required, isNot(contains(Permission.nearbyWifiDevices)));
        expect(spec.optional, isNot(contains(Permission.nearbyWifiDevices)));
      }

      // Android 13-16 (API 33-36, e.g. SM-N950F LineageOS): BLE required, NEARBY_WIFI_DEVICES optional.
      for (final sdk in [33, 34, 35, 36]) {
        final spec = androidPermissionSpecForSdk(sdk);
        expect(
          spec.required,
          containsAll([
            Permission.bluetoothScan,
            Permission.bluetoothAdvertise,
            Permission.bluetoothConnect,
          ]),
        );
        expect(spec.optional, contains(Permission.nearbyWifiDevices));
      }
    },
  );

  test(
    'resolveAndroidPermissionOutcome escalates silent OS no-op denials to Settings',
    () {
      final spec = androidPermissionSpecForSdk(31);

      // Case 1: All required granted -> ready, no settings escalation.
      final granted = resolveAndroidPermissionOutcome(
        sdkInt: 31,
        requiredPermissions: spec.required,
        statuses: {
          Permission.bluetoothScan: PermissionStatus.granted,
          Permission.bluetoothAdvertise: PermissionStatus.granted,
          Permission.bluetoothConnect: PermissionStatus.granted,
        },
        requestedFromOs: true,
        elapsedMs: 1200,
        requestAttempts: 1,
      );
      expect(granted.granted, isTrue);
      expect(granted.shouldOpenSettings, isFalse);
      expect(granted.detail, isNull);

      // Case 2: User tapped Deny in OS dialog (slow response + rationale=true) -> stays on Allow.
      final softDeny = resolveAndroidPermissionOutcome(
        sdkInt: 31,
        requiredPermissions: spec.required,
        statuses: {
          Permission.bluetoothScan: PermissionStatus.denied,
          Permission.bluetoothAdvertise: PermissionStatus.denied,
          Permission.bluetoothConnect: PermissionStatus.denied,
        },
        requestedFromOs: true,
        elapsedMs: 950,
        requestAttempts: 1,
        nativeRationale: const {'BLUETOOTH_SCAN': true},
      );
      expect(softDeny.granted, isFalse);
      expect(softDeny.shouldOpenSettings, isFalse);

      // Case 3: Silent OS suppression (returns denied in 18ms with no rationale) -> MUST route to Settings!
      final silentNoOp = resolveAndroidPermissionOutcome(
        sdkInt: 31,
        requiredPermissions: spec.required,
        statuses: {
          Permission.bluetoothScan: PermissionStatus.denied,
          Permission.bluetoothAdvertise: PermissionStatus.denied,
          Permission.bluetoothConnect: PermissionStatus.denied,
        },
        requestedFromOs: true,
        elapsedMs: 18,
        requestAttempts: 1,
        nativeRationale: const {
          'BLUETOOTH_SCAN': false,
          'BLUETOOTH_ADVERTISE': false,
          'BLUETOOTH_CONNECT': false,
        },
      );
      expect(silentNoOp.granted, isFalse);
      expect(silentNoOp.shouldOpenSettings, isTrue);
      expect(silentNoOp.detail, contains('open App Settings'));

      // Case 4: Repeated denial (attempt #2 with no rationale) -> routes to Settings.
      final repeatDeny = resolveAndroidPermissionOutcome(
        sdkInt: 35,
        requiredPermissions: spec.required,
        statuses: {
          Permission.bluetoothScan: PermissionStatus.denied,
          Permission.bluetoothAdvertise: PermissionStatus.granted,
          Permission.bluetoothConnect: PermissionStatus.granted,
        },
        requestedFromOs: true,
        elapsedMs: 600,
        requestAttempts: 2,
      );
      expect(repeatDeny.granted, isFalse);
      expect(repeatDeny.shouldOpenSettings, isTrue);
    },
  );

  testWidgets(
    'MeshShell renders empty mesh state, sends local message, and opens verbose debug logs directly from AppBar',
    (tester) async {
      await tester.pumpWidget(const AetherMeshApp(autoBoot: false));
      await tester.pump();

      expect(find.text('Nearby Mesh'), findsAtLeastNWidgets(1));
      expect(find.text('Zero-infrastructure mesh ready'), findsOneWidget);

      await tester.enterText(find.byType(TextField), 'Hello offline mesh');
      await tester.tap(find.byIcon(Icons.arrow_upward_rounded));
      await tester.pump();

      expect(find.text('Hello offline mesh'), findsOneWidget);

      // Open Verbose Debug Logs directly from AppBar terminal button
      await tester.tap(find.byTooltip('Verbose debug logs'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));

      expect(find.text('Verbose Debug Logs'), findsOneWidget);
      expect(find.text('Export'), findsOneWidget);
      expect(find.text('Copy'), findsOneWidget);
      expect(find.text('ERROR'), findsOneWidget);
    },
  );
}
