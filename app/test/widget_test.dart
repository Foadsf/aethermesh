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
      // Android 10 & 11 (API 29-30): legacy BT is install-time; only locationWhenInUse is runtime.
      for (final sdk in [29, 30]) {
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

      // Android 13+ (API 33-35): BLE required, NEARBY_WIFI_DEVICES optional (non-blocking).
      for (final sdk in [33, 34, 35]) {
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

  testWidgets(
    'MeshShell renders empty mesh state, sends local message, and opens verbose debug logs',
    (tester) async {
      await tester.pumpWidget(const AetherMeshApp(autoBoot: false));
      await tester.pump();

      expect(find.text('Nearby Mesh'), findsAtLeastNWidgets(1));
      expect(find.text('Zero-infrastructure mesh ready'), findsOneWidget);

      await tester.enterText(find.byType(TextField), 'Hello offline mesh');
      await tester.tap(find.byIcon(Icons.arrow_upward_rounded));
      await tester.pump();

      expect(find.text('Hello offline mesh'), findsOneWidget);

      // Open Radio Power sheet -> Debug Logs sheet
      await tester.tap(find.byTooltip('Radio power & overlays'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.ensureVisible(find.text('Debug Logs'));
      await tester.tap(find.text('Debug Logs'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));

      expect(find.text('Verbose Debug Logs'), findsOneWidget);
    },
  );
}
