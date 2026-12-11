import 'package:aethermesh/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:permission_handler/permission_handler.dart';

void main() {
  test('linkVisualForTier maps all 6 transport tiers distinctly', () {
    expect(linkVisualForTier(0).$1, AetherPalette.bleTeal);
    expect(linkVisualForTier(1).$1, AetherPalette.wifiAmber);
    expect(linkVisualForTier(2).$1, AetherPalette.lanSky);
    expect(linkVisualForTier(3).$1, AetherPalette.torAmethyst);
    expect(linkVisualForTier(4).$1, AetherPalette.i2pIndigo);
    // AP-31: tier 5 (WAN Direct) must not fall through to the BLE default.
    expect(linkVisualForTier(5).$1, AetherPalette.wanDirect);
    expect(linkVisualForTier(5).$3, 'WAN Direct · Internet');
    expect(linkVisualForTier(5).$3, isNot(linkVisualForTier(0).$3));
    expect(
      {for (var t = 0; t <= 5; t++) linkVisualForTier(t).$3}.length,
      6,
    );
  });

  test(
    'chatMessageVisible routes incoming DMs by sender id, not channel (AP-01)',
    () {
      const myId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      const peerId =
          'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
      // Incoming DM: channel is OUR id, senderId is the peer's id.
      expect(
        chatMessageVisible(
          senderId: peerId,
          channel: myId,
          isMe: false,
          activePeerId: peerId,
        ),
        isTrue,
      );
      // That same DM must NOT appear in the Nearby Mesh room...
      expect(
        chatMessageVisible(
          senderId: peerId,
          channel: myId,
          isMe: false,
          activePeerId: null,
        ),
        isFalse,
      );
      // ...nor in another peer's thread.
      expect(
        chatMessageVisible(
          senderId: peerId,
          channel: myId,
          isMe: false,
          activePeerId:
              'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
        ),
        isFalse,
      );
      // Our own sent DM (channel = peer id) still shows in that thread.
      expect(
        chatMessageVisible(
          senderId: null,
          channel: peerId,
          isMe: true,
          activePeerId: peerId,
        ),
        isTrue,
      );
      // Room messages only show in the room.
      expect(
        chatMessageVisible(
          senderId: peerId,
          channel: 'nearby',
          isMe: false,
          activePeerId: null,
        ),
        isTrue,
      );
      expect(
        chatMessageVisible(
          senderId: peerId,
          channel: 'nearby',
          isMe: false,
          activePeerId: peerId,
        ),
        isFalse,
      );
    },
  );

  test('activePeerAfterLoss resets the selected peer only when it left (AP-32)', () {
    expect(activePeerAfterLoss('peerA', 'peerA'), isNull);
    expect(activePeerAfterLoss('peerA', 'peerB'), 'peerA');
    expect(activePeerAfterLoss(null, 'peerA'), isNull);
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
