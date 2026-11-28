import 'package:aethermesh/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('linkVisualForTier maps all 5 transport tiers distinctly', () {
    expect(linkVisualForTier(0).$1, AetherPalette.bleTeal);
    expect(linkVisualForTier(1).$1, AetherPalette.wifiAmber);
    expect(linkVisualForTier(2).$1, AetherPalette.lanSky);
    expect(linkVisualForTier(3).$1, AetherPalette.torAmethyst);
    expect(linkVisualForTier(4).$1, AetherPalette.i2pIndigo);
  });

  testWidgets('MeshShell renders empty mesh state and sends local message',
      (tester) async {
    await tester.pumpWidget(const AetherMeshApp(autoBoot: false));
    await tester.pump();

    expect(find.text('Nearby Mesh'), findsAtLeastNWidgets(1));
    expect(find.text('Zero-infrastructure mesh ready'), findsOneWidget);

    await tester.enterText(find.byType(TextField), 'Hello offline mesh');
    await tester.tap(find.byIcon(Icons.arrow_upward_rounded));
    await tester.pump();

    expect(find.text('Hello offline mesh'), findsOneWidget);
  });
}
