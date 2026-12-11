import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pairlink/main.dart';
import 'package:pairlink/updates.dart';

void main() {
  testWidgets('Device shows the installed build and private release entry', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(850, 1150));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      PairlinkApp(
        openForTesting: () async {
          return (op, [args = const <String, Object?>{}]) async => switch (op) {
            'profile' => {'id': 'test', 'name': 'Me'},
            'contacts' || 'introductions' || 'pair_resumable' => [],
            'gateway_status' => {'running': false},
            _ => throw StateError(op),
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Device'));
    await tester.pumpAndSettle();
    expect(appBuildName, isNotNull);
    expect(appBuildNumber, isNotNull);
    expect(
      find.text('Installed $appBuildName (build $appBuildNumber)'),
      findsOneWidget,
    );
    expect(find.text('View latest release'), findsOneWidget);
  });

  testWidgets(
    'Release action opens the fixed URL and supports copying on failure',
    (tester) async {
      int attempt = 0;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: UpdateControls(
              open: (url) async {
                expect(
                  url.toString(),
                  'https://github.com/s4turn/pairlink/releases/latest',
                );
                attempt++;
                if (attempt == 1) throw PlatformException(code: 'no_browser');
                return attempt == 3;
              },
            ),
          ),
        ),
      );
      final messenger = tester.binding.defaultBinaryMessenger;
      String? copied;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          copied = call.arguments['text'] as String;
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );
      final open = find.text('View latest release');
      final copy = find.text('Copy release link');
      expect(attempt, 0);
      await tester.tap(open);
      await tester.pumpAndSettle();
      await tester.tap(copy);
      await tester.pumpAndSettle();
      expect(copied, 'https://github.com/s4turn/pairlink/releases/latest');
      await tester.tap(open);
      await tester.pumpAndSettle();
      expect(copy, findsOneWidget);
      await tester.tap(open);
      await tester.pumpAndSettle();
      expect(copy, findsNothing);
      expect(attempt, 3);
    },
  );

  testWidgets('Release entry is available when the vault fails to open', (
    tester,
  ) async {
    await tester.pumpWidget(
      PairlinkApp(
        openForTesting: () async => throw Exception('Vault unavailable'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Could not load Pairlink'), findsOneWidget);
    expect(find.text('View latest release'), findsOneWidget);
  });

  testWidgets('iPhone release instructions require a signed build', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    try {
      await tester.pumpWidget(
        const MaterialApp(home: Scaffold(body: UpdateControls())),
      );
      expect(
        find.textContaining('signed build from your pilot organizer'),
        findsOneWidget,
      );
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}
