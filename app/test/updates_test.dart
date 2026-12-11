import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pairlink/main.dart';
import 'package:pairlink/updates.dart';

void main() {
  void mockAndroidSigner(WidgetTester tester, bool acceptsPilot) {
    const channel = MethodChannel('org.pairlink/distribution');
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'acceptsPilotApk');
      return acceptsPilot;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  }

  testWidgets(
    'Device shows the installed build and compatible Android update',
    (tester) async {
      mockAndroidSigner(tester, true);
      await tester.binding.setSurfaceSize(const Size(850, 1150));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        PairlinkApp(
          openForTesting: () async {
            return (op, [args = const <String, Object?>{}]) async =>
                switch (op) {
                  'profile' => {'id': 'test', 'name': 'Me'},
                  'verify_list' => {'outgoing': [], 'incoming': []},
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
    },
  );

  testWidgets(
    'Release action opens the fixed URL and supports copying on failure',
    (tester) async {
      mockAndroidSigner(tester, true);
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
      await tester.pumpAndSettle();
      final open = find.text('View latest release');
      final copy = find.text('Copy update link');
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
    mockAndroidSigner(tester, true);
    await tester.pumpWidget(
      PairlinkApp(
        openForTesting: () async => throw Exception('Vault unavailable'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Could not load Pairlink'), findsOneWidget);
    expect(find.text('View latest release'), findsOneWidget);
  });

  testWidgets('Other Android signers get channel guidance', (tester) async {
    mockAndroidSigner(tester, false);
    Uri? opened;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: UpdateControls(
            open: (url) async {
              opened = url;
              return true;
            },
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('View latest release'), findsNothing);
    await tester.tap(find.text('Update instructions'));
    expect(opened?.path, '/s4turn/pairlink/blob/main/docs/updates.md');
  });

  testWidgets('Unknown Android signer never offers the pilot APK', (
    tester,
  ) async {
    await tester.pumpWidget(
      const MaterialApp(home: Scaffold(body: UpdateControls())),
    );
    await tester.pumpAndSettle();
    expect(find.text('View latest release'), findsNothing);
    expect(find.text('Update instructions'), findsOneWidget);
  });

  testWidgets('Mac development edition offers a source update', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(home: Scaffold(body: UpdateControls())),
    );
    await tester.pumpAndSettle();
    expect(find.text('Source update instructions'), findsOneWidget);
    expect(find.text('View latest release'), findsNothing);
  }, variant: TargetPlatformVariant.only(TargetPlatform.macOS));

  testWidgets('iPhone release instructions require a signed build', (
    tester,
  ) async {
    await tester.pumpWidget(
      const MaterialApp(home: Scaffold(body: UpdateControls())),
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('signed iPhone build'), findsOneWidget);
    expect(find.text('View latest release'), findsNothing);
  }, variant: TargetPlatformVariant.only(TargetPlatform.iOS));
}
