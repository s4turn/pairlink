import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pairlink/main.dart';
import 'package:pairlink/pairing_print.dart';
import 'package:qr_flutter/qr_flutter.dart';

void main() {
  testWidgets('Pairing displays and prints the same offer', (tester) async {
    await tester.binding.setSurfaceSize(const Size(390, 844));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    const channel = MethodChannel('net.nfet.printing');
    final messenger = tester.binding.defaultBinaryMessenger;
    Map<Object?, Object?>? printJob;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'printingInfo') return {'canPrint': true};
      expect(call.method, 'printPdf');
      printJob = call.arguments as Map<Object?, Object?>;
      return 1;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final operations = <String>[];
    await tester.pumpWidget(
      PairlinkApp(
        openForTesting: () async {
          return (
            operation, [
            Map<String, Object?> arguments = const {},
          ]) async {
            operations.add(operation);
            return switch (operation) {
              'verify_list' => {'outgoing': [], 'incoming': []},
              'profile' => {'id': 'device-id', 'name': 'This device'},
              'contacts' || 'introductions' || 'pair_resumable' => [],
              'pair_start' => {'code': 'test fixture for a pairing offer'},
              _ => throw StateError(operation),
            };
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Pair in person'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Show a new pairing code'));
    await tester.pumpAndSettle();
    expect(find.byType(QrImageView), findsOneWidget);
    expect(find.text('Scan the reply'), findsOneWidget);
    expect(find.text(pairingPrintReminder), findsOneWidget);
    await tester.ensureVisible(find.text('Print QR code'));
    await tester.tap(find.text('Print QR code'));
    await tester.pump();

    final job = printJob!;
    expect(job['name'], 'Pairlink pairing code');
    expect(job.values, isNot(contains('test fixture for a pairing offer')));
    final layout = Completer<ByteData?>();
    await messenger.handlePlatformMessage(
      channel.name,
      channel.codec.encodeMethodCall(MethodCall('onLayout', job)),
      layout.complete,
    );
    final pdf = channel.codec.decodeEnvelope((await layout.future)!);
    expect(pdf, isA<Uint8List>());
    expect(String.fromCharCodes((pdf as Uint8List).take(5)), '%PDF-');
    await messenger.handlePlatformMessage(
      channel.name,
      channel.codec.encodeMethodCall(
        MethodCall('onCompleted', {'job': job['job'], 'completed': false}),
      ),
      (_) {},
    );
    await tester.pumpAndSettle();
    expect(find.byType(QrImageView), findsOneWidget);
    expect(operations.where((op) => op == 'pair_start'), hasLength(1));
  });

  testWidgets('Restores a final QR after restarting the app', (tester) async {
    await tester.pumpWidget(
      PairlinkApp(
        openForTesting: () async {
          return (op, [args = const <String, Object?>{}]) async => switch (op) {
            'verify_list' => {'outgoing': [], 'incoming': []},
            'profile' => {'id': 'a', 'name': 'Me'},
            'contacts' || 'introductions' => [],
            'pair_resumable' => [
              {'peer': 'b', 'peer_name': 'Peer'},
            ],
            'pair_resume' when args['peer'] == 'b' => {
              'code': 'persisted-final-code',
            },
            _ => throw StateError(op),
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Pair in person'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Show confirmation for Peer'));
    await tester.pumpAndSettle();
    expect(find.byType(QrImageView), findsOneWidget);
    expect(
      find.text('Have the other device scan this confirmation.'),
      findsOneWidget,
    );
  });

  testWidgets(
    'Sender approves the verified recipient and four local routes before sending',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(750, 1200));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      const id = '0123456789abcdef0123456789abcdef';
      final routes = [
        for (var i = 1; i <= 4; i++)
          {'name': 'Local contact $i', 'id': 'route-$i'},
      ];
      final starts = <Map<String, Object?>>[];
      await tester.pumpWidget(
        PairlinkApp(
          openForTesting: () async {
            return (op, [args = const <String, Object?>{}]) async {
              if (op == 'intro_start') starts.add(args);
              return switch (op) {
                'verify_list' => {'outgoing': [], 'incoming': []},
                'profile' => {'id': 'a', 'name': 'Me'},
                'contacts' || 'introductions' || 'pair_resumable' => [],
                'intro_preview' when args['recipient'] == id => {
                  'recipient': id,
                  'routes': routes,
                },
                'intro_start' => {'carrier_accepted': 0, 'queued': 4},
                _ => throw StateError(op),
              };
            };
          },
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Get introduced'));
      await tester.pumpAndSettle();
      final fields = find.byType(TextField);
      await tester.enterText(fields.at(2), 'Recipient');
      await tester.enterText(fields.at(3), id);
      await tester.tap(find.text('Import introduction invitation'));
      await tester.pump();
      tester
          .state<NavigatorState>(find.byType(Navigator))
          .pop('imported-invitation');
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(starts, isEmpty);
      expect(find.text('Local contact 4'), findsOneWidget);
      await tester.tap(find.text('Approve four introducers'));
      await tester.pumpAndSettle();
      expect(starts.single['recipient'], id);
      expect(starts.single['routes'], routes.map((r) => r['id']).toList());
      expect(
        find.text(
          'Mailbox accepted 0 introduction packets. Queued on this device: 4.',
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets('A paired contact can send a message and call its service', (
    tester,
  ) async {
    final calls = <(String, Map<String, Object?>)>[];
    await tester.pumpWidget(
      PairlinkApp(
        openForTesting: () async {
          return (
            operation, [
            Map<String, Object?> arguments = const {},
          ]) async {
            calls.add((operation, arguments));
            return switch (operation) {
              'verify_list' => {'outgoing': [], 'incoming': []},
              'profile' => {'id': 'device-id', 'name': 'This device'},
              'contacts' => [
                {'id': 'peer-id', 'name': 'Peer', 'provenance': 'direct'},
              ],
              'introductions' || 'messages' || 'pair_resumable' => [],
              'send' => {'id': 'message-id'},
              'service_get' => {'status': 200, 'body': 'ready'},
              _ => throw StateError(operation),
            };
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Peer'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'hello');
    await tester.tap(find.text('Send message'));
    await tester.pumpAndSettle();
    expect(
      calls.lastWhere((entry) => entry.$1 == 'send').$2,
      containsPair('text', 'hello'),
    );
    await tester.tap(find.text('Services'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).at(0), 'files');
    await tester.enterText(find.byType(TextField).at(1), 'service.example:443');
    await tester.ensureVisible(find.text('Connect with shared key'));
    await tester.tap(find.text('Connect with shared key'));
    await tester.pumpAndSettle();
    expect(find.text('HTTP 200\nready'), findsOneWidget);
    expect(calls.last.$2, containsPair('peer', 'peer-id'));
  });
}
