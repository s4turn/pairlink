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
              'profile' => {'id': 'device-id', 'name': 'This device'},
              'contacts' || 'introductions' => [],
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
              'profile' => {'id': 'device-id', 'name': 'This device'},
              'contacts' => [
                {'id': 'peer-id', 'name': 'Peer', 'provenance': 'direct'},
              ],
              'introductions' || 'messages' => [],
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
