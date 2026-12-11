import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pairlink/main.dart';
import 'package:pairlink/verification.dart';

const bank = '0123456789abcdef0123456789abcdef';
const org = 'Example Bank (FR)';
const service = 'retail';
const lookup = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

class TestVault {
  final calls = <(String, Map<String, Object?>)>[];
  final contacts = [
    {'id': 'one', 'name': 'Auditor', 'provenance': 'physical'},
    {'id': 'two', 'name': 'Regulator', 'provenance': 'physical'},
    {'id': 'three', 'name': 'Indirect source', 'provenance': 'introduced'},
  ];
  bool conflict = false;
  bool answered = false;
  bool incoming = false;
  int questionExpiry = 2100000000;
  bool result = false;

  Future<Object?> call(
    String op, [
    Map<String, Object?> args = const {},
  ]) async {
    calls.add((op, args));
    switch (op) {
      case 'profile':
        return {'id': 'me', 'name': 'Me'};
      case 'contacts':
        return contacts;
      case 'messages':
      case 'introductions':
      case 'pair_resumable':
        return [];
      case 'verify_list':
        return {
          'incoming': [
            if (incoming && !answered)
              {
                'id': 'question',
                'name': 'Regulator',
                'requester': 'two',
                'expires': questionExpiry,
                'organization': org,
                'service': service,
              },
          ],
          'outgoing': [
            if (result)
              {
                'id': lookup,
                'organization': org,
                'service': service,
                'policy': 'crowd',
                'status': conflict ? 'conflict' : 'confirmed',
                'endpoint': conflict ? null : bank,
                'witnesses': [
                  {'id': 'one', 'name': 'Auditor', 'endpoint': bank},
                  {
                    'id': 'two',
                    'name': 'Regulator',
                    'endpoint': conflict
                        ? '00000000000000000000000000000000'
                        : bank,
                  },
                ],
              },
          ],
        };
      case 'verify_start':
        return {'id': lookup};
      case 'verify_answer':
        answered = true;
        return {};
      case 'service_get':
        conflict = true;
        throw StateError('Conflicting identity reports');
      case 'intro_preview':
        return {
          'routes': [
            for (var i = 1; i <= 4; i++)
              {'id': 'route-$i', 'name': 'Local ${i.toString()}'},
          ],
        };
      case 'intro_start':
        return {'queued': 4};
      default:
        throw StateError(op);
    }
  }
}

Future<void> open(
  WidgetTester tester,
  TestVault core, {
  Size size = const Size(390, 844),
}) async {
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(PairlinkApp(openForTesting: () async => core.call));
  await tester.pumpAndSettle();
  await tap(tester, 'Verify');
}

Future<void> tap(WidgetTester tester, String text) async {
  final target = find.text(text);
  await Scrollable.ensureVisible(tester.element(target), alignment: 0.5);
  await tester.pump();
  await tester.tap(target);
  await tester.pumpAndSettle();
}

Finder field(String label) => find.byWidgetPredicate(
  (w) => w is TextField && w.decoration?.labelText == label,
);
FilledButton button(WidgetTester tester, String text) =>
    tester.widget(find.widgetWithText(FilledButton, text));

void main() {
  test(
    'A verification deadline crossed during reload is rechecked exactly once',
    () {
      final before = DateTime.fromMillisecondsSinceEpoch(999);
      final after = DateTime.fromMillisecondsSinceEpoch(1001);
      expect(verificationRefreshDelay([1, 5], before, after), Duration.zero);
      expect(
        verificationRefreshDelay([1, 5], after, after),
        const Duration(milliseconds: 3999),
      );
      expect(verificationRefreshDelay([1], after, after), isNull);
    },
  );
  testWidgets(
    'Only directly paired sources may be selected and switching to authority requires a new choice',
    (tester) async {
      final vault = TestVault();
      await open(tester, vault);
      await tap(tester, 'New identity request');
      await tester.enterText(field('Organization'), org);
      await tester.enterText(field('Service'), service);
      expect(find.text('Indirect source'), findsNothing);
      await tap(tester, 'Auditor');
      expect(button(tester, 'Ask selected sources').onPressed, isNull);
      await tap(tester, 'Regulator');
      expect(button(tester, 'Ask selected sources').onPressed, isNotNull);
      await tap(tester, 'One authority');
      expect(button(tester, 'Ask this authority').onPressed, isNull);
      await tap(tester, 'Regulator');
      await tap(tester, 'Ask this authority');
      final args = vault.calls.singleWhere((c) => c.$1 == 'verify_start').$2;
      expect(args, {
        'organization': org,
        'service': service,
        'witnesses': ['two'],
        'policy': 'authority',
        'relay': 'http://localhost:3000',
      });
    },
  );

  testWidgets(
    'An answer requires an independent device ID and explicit confirmation',
    (tester) async {
      final vault = TestVault()..incoming = true;
      await open(tester, vault);
      await tap(tester, '$org · $service');
      final input = field('Independently checked device ID');
      expect(tester.widget<TextField>(input).controller?.text ?? '', isEmpty);
      await tester.enterText(input, bank);
      final affirm =
          'I independently checked that this organization authorized this device for this service.';
      await tap(tester, affirm);
      await tester.enterText(input, 'f$bank');
      await tester.pump();
      expect(button(tester, 'Send my answer').onPressed, isNull);
      await tester.enterText(input, bank);
      await tap(tester, affirm);
      final reviewedExpiry = vault.questionExpiry;
      vault.questionExpiry++;
      await tap(tester, 'Send my answer');
      final args = vault.calls.singleWhere((c) => c.$1 == 'verify_answer').$2;
      expect(args, {
        'id': 'question',
        'requester': 'two',
        'organization': org,
        'service': service,
        'expires': reviewedExpiry,
        'endpoint': bank,
        'relay': 'http://localhost:3000',
      });
    },
  );

  testWidgets(
    'Introductions carry the selected lookup through preview and approval',
    (tester) async {
      final vault = TestVault()..result = true;
      await open(tester, vault, size: const Size(950, 1200));
      await tap(tester, '$org · $service');
      await tap(tester, 'Use as recipient');
      expect(
        tester
            .widget<TextField>(field('Verified recipient device ID'))
            .readOnly,
        isTrue,
      );
      expect(
        tester.widget<TextField>(field('Name of the recipient')).readOnly,
        isTrue,
      );
      await tester.tap(find.text('Import introduction invitation'));
      await tester.pump();
      tester.state<NavigatorState>(find.byType(Navigator)).pop('invitation');
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tap(tester, 'Approve four introducers');
      for (final op in ['intro_preview', 'intro_start']) {
        final args = vault.calls.singleWhere((c) => c.$1 == op).$2;
        expect(args['verification'], lookup);
        expect(args['service'], service);
        expect(args['organization'], org);
        expect(args['recipient'], bank);
      }
      await tap(tester, 'Clear verified identity');
      expect(
        tester
            .widget<TextField>(field('Verified recipient device ID'))
            .controller!
            .text,
        isEmpty,
      );
    },
  );

  testWidgets(
    'Paired service uses the confirmed scope and blocks a later conflict',
    (tester) async {
      final vault = TestVault()..result = true;
      vault.contacts.add({
        'id': bank,
        'name': 'Paired service',
        'provenance': 'introduced',
      });
      await open(tester, vault);
      await tap(tester, 'Contacts');
      await tap(tester, 'Auditor');
      await tester.enterText(
        field('Message'),
        'Private unsent note for the auditor',
      );
      await tap(tester, 'Verify');
      await tap(tester, '$org · $service');
      await tap(tester, 'Open paired service');
      await tap(tester, 'Messages');
      expect(
        tester.widget<TextField>(field('Message')).controller!.text,
        isEmpty,
      );
      await tap(tester, 'Services');
      expect(tester.widget<TextField>(field('Service name')).readOnly, isTrue);
      await tester.enterText(field('Server address'), 'bank.example:7443');
      await tap(tester, 'Connect with shared key');
      final args = vault.calls.singleWhere((c) => c.$1 == 'service_get').$2;
      expect(args['verification'], lookup);
      expect(args['organization'], org);
      expect(args['service'], service);
      expect(args['peer'], bank);
      expect(button(tester, 'Connect with shared key').onPressed, isNull);
      await tap(tester, 'Verify');
      await tap(tester, '$org · $service');
      expect(find.textContaining('Conflicting answers'), findsOneWidget);
      expect(find.text('Open paired service'), findsNothing);
    },
  );
}
