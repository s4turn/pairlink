import 'dart:io';
import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
import 'package:pairlink/core.dart';
import 'package:path/path.dart' as path;

void main() {
  test('two native vaults pair, reopen and serve HTTP over TLS-PSK', () async {
    final directory = await Directory.systemTemp.createTemp('pairlink-ffi-');
    final random = Random.secure();
    String key() => List.generate(
      32,
      (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
    final alicePath = path.join(directory.path, 'a.vault');
    final bobPath = path.join(directory.path, 'b.vault');
    final aliceKey = key();
    final alice = await Core.open(alicePath, aliceKey);
    final bob = await Core.open(bobPath, key());
    try {
      await alice.call('profile_set', {'name': 'First device'});
      await bob.call('profile_set', {'name': 'Second device'});
      final offer = await alice.call('pair_start') as Map;
      final reply =
          await bob.call('pair_reply', {'code': offer['code']}) as Map;
      final confirmation =
          await alice.call('pair_finish', {'code': reply['code']}) as Map;
      await bob.call('pair_confirm', {'code': confirmation['code']});
      alice.close();
      final reopened = await Core.open(alicePath, aliceKey);
      try {
        expect(await reopened.call('verify_list'), {
          'outgoing': [],
          'incoming': [],
        });
        expect(await reopened.call('contacts'), [
          containsPair('name', 'Second device'),
        ]);
        expect(await bob.call('contacts'), [
          containsPair('name', 'First device'),
        ]);
        final aliceProfile = await reopened.call('profile') as Map;
        final bobProfile = await bob.call('profile') as Map;
        final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        http.listen((request) async {
          final response = request.response;
          if (request.uri.path == '/health') {
            response.write('ready');
          } else {
            response.statusCode = HttpStatus.notFound;
          }
          await response.close();
        });
        try {
          await bob.call('service_grant', {
            'peer': aliceProfile['id'],
            'service': 'status',
          });
          final gateway = await bob.call('gateway_start', {
            'listen': '127.0.0.1:0',
            'backend': '127.0.0.1:${http.port}',
            'service': 'status',
          }) as Map;
          final args = {
            'peer': bobProfile['id'],
            'service': 'status',
            'address': gateway['listen'],
            'path': '/health',
          };
          expect(await reopened.call('service_get', args), {
            'status': 200,
            'body': 'ready',
          });
          await bob.call('service_revoke', {
            'peer': aliceProfile['id'],
            'service': 'status',
          });
          await expectLater(
            reopened.call('service_get', args),
            throwsA(isA<CoreException>()),
          );
          await bob.call('gateway_stop');
        } finally {
          await http.close(force: true);
        }
      } finally {
        reopened.close();
      }
    } finally {
      alice.close();
      bob.close();
      await directory.delete(recursive: true);
    }
  }, skip: Platform.environment['PAIRLINK_TEST_FFI'] != '1');
}
