// Run with dart test/vault_lock_process.dart on the desktop target.
import 'dart:async';
import 'dart:io';

import 'package:pairlink/vault_lock.dart';

Future<void> main(List<String> args) async {
  if (args.length == 2) {
    final database = args[0];
    final marker = File('$database.identity');
    await withVaultInitializationLock(database, () async {
      if (!await marker.exists()) {
        await Future<void>.delayed(const Duration(milliseconds: 200));
        await marker.writeAsString(args[1]);
      }
      stdout.write(await marker.readAsString());
    });
    return;
  }
  final dir = await Directory.systemTemp.createTemp('pairlink-lock-');
  try {
    final script = Platform.script.toFilePath();
    final db = '${dir.path}/test.vault';
    final runs = await Future.wait([
      for (var n = 0; n < 4; n++)
        Process.run(Platform.resolvedExecutable, [script, db, 'process-$n']),
    ]).timeout(const Duration(seconds: 30));
    final results = runs.map((r) => r.stdout).toSet();
    if (runs.any((r) => r.exitCode != 0) ||
        results.length != 1 ||
        results.single != await File('$db.identity').readAsString()) {
      throw StateError(
        'Concurrent first launches selected different vault identities.',
      );
    }
    stdout.writeln('Four concurrent processes opened one vault identity.');
  } finally {
    await dir.delete(recursive: true);
  }
}
