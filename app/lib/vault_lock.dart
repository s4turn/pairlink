import 'dart:io';

/// Hold one OS lock across key lookup, first creation, and opening the vault.
/// Keep the lock file in place so competing processes always lock the same file.
Future<T> withVaultInitializationLock<T>(
  String database,
  Future<T> Function() open,
) async {
  final file = await File('$database.init-lock').open(mode: FileMode.append);
  try {
    await file.lock(FileLock.blockingExclusive);
    return await open();
  } finally {
    await file.close();
  }
}
