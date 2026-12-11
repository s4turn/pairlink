import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart' show kReleaseMode;

typedef _OpenNative = Pointer<Void> Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _CallNative = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>);
typedef _CloseNative = Void Function(Pointer<Void>);
typedef _FreeNative = Void Function(Pointer<Utf8>);

typedef CoreCall = Future<Object?> Function(
  String operation, [
  Map<String, Object?> arguments,
]);

const _asset = 'package:pairlink/core.dart';

@Native<_OpenNative>(assetId: _asset, symbol: 'pairlink_open')
external Pointer<Void> _bundledOpen(Pointer<Utf8> path, Pointer<Utf8> key);

@Native<_CallNative>(assetId: _asset, symbol: 'pairlink_call')
external Pointer<Utf8> _bundledCall(Pointer<Void> state, Pointer<Utf8> request);

@Native<_CloseNative>(assetId: _asset, symbol: 'pairlink_close')
external void _bundledClose(Pointer<Void> state);

@Native<_FreeNative>(assetId: _asset, symbol: 'pairlink_free')
external void _bundledFree(Pointer<Utf8> response);

class CoreException implements Exception {
  CoreException(this.message);
  final String message;

  @override
  String toString() => message;
}

class Core {
  Core._(this._port);

  final SendPort _port;

  static Future<Core> open(String database, String keyHex) async {
    final ready = ReceivePort();
    final worker = await Isolate.spawn(_serve, (
      ready.sendPort,
      database,
      keyHex,
    ), onError: ready.sendPort);
    try {
      final result = await ready.first;
      if (result is SendPort) return Core._(result);
      worker.kill();
      throw CoreException(
        'Could not open the local vault. ${result is String ? result : ''}',
      );
    } finally {
      ready.close();
    }
  }

  Future<Object?> call(
    String operation, [
    Map<String, Object?> arguments = const {},
  ]) async {
    final reply = ReceivePort();
    _port.send((reply.sendPort, jsonEncode({'op': operation, ...arguments})));
    try {
      final decoded =
          jsonDecode((await reply.first) as String) as Map<String, dynamic>;
      if (decoded['ok'] != true) {
        throw CoreException(
          decoded['error'] as String? ?? 'The request failed.',
        );
      }
      return decoded['result'];
    } finally {
      reply.close();
    }
  }

  void close() => _port.send(null);
}

void _serve((SendPort, String, String) setup) {
  final (ready, database, key) = setup;
  try {
    final override = kReleaseMode
        ? null
        : Platform.environment['PAIRLINK_LIBRARY'];
    final library = override == null || Platform.isAndroid || Platform.isIOS
        ? null
        : DynamicLibrary.open(override);
    final open =
        library?.lookupFunction<_OpenNative, _OpenNative>('pairlink_open') ??
        _bundledOpen;
    final call =
        library?.lookupFunction<_CallNative, _CallNative>('pairlink_call') ??
        _bundledCall;
    final close =
        library?.lookupFunction<_CloseNative, void Function(Pointer<Void>)>(
          'pairlink_close',
        ) ??
        _bundledClose;
    final free =
        library?.lookupFunction<_FreeNative, void Function(Pointer<Utf8>)>(
          'pairlink_free',
        ) ??
        _bundledFree;
    final databasePointer = database.toNativeUtf8(allocator: calloc);
    final keyPointer = key.toNativeUtf8(allocator: calloc);
    final state = open(databasePointer, keyPointer);
    try {
      keyPointer
          .cast<Uint8>()
          .asTypedList(key.length)
          .fillRange(0, key.length, 0);
    } finally {
      calloc.free(keyPointer);
      calloc.free(databasePointer);
    }
    if (state == nullptr) {
      throw CoreException('Vault key or database could not be read.');
    }

    final requests = ReceivePort();
    ready.send(requests.sendPort);
    requests.listen((message) {
      if (message == null) {
        requests.close();
        close(state);
        return;
      }
      final (reply, request) = message as (SendPort, String);
      final input = request.toNativeUtf8(allocator: calloc);
      try {
        final response = call(state, input);
        if (response == nullptr) {
          throw CoreException('The native core returned no response.');
        }
        try {
          reply.send(response.toDartString());
        } finally {
          free(response);
        }
      } catch (error) {
        reply.send(jsonEncode({'ok': false, 'error': error.toString()}));
      } finally {
        calloc.free(input);
      }
    });
  } catch (error) {
    ready.send(error.toString());
  }
}
