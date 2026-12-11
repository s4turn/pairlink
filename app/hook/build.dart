import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

import 'native_header.dart';

Future<void> main(List<String> args) => build(args, (input, output) async {
  if (!input.config.buildCodeAssets) return;
  final config = input.config.code;
  final os = config.targetOS;
  final architecture = config.targetArchitecture;
  final platform = switch (os) {
    OS.iOS => config.iOS.targetSdk == IOSSdk.iPhoneOS ? 'ios' : 'ios-simulator',
    OS.macOS => 'macos',
    OS.android => 'android',
    OS.linux => 'linux',
    OS.windows => 'windows',
    _ => throw UnsupportedError('Pairlink has no native build for $os.'),
  };
  final library = switch (os) {
    OS.iOS || OS.macOS => 'libpairlink.dylib',
    OS.windows => 'pairlink.dll',
    _ => 'libpairlink.so',
  };

  final directory = input.packageRoot.resolve('native/');
  output.dependencies.add(directory);
  final target = directory.resolve('$platform-$architecture/');
  if (Directory.fromUri(target).existsSync()) {
    output.dependencies.add(target);
  }
  final candidate = target.resolve(library);
  if (!File.fromUri(candidate).existsSync()) {
    throw StateError(
      'Missing Pairlink native library for $platform-$architecture. '
      'Stage it with scripts/stage_native.py before building or testing.',
    );
  }
  if (!matchesTarget(
    File.fromUri(candidate),
    platform,
    architecture.toString(),
  )) {
    throw StateError(
      'Wrong native library format or architecture for $platform-$architecture.',
    );
  }
  output.dependencies.add(candidate);
  output.assets.code.add(
    CodeAsset(
      package: input.packageName,
      name: 'core.dart',
      linkMode: DynamicLoadingBundled(),
      file: candidate,
    ),
  );
});
