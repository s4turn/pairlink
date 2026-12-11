import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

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
    // Widget tests inject their own core. Each packaged integration build
    // stages a real native library before invoking Flutter.
    return;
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
