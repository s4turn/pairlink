# Pairlink client

The Flutter source and runners target iOS, Android, Windows, macOS and Linux.
Use Flutter 3.50 or newer and the platform toolchain for the target. The
client calls the Rust library over four C ABI functions. Flutter's native
asset build hook packages the library into the application.

## Desktop

From this directory on the target desktop host:

```sh
flutter pub get
python3 scripts/stage_native.py
flutter run -d macos
```

Use `-d windows` on Windows or `-d linux` on Linux. The script invokes Cargo
for the native host target, which needs to be installed in Rustup. Install
the platform development dependencies needed by Flutter and the Rust TLS
library. On Linux, the secure storage plugin uses a Secret Service daemon
and needs its development dependencies when building. The printing plugin
uses GTK 3 Unix printing headers on Linux. On Windows and Linux, printing
5.15.1 downloads a PDFium binary from the Chromium 5200 release by default
and loads its CMake configuration. The plugin accepts a release version and
architecture but does not verify the archive digest. These desktop builds
therefore also depend on the integrity of the upstream release assets.

On macOS, `flutter build macos --debug` produces the local app bundle under
`build/macos/Build/Products/Debug/`. Debug/profile builds use a distinct
encrypted development vault and a local macOS Keychain item. A macOS release
build uses the Data Protection Keychain and requires a valid signing setup.

## Mobile

On a Mac with Xcode, install the needed Rust targets and stage the device or
simulator library. For example:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
python3 scripts/stage_native.py ios-arm64
python3 scripts/stage_native.py ios-simulator-arm64
flutter run -d <device>
```

For a compile-only iPhone build, use `flutter build ios --debug --no-codesign`
after staging the device library. If Xcode rejects a framework's Finder
metadata, build from a checkout and Flutter SDK outside cloud-synced folders.
Unsigned builds require Apple signing and device provisioning before installation.

For an Android ARM64 device, install SDK platforms 35 and 36, Build-Tools
36.0.0, Platform-Tools, Command-line Tools, and NDK 28.2.13676358 from SDK
Manager. Then stage the Rust library with the NDK compiler/linker. For example, with
`cargo-ndk` available:

```sh
cd ..
cargo ndk -t arm64-v8a -p 24 build --release --lib --locked
cd app
python3 scripts/stage_native.py android-arm64 --library ../target/aarch64-linux-android/release/libpairlink.so
flutter run -d <device>
```

Stage every architecture an app archive will actually ship. For an ARM64-only
development APK use `flutter build apk --debug --target-platform android-arm64` after staging that
library. Use a real phone for the built-in camera workflow. Devices without a
supported scanner can display a private offer for a phone to scan and finish
through the same configured mailbox. The private offer must stay unread by a
third party in that flow.

## Distribution

### Publish a private pilot update

On the publishing Mac, bump the version and build number in `pubspec.yaml`,
build both ARM64 debug packages from that checkout, and place them in
`../target/artifacts` as `Pairlink-Android-arm64-debug.apk` and
`Pairlink-macOS-arm64-debug.zip`. Use the same Android pilot signing key.
Keep each release's original artifacts for retries. From this directory:

```sh
python3 scripts/publish_pilot.py --check
# After the clean release commit is on GitHub:
python3 scripts/publish_pilot.py
```

The publisher checks package identities, versions, the APK signer, and the Mac
signature. It uploads the two packages and their checksums to a draft, checks
GitHub's asset digests, and publishes the release on the private repository.
Rerun with the same files after an interruption. A new version and build are
required for replacement binaries. The user-facing [update guide](../docs/updates.md)
covers existing installations and source-built platforms.

### Android production signing

A release build requires your upload or release key. Set
`PAIRLINK_ANDROID_KEY_PROPERTIES` to a private properties file, or use
`android/key.properties` (Git-ignored). Supply `storeFile`, `storePassword`,
`keyAlias`, `keyPassword`, and `certificateSha256`. Relative keystore paths
are relative to the properties file. Obtain the expected SHA-256 fingerprint
from your signing records. The release task rejects Android debug certificates.
Rebuild the Rust release targets from the intended checkout before packaging.
Put the Android NDK's `llvm-strip` on PATH or pass its path with `--llvm-strip`.
The verifier compares each packaged core with the Cargo release output after
applying the same stripping step as Android Gradle.

```sh
flutter build apk --release --target-platform android-arm64
python3 scripts/verify_apk.py build/app/outputs/flutter-apk/app-release.apk "$EXPECTED_CERT_SHA256" --apksigner "$ANDROID_HOME/build-tools/36.0.0/apksigner"
```

The native hook checks every requested target and architecture, including for
tests. macOS universal builds require both macOS Rust slices. Build Apple apps
outside file-synced directories. To move a verified local macOS bundle through a
synced folder, archive it first from the clean build directory:

```sh
codesign --verify --deep --strict pairlink.app
ditto -c -k --keepParent --norsrc --noextattr pairlink.app Pairlink-macOS.zip
```

## Verification

Stage the host Rust library first. Run `flutter analyze` and `flutter test` to exercise the user interface. The repository's root
README documents local mailbox and service setup.

A staged host library enables the native smoke test. It pairs two temporary
vaults using the Flutter C ABI bridge, reads a contact after a restart,
then retrieves HTTP over TLS-PSK and verifies revocation.

```sh
PAIRLINK_TEST_FFI=1 flutter test
dart test/vault_lock_process.dart
```

In the desktop app, **Device → Host a service** opens a TLS 1.3 PSK listener
in front of a local HTTP server. Use **Contacts → Services → Grant access**
for each allowed contact. The same service name must be used by the host and
its callers. Keep the app running while hosting.
