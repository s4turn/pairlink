# Qualifying a Mac distribution build

The public pilot provides the Mac app as source. A future Developer ID download requires an Apple Developer team with a distribution certificate, notarization credentials, and the appropriate signing configuration for the app's Keychain entitlements.

## Build and sign

1. Build Flutter **Release** from the pinned release commit with locked dependencies and freshly staged Rust libraries for every advertised architecture. Use the existing bundle ID `org.pairlink.pairlink`. Record the commit, Flutter SDK version, Team ID, app version and build number.
2. Inspect the Runner and nested frameworks before final signing. In a local ARM64 Release/AOT build with Flutter 3.50.3 and Xcode 27.2, the Runner's search paths were `/usr/lib/swift` and `@executable_path/../Frameworks`. The temporary build path observed in the 0.2.1 debug Runner was absent. The upstream FlutterMacOS framework carried an additional `/usr/local/lib/.` search path. Inspect the framework's dependencies and search paths with `otool -L` and `otool -l`. For that engine, remove the unused entry from the staged framework before signing.

   ```sh
   engine="pairlink.app/Contents/Frameworks/FlutterMacOS.framework/Versions/A/FlutterMacOS"
   install_name_tool -delete_rpath /usr/local/lib/. "$engine"
   ```

3. Sign the final nested code and application with the intended Developer ID Application identity, hardened runtime, secure timestamp and required entitlements. Preserve the production Keychain configuration. Editing any binary after final signing invalidates its signature.
4. Archive the signed app and submit it to Apple's notary service. After acceptance, staple the ticket to the app and create the final ZIP. [Apple notarization instructions](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)

## Verify the download

Extract the **final** ZIP on a Mac with Gatekeeper enabled and Xcode command-line tools installed. Run the checker from the repository root with the expected Team ID, version, build and architectures from the release record.

```sh
ditto -x -k Pairlink-macOS.zip "$verification_directory"
python3 app/scripts/verify_macos_release.py "$verification_directory/pairlink.app" \
  --team "$APPLE_TEAM_ID" --version "$VERSION" --build "$BUILD" --arch arm64
```

The checker verifies bundle identity, Release/AOT layout, bundled architectures, library search paths, the Developer ID signature and Team ID, hardened runtime, the stapled ticket and both Apple distribution assessments. Use `--arch arm64 x86_64` for a universal download. Record the SHA-256 of the exact tested ZIP before uploading it. [Apple Gatekeeper guidance](https://support.apple.com/en-us/102445)

## Verify the upgrade with the actual Keychain

In a disposable macOS user account, install the previous signed **release** edition, create a test contact and record the device ID. Quit the app, download the signed candidate through a browser, replace the app through Finder, then launch it. Confirm that it retrieves the original key, opens the same vault, retains the contact, and can exchange an acknowledged message. Record any Keychain approval prompt.

The Mac debug pilot uses a development vault and a separate login Keychain item. A signed Release build opens the production vault through the Data Protection Keychain. Passing the package checks alone does not migrate pilot keys or contacts. A pilot-to-release update needs its own migration implementation and a real Keychain upgrade test before it can be offered in-place. The local Release/AOT inspection used no Apple account or user vault.
