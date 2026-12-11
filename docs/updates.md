# Update Pairlink

Open **Device → Updates** to see instructions for this installation. The [latest pilot release](https://github.com/s4turn/pairlink/releases/latest) is public. Check the version and build against the values shown on the device.

| Installed edition | Update route |
|---|---|
| Android ARM64 pilot | Download the pilot APK, open it, and choose **Update**. On current builds the app checks its installed package ID, signer, debug flag and supported ABI before presenting this route. Keep Pairlink installed. If Android reports a signature conflict, stop and use the channel that supplied your installed app. Uninstalling or clearing storage can destroy the vault key. |
| Other Android builds | Get an update signed by the store or developer who supplied your installed app. A local debug build can have its own signer. |
| Mac development pilot | Use the source updater below. Keep the current app until you have opened the new build under the same macOS account and verified your device ID and contacts. The login Keychain may ask for approval. Keep the old app if the new one cannot open the vault. The archived 0.2.1 Mac ZIP failed Gatekeeper. |
| Signed Mac release | Obtain an update from the developer who signed this edition. The development edition uses a separate local vault and Keychain item. |
| iPhone | Update through the original Apple channel. If Xcode installed the app, rebuild the tagged source with the same team, bundle ID and Keychain access. The public pilot has no installable iPhone package. |
| Windows or Linux | Run the desktop source updater below under the same OS account and secure-storage configuration. |

If upgrading from the first pilot, also follow the [contact and relay migration instructions](../README.md#upgrading-from-the-first-pilot). To receive release notifications, select **Watch → Custom → Releases** on GitHub.

For an offline handoff, a maintainer you have already paired with can send the version, build, filename and SHA-256 in a verified Pairlink conversation. Compare the digest before opening the file. This authenticates the file to that maintainer and the platform still enforces its installation requirements.

## One-command updates from source

Use a Pairlink checkout containing the public updater (0.2.2 or newer), Git, Python 3, and the [host build prerequisites](../app/README.md#desktop). A desktop build uses Flutter, Rust, a C compiler, libclang, and the platform toolchain. A headless relay or gateway needs the Rust and C toolchain.

| Target | Linux or macOS | Windows PowerShell |
|---|---|---|
| Desktop app | `python3 scripts/update_source.py desktop` | `py -3 scripts/update_source.py desktop` |
| Mailbox, gateway or CLI | `python3 scripts/update_source.py relay` | `py -3 scripts/update_source.py relay` |

The updater reads the public release metadata, verifies the release commit and tag, and builds from a clean checkout. It checks the installed product files before reusing a cached build. Repairs use a separate directory so the previous installation remains available. Use `--directory PATH` to choose where versioned builds live. The last line gives the path to open. For releases after 0.2.1 the updater requires an immutable GitHub release.

**Desktop.** Quit the running app and open the printed path. Keep its containing directory together with its libraries. Verify your device ID, then point any existing shortcut at the new app.

**Relay or gateway.** Stop the old service before switching its executable. Point its launcher at the path printed by the updater. Preserve the service account, working directory, listen address and arguments. Use the absolute path of the **existing** SQLite spool for a mailbox. For a gateway, preserve the vault and its private key file. Relative paths resolved from a new working directory can silently create a fresh database. Restart and confirm an authenticated acknowledgment between two previously paired clients.

### Get the updater on an older checkout

Open the [public releases page](https://github.com/s4turn/pairlink/releases/latest) and use a published tag from 0.2.2 onward. From a directory beside the old checkout, for example:

```sh
git clone --branch v0.2.2 --depth 1 https://github.com/s4turn/pairlink.git pairlink-v0.2.2
cd pairlink-v0.2.2
```

Use this checkout for the update commands above.
