# Update Pairlink

Open **Device → View latest release** and sign in to GitHub with the invited account. Compare your installed version and build number with the release title. For a build that predates this button, open the [latest private release](https://github.com/s4turn/pairlink/releases/latest) in your browser.

| Platform | Install the update |
|---|---|
| Android ARM64 | Download the pilot APK, open it on the phone, and choose **Update**. Android checks the application ID and signer. If it reports a conflict or would require uninstalling, cancel and check which build originally installed the app. Uninstalling or clearing storage can destroy the vault key. |
| Apple Silicon Mac | Quit Pairlink, download the macOS debug ZIP and expand it. Replace the previous pilot `pairlink.app` in its installed location and reopen it under the same macOS account. The debug pilot uses its own Keychain entry and development vault. These builds are ad hoc signed. |
| iPhone | Install an update through the same Apple distribution channel that supplied the installed app. For a local Xcode installation, rebuild from the release tag with the same team, bundle ID and Keychain access. The pilot GitHub release has no installable iPhone package. |
| Windows or Linux | Build the tagged desktop app as described below. Use the same OS account and secure-storage configuration to open the existing vault. |

After updating, open **Device** and check that your device ID matches the previous installation. Your existing contacts should still be visible. Software distribution in this pilot trusts the GitHub repository, its publisher account and HTTPS. In particular, an ad hoc macOS signature checks bundle integrity and supplies no independent publisher identity. If upgrading from the first pilot, see the [contact and relay migration instructions](../README.md#upgrading-from-the-first-pilot).

For a notification when a new version is ready, subscribe to releases in the repository's **Watch → Custom** menu. [GitHub release notifications](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases)

For an offline handoff, a maintainer you have already paired with can send the version, build, filename and SHA-256 of the package through your verified Pairlink conversation. Compare the digest with the file you received before opening it. This authenticates the file to that maintainer using the existing pairing. The platform's installation and signing requirements still apply.

## One-command updates from source

From a Pairlink checkout containing this updater, use GitHub CLI with the invited account and install the [host build prerequisites](../app/README.md#desktop). A desktop build uses Flutter, Rust, a C compiler, libclang, and the platform toolchain. A headless relay or gateway needs the Rust and C toolchain.

| Target | Linux or macOS | Windows PowerShell |
|---|---|---|
| Desktop app | `python3 scripts/update_source.py desktop` | `py -3 scripts/update_source.py desktop` |
| Mailbox, gateway or CLI | `python3 scripts/update_source.py relay` | `py -3 scripts/update_source.py relay` |

Run the same command for each update. It looks up the latest published private release, checks the downloaded tag and its commit against GitHub, and builds it in a temporary checkout. The final line gives the complete executable or app path. Rerunning the command reuses a completed build of the same tag. Use `--directory PATH` to choose where versioned builds live. The source updater relies on GitHub and your build toolchain for software distribution. Pairlink relationship keys stay in the vault.

**Desktop.** Quit the running app and open the printed path. Keep its containing directory together with its libraries. Verify your device ID, then point any existing shortcut at the new app.

**Relay or gateway.** Stop the old service before switching its executable. Point its launcher at the path printed by the updater. Preserve the service account, working directory, listen address and arguments. Use the absolute path of the **existing** SQLite spool for a mailbox. For a gateway, preserve the vault and its private key file. Relative paths resolved from a new working directory can silently create a fresh database. Restart and confirm an authenticated acknowledgment between two previously paired clients.

### Get the updater on an older checkout

Read the latest release with `gh release view --repo github.com/s4turn/pairlink`. From a directory alongside your working checkout, clone a published tag into a new folder. The example uses `v0.2.1`. Substitute the chosen tag in both places.

```sh
gh repo clone https://github.com/s4turn/pairlink pairlink-v0.2.1 -- --branch v0.2.1 --depth 1
cd pairlink-v0.2.1
```

The same checkout can run the updater again for future releases.
