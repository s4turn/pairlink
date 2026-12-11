# Pairlink

100% vibe code

Pairlink pairs devices through private QR exchanges or four common introducers. Paired devices can send encrypted messages through a mailbox and make authenticated HTTP requests to services running behind a symmetric-only TLS 1.3 gateway.

## Update Pairlink

Open **Device → Updates** to see the update available for your installation. For an older build, open the [public pilot releases](https://github.com/s4turn/pairlink/releases/latest).

Android ARM64 pilot users can install a matching APK over the existing app. Mac development, Linux and Windows users can build the tagged desktop release with one command. Keep the old app until the new build opens the same device ID and contacts. Apple-signed Mac and iPhone installations should use their original signed distribution channel. [Update and migration instructions](docs/updates.md)

The public pilot trusts the GitHub release maintainers for software distribution. Android checks the installed app's signer. Pairlink uses the keys exchanged with contacts to protect communication.

## Build

The Rust workspace includes the native core, introduction protocol, transport and command-line tools. Install Rust 1.99, a native C compiler and libclang. See the [Flutter client build instructions](app/README.md) for iPhone, Android, macOS, Windows and Linux.

```sh
cargo build --release --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Set `PAIRLINK_TEST_OPENSSL` to an OpenSSL executable to run the additional TLS interoperability test. The Rust tests cover real loopback delivery and capture the public TLS handshake messages. The Flutter tests include a smoke test against the compiled native library when staged.

## Pair and message

Start a local mailbox server. Use a LAN address on the relay host to connect to it from another device. Only bind all interfaces on a network where you mean to expose the mailbox.

```sh
target/release/pairlink mailbox 127.0.0.1:5090 mailbox.sqlite
```

1. Open the installed app and set the device name in **Device**. Put the mailbox origin in each app's settings for remote messaging. You can specify up to three comma-separated HTTP origins for redundant delivery. Both endpoints must agree on at least one working mailbox.
2. Open **Pair in person**. Device A displays the first QR code, device B scans it and shows its reply. A scans the reply and displays the confirmation for B. Shield both secret-bearing displays. Choose **Print QR code** to use paper for a pairing step. Keep the printout hidden, collect it promptly, and destroy it after use. For a camera-less PC use the separate one-scan offer. The phone scans that offer privately and both endpoints refresh their shared mailbox to finish. One-scan offers rely on the confidentiality of that single scan and cannot provide an introduction route.
3. Select the contact and write a message. **Refresh** processes the mailbox. The sender distinguishes queued, mailbox acceptance and authenticated acknowledgement. The relay can see mailbox IDs, traffic timing and sizes. The relay stores opaque ciphertext.

For an introduction, first verify the other person’s device ID. Use **Verify** to ask trusted sources, or obtain the ID independently of the invitation through a channel you already trust. The recipient selects four directly paired contacts who know both devices and shares the invitation. The sender checks the four local contact names and IDs and approves the roster before any shares leave the device. Each introducer reviews the two endpoints and forwards their packet. Both endpoints refresh to exchange key confirmations. If invitations cross, both devices converge on one session.

Two honest routes delivering before expiry suffice when at most one of the four routes is malicious and one other is missing. Independence requires different people or administrative authorities. Two colluding routes can reconstruct the key. The app uses four common directly paired contacts for this operation.

## Verify an organization or service

The **Verify** tab and headless authority are available in the 0.3.0 source. Open **Verify**, enter an exact organization name including its jurisdiction, and enter the service name the organization uses in Pairlink. For example, use `Example Bank (US)` and `online-banking`. You can ask two to six independently controlled contacts or explicitly choose one authority you trust for that lookup. You must have completed the in-person pairing with each source. The sources learn what you asked about. Each answers over its own encrypted channel to you.

Two matching live answers confirm a crowd lookup. If any selected source supplies a conflicting live answer, the result becomes unusable for that lookup, even if two others agreed. Offline sources can leave a lookup pending. Two devices operated by one organization, or two contacts copying the same unverified listing, can agree on the same wrong answer. Choose people or organizations that checked the binding independently. In authority mode, the selected authority alone can determine which endpoint you accept.

After refreshing the mailbox, select a confirmed result to use the endpoint in an introduction, or open the named service if you are already paired with it. Pairlink checks the result again when you use it. A confirmation describes one organization, service and device for at most 24 hours. The bank separately controls access to its customer accounts. A change learned after pairing cannot retract information already sent. Use a fresh lookup when you need a current assertion. Both the requester and its sources need a build that supports **Verify**.

An institution can run its own responder from this repository. [Run a Pairlink identity authority](docs/identity-authority.md)

Version 0.3 opens existing pilot vaults with the same device key. While a vault contains verification records or protected introductions, older clients cannot open it. Keep using the updated app for that vault.

### Upgrading from the first pilot

Upgrade the relay and both endpoints before exchanging mail. Pairlink 0.2 uses private, rotating per-relationship mailboxes. The upgraded relay serves v2 requests. An HTTP observer of a mailbox read can see that slot’s temporary read capability, traffic timing and sizes. Packet contents and device IDs are encrypted. Use independently operated relays for availability.

Direct and one-scan pairings retain their keys. If an older direct pairing appears on both devices but they cannot authenticate each other, forget it on both devices and pair again. Earlier introduced contacts show **New introduction required**. Their history remains readable. Forget the old relationship and complete a new verified introduction on both devices before sending messages or granting service access. Create fresh offers for unfinished one-scan pairings and fresh invitations for unfinished introductions. Previously accepted messages for which the old build discarded the ciphertext can show unconfirmed delivery. Check with the recipient before resending.

Relay operators upgrading an existing spool should treat old rows and backups as sensitive. The older protocol stored stable device identifiers there. Rotation protects newly submitted traffic and cannot remove identifiers from existing backups.

An outgoing message remains eligible for retry until an authenticated receipt arrives or its 14-day delivery window expires. Refresh performs bounded foreground retries with backoff. After interrupting the final QR exchange, reopen **Pair** to display an unexpired reply or confirmation again.

## Host a service

Run an HTTP service on a loopback address such as `127.0.0.1:8080`. In the desktop app open **Device → Host a service**. Choose a service name, the gateway listener and your loopback backend. In a contact's **Services** tab, grant that same service name. The caller enters the gateway address, the agreed service name and the GET path in the paired contact's **Services** tab. Use a reachable gateway address if the device is remote.

The headless merchant uses a separate encrypted vault. Keep the vault and key file in a private per-user directory. Configure the same reachable relay on the phone and scan the terminal QR using **Pair with a camera-less device by mailbox**. Keep the terminal display private.

```sh
target/release/pairlink pair-code merchant.sqlite merchant.vault
target/release/pairlink request merchant.sqlite merchant.vault <<'JSON'
{"op":"sync","relay":"http://127.0.0.1:5090"}
JSON
```

Refresh the phone to receive confirmation. Then grant access and start the gateway.

```sh
target/release/pairlink request merchant.sqlite merchant.vault <<'JSON'
{"op":"service_grant","peer":"<client device ID>","service":"documents"}
JSON
target/release/pairlink gateway merchant.sqlite merchant.vault documents 127.0.0.1:7443 127.0.0.1:8080
```

Use `pairlink fetch` to retrieve a path from a paired service directly using a CLI vault. Use `pairlink bridge` for an existing program such as curl that can send an authorization header. The bridge binds to loopback and requires a random bearer from a separate private file. Configure the program to use the local origin with `Authorization: Bearer <bridge token>`. The bridge is fixed to a single vault contact, remote address and service. Its local HTTP protection is the bearer and the OS user boundary. It returns downloads as bytes and does not intercept ordinary HTTPS. The Rust SDK also exposes `Vault::open_secure_stream` for a participating protocol implementation.

## Operating scope

- The relay is a pilot mailbox with bounded storage and foreground refresh. A shared relay outage can block multiple introduction routes. Deploy carriers independently for availability. Public operation requires abuse controls and monitoring.
- Service access is per paired device and service. Grant removal takes effect on new connections. Use a fresh pairing after a credential or vault compromise. Re-granting the same service on the same pairing reuses its service credential. Reusable TLS 1.3 PSK-only credentials provide no forward secrecy after later disclosure.
- The gateway forwards bounded GET requests to a protected loopback backend. It does not convey web-account authorization or proxy arbitrary browser traffic. Grant only services appropriate for every device given that grant.
- The macOS core, Flutter native asset bridge and OpenSSL interoperability were verified on Apple Silicon. Physical camera and printer operation require testing on the intended devices. Android backups are disabled. Recover a lost device by enrolling a replacement and revoking the old device at each paired service.

[TLS 1.3 mode specification](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.9) · [External PSK deployment guidance](https://www.rfc-editor.org/rfc/rfc9257.html)
