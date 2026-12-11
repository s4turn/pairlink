# Run a Pairlink identity authority

A Pairlink authority answers a paired client's question about which device an organization authorizes for a named service. The operator maintains a directory of bindings they have verified. Each reply uses the symmetric key the client established with this authority during enrollment. The authority receives no bank–client session key from answering the question.

## Enroll the client

Build the CLI from the repository root with `cargo build --release --locked`. Run the authority under a dedicated OS account or in a directory accessible only to its operator. Keep its vault, vault key and live directory outside the checkout. The examples below assume you have the built `pairlink` binary on your PATH and are working in that private directory.

Give the authority a recognizable name and perform the in-person pairing for each client. A local QR reader that can enter the phone's reply into the terminal is sufficient.

```sh
pairlink request authority.sqlite authority.vault <<'JSON'
{"op":"profile_set","name":"Example registry"}
JSON
pairlink pair-direct authority.sqlite authority.vault
```

The client scans the authority's offer, the operator reads the client's reply QR, and the client scans the final confirmation. Shield the displays. The client should know who operates the authority before choosing it as a trusted source. Verify the operator through the same process you would use to enroll a new institutional contact.

## Register a binding

Establish that an authorized representative controls the named service and that the organization authorized the specific Pairlink device ID. For example, enroll the representative through an existing institutional relationship, confirm the device ID with them, and agree on an expiry. A pairing proves possession of a device key. The operator supplies the evidence about the organization and service.

Copy the [example directory](../examples/authority-directory.json) into the private directory as `directory.json`. Its sample binding has already expired. Replace it with your exact organization, service, verified 32-hex-character endpoint ID and `valid_until` in Unix seconds. Use a separate entry for each service. Only directory administrators should have write access.

## Answer lookups

Use the same reachable mailbox origin as the enrolled client. For a mailbox on the authority's own host, run

```sh
pairlink authority authority.sqlite authority.vault directory.json http://127.0.0.1:5090
```

On a phone, configure the relay host's reachable address under **Device**. Select the paired authority in **Verify** and enter the exact organization and service. The authority polls about every ten seconds. Append `--once` to the CLI command for a single poll. Refresh the client to receive the answer. An unknown or expired binding produces no endorsement.

Replace the directory file atomically when changing bindings. The responder reloads the complete file for each batch. Duplicate organization/service entries or a malformed file stop new endorsements from that batch. Removing an entry stops new issuance once the change is loaded. Earlier issued replies can still arrive and remain usable until the earlier of the directory expiry and the lookup expiry. Use short binding lifetimes when prompt withdrawal matters. The operator can see enrolled clients' lookups.

This pilot keeps at most 128 incoming questions per authority vault, up to 16 from one requester. Answered questions occupy those slots until their request expires, ordinarily within 24 hours. Plan enrollment volume around those limits.

## What the client can check

The answer includes the fresh request ID, exact organization, service, device ID and expiry. The encrypted envelope authenticates its sender and recipient. Both the authority and this client hold their pairwise secret, so a third party cannot use a forwarded reply as independent proof of what the authority said. Each verifier requests its own endorsement. No authority is preinstalled, and running a responder confers no automatic trust.

Kerberos provides a deployed example of trust through symmetric keys. Its key distribution center issues tickets within a realm. MIT supplies modifiable code, and Active Directory runs a KDC on each domain controller. Pairlink implements its narrower identity-lookup protocol over existing Pairlink mail. There is no Kerberos or browser certificate interoperability. [Kerberos protocol](https://www.rfc-editor.org/rfc/rfc4120.html#section-1) · [MIT Kerberos source](https://github.com/krb5/krb5) · [MIT Kerberos licensing](https://web.mit.edu/kerberos/krb5-latest/doc/mitK5license.html) · [Microsoft's KDC documentation](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview)
