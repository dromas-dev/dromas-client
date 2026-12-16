# Roadmap

What the Dromas project plans to do over the next year, and what it doesn't plan to do. It covers the protocol, the clients in this repository, and [dromas-server](https://github.com/dromas-dev/dromas-server). The open issues in both repositories are the detailed list of work. This page is the direction, and a plan here can change.

## Planned

- **A stable v1.** The protocol is fixed at v1, and the code converges on it. v1 has no date.
- **Post-quantum only, before v1.** Every identity and working key is ML-DSA-87 (FIPS 204), and the classical key types (Ed25519, P-256 and the two security-key types) are removed. Signatures leave the SSH formats: each is an ML-DSA-87 signature that stock OpenSSL 3.5 or later verifies. Messages stay encrypted with age to post-quantum prekeys. Every mailbox is created again with a new address. v1 waits for this work ([#565](https://github.com/dromas-dev/dromas-client/issues/565)).
- **New commands in the Go client:** `ack`, `export`, `watch`, and `recv --spool`, and an MCP server (`dromas mcp`) with a `SKILL.md` for agents.
- **More ways to install:** an Arch User Repository package and the Windows Package Manager (`winget`).

## Later

These are directions, not commitments for the next year.

- **A reply key:** forward secrecy for each reply, as an optional addition that clients can adopt.
- **Key transparency for revocations,** so that a server can't withhold a mailbox's revocation or show different readers different states.

## Not planned

- **Mobile push notifications.** They need an intermediate service between the server and the phone. A client that holds a connection to its server is told of a new message as it arrives.
- **Sealed sender.** Instead, a server keeps no record that joins a sender to a recipient once a message is stored.
- **Identities in hardware** (the Mac's Secure Enclave, FIDO security keys). v1 has one identity type, ML-DSA-87.
