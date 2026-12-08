# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately, not in a public issue.

- If this repository is hosted on GitHub, use **Security → Report a vulnerability**
  (GitHub Security Advisories) on the repository page.
- If you cannot use GitHub advisories, open a regular issue that only asks for a
  private contact channel — no technical details, no proof-of-concept.

Useful reports include: affected version (`ysf --version`, commit), operating
system, a minimal reproduction, expected vs actual behavior, and impact. Do not
include real transfer links: anyone with a `ysf://` link can receive whatever is
sent to it. Sanitize logs before sharing.

There is no separate security mailing list or bug bounty. Response is
best-effort; this is a pre-1.0 project.

## Supported versions

Only the latest release (or `main`) is supported. Pre-1.0, formats can change
between releases, and both sides of a transfer must run matching versions. Older
releases do not receive patches.

## What we consider in scope

- Encryption / key handling / handshake issues (forward secrecy, authentication,
  downgrade, replay, nonce misuse, key separation).
- Receiver safety: path traversal, symlink/hardlink escapes, overwriting files,
  permissions handling, unsafe decompression, resource exhaustion on hostile
  input.
- Relay server safety on hostile input; leaking room names, codes, or plaintext;
  pairing confusion between rooms or streams.
- Split-package verification and delta reconstruction against tampered inputs.

## Known non-goals

- Anonymity / traffic-analysis protection. The relay and direct parties see
  metadata (IP addresses, timing, byte counts; relay also sees room names).
- A publicly exposed relay has no per-room authorization, rate limiting, or
  egress quotas beyond the documented caps in `docs/relay.md`. Do not run one
  openly without firewalling and monitoring.
- Sender/receiver identity. Possession of the code implies full access to the
  transfer; a party with the link can impersonate either side.
- Post-compromise recovery; endpoint security; denial-of-service against a
  relay that is already overloaded.

## Honest status

The cryptography has **not** been independently audited, and this project makes
no guarantee of security fitness. See the "Security model, briefly" section in
`README.md`. The software is provided as-is under the MIT license.
