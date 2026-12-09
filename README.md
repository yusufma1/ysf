# ysf

Pack a file or folder into one `.ysf`, or stream it straight to another computer
over an encrypted connection. Small, fast, and deliberately boring: zstd + tar,
a one-time code, and no accounts.

> **Status: pre-1.0.** The container and transfer formats can still change
> between releases, both sides of a transfer must run the same version, and the
> cryptography has not been independently audited. See [SECURITY.md](SECURITY.md).

```
ysf pack ./game              # -> game.ysf (or one line of text with --text)
ysf unpack game.ysf          # -> ./game
ysf send ./game              # prints a ysf:// link, end-to-end encrypted
ysf receive 'ysf://...'      # downloads only the pieces you do not have
```

Comes with:

- **One line of text** (`--text`): base85 so a `.ysf` can be pasted into chat.
- **Split parts** (`--split 500M`): a folder of parts with a checksummed manifest.
- **Delta** (`--base`): send only what changed since a folder the receiver owns.
- **Commons**: register big folders once; their pieces are reused automatically.
- **Resume**: interrupted transfers continue; completed pieces are journaled.
- **Relay** (`ysf relay`): both sides dial out, so no port forwarding is needed.
- **Preview** (`--preview`): shows what would transfer and what is already on this
  computer, then stops without writing anything.

## Build

Rust 1.78+ and a C toolchain (for zstd).

```
cargo build --release
./target/release/ysf --help

# or put it on your PATH
cargo install --path .
```

## Sending directly

```
ysf send ./photos                 # listens on 7777
ysf receive 'ysf://192.168.1.5:7777/ABCD-EFGH-JKLM-NPQR'
```

The link is the password: anyone who has it can download. Direct mode needs the
sender's port to be reachable; on the same LAN that is usually automatic, across
the internet it is not.

## Sending through a relay

Run a relay somewhere with a public address (a small VPS is enough):

```
ysf relay --listen 0.0.0.0:9000
```

Then on the sender:

```
ysf send ./photos --relay vps.example:9000
# prints: ysf://vps.example:9000/ROOM/CODE
```

and on the receiver:

```
ysf receive 'ysf://vps.example:9000/ROOM/CODE'
```

Both clients connect **out** to the relay. No port forwarding, no public IP on
either side. The relay forwards encrypted bytes and cannot read the files or the
code. If both computers are on the same network, the link's direct hint is tried
first and the relay is skipped; `--port 0` disables that fast path.
See [docs/relay.md](docs/relay.md) for deployment, limits, and the wire
protocol.

`YSF_RELAY=vps.example:9000` sets a default relay so you can omit `--relay`.

## What a `.ysf` looks like

```
YSF5 | flags | [encryption] | [zstd] | [delta] | tar
```

- `YSF5` is the current container; older `YSF1`–`YSF4` files still read.
- `--password` uses Argon2id to derive a key and ChaCha20-Poly1305 in streaming
  mode, so the whole file is authenticated.
- `--text` is the same bytes encoded as base85; it decodes to the identical
  binary.

The full wire format (handshake, framing, message types, manifest, container,
split folder) is documented in [docs/protocol.md](docs/protocol.md).

This is pre-1.0: the container and transfer formats can still change between
releases. Both sides of a transfer must run the same version.

## Security model, briefly

- The 16-character code carries 80 bits of randomness and acts as the shared
  secret that authenticates the handshake. It is never sent over the wire, and it
  is not used directly as the cipher key: both sides derive fresh session keys
  from it together with ephemeral X25519 values. Share it over a channel you
  trust; treat it like a password.
- The direct handshake is ephemeral X25519, mixed with the code through HKDF and
  bound to both nonces and public keys. That gives forward secrecy: recorded
  traffic cannot be decrypted later without the ephemeral keys.
- Every protocol message is ChaCha20-Poly1305 with monotonic counters; tampering
  and corruption fail loudly.
- The relay is untrusted: it sees room names, IP addresses, timing, and byte
  counts, never the code or the plaintext. Rooms are ephemeral and not logged.
- There is no sender identity beyond the code. Someone who has the code can
  impersonate either side; for hostile networks, exchange the code out of band.
- Unpacking refuses path traversal, writes through symlinks, and special bits
  (setuid/setgid/sticky) are stripped. Archives are still untrusted input: run
  `ysf unpack` as your user, not as root.

## Tests

```
cargo test
bash tests/smoke.sh target/debug/ysf
```

`cargo test` covers the parsers, the handshake, split names, and an end-to-end
privacy check: it runs the real binary through a recording relay and asserts the
plaintext never appears in the forwarded bytes. The smoke test covers pack/unpack
in every mode, split and delta round-trips, direct transfer, relay transfer, the
LAN fast path, relay restart resume, and the traversal/output guards.

CI runs `cargo test` on Linux, Windows, and macOS, and the smoke test on Linux.

`tests/unpack_robustness.rs` mutates real archives (bit flips, truncation,
inserted junk) and feeds 240 of them back through `ysf unpack`, asserting each
one ends in a clean error instead of a panic or an abort. It runs with
`cargo test`. Tagged releases also build prebuilt binaries through
`.github/workflows/release.yml`.

## License

MIT. See [LICENSE](LICENSE).
