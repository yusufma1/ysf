# Running an ysf relay

The relay exists for one reason: two computers behind ordinary routers should be
able to transfer a file without port forwarding. Both sides dial **out** to the
relay; the relay pairs them and copies bytes.

It is intentionally dumb:

- it never sees the one-time code;
- it never sees file names, sizes, or contents;
- it keeps no room logs;
- if nobody pairs within the TTL, it closes the waiting socket.

Because it is a dumb byte pipe, a relay with a 1 TB monthly transfer budget can
carry about 500 GB of file data (once in, once out). Bandwidth is the real cost;
self-host if you can.

## Quick start on a VPS

```
# build (or copy a static binary)
cargo build --release
scp target/release/ysf root@vps:/usr/local/bin/ysf

# on the VPS
ufw allow 9000/tcp
ysf relay --listen 0.0.0.0:9000
```

On the sender:

```
ysf send ./game --relay vps.example:9000
```

On the receiver:

```
ysf receive 'ysf://vps.example:9000/ROOM/CODE'
```

## systemd

```
install -m 0755 target/release/ysf /usr/local/bin/ysf
install -m 0644 deploy/ysf-relay.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ysf-relay
journalctl -u ysf-relay -f     # startup line and aggregate rejections only
```

## Docker

```
docker build -f deploy/Dockerfile -t ysf-relay .
docker run -d --name ysf-relay -p 9000:9000 --restart unless-stopped ysf-relay
```

## TLS and metadata privacy

The relay protocol is raw TCP in v1. ysf clients do not speak TLS yet, so putting
nginx in front and terminating TLS **does not work** for the CLI today: the
client would still send plaintext `YSFR1` bytes to nginx.

What the relay exposes to a network observer: the room name (120 random bits),
the role, the stream index, IP addresses, timing, and byte counts. What it does
not expose: the code or any file content.

Until native TLS/WebSocket support lands, choose one of:

- run the relay on a trusted network or a private overlay (WireGuard, Tailscale,
  Nebula) and let those carry the traffic;
- accept that rooms are unguessable and contents are end-to-end encrypted, and
  use the relay over the public internet as-is;
- put a TLS-terminating proxy in front **only** when a TLS-capable client exists.

Do not publish a relay link publicly: the code in the link is the key.

## Limits (v1)

| Limit | Value |
| --- | --- |
| Room name | 24 chars, 120 bits |
| Streams per room | 64 waiting, index 0–63 |
| Rooms | 4096 waiting at once |
| Waiting per IP | 32 |
| Live sockets | 1024 |
| Unpaired TTL | 120 s |
| Hello read timeout | 10 s |
| Logging | rejections and startup only; no room names |

A stream is paired by `(room, index)`: sender `S 0` pairs with receiver `R 0`,
and so on. Clients register 8 streams by default (`ysf send --streams N`), and
the receiver uses up to 8 parallel connections. Extra idle streams expire after
the TTL, so a receiver that uses fewer streams does not permanently hold slots.

### Direct hint

Relay links may carry a LAN fast path:

```
ysf://relay:9000/ROOM/CODE?direct=192.168.1.5:7777
```

The sender advertises it when it could bind `--port` (default 7777, `0` turns it
off). The receiver tries the hinted address first with a 2-second budget, and if
the encrypted handshake does not complete, it falls back to the relay. The hint
is ordinary direct mode: same handshake, same code, no extra trust in the relay.

## Wire protocol

Client to relay, one newline-terminated line, ASCII:

```
YSFR1 <room> <S|R> <index>\n
```

- `room`: exactly 24 characters from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`.
- `S`: the side that serves files; `R`: the side that receives them.
- `index`: decimal 0–63, the pairing slot.

After that line the connection is an opaque pipe. The first bytes through it are
the ysf handshake (`YSFN`, version 2, X25519 ephemeral keys, HKDF, then
ChaCha20-Poly1305 frames). The relay does not parse, buffer, or alter them.

Invalid hello, duplicate index for the same role, oversized rooms, or too many
connections are answered by closing the socket. Reconnection is the client's
job: the sender re-registers its streams, and the receiver retries with backoff.

## Operational notes

- No store-and-forward: the sender must stay online. If both sides drop, rerun
  the same `ysf receive` command and the journal resumes completed pieces.
- A relay restart is survivable: the sender and receiver reconnect to the same
  room and continue from the journal.
- Run as a non-root user; the service unit enables `DynamicUser=yes`.
- Keep the binary updated: the transfer format is pre-1.0 and both sides must
  match the relay's expectations only in the hello line, which is versioned
  (`YSFR1`).
- There is no authentication or rate limit beyond connection caps. If you expose
  a relay publicly, add firewall rules and monitor egress.

## Not in v1

- Browser receiver (needs a WSS adapter and a WASM build; the relay and client
  protocol are transport-agnostic so this can be added without a redesign).
- Multiple receivers for one room.
- Invite tokens or bandwidth quotas.
- Native TLS inside the relay binary.
