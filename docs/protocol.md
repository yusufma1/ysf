# ysf wire format

Everything here is versioned separately, and each part fails with a message
instead of guessing:

| Part | Version | Where |
|---|---|---|
| Handshake and session framing | 2 | `NET_VERSION` in `src/net.rs` |
| File manifest | 3 | `MANIFEST_VERSION` in `src/net.rs` |
| `.ysf` container | 5 (`YSF5`) | `src/main.rs` |
| Split folder | 1 | `src/split.rs` |

This is not a stable standard yet. It describes what the code does at 0.2.x so
that a second implementation (a browser receiver, for example) has something to
build against.

## Links

```
ysf://host:port/CODE              direct
ysf://relay:port/ROOM/CODE        through a relay
ysf://relay:port/ROOM/CODE?direct=host:port
```

`ROOM` is 24 characters and `CODE` is 16, both from the alphabet
`ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (32 symbols, no `0`, `1`, `I`, `O`). That is
80 bits of code entropy. A code may be written with `-` separators; receivers
strip whitespace and dashes before use. `?direct=` is only a hint: the receiver
tries it for two seconds and falls back to the relay.

## Relay

Both sides connect out to the relay and send one plaintext line:

```
YSFR1 <room> <S|R> <index>\n
```

`index` is the stream number, `0..=31`. The relay pairs a `S` and an `R` with
the same room and index, then copies bytes in both directions without parsing
them. It never sees the code, the handshake, or any file data in the clear.
Rooms expire and are not logged.

## Handshake

After the relay has spliced the sockets (or after a direct TCP connect), the
receiver speaks first:

```
receiver -> sender   53 bytes
  "YSFN"            4   protocol magic
  version           1   currently 2
  client nonce     16   random
  client X25519    32   ephemeral public key

sender -> receiver   48 bytes
  server nonce     16   random
  server X25519    32   ephemeral public key
```

Both sides reject a non-contributory X25519 result (all-zero shared secret).

Keys:

```
base   = SHA256("ysf-net-v1" || CODE)
salt   = SHA256("ysf-net-v2" || base || client_nonce || server_nonce
                || client_pub || server_pub)
key    = HKDF-SHA256(ikm = x25519_shared, salt = salt)
             .expand("ysf session", 32 bytes)
```

`CODE` here is the 16 raw ASCII characters, uppercase, without dashes.

Then the receiver sends the encrypted string `YSF-HELLO` and the sender replies
with `YSF-WELCOME`. Both are ordinary frames (below); a wrong code fails the
AEAD check on the first one.

The code never travels on the wire. It authenticates the exchange; the session
key itself comes from the ephemeral X25519 exchange, so recorded traffic cannot
be decrypted later.

## Session framing

Every message after the handshake is:

```
u32 big-endian ciphertext length   (>= 16, <= 16 MiB + 16)
ciphertext                         ChaCha20-Poly1305
```

Nonce is 12 bytes: `dir || 0,0,0 || counter` where `dir` is 0 for
receiver-to-sender and 1 for sender-to-receiver, and `counter` is a big-endian
`u64` starting at 0 and incremented after every message in each direction
independently. The length prefix is not encrypted, so frames cannot be
reordered or merged silently.

## Messages (inside the encrypted stream)

| Byte | Name | Payload |
|---|---|---|
| `0x01` | `T_LIST` | empty; ask for the manifest |
| `0x03` | `T_BYE` | empty; this stream is done |
| `0x04` | `T_DONE` | empty; whole transfer finished |
| `0x05` | `T_CHUNKS` | `file u32, start u32, count u32` |
| `0x06` | `T_RUN` | same as `T_CHUNKS` |
| `0x81` | `R_LIST` | manifest, see below |
| `0x82` | `R_DATA` | raw concatenated chunk bytes for the requested run |
| `0x83` | `R_CHUNKS` | `count u32`, then `count` x (`len u32`, `sha256 [32]`) |
| `0xFF` | `R_ERR` | UTF-8 error text |

A run may cover at most 4 MiB, and one chunk-list request at most 20 000
chunks. The receiver verifies every returned chunk's SHA-256 against the
fingerprint it asked for before writing it.

## Manifest (version 3)

```
R_LIST (0x81)
version            1   = 3
entry count        u32
per entry:
  name length      u16
  name             UTF-8, relative path with `/` separators
  size             u64
  mode             u32   permissions, plus 0x80000000 for a folder
  mtime            u64   seconds since the Unix epoch
  chunk count      u32
```

The manifest carries chunk counts, not hashes. Hashes arrive through `T_CHUNKS`,
so a receiver can fetch the recipe for one file without the sender paying for
the whole list. Names are rejected unless every path component is a normal
component: no absolute paths, `..`, or drive letters.

## `.ysf` container (version 5)

```
"YSF5" | flags (u8) | [encryption] | payload
flags bit 0  password protected
flags bit 1  delta (only what changed since a base folder)
payload      zstd (tar)  or  delta stream
```

Old files starting with `YSF1`..`YSF4` are still read. Unknown flag bits are
refused, because they mean the file was made by a newer version.

`--password` wraps the payload in ChaCha20-Poly1305 streaming encryption. The
layer starts with `salt(16) | nonce(7)`, then chunks of at most 64 KiB plus a
16-byte tag; the last chunk is marked as last, so truncation is detected. The key
is 32 bytes from Argon2id with that salt. `--text` is the same container bytes
encoded as base85, so it can be pasted into a chat.

## Split folder (version 1)

```
part-00001.ysf
part-00002.ysf
...
manifest.txt
```

`manifest.txt`:

```
YSF-SPLIT 1
part-00001.ysf <size> <sha256 hex>
```

Part names are checked against the `part-NNNNN.ysf` shape before they are
opened, so a hostile manifest cannot point outside the folder.
