#!/usr/bin/env bash
# End-to-end checks that a release binary can actually do what the README says.
# Usage: bash tests/smoke.sh [path-to-ysf]
set -euo pipefail

BIN=${1:-target/debug/ysf}
BIN=$(readlink -f "$BIN")
[ -x "$BIN" ] || { echo "no binary at $BIN (build it first)" >&2; exit 1; }

T=$(mktemp -d "${TMPDIR:-/tmp}/ysf-smoke.XXXXXX")
cleanup() {
    jobs -p | xargs -r kill 2>/dev/null || true
    rm -rf "$T"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

wait_link() {
    local f=$1 n=0
    while ! grep -q 'ysf://' "$f" 2>/dev/null; do
        sleep 0.1
        n=$((n + 1))
        [ "$n" -gt 200 ] && return 1
    done
    grep -o 'ysf://[^ ]*' "$f" | head -1
}

# A source tree with a file, an executable, a symlink, and binary noise.
mkdir -p "$T/src/sub"
printf 'hello world\n' > "$T/src/a.txt"
printf 'SMOKE-PRIVATE-MARKER-9f3c1a\n' > "$T/src/secret.txt"
printf '#!/bin/sh\necho hi\n' > "$T/src/run.sh"
chmod 755 "$T/src/run.sh"
head -c 120000 /dev/urandom > "$T/src/sub/b.bin"
ln -s a.txt "$T/src/link"
cd "$T"

# --- container round trips -------------------------------------------------
"$BIN" pack src -o p.ysf >/dev/null
"$BIN" unpack p.ysf -d out_plain >/dev/null
diff -r src out_plain/src || fail "plain round trip"
[ "$(stat -c %a out_plain/src/run.sh)" = 755 ] || fail "executable bit lost"
[ "$(readlink out_plain/src/link)" = a.txt ] || fail "symlink lost"
ok "plain pack/unpack"

"$BIN" pack src -o p.txt --text >/dev/null
"$BIN" unpack p.txt -d out_text >/dev/null
diff -r src out_text/src || fail "text round trip"
ok "text mode"

YSF_PASSWORD=hunter2 "$BIN" pack src -o p.enc --password >/dev/null
YSF_PASSWORD=hunter2 "$BIN" unpack p.enc -d out_enc >/dev/null
diff -r src out_enc/src || fail "password round trip"
if YSF_PASSWORD=wrong "$BIN" unpack p.enc -d out_bad >/dev/null 2>&1; then
    fail "wrong password was accepted"
fi
ok "password mode"

"$BIN" pack src -o parts --split 40K >/dev/null
"$BIN" verify parts >/dev/null
"$BIN" unpack parts -d out_split >/dev/null
diff -r src out_split/src || fail "split round trip"
ok "split parts"

"$BIN" pack src -o d.ysf --base src >/dev/null
"$BIN" unpack d.ysf -d out_delta --base src >/dev/null
diff -r src out_delta/src || fail "delta round trip"
ok "delta"

# --- hostile input guards ---------------------------------------------------
mkdir -p evil
printf 'unrelated\n' > victim.txt
SHA=$(sha256sum abc 2>/dev/null | cut -d' ' -f1 || true)
printf 'abc' > abc
SHA=$(sha256sum abc | cut -d' ' -f1)
printf 'YSF-SPLIT 1\n../../victim.txt 3 %s\n' "$SHA" > evil/manifest.txt
if "$BIN" verify evil >/dev/null 2>&1; then fail "traversal manifest accepted"; fi
[ "$(cat victim.txt)" = "unrelated" ] || fail "victim file was touched"
ok "split manifest traversal rejected"

printf 'precious\n' > same.txt
if "$BIN" pack same.txt -o same.txt >/dev/null 2>&1; then fail "pack overwrote its input"; fi
[ "$(cat same.txt)" = "precious" ] || fail "input was truncated"
mkdir -p selfdir && printf 'x\n' > selfdir/x.txt
if "$BIN" pack selfdir -o selfdir/self.ysf >/dev/null 2>&1; then fail "archive written inside input"; fi
ok "pack output guards"

# --- direct transfer --------------------------------------------------------
# `send` transfers regular files and folders; symlinks are only carried by the
# archive format, so compare against a copy without them.
cp -r src net_src
rm -f net_src/link
P=$((20000 + ($$ % 5000)))
"$BIN" send net_src --port "$P" --once > send_direct.log 2>&1 &
SPID=$!
LINK=$(wait_link send_direct.log) || { cat send_direct.log; fail "no direct link"; }
"$BIN" receive "$LINK" -d out_preview --preview --streams 4 >preview.log 2>&1 || { cat preview.log; fail "preview"; }
grep -q "Would reuse" preview.log || { cat preview.log; fail "preview summary"; }
[ ! -e out_preview ] || fail "preview wrote files"
ok "preview writes nothing"
"$BIN" receive "$LINK" -d out_direct --streams 4 >recv_direct.log 2>&1
wait "$SPID" 2>/dev/null || true
diff -r net_src out_direct/net_src || fail "direct transfer"
[ "$(stat -c %a out_direct/net_src/run.sh)" = 755 ] || fail "direct transfer lost the executable bit"
ok "direct transfer"

# --- relay transfer ---------------------------------------------------------
RP=$((P + 1))
"$BIN" relay --listen "127.0.0.1:$RP" >relay.log 2>&1 &
RLPID=$!
sleep 0.4
"$BIN" send net_src --relay "127.0.0.1:$RP" --once > send_relay.log 2>&1 &
SPID=$!
LINK=$(wait_link send_relay.log) || { cat send_relay.log relay.log; fail "no relay link"; }
case "$LINK" in
    *"ysf://127.0.0.1:$RP/"*/*) ;;
    *) fail "unexpected relay link: $LINK" ;;
esac
"$BIN" receive "$LINK" -d out_relay --streams 4 >recv_relay.log 2>&1
wait "$SPID" 2>/dev/null || true
kill "$RLPID" 2>/dev/null || true
diff -r net_src out_relay/net_src || fail "relay transfer"
ok "relay transfer"

# --- LAN fast path: the link's ?direct= hint works even with the relay gone ---
RP3=$((P + 3))
LP=$((P + 4))
"$BIN" relay --listen "127.0.0.1:$RP3" >relay3.log 2>&1 &
RLPID=$!
sleep 0.4
"$BIN" send net_src --relay "127.0.0.1:$RP3" --port "$LP" > send_hint.log 2>&1 &
SPID=$!
LINK=$(wait_link send_hint.log) || { cat send_hint.log; fail "no hint link"; }
case "$LINK" in
    *"?direct="*) ;;
    *) fail "relay link has no direct hint: $LINK" ;;
esac
kill -9 "$RLPID" 2>/dev/null || true
wait "$RLPID" 2>/dev/null || true
sleep 0.3
"$BIN" receive "$LINK" -d out_hint --streams 2 >recv_hint.log 2>&1
kill "$SPID" 2>/dev/null || true
diff -r net_src out_hint/net_src || fail "LAN hint transfer"
ok "LAN hint with relay down"

# --- the relay only sees ciphertext -----------------------------------------
# Covered by `cargo test` (tests/relay_privacy.rs): it runs the real binary
# through a recording relay and asserts the plaintext never appears.


# --- relay restart mid-transfer --------------------------------------------
head -c 33554432 /dev/urandom > big.bin
RP2=$((P + 2))
"$BIN" relay --listen "127.0.0.1:$RP2" >relay2.log 2>&1 &
RLPID=$!
sleep 0.4
"$BIN" send big.bin --relay "127.0.0.1:$RP2" > send_big.log 2>&1 &
SPID=$!
LINK=$(wait_link send_big.log) || { cat send_big.log; fail "no big link"; }
"$BIN" receive "$LINK" -d out_big --streams 2 >recv_big.log 2>&1 &
RPID=$!
sleep 1
kill -9 "$RLPID" 2>/dev/null || true
wait "$RLPID" 2>/dev/null || true
sleep 1
"$BIN" relay --listen "127.0.0.1:$RP2" >relay2b.log 2>&1 &
RLPID=$!
wait "$RPID" || true
cmp big.bin out_big/big.bin || fail "relay restart did not resume correctly"
ok "relay restart resume"

echo "all smoke tests passed"
