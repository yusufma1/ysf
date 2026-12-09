//! Direct, end-to-end encrypted transfer: `ysf send` / `ysf receive`.
//! - The one-time code (80 bits) is the key. No code, no data.
//! - Every message is ChaCha20-Poly1305 authenticated, so tampering/corruption is detected.
//! - The receiver opens several parallel streams, resumes after a break, and writes files
//!   as .ysf-part until they are complete.
//! - The sender only serves the files it announced (no way to ask for any other path).

use crate::commons;
use crate::delta::{sha, Hash, Index};
use crate::progress::{human, Progress};
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{rand_core::RngCore, Aead, KeyInit, OsRng};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, IsTerminal, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x25519_dalek::{EphemeralSecret, PublicKey};

const RUN_MAX: usize = 4 << 20;
const PAGE: u32 = 20000;
const MAX_FRAME: usize = 16 << 20;
const ALPHA: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

const T_LIST: u8 = 1;
const T_BYE: u8 = 3;
const T_DONE: u8 = 4;
const T_CHUNKS: u8 = 5;
const T_RUN: u8 = 6;
const R_LIST: u8 = 0x81;
const R_DATA: u8 = 0x82;
const R_CHUNKS: u8 = 0x83;
const R_ERR: u8 = 0xFF;

// ---------- code + keys ----------

fn code_new() -> String {
    let mut r = [0u8; 16];
    OsRng.fill_bytes(&mut r);
    r.iter().map(|b| ALPHA[(b & 31) as usize] as char).collect()
}

fn code_pretty(c: &str) -> String {
    c.as_bytes().chunks(4).map(|x| std::str::from_utf8(x).unwrap()).collect::<Vec<_>>().join("-")
}

/// A parsed `ysf://` link. Direct links carry an address; relay links carry the
/// relay address plus a room. A link may also hint at a direct address so the
/// receiver can try the LAN first and fall back to the relay.
pub struct Link {
    pub direct: Option<String>,
    pub relay: Option<String>,
    pub room: Option<String>,
    pub code: String,
}

/// "ysf://host:port/CODE" (direct) or "ysf://relay:port/ROOM/CODE" (relay).
/// The relay form may add "?direct=host:port" as a fast-path hint.
pub fn parse_link(link: &str) -> Result<Link> {
    let rest = link.trim().strip_prefix("ysf://").context("not a ysf link (it should start with ysf://)")?;
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let parts: Vec<&str> = rest.split('/').collect();
    let mut out = match parts.as_slice() {
        [addr, code] => {
            if addr.is_empty() {
                bail!("the link has no address");
            }
            Link { direct: Some(addr.to_string()), relay: None, room: None, code: code.to_string() }
        }
        [relay, room, code] => {
            if relay.is_empty() || !valid_room(room) {
                bail!("the relay link is damaged (the room name is invalid)");
            }
            Link { direct: None, relay: Some(relay.to_string()), room: Some(room.to_string()), code: code.to_string() }
        }
        _ => bail!("the link is incomplete (it should look like ysf://address:port/CODE)"),
    };
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some(v) = kv.strip_prefix("direct=") {
            if !v.is_empty() && !v.contains('/') {
                out.direct = Some(v.to_string());
            }
        }
    }
    Ok(out)
}

pub fn valid_room(r: &str) -> bool {
    r.len() == 24 && r.bytes().all(|b| ALPHA.contains(&b))
}

fn room_new() -> String {
    let mut r = [0u8; 24];
    OsRng.fill_bytes(&mut r);
    r.iter().map(|b| ALPHA[(b & 31) as usize] as char).collect()
}

pub fn relay_link(relay: &str, room: &str, code: &str, direct: Option<&str>) -> String {
    let mut s = format!("ysf://{relay}/{room}/{}", code_pretty(code));
    if let Some(d) = direct {
        s.push_str(&format!("?direct={d}"));
    }
    s
}

fn code_norm(s: &str) -> Result<String> {
    let c: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-').flat_map(|c| c.to_uppercase()).collect();
    if c.len() != 16 || !c.bytes().all(|b| ALPHA.contains(&b)) {
        bail!("that code does not look right (it should look like ABCD-EFGH-JKLM-NPQR)");
    }
    Ok(c)
}

const NET_MAGIC: &[u8; 4] = b"YSFN";
const NET_VERSION: u8 = 2;

fn base_key(code: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ysf-net-v1");
    h.update(code.as_bytes());
    h.finalize().into()
}

/// Session key v2: an ephemeral X25519 exchange authenticated by the one-time
/// code. The code is the only secret; the ephemeral keys give forward secrecy,
/// so a relay (or anyone who recorded the traffic) cannot decrypt it later.
fn session_key(base: &[u8; 32], cn: &[u8; 16], sn: &[u8; 16], ec: &[u8; 32], es: &[u8; 32], shared: &[u8; 32]) -> Result<Key> {
    let mut h = Sha256::new();
    h.update(b"ysf-net-v2");
    h.update(base);
    h.update(cn);
    h.update(sn);
    h.update(ec);
    h.update(es);
    let salt = h.finalize();
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut okm = [0u8; 32];
    hk.expand(b"ysf session", &mut okm).map_err(|_| anyhow!("key derivation failed"))?;
    Ok(Key::clone_from_slice(&okm))
}

// ---------- encrypted connection ----------

/// The encrypted framing does not care what carries the bytes: a direct TcpStream
/// today, a WebSocket or TLS stream later. Only the handshake touches the transport.
struct Secure<S> {
    s: S,
    c: ChaCha20Poly1305,
    dir: u8,
    sctr: u64,
    rctr: u64,
}

type Conn = Secure<TcpStream>;

fn nonce(dir: u8, ctr: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[0] = dir;
    n[4..].copy_from_slice(&ctr.to_be_bytes());
    Nonce::clone_from_slice(&n)
}

impl<S: Read + Write> Secure<S> {
    fn send(&mut self, data: &[u8]) -> Result<()> {
        let ct = self.c.encrypt(&nonce(self.dir, self.sctr), data).map_err(|_| anyhow!("encryption failed"))?;
        self.sctr += 1;
        self.s.write_all(&(ct.len() as u32).to_be_bytes())?;
        self.s.write_all(&ct)?;
        Ok(())
    }

    fn recv(&mut self) -> Result<Vec<u8>> {
        let mut l = [0u8; 4];
        self.s.read_exact(&mut l)?;
        let n = u32::from_be_bytes(l) as usize;
        if !(16..=MAX_FRAME + 16).contains(&n) {
            bail!("bad message size");
        }
        let mut ct = vec![0u8; n];
        self.s.read_exact(&mut ct)?;
        let pt = self
            .c
            .decrypt(&nonce(1 - self.dir, self.rctr), ct.as_slice())
            .map_err(|_| anyhow!("authentication failed (wrong code, or the data was tampered with)"))?;
        self.rctr += 1;
        Ok(pt)
    }
}

/// Client side of the handshake (the receiver). Works over any byte stream.
fn handshake_client<S: Read + Write>(mut s: S, base: &[u8; 32]) -> Result<Secure<S>> {
    let eph = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph);
    let mut cn = [0u8; 16];
    OsRng.fill_bytes(&mut cn);
    let mut hello = Vec::with_capacity(4 + 1 + 16 + 32);
    hello.extend_from_slice(NET_MAGIC);
    hello.push(NET_VERSION);
    hello.extend_from_slice(&cn);
    hello.extend_from_slice(eph_pub.as_bytes());
    s.write_all(&hello)?;

    let mut resp = [0u8; 16 + 32];
    s.read_exact(&mut resp).context("the sender closed the connection (wrong code, or an older version?)")?;
    let mut sn = [0u8; 16];
    sn.copy_from_slice(&resp[..16]);
    let mut es = [0u8; 32];
    es.copy_from_slice(&resp[16..]);

    let shared = eph.diffie_hellman(&PublicKey::from(es));
    if !shared.was_contributory() {
        bail!("the sender sent an invalid encryption key");
    }
    let key = session_key(base, &cn, &sn, eph_pub.as_bytes(), &es, shared.as_bytes())?;
    let mut c = Secure { s, c: ChaCha20Poly1305::new(&key), dir: 0, sctr: 0, rctr: 0 };
    c.send(b"YSF-HELLO")?;
    let r = c.recv().context("the sender rejected the connection (wrong code?)")?;
    if r != b"YSF-WELCOME" {
        bail!("unexpected reply from sender");
    }
    Ok(c)
}

/// Server side of the handshake (the sender).
fn handshake_server<S: Read + Write>(mut s: S, base: &[u8; 32]) -> Result<Secure<S>> {
    let mut head = [0u8; 4 + 1 + 16 + 32];
    s.read_exact(&mut head)?;
    if &head[..4] != NET_MAGIC {
        bail!("this client is not speaking the ysf protocol (or is too old)");
    }
    if head[4] != NET_VERSION {
        bail!(
            "protocol version mismatch: the other side speaks v{}, this build speaks v{}. Update the older copy of ysf on both computers.",
            head[4],
            NET_VERSION
        );
    }
    let mut cn = [0u8; 16];
    cn.copy_from_slice(&head[5..21]);
    let mut ec = [0u8; 32];
    ec.copy_from_slice(&head[21..53]);

    let eph = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph);
    let mut sn = [0u8; 16];
    OsRng.fill_bytes(&mut sn);
    let mut resp = Vec::with_capacity(48);
    resp.extend_from_slice(&sn);
    resp.extend_from_slice(eph_pub.as_bytes());
    s.write_all(&resp)?;

    let shared = eph.diffie_hellman(&PublicKey::from(ec));
    if !shared.was_contributory() {
        bail!("the client sent an invalid encryption key");
    }
    let key = session_key(base, &cn, &sn, &ec, eph_pub.as_bytes(), shared.as_bytes())?;
    let mut c = Secure { s, c: ChaCha20Poly1305::new(&key), dir: 1, sctr: 0, rctr: 0 };
    if c.recv()? != b"YSF-HELLO" {
        bail!("bad hello");
    }
    c.send(b"YSF-WELCOME")?;
    Ok(c)
}

fn tcp_connect_timeout(addr: &str, timeout: Duration) -> Result<TcpStream> {
    let a = addr.to_socket_addrs().context("bad address")?.next().context("bad address")?;
    let s = TcpStream::connect_timeout(&a, timeout).context("cannot reach the other computer")?;
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    s.set_write_timeout(Some(Duration::from_secs(30)))?;
    Ok(s)
}

fn tcp_connect(addr: &str) -> Result<TcpStream> {
    tcp_connect_timeout(addr, Duration::from_secs(10))
}

fn connect_direct(addr: &str, base: &[u8; 32]) -> Result<Conn> {
    handshake_client(tcp_connect(addr)?, base)
}

/// A hint is best-effort: try it briefly, then take the relay path.
fn connect_hint(addr: &str, base: &[u8; 32]) -> Result<Conn> {
    handshake_client(tcp_connect_timeout(addr, Duration::from_secs(2))?, base)
}

// ---------- relay client ----------

/// Role byte used in the relay hello. The relay never sees anything else.
pub const RELAY_SENDER: u8 = 0;
pub const RELAY_RECEIVER: u8 = 1;

/// Connect to a relay and announce `(room, role, index)`. The relay splices the
/// connection to the matching peer; the encrypted handshake then runs end to end.
fn relay_open(relay: &str, room: &str, role: u8, index: u8) -> Result<TcpStream> {
    let mut s = tcp_connect(relay)?;
    let role = if role == RELAY_SENDER { 'S' } else { 'R' };
    let hello = format!("YSFR1 {room} {role} {index}\n");
    s.write_all(hello.as_bytes())?;
    s.flush()?;
    Ok(s)
}

/// Where a transfer happens: a direct address, or a relay room. A relay target
/// may carry a direct hint (`?direct=host:port`); the receiver tries that first
/// and falls back to the relay if it does not answer.
#[derive(Clone, Debug)]
pub enum Target {
    Direct(String),
    Relay { relay: String, room: String, hint: Option<String> },
}

impl Target {
    fn open(&self, index: u8, base: &[u8; 32]) -> Result<Conn> {
        match self {
            Target::Direct(addr) => connect_direct(addr, base),
            Target::Relay { relay, room, .. } => handshake_client(relay_open(relay, room, RELAY_RECEIVER, index)?, base),
        }
    }
}

/// Open the metadata connection, preferring a direct hint when the link has one.
fn open_first(target: &Target, base: &[u8; 32]) -> Result<(Target, Conn)> {
    if let Target::Relay { relay, room, hint: Some(h) } = target {
        if let Ok(c) = connect_hint(h, base) {
            return Ok((Target::Direct(h.clone()), c));
        }
        let c = handshake_client(relay_open(relay, room, RELAY_RECEIVER, 0)?, base)?;
        return Ok((target.clone(), c));
    }
    Ok((target.clone(), target.open(0, base)?))
}

// ---------- file helpers ----------

#[cfg(unix)]
fn write_at(f: &File, b: &[u8], off: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.write_all_at(b, off)
}
#[cfg(unix)]
fn read_at(f: &File, b: &mut [u8], off: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.read_exact_at(b, off)
}
#[cfg(windows)]
fn write_at(f: &File, mut b: &[u8], mut off: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !b.is_empty() {
        let n = f.seek_write(b, off)?;
        b = &b[n..];
        off += n as u64;
    }
    Ok(())
}
#[cfg(windows)]
fn read_at(f: &File, mut b: &mut [u8], mut off: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !b.is_empty() {
        let n = f.seek_read(b, off)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let tmp = b;
        b = &mut tmp[n..];
        off += n as u64;
    }
    Ok(())
}

struct Entry {
    rel: String,
    path: PathBuf,
    size: u64,
    mode: u32,
    mtime: u64,
    dir: bool,
}

fn walk(dir: &Path, prefix: &str, out: &mut Vec<Entry>) -> Result<()> {
    let mut kids: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    kids.sort_by_key(|e| e.file_name());
    for k in kids {
        let name = k.file_name().to_string_lossy().into_owned();
        let md = fs::symlink_metadata(k.path())?;
        if md.is_dir() {
            let (mode, mtime) = crate::delta::meta(&md);
            out.push(Entry { rel: format!("{prefix}/{name}"), path: k.path(), size: 0, mode, mtime, dir: true });
            walk(&k.path(), &format!("{prefix}/{name}"), out)?;
        } else if md.is_file() {
            let (mode, mtime) = crate::delta::meta(&md);
            out.push(Entry { rel: format!("{prefix}/{name}"), path: k.path(), size: md.len(), mode, mtime, dir: false });
        }
    }
    Ok(())
}

fn collect(p: &Path) -> Result<Vec<Entry>> {
    let abs = p.canonicalize().with_context(|| format!("cannot find {}", p.display()))?;
    let name = abs.file_name().context("no name")?.to_string_lossy().into_owned();
    let mut v = Vec::new();
    if abs.is_file() {
        let md = fs::metadata(&abs)?;
        let (mode, mtime) = crate::delta::meta(&md);
        v.push(Entry { rel: name, path: abs, size: md.len(), mode, mtime, dir: false });
    } else {
        // Send the root itself too: otherwise an empty folder would arrive as
        // nothing at all, and an empty subfolder would silently disappear.
        let md = fs::symlink_metadata(&abs)?;
        let (mode, mtime) = crate::delta::meta(&md);
        v.push(Entry { rel: name.clone(), path: abs.clone(), size: 0, mode, mtime, dir: true });
        walk(&abs, &name, &mut v)?;
    }
    Ok(v)
}

/// A file as the sender knows it: its pieces (fingerprint + length) and where each one starts.
struct Served {
    rel: String,
    path: PathBuf,
    size: u64,
    mode: u32,
    mtime: u64,
    chunks: Vec<(Hash, u32)>,
    offs: Vec<u64>,
    dir: bool,
}

fn offsets(chunks: &[(Hash, u32)]) -> Vec<u64> {
    let mut off = 0u64;
    chunks
        .iter()
        .map(|c| {
            let o = off;
            off += c.1 as u64;
            o
        })
        .collect()
}

fn scan(files: Vec<Entry>) -> Result<Vec<Served>> {
    let total: u64 = files.iter().map(|e| e.size).sum();
    let prog = Progress::new("Scanning ", total);
    let mut cache = commons::Cache::load();
    let mut out = Vec::new();
    for e in files {
        if e.dir {
            out.push(Served { rel: e.rel, path: e.path, size: 0, mode: e.mode, mtime: e.mtime, chunks: Vec::new(), offs: Vec::new(), dir: true });
            continue;
        }
        let chunks = cache.chunks(&e.path, &prog)?;
        let offs = offsets(&chunks);
        out.push(Served { rel: e.rel, path: e.path, size: e.size, mode: e.mode, mtime: e.mtime, chunks, offs, dir: false });
    }
    prog.finish();
    cache.save();
    Ok(out)
}

/// Bumped whenever the wire manifest changes; the receiver refuses unknown versions.
const MANIFEST_VERSION: u8 = 3;
/// Directory marker in the manifest's mode field. Real permission bits never
/// use the top bit, so this cannot collide with a regular file or a symlink.
const MODE_DIR: u32 = 0x8000_0000;
const MODE_PERM: u32 = 0o7777;

fn manifest_bytes(files: &[Served]) -> Vec<u8> {
    let mut v = vec![R_LIST, MANIFEST_VERSION];
    v.extend((files.len() as u32).to_be_bytes());
    for e in files {
        v.extend((e.rel.len() as u16).to_be_bytes());
        v.extend(e.rel.as_bytes());
        v.extend(e.size.to_be_bytes());
        v.extend((e.mode & MODE_PERM | if e.dir { MODE_DIR } else { 0 }).to_be_bytes());
        v.extend(e.mtime.to_be_bytes());
        v.extend((e.chunks.len() as u32).to_be_bytes());
    }
    v
}

type ManifestEntry = (String, u64, u32, u64, u32);

fn parse_manifest(m: &[u8]) -> Result<Vec<ManifestEntry>> {
    let bad = || anyhow!("corrupted file list from sender");
    if m.first() != Some(&R_LIST) || m.len() < 6 {
        return Err(bad());
    }
    if m[1] != MANIFEST_VERSION {
        bail!("the sender's file list is format v{}, this build understands v{}. Update the older copy of ysf on both computers.", m[1], MANIFEST_VERSION);
    }
    let n = u32::from_be_bytes(m[2..6].try_into().unwrap()) as usize;
    let mut pos = 6;
    let mut out = Vec::new();
    for _ in 0..n {
        let l = u16::from_be_bytes(m.get(pos..pos + 2).ok_or_else(bad)?.try_into().unwrap()) as usize;
        pos += 2;
        let rel = String::from_utf8_lossy(m.get(pos..pos + l).ok_or_else(bad)?).into_owned();
        pos += l;
        let size = u64::from_be_bytes(m.get(pos..pos + 8).ok_or_else(bad)?.try_into().unwrap());
        pos += 8;
        let mode = u32::from_be_bytes(m.get(pos..pos + 4).ok_or_else(bad)?.try_into().unwrap());
        pos += 4;
        let mtime = u64::from_be_bytes(m.get(pos..pos + 8).ok_or_else(bad)?.try_into().unwrap());
        pos += 8;
        let nc = u32::from_be_bytes(m.get(pos..pos + 4).ok_or_else(bad)?.try_into().unwrap());
        pos += 4;
        if rel.is_empty() || !Path::new(&rel).components().all(|c| matches!(c, Component::Normal(_))) {
            bail!("the sender announced an unsafe file path: {rel}");
        }
        out.push((rel, size, mode, mtime, nc));
    }
    Ok(out)
}

// ---------- sender ----------

fn local_ip() -> String {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "<this-computer's-IP>".to_string())
}

fn serve_conn(s: TcpStream, base: [u8; 32], files: &[Served], once: bool, wait: Duration) -> Result<()> {
    s.set_nodelay(true)?;
    // How long we wait for the peer to open the encrypted handshake. Direct
    // clients connect immediately; a relay stream can sit in the pairing table.
    s.set_read_timeout(Some(wait))?;
    s.set_write_timeout(Some(Duration::from_secs(60)))?;

    let mut c = handshake_server(s, &base)?;
    c.s.set_read_timeout(Some(Duration::from_secs(300)))?;
    let mut open: HashMap<u32, File> = HashMap::new();
    loop {
        let m = c.recv()?;
        let ask = |m: &[u8]| -> (u32, u32, u32) {
            (u32::from_be_bytes(m[1..5].try_into().unwrap()), u32::from_be_bytes(m[5..9].try_into().unwrap()), u32::from_be_bytes(m[9..13].try_into().unwrap()))
        };
        match m.first().copied() {
            Some(T_LIST) => c.send(&manifest_bytes(files))?,
            Some(t @ (T_CHUNKS | T_RUN)) if m.len() == 13 => {
                let (f, start, count) = ask(&m);
                let reply = (|| -> Result<Vec<u8>> {
                    let e = files.get(f as usize).context("no such file")?;
                    let n = e.chunks.len() as u64;
                    if count == 0 || start as u64 + count as u64 > n {
                        bail!("bad range");
                    }
                    let (s0, e0) = (start as usize, (start + count) as usize);
                    if t == T_CHUNKS {
                        let mut out = vec![R_CHUNKS];
                        out.extend(count.to_be_bytes());
                        for (h, l) in &e.chunks[s0..e0] {
                            out.extend(l.to_be_bytes());
                            out.extend(h);
                        }
                        Ok(out)
                    } else {
                        let total: usize = e.chunks[s0..e0].iter().map(|c| c.1 as usize).sum();
                        if total > MAX_FRAME / 2 {
                            bail!("range too large");
                        }
                        if let std::collections::hash_map::Entry::Vacant(v) = open.entry(f) {
                            v.insert(File::open(&e.path)?);
                        }
                        let mut out = vec![0u8; total + 1];
                        out[0] = R_DATA;
                        read_at(&open[&f], &mut out[1..], e.offs[s0])?;
                        Ok(out)
                    }
                })();
                match reply {
                    Ok(v) => c.send(&v)?,
                    Err(e) => {
                        let mut v = vec![R_ERR];
                        v.extend(e.to_string().as_bytes());
                        c.send(&v)?
                    }
                }
            }
            Some(T_BYE) => return Ok(()),
            Some(T_DONE) => {
                println!("A receiver finished downloading.");
                if once {
                    std::process::exit(0);
                }
                return Ok(());
            }
            _ => bail!("unknown request"),
        }
    }
}

fn serve_direct(listener: TcpListener, files: Arc<Vec<Served>>, base: [u8; 32], once: bool) {
    for conn in listener.incoming() {
        let Ok(s) = conn else { continue };
        let files = files.clone();
        std::thread::spawn(move || {
            if let Err(e) = serve_conn(s, base, &files, once, Duration::from_secs(15)) {
                let msg = e.to_string();
                if msg.contains("authentication failed") || msg.contains("bad hello") {
                    eprintln!("Rejected a connection with the wrong code.");
                }
            }
        });
    }
}

pub fn send(path: &Path, port: u16, once: bool, relay: Option<String>, streams: usize) -> Result<()> {
    let files = Arc::new(scan(collect(path)?)?);
    let total: u64 = files.iter().map(|e| e.size).sum();
    let code = code_new();
    let base = base_key(&code);

    if let Some(relay) = relay {
        let room = room_new();
        // A LAN fast path is optional: bind a local port (unless --port 0) and
        // advertise it in the link. Receivers on the same network skip the relay.
        let listener = if port == 0 { None } else { TcpListener::bind(("0.0.0.0", port)).ok() };
        let listener_port = listener.as_ref().and_then(|l| l.local_addr().ok()).map(|a| a.port());
        let ip = local_ip();
        let hint = match (listener_port, ip.starts_with('<')) {
            (Some(p), false) => Some(format!("{ip}:{p}")),
            _ => None,
        };
        if let Some(l) = listener {
            let files = files.clone();
            std::thread::spawn(move || serve_direct(l, files, base, once));
        }
        println!("Ready to send {} file(s), {} in total.", files.len(), human(total as f64));
        println!("Send this link to the other person (treat it like a password):\n");
        println!("  {}\n", relay_link(&relay, &room, &code, hint.as_deref()));
        println!("They run:  ysf receive <the link>\n");
        println!("The relay only forwards encrypted bytes; it cannot read your files.");
        println!("No port forwarding needed: both sides connect out. Keep this window open. Ctrl+C to stop.");
        if hint.is_some() {
            println!("The link also carries a local address: on the same network, the relay is skipped.");
        } else if port == 0 {
            println!("(LAN fast path disabled: --port 0.)");
        } else {
            println!("(No LAN fast path: port {port} is busy or no local address was found.)");
        }
        let n = streams.clamp(1, 32);
        let mut handles = Vec::new();
        for i in 0..n {
            let files = files.clone();
            let (relay, room) = (relay.clone(), room.clone());
            handles.push(std::thread::spawn(move || loop {
                let s = match relay_open(&relay, &room, RELAY_SENDER, i as u8) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("relay stream {i}: {e:#}");
                        std::thread::sleep(Duration::from_millis(500));
                        continue;
                    }
                };
                if let Err(e) = serve_conn(s, base, &files, once, Duration::from_secs(300)) {
                    let msg = e.to_string();
                    if msg.contains("authentication failed") || msg.contains("bad hello") {
                        eprintln!("Rejected a connection with the wrong code.");
                    } else if !msg.contains("connection reset") && !msg.contains("Broken pipe") {
                        eprintln!("relay stream {i}: {e:#}");
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        return Ok(());
    }

    let listener = TcpListener::bind(("0.0.0.0", port)).with_context(|| format!("cannot listen on port {port}"))?;
    let port = listener.local_addr()?.port();
    println!("Ready to send {} file(s), {} in total.", files.len(), human(total as f64));
    println!(
        "Send this link to the other person (treat it like a password):\n\n  ysf://{}:{}/{}\n\nThey run:  ysf receive <the link>\n",
        local_ip(),
        port,
        code_pretty(&code)
    );
    println!("Everything is encrypted end to end. The receiver only downloads the pieces it does not already have.");
    println!("For a computer outside your network, use a relay (ysf send --relay HOST:PORT) or a VPN. Ctrl+C to stop.");
    serve_direct(listener, files, base, once);
    Ok(())
}

// ---------- receiver ----------

struct FileState {
    rel: String,
    size: u64,
    mode: u32,
    mtime: u64,
    chunks: Vec<(Hash, u32)>,
    offs: Vec<u64>,
    part: Option<File>,
    dir: bool,
}

#[derive(Clone, Copy)]
struct Run {
    f: u32,
    start: u32,
    count: u32,
    len: usize,
}

struct Shared {
    files: Vec<FileState>,
    queue: Mutex<VecDeque<Run>>,
    state: Mutex<BufWriter<File>>,
    net_bytes: AtomicU64,
    errors: AtomicU32,
    fail: AtomicBool,
    fail_msg: Mutex<String>,
    active: AtomicUsize,
}

fn try_run(sh: &Shared, conn: &mut Option<Conn>, target: &Target, index: u8, base: &[u8; 32], r: Run) -> Result<()> {
    if conn.is_none() {
        *conn = Some(target.open(index, base)?);
    }
    let c = conn.as_mut().unwrap();
    let mut req = vec![T_RUN];
    req.extend(r.f.to_be_bytes());
    req.extend(r.start.to_be_bytes());
    req.extend(r.count.to_be_bytes());
    c.send(&req)?;
    let m = c.recv()?;
    if m.first() != Some(&R_DATA) || m.len() - 1 != r.len {
        bail!("unexpected reply from sender");
    }
    let fs_ = &sh.files[r.f as usize];
    let mut pos = 1;
    for i in r.start..r.start + r.count {
        let (h, l) = fs_.chunks[i as usize];
        if sha(&m[pos..pos + l as usize]) != h {
            bail!("a piece does not match its fingerprint");
        }
        pos += l as usize;
    }
    write_at(fs_.part.as_ref().unwrap(), &m[1..], fs_.offs[r.start as usize])?;
    Ok(())
}

fn worker(sh: &Shared, target: &Target, index: u8, base: &[u8; 32]) {
    let mut conn: Option<Conn> = None;
    while !sh.fail.load(Ordering::Relaxed) {
        let job = sh.queue.lock().unwrap().pop_front();
        let Some(r) = job else { break };
        match try_run(sh, &mut conn, target, index, base, r) {
            Ok(()) => {
                let mut st = sh.state.lock().unwrap();
                let _ = writeln!(st, "{} {} {}", r.f, r.start, r.count);
                let _ = st.flush();
                sh.net_bytes.fetch_add(r.len as u64, Ordering::Relaxed);
                // A run of successes means the link recovered; don't let old
                // failures accumulate into a spurious abort on a long transfer.
                sh.errors.store(0, Ordering::Relaxed);
            }
            Err(e) => {
                conn = None;
                sh.queue.lock().unwrap().push_back(r);
                let n = sh.errors.fetch_add(1, Ordering::Relaxed) + 1;
                if n > 40 {
                    *sh.fail_msg.lock().unwrap() = format!("too many errors, last: {e:#}");
                    sh.fail.store(true, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
    }
    if let Some(mut c) = conn {
        let _ = c.send(&[T_BYE]);
    }
    sh.active.fetch_sub(1, Ordering::Relaxed);
}

fn clock(secs: u64) -> String {
    format!("{}:{:02}", secs / 60, secs % 60)
}

fn ask_range<S: Read + Write>(c: &mut Secure<S>, t: u8, f: u32, start: u32, count: u32) -> Result<Vec<u8>> {
    let mut req = vec![t];
    req.extend(f.to_be_bytes());
    req.extend(start.to_be_bytes());
    req.extend(count.to_be_bytes());
    c.send(&req)?;
    c.recv()
}

fn part_path(fin: &Path) -> PathBuf {
    let mut s = fin.as_os_str().to_os_string();
    s.push(".ysf-part");
    PathBuf::from(s)
}

pub fn receive(target: Target, code: &str, dest: &Path, streams: usize, from: Vec<PathBuf>, use_commons: bool, preview: bool) -> Result<()> {
    let code = code_norm(code)?;
    let base = base_key(&code);
    let (target, mut c0) = open_first(&target, &base)?;
    c0.send(&[T_LIST])?;
    let m = c0.recv()?;
    let list = parse_manifest(&m)?;

    // the recipe: fingerprint + length of every piece of every file
    let mut fp = Sha256::new();
    fp.update(&m);
    let mut files: Vec<FileState> = Vec::new();
    for (i, (rel, size, mode, mtime, nc)) in list.iter().enumerate() {
        let mut chunks: Vec<(Hash, u32)> = Vec::with_capacity(*nc as usize);
        let mut at = 0u32;
        while at < *nc {
            let cnt = (*nc - at).min(PAGE);
            let r = ask_range(&mut c0, T_CHUNKS, i as u32, at, cnt)?;
            if r.first() != Some(&R_CHUNKS) || r.len() != 5 + cnt as usize * 36 {
                bail!("corrupted recipe from sender");
            }
            for k in 0..cnt as usize {
                let o = 5 + k * 36;
                let l = u32::from_be_bytes(r[o..o + 4].try_into().unwrap());
                let h: Hash = r[o + 4..o + 36].try_into().unwrap();
                fp.update(l.to_be_bytes());
                fp.update(h);
                chunks.push((h, l));
            }
            at += cnt;
        }
        if chunks.iter().map(|c| c.1 as u64).sum::<u64>() != *size {
            bail!("the recipe for {rel} does not add up");
        }
        let offs = offsets(&chunks);
        let dir = mode & MODE_DIR != 0;
        let mode = mode & MODE_PERM;
        files.push(FileState { rel: rel.clone(), size: *size, mode, mtime: *mtime, chunks, offs, part: None, dir });
    }
    let _ = c0.send(&[T_BYE]);
    drop(c0);
    let total: u64 = files.iter().map(|f| f.size).sum();

    if preview {
        let mut roots: Vec<PathBuf> = if use_commons { commons::roots() } else { Vec::new() };
        roots.extend(from.clone());
        let mut ix = if roots.is_empty() { None } else { Some(Index::build(&roots)?) };
        if let Some(ix) = ix.as_ref() {
            let (nf, nc) = ix.stats();
            eprintln!("Looking through {nf} files ({nc} distinct pieces) on this computer for pieces you already have...");
        }
        let mut rows = Vec::with_capacity(files.len());
        let mut have = 0u64;
        let mut buf = Vec::new();
        for f in &files {
            let mut got = 0u64;
            if let Some(ix) = ix.as_mut() {
                for (h, l) in &f.chunks {
                    if ix.fetch(h, *l, &mut buf)? {
                        got += *l as u64;
                    }
                }
            }
            have += got;
            rows.push((f.rel.clone(), f.size, got));
        }
        let need: u64 = total - have;
        println!("This transfer: {} in {} file(s).", human(total as f64), files.iter().filter(|f| !f.dir).count());
        let mut shown = 0;
        for (rel, size, got) in &rows {
            if *size == *got {
                continue;
            }
            println!("  {}  reuse {}  download {}", rel, human(*got as f64), human((*size - *got) as f64));
            shown += 1;
            if shown == 20 {
                println!("  ... and {} more file(s)", rows.iter().filter(|(_, s, g)| s != g).count() - shown);
                break;
            }
        }
        println!("Would reuse {} already on this computer, download {}.", human(have as f64), human(need as f64));
        println!("Nothing was saved. The sender is still waiting: run the same command without --preview to download.");
        return Ok(());
    }

    fs::create_dir_all(dest)?;

    // resume state
    let fpx: String = fp.finalize().iter().map(|b| format!("{:02x}", b)).collect();
    let state_path = dest.join(".ysf-recv-state");
    let mut done: Vec<Vec<bool>> = files.iter().map(|f| vec![false; f.chunks.len()]).collect();
    let mut keep = false;
    if let Ok(txt) = fs::read_to_string(&state_path) {
        let mut it = txt.lines();
        if it.next() == Some(fpx.as_str()) {
            keep = true;
            for l in it {
                let x: Vec<u32> = l.split(' ').filter_map(|v| v.parse().ok()).collect();
                if x.len() == 3 && (x[0] as usize) < files.len() && (x[1] as u64 + x[2] as u64) <= files[x[0] as usize].chunks.len() as u64 {
                    for c in x[1]..x[1] + x[2] {
                        done[x[0] as usize][c as usize] = true;
                    }
                }
            }
        }
    }
    let state = if keep {
        OpenOptions::new().append(true).open(&state_path)?
    } else {
        let mut f = File::create(&state_path)?;
        writeln!(f, "{fpx}")?;
        f
    };
    let mut state = BufWriter::new(state);

    for (i, f) in files.iter_mut().enumerate() {
        let fin = dest.join(&f.rel);
        if f.dir {
            if let Ok(md) = fs::symlink_metadata(&fin) {
                if md.file_type().is_symlink() {
                    bail!("refusing to write through a symlink at {}", fin.display());
                }
                if !md.is_dir() {
                    bail!("{} already exists and is not a folder", fin.display());
                }
            }
            fs::create_dir_all(&fin)?;
            continue;
        }
        if let Ok(md) = fs::symlink_metadata(&fin) {
            if md.file_type().is_symlink() {
                bail!("refusing to write through a symlink at {}", fin.display());
            }
            if keep && md.is_file() && md.len() == f.size {
                done[i].iter_mut().for_each(|d| *d = true);
                continue;
            }
            bail!("{} already exists", fin.display());
        }
        if let Some(parent) = fin.parent() {
            fs::create_dir_all(parent)?;
        }
        if f.size == 0 {
            File::create(&fin)?;
            continue;
        }
        let part = part_path(&fin);
        let part_existed = match fs::symlink_metadata(&part) {
            Ok(md) if md.file_type().is_symlink() => {
                bail!("refusing to write through a symlink at {}", part.display());
            }
            Ok(_) => true,
            Err(_) => false,
        };
        let h = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&part)?;
        if !part_existed || h.metadata()?.len() != f.size {
            h.set_len(f.size)?;
            // A journal entry is only worth anything if the part file it describes
            // is still on disk; otherwise those chunks would never be downloaded.
            done[i].iter_mut().for_each(|d| *d = false);
        }
        f.part = Some(h);
    }
    let have = |done: &Vec<Vec<bool>>, files: &Vec<FileState>| -> u64 {
        files.iter().zip(done).map(|(f, d)| f.chunks.iter().zip(d).filter(|(_, d)| **d).map(|(c, _)| c.1 as u64).sum::<u64>()).sum()
    };
    let resumed = have(&done, &files);

    // 1) reuse pieces you already own (no download)
    let mut roots: Vec<PathBuf> = if use_commons { commons::roots() } else { Vec::new() };
    roots.extend(from);
    let mut local_bytes = 0u64;
    if !roots.is_empty() && resumed < total {
        let mut ix = Index::build(&roots)?;
        let (nf, nc) = ix.stats();
        eprintln!("Looking through {nf} files ({nc} distinct pieces) on this computer for pieces you already have...");
        let mut buf = Vec::new();
        for (i, f) in files.iter().enumerate() {
            let Some(part) = f.part.as_ref() else { continue };
            let mut run: Option<(u32, u32)> = None;
            for c in 0..f.chunks.len() {
                let mut hit = false;
                if !done[i][c] {
                    let (h, l) = f.chunks[c];
                    if ix.fetch(&h, l, &mut buf)? {
                        write_at(part, &buf, f.offs[c])?;
                        done[i][c] = true;
                        local_bytes += l as u64;
                        hit = true;
                        run = match run {
                            Some((s, n)) => Some((s, n + 1)),
                            None => Some((c as u32, 1)),
                        };
                    }
                }
                if !hit {
                    if let Some((s, n)) = run.take() {
                        writeln!(state, "{i} {s} {n}")?;
                    }
                }
            }
            if let Some((s, n)) = run.take() {
                writeln!(state, "{i} {s} {n}")?;
            }
        }
        state.flush()?;
    }

    // 2) download only what is still missing, in big runs
    let mut queue = VecDeque::new();
    let mut need = 0u64;
    for (i, f) in files.iter().enumerate() {
        let mut c = 0usize;
        while c < f.chunks.len() {
            if done[i][c] {
                c += 1;
                continue;
            }
            let (start, mut len, mut count) = (c, 0usize, 0u32);
            while c < f.chunks.len() && !done[i][c] && (count == 0 || len + f.chunks[c].1 as usize <= RUN_MAX) {
                len += f.chunks[c].1 as usize;
                count += 1;
                c += 1;
            }
            need += len as u64;
            queue.push_back(Run { f: i as u32, start: start as u32, count, len });
        }
    }
    if resumed > 0 {
        println!("Resuming: {} already received.", human(resumed as f64));
    }
    println!("Total {}: {} already on this computer, {} to download.", human(total as f64), human((resumed + local_bytes) as f64), human(need as f64));
    let n = streams.clamp(1, if matches!(target, Target::Relay { .. }) { 8 } else { 64 });
    let sh = Shared {
        files,
        queue: Mutex::new(queue),
        state: Mutex::new(state),
        net_bytes: AtomicU64::new(0),
        errors: AtomicU32::new(0),
        fail: AtomicBool::new(false),
        fail_msg: Mutex::new(String::new()),
        active: AtomicUsize::new(if need == 0 { 0 } else { n }),
    };
    let show = std::io::stderr().is_terminal() || std::env::var_os("YSF_PROGRESS").is_some();
    let start = Instant::now();
    if need > 0 {
        std::thread::scope(|scope| {
            let (shr, tr, br) = (&sh, &target, &base);
            for i in 0..n {
                let idx = i as u8;
                scope.spawn(move || worker(shr, tr, idx, br));
            }
            loop {
                std::thread::sleep(Duration::from_millis(200));
                let d = sh.net_bytes.load(Ordering::Relaxed);
                if show {
                    let pct = d * 100 / need;
                    let secs = start.elapsed().as_secs_f64().max(0.001);
                    let speed = d as f64 / secs;
                    let eta = if speed > 0.0 { ((need - d.min(need)) as f64 / speed) as u64 } else { 0 };
                    let filled = (pct.min(100) * 30 / 100) as usize;
                    eprint!(
                        "\rDownloading [{}{}] {:>3}%  {}/s  ETA {}   ",
                        "#".repeat(filled),
                        ".".repeat(30 - filled),
                        pct.min(100),
                        human(speed),
                        clock(eta)
                    );
                }
                if sh.fail.load(Ordering::Relaxed) || sh.active.load(Ordering::Relaxed) == 0 {
                    break;
                }
            }
        });
        if show {
            eprintln!();
        }
    }
    if sh.fail.load(Ordering::Relaxed) {
        bail!("{} (run the same command again to resume)", sh.fail_msg.lock().unwrap());
    }
    let got = sh.net_bytes.load(Ordering::Relaxed);
    if got != need || !sh.queue.lock().unwrap().is_empty() {
        bail!("the download is incomplete (run the same command again to resume)");
    }
    let Shared { files, .. } = sh;
    for f in &files {
        let fin = dest.join(&f.rel);
        if f.dir {
            crate::delta::apply_meta(&fin, f.mode, f.mtime, None);
            continue;
        }
        if f.size > 0 {
            let part = part_path(&fin);
            if part.exists() {
                crate::delta::apply_meta(&part, f.mode, f.mtime, None);
                fs::rename(&part, &fin)?;
            }
        } else {
            crate::delta::apply_meta(&fin, f.mode, f.mtime, None);
        }
    }
    let _ = fs::remove_file(&state_path);
    let secs = start.elapsed().as_secs_f64().max(0.001);
    println!(
        "Done: {} file(s), {}. Reused from this computer: {}. Downloaded: {} in {:.1}s.",
        files.len(),
        human(total as f64),
        human((resumed + local_bytes) as f64),
        human(got as f64),
        secs
    );
    if let Ok(mut c) = target.open(0, &base) {
        let _ = c.send(&[T_DONE]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_forms_round_trip() {
        let d = parse_link("ysf://192.168.1.5:7777/ABCD-EFGH-JKLM-NPQR").unwrap();
        assert_eq!(d.direct.as_deref(), Some("192.168.1.5:7777"));
        assert!(d.relay.is_none());
        assert_eq!(d.code, "ABCD-EFGH-JKLM-NPQR");

        let room = "A".repeat(24);
        let link = relay_link("vps.example:9000", &room, "ABCDEFGHJKLMNPQR", Some("10.0.0.2:7777"));
        let r = parse_link(&link).unwrap();
        assert_eq!(r.relay.as_deref(), Some("vps.example:9000"));
        assert_eq!(r.room.as_deref(), Some(room.as_str()));
        assert_eq!(r.direct.as_deref(), Some("10.0.0.2:7777"));
        assert_eq!(code_norm(&r.code).unwrap(), "ABCDEFGHJKLMNPQR");
    }

    #[test]
    fn link_rejects_bad_rooms_and_junk() {
        assert!(parse_link("ysf://host:1/short/CODE").is_err());
        assert!(parse_link("ysf://host:1/room with space/CODE").is_err());
        assert!(parse_link("ysf://").is_err());
        assert!(parse_link("http://host/CODE").is_err());
    }

    #[test]
    fn code_normalization_is_strict() {
        assert_eq!(code_norm("abcd-efgh jklm npqr").unwrap(), "ABCDEFGHJKLMNPQR");
        assert!(code_norm("ABCD").is_err());
        assert!(code_norm("ABCD-EFGH-JKLM-NPQ0").is_err()); // 0 is not in the alphabet
    }

    #[test]
    fn generated_rooms_are_valid() {
        let r = room_new();
        assert!(valid_room(&r));
    }

    #[test]
    fn manifest_round_trips_and_rejects_traversal() {
        let files = vec![
            Served {
                rel: "proj/a.txt".into(),
                path: PathBuf::from("/nonexistent"),
                size: 3,
                mode: 0o644,
                mtime: 1234,
                chunks: vec![([7u8; 32], 3)],
                offs: vec![0],
                dir: false,
            },
            Served {
                rel: "proj/empty".into(),
                path: PathBuf::from("/nonexistent"),
                size: 0,
                mode: 0o755,
                mtime: 99,
                chunks: Vec::new(),
                offs: Vec::new(),
                dir: true,
            },
        ];
        let m = manifest_bytes(&files);
        let back = parse_manifest(&m).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].0, "proj/a.txt");
        assert_eq!((back[0].1, back[0].2, back[0].3, back[0].4), (3, 0o644, 1234, 1));
        assert_eq!(back[1].0, "proj/empty");
        assert_eq!(back[1].1, 0);
        assert_eq!(back[1].2 & MODE_DIR, MODE_DIR);
        assert_eq!(back[1].2 & MODE_PERM, 0o755);

        let mut evil = manifest_bytes(&[]);
        evil.truncate(2);
        evil.extend(1u32.to_be_bytes()); // one entry
        let rel = b"../../etc/passwd";
        evil.extend((rel.len() as u16).to_be_bytes());
        evil.extend(rel);
        evil.extend(0u64.to_be_bytes());
        evil.extend(0u32.to_be_bytes());
        evil.extend(0u64.to_be_bytes());
        evil.extend(0u32.to_be_bytes());
        assert!(parse_manifest(&evil).is_err());
    }

    #[test]
    fn version_mismatch_says_both_versions() {
        let mut m = manifest_bytes(&[]);
        m[1] = MANIFEST_VERSION + 1;
        let err = parse_manifest(&m).unwrap_err().to_string();
        assert!(err.contains(&format!("v{}", MANIFEST_VERSION + 1)), "{err}");
        assert!(err.contains(&format!("v{MANIFEST_VERSION}")), "{err}");
        assert!(err.contains("Update"), "{err}");
    }
}
