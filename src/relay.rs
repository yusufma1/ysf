//! Rendezvous relay: lets two `ysf` clients behind ordinary routers reach each
//! other without port forwarding.
//!
//! The relay is deliberately dumb and untrusted:
//! - it pairs clients by `(room, index)` and copies bytes verbatim;
//! - it never sees the one-time code or the file contents (they are encrypted
//!   end to end between the two clients);
//! - it logs no room names, only aggregate counters;
//! - rooms are ephemeral: if nobody pairs within the TTL, the waiting socket is
//!   closed.
//!
//! Protocol on a relay connection (plain text, one line):
//! ```text
//! YSFR1 <room> <S|R> <index>\n
//! ```
//! after which the connection is an opaque pipe. Sender and receiver both dial
//! out, so neither needs a reachable port.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_ROOMS: usize = 4096;
/// Indices are u8 and the client caps itself at 8, but allow some headroom.
const MAX_INDEX: u8 = 63;
const MAX_WAITING_PER_ROOM: usize = 64;
const MAX_WAITING_PER_IP: usize = 32;
const WAIT_TTL: Duration = Duration::from_secs(120);
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HELLO: usize = 96;
/// Hard ceiling on live sockets, so a flood cannot exhaust memory/threads.
const MAX_CONNECTIONS: usize = 1024;
/// Refuse absurd room names early; real ones are 24 characters.
const ROOM_LEN: usize = 24;
const ALPHA: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

struct Waiting {
    stream: Option<TcpStream>,
    at: Instant,
}
struct Room {
    // role 0 = sender, 1 = receiver; index -> waiting peer
    peers: [HashMap<u8, Waiting>; 2],
}

impl Room {
    fn new() -> Self {
        Room { peers: [HashMap::new(), HashMap::new()] }
    }
    fn waiting(&self) -> usize {
        self.peers[0].len() + self.peers[1].len()
    }
    fn is_empty(&self) -> bool {
        self.waiting() == 0
    }
}

struct State {
    rooms: HashMap<String, Room>,
    per_ip: HashMap<IpAddr, usize>,
}

impl State {
    fn new() -> Self {
        State { rooms: HashMap::new(), per_ip: HashMap::new() }
    }

    #[cfg(test)]
    fn waiting_total(&self) -> usize {
        self.rooms.values().map(Room::waiting).sum()
    }

    fn dec_ip(&mut self, ip: &IpAddr) {
        if let Some(n) = self.per_ip.get_mut(ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_ip.remove(ip);
            }
        }
    }

    /// Drop waiting sockets older than the TTL so a forgotten attempt does not
    /// occupy the table forever.
    fn reap(&mut self) {
        let now = Instant::now();
        let mut gone: Vec<(String, usize, u8)> = Vec::new();
        for (room, r) in self.rooms.iter() {
            for (role, peers) in r.peers.iter().enumerate() {
                for (index, w) in peers.iter() {
                    if now.duration_since(w.at) > WAIT_TTL {
                        gone.push((room.clone(), role, *index));
                    }
                }
            }
        }
        for (room, role, index) in gone {
            if let Some(r) = self.rooms.get_mut(&room) {
                if let Some(w) = r.peers[role].remove(&index) {
                    if let Some(s) = w.stream {
                        let ip = s.peer_addr().ok().map(|a| a.ip());
                        if let Some(ip) = ip {
                            self.dec_ip(&ip);
                        }
                        let _ = s.shutdown(Shutdown::Both);
                    }
                }
            }
            if self.rooms.get(&room).map(Room::is_empty).unwrap_or(false) {
                self.rooms.remove(&room);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Sender,
    Receiver,
}

impl Role {
    fn byte(self) -> u8 {
        match self {
            Role::Sender => 0,
            Role::Receiver => 1,
        }
    }
}

/// Read exactly one newline-terminated line, one byte at a time, so no byte of
/// the following opaque stream is consumed.
fn read_line(s: &mut TcpStream) -> Result<String> {
    let mut buf = Vec::with_capacity(32);
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(0) => bail!("closed before the relay hello"),
            Ok(_) => {
                if b[0] == b'\n' {
                    break;
                }
                if b[0] != b'\r' {
                    buf.push(b[0]);
                }
                if buf.len() > MAX_HELLO {
                    bail!("relay hello too long");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("reading the relay hello"),
        }
    }
    String::from_utf8(buf).context("relay hello is not valid text")
}

fn valid_room(r: &str) -> bool {
    r.len() == ROOM_LEN && r.bytes().all(|b| ALPHA.contains(&b))
}

fn parse_hello(line: &str) -> Result<(String, Role, u8)> {
    let mut it = line.split(' ');
    if it.next() != Some("YSFR1") {
        bail!("bad relay hello");
    }
    let room = it.next().context("no room")?.to_string();
    let role = match it.next() {
        Some("S") => Role::Sender,
        Some("R") => Role::Receiver,
        _ => bail!("bad relay role"),
    };
    let index: u8 = it.next().context("no stream index")?.parse().context("bad stream index")?;
    if it.next().is_some() {
        bail!("trailing junk in relay hello");
    }
    if !valid_room(&room) {
        bail!("bad room");
    }
    if index > MAX_INDEX {
        bail!("stream index too large");
    }
    Ok((room, role, index))
}

/// Register a waiting peer. Returns a matched pair when the opposite role was
/// already waiting at the same index.
fn register(st: &mut State, ip: IpAddr, room: &str, role: Role, index: u8, stream: TcpStream) -> Result<Option<(TcpStream, TcpStream)>> {
    let ip_waiting = *st.per_ip.get(&ip).unwrap_or(&0);
    if ip_waiting >= MAX_WAITING_PER_IP {
        bail!("too many waiting connections from one address");
    }
    if !st.rooms.contains_key(room) {
        if st.rooms.len() >= MAX_ROOMS {
            bail!("relay is full");
        }
        st.rooms.insert(room.to_string(), Room::new());
    }
    let r = st.rooms.get_mut(room).expect("room just inserted");
    if r.waiting() >= MAX_WAITING_PER_ROOM {
        bail!("too many waiting streams in this room");
    }

    let other = 1 - role.byte() as usize;
    if let Some(slot) = r.peers[other].remove(&index) {
        let peer = slot.stream.context("empty waiting slot")?;
        let peer_ip = peer.peer_addr().ok().map(|a| a.ip());
        let empty = r.is_empty();
        if empty {
            st.rooms.remove(room);
        }
        // The paired placeholder no longer waits for anybody; drop its accounting.
        if let Some(pip) = peer_ip {
            st.dec_ip(&pip);
        }
        return Ok(Some((peer, stream)));
    }

    // Waiting slots for our own role at this index are replaced: a client that
    // reconnects after a drop must not leak the old socket.
    if let Some(old) = r.peers[role.byte() as usize].insert(index, Waiting { stream: Some(stream), at: Instant::now() }) {
        if let Some(old) = old.stream {
            let old_ip = old.peer_addr().ok().map(|a| a.ip());
            if let Some(oip) = old_ip {
                st.dec_ip(&oip);
            }
            let _ = old.shutdown(Shutdown::Both);
        }
    }
    *st.per_ip.entry(ip).or_insert(0) += 1;
    Ok(None)
}

/// Copy bytes both ways until either side closes. This is the entire data path.
fn splice(a: TcpStream, b: TcpStream, stats: Arc<AtomicU64>) {
    let _ = a.set_nodelay(true);
    let _ = b.set_nodelay(true);
    let (Ok(mut ar), Ok(mut br)) = (a.try_clone(), b.try_clone()) else {
        return;
    };
    let mut aw = a;
    let mut bw = b;
    stats.fetch_add(1, Ordering::Relaxed);
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut ar, &mut bw);
        let _ = bw.shutdown(Shutdown::Both);
    });
    let _ = std::io::copy(&mut br, &mut aw);
    let _ = aw.shutdown(Shutdown::Both);
    let _ = up.join();
}

fn handle(mut s: TcpStream, state: Arc<Mutex<State>>, stats: Arc<AtomicU64>) {
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(READY_TIMEOUT));
    let _ = s.set_write_timeout(Some(READY_TIMEOUT));
    let Ok(line) = read_line(&mut s) else {
        return;
    };
    let Ok((room, role, index)) = parse_hello(&line) else {
        let _ = s.shutdown(Shutdown::Both);
        return;
    };
    let Ok(ip) = s.peer_addr().map(|a| a.ip()) else {
        return;
    };

    let pair = {
        let mut st = state.lock().unwrap();
        match register(&mut st, ip, &room, role, index, s) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("relay: rejected a stream: {e}");
                return;
            }
        }
    };

    if let Some((a, b)) = pair {
        let _ = a.set_read_timeout(None);
        let _ = b.set_read_timeout(None);
        splice(a, b, stats);
    }
}

/// Run the relay until the process is stopped.
pub fn serve(listen: &str) -> Result<()> {
    let listener = TcpListener::bind(listen).with_context(|| format!("cannot listen on {listen}"))?;
    let addr = listener.local_addr()?;
    println!("ysf relay listening on {addr}");
    println!("It only forwards encrypted bytes: it cannot read what is sent, and it keeps no logs of rooms.");
    println!("Put TLS in front (nginx/Caddy) if you use a public network. Ctrl+C to stop.");

    let state = Arc::new(Mutex::new(State::new()));
    let stats = Arc::new(AtomicU64::new(0));
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    {
        let state = state.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(5));
            let mut st = state.lock().unwrap();
            st.reap();
        });
    }

    for conn in listener.incoming() {
        let Ok(s) = conn else { continue };
        if active.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::Relaxed);
            eprintln!("relay: at the connection limit, dropping a new connection");
            continue;
        }
        let state = state.clone();
        let stats = stats.clone();
        let active = active.clone();
        std::thread::spawn(move || {
            handle(s, state, stats);
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_accepts_a_real_line() {
        let room = "A".repeat(24);
        let (r, role, i) = parse_hello(&format!("YSFR1 {room} S 3")).unwrap();
        assert_eq!(r, room);
        assert!(matches!(role, Role::Sender));
        assert_eq!(i, 3);
    }

    #[test]
    fn hello_rejects_traversal_and_short_rooms() {
        for bad in ["YSFR1 ../../etc/passwd S 0", "YSFR1 short S 0", "YSFR1 AAAAAAAAAAAAAAAAAAAAAAAA X 0", "YSFR1 AAAAAAAAAAAAAAAAAAAAAAAA S 99", "nope"] {
            assert!(parse_hello(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pairing_returns_both_sockets() {
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l1.local_addr().unwrap()).unwrap();
        let (w1, _) = l1.accept().unwrap();
        let mut st = State::new();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let room = "B".repeat(24);
        // Receiver waits, then the sender arrives and gets the pair.
        assert!(register(&mut st, ip, &room, Role::Receiver, 0, w1).unwrap().is_none());
        assert_eq!(st.waiting_total(), 1);
        let pair = register(&mut st, ip, &room, Role::Sender, 0, a).unwrap();
        assert!(pair.is_some());
        assert_eq!(st.waiting_total(), 0);
        assert!(st.rooms.is_empty());
    }

    #[test]
    fn ttl_reaps_waiting_streams() {
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let _a = TcpStream::connect(l1.local_addr().unwrap()).unwrap();
        let (w1, _) = l1.accept().unwrap();
        let mut st = State::new();
        let room = "C".repeat(24);
        register(&mut st, IpAddr::from([127, 0, 0, 1]), &room, Role::Sender, 0, w1).unwrap();
        // Age the entry, then reap.
        if let Some(r) = st.rooms.get_mut(&room) {
            if let Some(w) = r.peers[0].get_mut(&0) {
                w.at = Instant::now() - WAIT_TTL - Duration::from_secs(1);
            }
        }
        st.reap();
        assert_eq!(st.waiting_total(), 0);
        assert!(st.rooms.is_empty());
    }
}
