//! End-to-end privacy test: run a real send/receive through a relay that records
//! every byte it forwards, then assert the file contents never appear in it.
//!
//! This is an integration test so it can use the built binary directly:
//! `CARGO_BIN_EXE_ysf` points at it, and `cargo test` runs this on every OS.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MARKER: &str = "INTEGRATION-PRIVATE-MARKER-7d2a";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Read one hello line byte-by-byte so no payload byte is consumed.
fn read_hello(s: &mut TcpStream) -> Option<(String, &'static str, u8)> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(1) => {
                if b[0] == b'\n' {
                    break;
                }
                line.push(b[0]);
            }
            _ => return None,
        }
        if line.len() > 96 {
            return None;
        }
    }
    let text = String::from_utf8(line).ok()?;
    let p: Vec<&str> = text.split(' ').collect();
    if p.len() != 4 || p[0] != "YSFR1" {
        return None;
    }
    let role = match p[2] {
        "S" => "S",
        "R" => "R",
        _ => return None,
    };
    Some((p[1].to_string(), role, p[3].parse().ok()?))
}

type Waiting = Arc<Mutex<HashMap<(String, u8, &'static str), TcpStream>>>;

fn pump(mut from: TcpStream, mut to: TcpStream, log: Arc<Mutex<Vec<u8>>>) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                log.lock().unwrap().extend_from_slice(&buf[..n]);
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown(Shutdown::Both);
}

fn handle(mut c: TcpStream, waiting: Waiting, log: Arc<Mutex<Vec<u8>>>) {
    let Some((room, role, index)) = read_hello(&mut c) else {
        return;
    };
    let want = if role == "S" { "R" } else { "S" };
    let peer = waiting.lock().unwrap().remove(&(room.clone(), index, want));
    match peer {
        None => {
            waiting.lock().unwrap().insert((room, index, role), c);
        }
        Some(p) => {
            let (Ok(c2), Ok(p2)) = (c.try_clone(), p.try_clone()) else {
                return;
            };
            let log2 = log.clone();
            let t = thread::spawn(move || pump(p2, c, log2));
            pump(c2, p, log);
            let _ = t.join();
        }
    }
}

/// Start a relay that forwards like the real one but keeps a copy of everything.
fn start_sniffing_relay(port: u16) -> Arc<Mutex<Vec<u8>>> {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let waiting: Waiting = Arc::new(Mutex::new(HashMap::new()));
    let log = Arc::new(Mutex::new(Vec::new()));
    let (w, l) = (waiting.clone(), log.clone());
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(c) = conn else { continue };
            let (w, l) = (w.clone(), l.clone());
            thread::spawn(move || handle(c, w, l));
        }
    });
    log
}

fn wait_link(path: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(path) {
            if let Some(i) = text.find("ysf://") {
                let rest = &text[i..];
                let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
                return rest[..end].to_string();
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("the sender never printed a link; output was:\n{}", fs::read_to_string(path).unwrap_or_default());
}

fn unique_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("ysf-relay-privacy-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn relay_forwards_only_ciphertext() {
    let dir = unique_dir();
    let src = dir.join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("secret.txt"), format!("{MARKER}\n")).unwrap();
    // Deterministic binary noise, so a text-only check cannot pass by accident.
    let mut blob = Vec::with_capacity(96 * 1024);
    let mut x = 0x1234_5678u32;
    for _ in 0..96 * 1024 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        blob.push((x >> 24) as u8);
    }
    fs::write(src.join("sub").join("blob.bin"), &blob).unwrap();

    let port = free_port();
    let log = start_sniffing_relay(port);
    let bin = env!("CARGO_BIN_EXE_ysf");
    let send_log = dir.join("send.log");
    let out_file = fs::File::create(&send_log).unwrap();

    let mut sender = Command::new(bin)
        .arg("send")
        .arg(&src)
        .arg("--relay")
        .arg(format!("127.0.0.1:{port}"))
        // No LAN hint: force every payload byte through the relay.
        .arg("--port")
        .arg("0")
        .arg("--once")
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::null())
        .spawn()
        .expect("start sender");

    let link = wait_link(&send_log);
    let out = dir.join("out");
    let status = Command::new(bin)
        .arg("receive")
        .arg(&link)
        .arg("-d")
        .arg(&out)
        .arg("--streams")
        .arg("2")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .expect("start receiver");
    let _ = sender.kill();
    let _ = sender.wait();
    assert!(status.success(), "receiver failed");

    assert_eq!(fs::read(src.join("secret.txt")).unwrap(), fs::read(out.join("src").join("secret.txt")).unwrap());
    assert_eq!(fs::read(src.join("sub").join("blob.bin")).unwrap(), fs::read(out.join("src").join("sub").join("blob.bin")).unwrap());

    let captured = log.lock().unwrap().clone();
    assert!(!captured.is_empty(), "the sniffer captured nothing");
    assert!(!captured.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()), "the relayed bytes contained the plaintext marker");
    assert!(!captured.windows(blob.len()).any(|w| w == blob.as_slice()), "the relayed bytes contained a whole file");

    let _ = fs::remove_dir_all(&dir);
}
