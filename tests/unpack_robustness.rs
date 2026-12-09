//! Mutates real archives and feeds them back to `ysf unpack`.
//!
//! The unpacker is the only part of ysf that parses bytes it did not produce, so
//! a corrupt or hostile file must always end in a clean error. This checks that
//! with the real binary: no panics, no aborts, no hangs. It is a deterministic,
//! dependency-free stand-in for a fuzzer so it runs on stable in CI.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const CASES: u64 = 240;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ysf")
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn run(args: &[&str], cwd: &Path, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args).current_dir(cwd).env("YSF_HOME", cwd.join(".ysf-home"));
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("failed to run ysf")
}

fn ok(out: &Output, what: &str) {
    assert!(out.status.success(), "{what} failed\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

/// Builds a folder with a few files and packs it four ways.
fn fixtures(root: &Path) -> Vec<(String, Vec<u8>, Vec<String>)> {
    let src = root.join("payload");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("a.txt"), "hello hello hello hello\n".repeat(40)).unwrap();
    fs::write(src.join("sub/b.txt"), "some other bytes, repeated, repeated\n".repeat(30)).unwrap();
    // Incompressible data exercises the literal path.
    fs::write(src.join("sub/rand.bin"), (0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect::<Vec<u8>>()).unwrap();

    let mut out = Vec::new();

    let plain = root.join("plain.ysf");
    ok(&run(&["pack", "payload", "-o", "plain.ysf"], root, &[]), "pack plain");
    out.push(("plain".to_string(), fs::read(&plain).unwrap(), vec![]));

    let text = root.join("text.ysf");
    ok(&run(&["pack", "payload", "-o", "text.ysf", "--text"], root, &[]), "pack --text");
    out.push(("text".to_string(), fs::read(&text).unwrap(), vec![]));

    let locked = root.join("locked.ysf");
    ok(&run(&["pack", "payload", "-o", "locked.ysf", "--password"], root, &[("YSF_PASSWORD", "hunter2")]), "pack --password");
    out.push(("locked".to_string(), fs::read(&locked).unwrap(), vec![]));

    // Delta archive: needs a base folder at unpack time, which is passed below.
    let base = root.join("base");
    fs::create_dir_all(&base).unwrap();
    fs::copy(src.join("a.txt"), base.join("a.txt")).unwrap();
    let delta = root.join("delta.ysf");
    ok(&run(&["pack", "payload", "-o", "delta.ysf", "--base", "base"], root, &[]), "pack --base");
    out.push(("delta".to_string(), fs::read(&delta).unwrap(), vec!["--base".into(), "base".into()]));

    out
}

fn mutate(rng: &mut Rng, data: &mut Vec<u8>) {
    let rounds = 1 + rng.below(3);
    for _ in 0..rounds {
        if data.is_empty() {
            data.push((rng.next() & 0xFF) as u8);
        }
        match rng.below(5) {
            // Flip a bit.
            0 => {
                let i = rng.below(data.len());
                data[i] ^= 1 << (rng.next() % 8);
            }
            // Replace a byte.
            1 => {
                let i = rng.below(data.len());
                data[i] = (rng.next() & 0xFF) as u8;
            }
            // Truncate.
            2 => {
                let n = rng.below(data.len());
                data.truncate(n);
            }
            // Splice a run of junk.
            3 => {
                let at = rng.below(data.len());
                let len = 1 + rng.below(64);
                let junk: Vec<u8> = (0..len).map(|_| (rng.next() & 0xFF) as u8).collect();
                data.splice(at..at, junk);
            }
            // Overwrite a run with one repeated byte.
            _ => {
                let at = rng.below(data.len());
                let len = (1 + rng.below(32)).min(data.len() - at);
                let b = (rng.next() & 0xFF) as u8;
                data[at..at + len].fill(b);
            }
        }
    }
}

#[test]
fn unpack_never_panics_on_corrupt_input() {
    let root = std::env::temp_dir().join(format!("ysf-robust-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let fixtures = fixtures(&root);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut rejected = 0;
    let mut accepted = 0;

    for case in 0..CASES {
        let (name, data, extra) = &fixtures[rng.below(fixtures.len())];
        let mut bytes = data.clone();
        mutate(&mut rng, &mut bytes);

        let file = root.join(format!("case-{case}.ysf"));
        let dest = root.join(format!("out-{case}"));
        fs::write(&file, &bytes).unwrap();

        let mut args: Vec<String> = vec!["unpack".into(), file.display().to_string(), "-d".into(), dest.display().to_string(), "--force".into()];
        args.extend(extra.iter().cloned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();

        let out = run(&refs, &root, &[("YSF_PASSWORD", "wrong-password")]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let code = out.status.code();

        assert!(!stderr.contains("panicked at"), "case {case} ({name}) panicked on corrupted input\nstderr:\n{stderr}");
        assert!(
            !matches!(code, Some(101) | Some(134) | Some(139) | None),
            "case {case} ({name}) died with {code:?} instead of a clean error\nstderr:\n{stderr}"
        );

        if out.status.success() {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }

    println!("{CASES} mutated archives: {rejected} rejected cleanly, {accepted} still unpacked");
    let _ = fs::remove_dir_all(&root);
}
