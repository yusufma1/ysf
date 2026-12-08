//! "Folder of parts" format: part-00001.ysf, part-00002.ysf, ... plus manifest.txt
//! (every part's size and SHA-256), so a missing or damaged part can be found and re-sent.

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const MANIFEST: &str = "manifest.txt";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn bad(m: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

#[derive(Clone)]
pub struct Part {
    pub name: String,
    pub size: u64,
    pub sha: String,
}

/// "500M", "2G", "3.9GB" ... -> bytes
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim().to_lowercase();
    let t = t.trim_end_matches("ib").trim_end_matches('b').to_string();
    let (num, mult) = match t.chars().last() {
        Some('k') => (&t[..t.len() - 1], 1u64 << 10),
        Some('m') => (&t[..t.len() - 1], 1u64 << 20),
        Some('g') => (&t[..t.len() - 1], 1u64 << 30),
        Some('t') => (&t[..t.len() - 1], 1u64 << 40),
        _ => (&t[..], 1),
    };
    let v: f64 = num.trim().parse().map_err(|_| format!("bad size '{s}' (try 500M or 2G)"))?;
    let bytes = (v * mult as f64) as u64;
    if bytes < 1024 {
        return Err(format!("size '{s}' is too small"));
    }
    Ok(bytes)
}

pub struct SplitWriter {
    dir: PathBuf,
    limit: u64,
    cur: Option<BufWriter<File>>,
    written: u64,
    hasher: Sha256,
    parts: Vec<Part>,
}

impl SplitWriter {
    pub fn new(dir: &Path, limit: u64) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        if fs::read_dir(dir)?.next().is_some() {
            return Err(bad(format!("{} already exists and is not empty", dir.display())));
        }
        Ok(Self { dir: dir.to_path_buf(), limit, cur: None, written: 0, hasher: Sha256::new(), parts: Vec::new() })
    }

    fn close_part(&mut self) -> io::Result<()> {
        if let Some(mut w) = self.cur.take() {
            w.flush()?;
            let name = format!("part-{:05}.ysf", self.parts.len() + 1);
            self.parts.push(Part { name, size: self.written, sha: hex(&self.hasher.finalize_reset()) });
            self.written = 0;
        }
        Ok(())
    }

    /// Finish the last part, write the manifest, return the number of parts.
    pub fn finish(mut self) -> io::Result<usize> {
        self.close_part()?;
        let mut m = String::from("YSF-SPLIT 1\n");
        for p in &self.parts {
            m.push_str(&format!("{} {} {}\n", p.name, p.size, p.sha));
        }
        fs::write(self.dir.join(MANIFEST), m)?;
        Ok(self.parts.len())
    }
}

impl Write for SplitWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut rest = data;
        while !rest.is_empty() {
            if self.cur.is_some() && self.written >= self.limit {
                self.close_part()?;
            }
            if self.cur.is_none() {
                let name = format!("part-{:05}.ysf", self.parts.len() + 1);
                self.cur = Some(BufWriter::with_capacity(1 << 20, File::create(self.dir.join(name))?));
            }
            let n = ((self.limit - self.written) as usize).min(rest.len());
            self.cur.as_mut().unwrap().write_all(&rest[..n])?;
            self.hasher.update(&rest[..n]);
            self.written += n as u64;
            rest = &rest[n..];
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Part names come from a text file, so never let one escape the parts folder.
fn valid_part_name(n: &str) -> bool {
    let Some(rest) = n.strip_prefix("part-") else {
        return false;
    };
    let Some(num) = rest.strip_suffix(".ysf") else {
        return false;
    };
    num.len() >= 5 && num.bytes().all(|b| b.is_ascii_digit())
}

fn valid_sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn read_manifest(dir: &Path) -> io::Result<Vec<Part>> {
    let text = fs::read_to_string(dir.join(MANIFEST)).map_err(|_| bad(format!("{} not found (is this a split .ysf folder?)", MANIFEST)))?;
    let mut lines = text.lines();
    if lines.next() != Some("YSF-SPLIT 1") {
        return Err(bad("unknown manifest format".into()));
    }
    let mut parts = Vec::new();
    for l in lines {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() != 3 {
            return Err(bad("manifest is damaged".into()));
        }
        let size = f[1].parse().map_err(|_| bad("manifest is damaged".into()))?;
        if !valid_part_name(f[0]) || !valid_sha(f[2]) {
            return Err(bad(format!("manifest contains an unsafe part name or checksum: {}", f[0])));
        }
        parts.push(Part { name: f[0].to_string(), size, sha: f[2].to_string() });
    }
    Ok(parts)
}

pub struct SplitReader {
    dir: PathBuf,
    parts: Vec<Part>,
    idx: usize,
    cur: Option<File>,
    hasher: Sha256,
    delete: bool,
}

impl SplitReader {
    pub fn open(dir: &Path, delete: bool) -> io::Result<Self> {
        let parts = read_manifest(dir)?;
        let mut missing = Vec::new();
        for p in &parts {
            match fs::metadata(dir.join(&p.name)) {
                Ok(m) if m.len() == p.size => {}
                Ok(_) => return Err(bad(format!("{} has the wrong size (damaged or not fully downloaded)", p.name))),
                Err(_) => missing.push(p.name.clone()),
            }
        }
        if !missing.is_empty() {
            return Err(bad(format!("missing parts: {}", missing.join(", "))));
        }
        Ok(Self { dir: dir.to_path_buf(), parts, idx: 0, cur: None, hasher: Sha256::new(), delete })
    }

    pub fn total(&self) -> u64 {
        self.parts.iter().map(|p| p.size).sum()
    }
}

impl Read for SplitReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.cur.is_none() {
                if self.idx >= self.parts.len() {
                    return Ok(0);
                }
                self.cur = Some(File::open(self.dir.join(&self.parts[self.idx].name))?);
            }
            let n = self.cur.as_mut().unwrap().read(buf)?;
            if n > 0 {
                self.hasher.update(&buf[..n]);
                return Ok(n);
            }
            // end of this part: verify it before moving on (and before deleting it)
            let got = hex(&self.hasher.finalize_reset());
            let p = &self.parts[self.idx];
            if got != p.sha {
                return Err(bad(format!("{} is damaged (checksum does not match)", p.name)));
            }
            self.cur = None;
            if self.delete {
                let _ = fs::remove_file(self.dir.join(&p.name));
            }
            self.idx += 1;
        }
    }
}

/// Check every part of a split folder without unpacking. Returns true if all are fine.
pub fn verify(dir: &Path) -> io::Result<bool> {
    let parts = read_manifest(dir)?;
    let mut all_ok = true;
    for p in &parts {
        let status = match File::open(dir.join(&p.name)) {
            Err(_) => "MISSING",
            Ok(mut f) => {
                let mut h = Sha256::new();
                let mut buf = vec![0u8; 1 << 20];
                let mut total = 0u64;
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                    total += n as u64;
                }
                if total == p.size && hex(&h.finalize()) == p.sha {
                    "OK"
                } else {
                    "DAMAGED"
                }
            }
        };
        if status != "OK" {
            all_ok = false;
        }
        println!("{}  {}", p.name, status);
    }
    println!("{} parts checked: {}", parts.len(), if all_ok { "all OK" } else { "PROBLEMS FOUND (re-send the parts listed above)" });
    Ok(all_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_names_cannot_escape() {
        assert!(valid_part_name("part-00001.ysf"));
        assert!(valid_part_name("part-99999.ysf"));
        for bad in ["../part-00001.ysf", "part-00001.ysf/../../x", "part-1.ysf", "part-00001.exe", "manifest.txt", "part-00001.ysf\0"] {
            assert!(!valid_part_name(bad), "{bad}");
        }
    }

    #[test]
    fn sizes_parse() {
        assert_eq!(parse_size("500M").unwrap(), 500 << 20);
        assert_eq!(parse_size("2gb").unwrap(), 2 << 30);
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert!(parse_size("nonsense").is_err());
        assert!(parse_size("1").is_err());
    }
}
