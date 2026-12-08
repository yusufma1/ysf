//! The "commons": folders on YOUR computer whose pieces can be reused when you receive something.
//! A cache remembers the fingerprints of every piece, so big folders are only scanned once.

use crate::delta::{sha, Chunker, Hash};
use crate::progress::{Counting, Progress};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::UNIX_EPOCH;

pub fn home() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("YSF_HOME") {
        return Some(PathBuf::from(h));
    }
    let base = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(base).join(".ysf"))
}

fn conf() -> Option<PathBuf> {
    home().map(|h| h.join("commons.txt"))
}

fn raw_list() -> Vec<PathBuf> {
    conf().and_then(|c| fs::read_to_string(c).ok()).map(|t| t.lines().filter(|l| !l.trim().is_empty()).map(PathBuf::from).collect()).unwrap_or_default()
}

fn save_list(list: &[PathBuf]) -> Result<()> {
    let c = conf().context("cannot find a place to store settings (set YSF_HOME)")?;
    fs::create_dir_all(c.parent().unwrap())?;
    let text: String = list.iter().map(|p| format!("{}\n", p.display())).collect();
    fs::write(c, text)?;
    Ok(())
}

/// Registered folders that still exist.
pub fn roots() -> Vec<PathBuf> {
    raw_list().into_iter().filter(|p| p.is_dir()).collect()
}

pub fn add(p: &Path) -> Result<()> {
    let abs = p.canonicalize().with_context(|| format!("cannot find {}", p.display()))?;
    if !abs.is_dir() {
        bail!("{} is not a folder", abs.display());
    }
    let mut l = raw_list();
    if !l.contains(&abs) {
        l.push(abs);
    }
    save_list(&l)
}

pub fn remove(p: &Path) -> Result<()> {
    let target = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let l: Vec<PathBuf> = raw_list().into_iter().filter(|x| *x != target).collect();
    save_list(&l)
}

// ---------- fingerprint cache ----------

const MAGIC: &[u8] = b"YSFIDX1\n";

type Chunks = Vec<(Hash, u32)>;

pub struct Cache {
    map: HashMap<String, (u64, u64, Chunks)>, // size, mtime(ns) -> chunk list
    dirty: bool,
    path: Option<PathBuf>,
}

impl Cache {
    pub fn load() -> Self {
        let path = home().map(|h| h.join("index.cache"));
        let mut c = Self { map: HashMap::new(), dirty: false, path: path.clone() };
        if let Some(Ok(data)) = path.map(fs::read) {
            if let Some(m) = Self::parse(&data) {
                c.map = m;
            }
        }
        c
    }

    fn parse(d: &[u8]) -> Option<HashMap<String, (u64, u64, Chunks)>> {
        fn take<'a>(c: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            if c.len() < n {
                return None;
            }
            let (a, b) = c.split_at(n);
            *c = b;
            Some(a)
        }
        if !d.starts_with(MAGIC) {
            return None;
        }
        let mut cur = &d[MAGIC.len()..];
        let mut map = HashMap::new();
        while !cur.is_empty() {
            let pl = u16::from_le_bytes(take(&mut cur, 2)?.try_into().ok()?) as usize;
            let path = String::from_utf8_lossy(take(&mut cur, pl)?).into_owned();
            let size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().ok()?);
            let mt = u64::from_le_bytes(take(&mut cur, 8)?.try_into().ok()?);
            let n = u32::from_le_bytes(take(&mut cur, 4)?.try_into().ok()?) as usize;
            let mut v = Vec::with_capacity(n.min(1 << 20));
            for _ in 0..n {
                let h: Hash = take(&mut cur, 32)?.try_into().ok()?;
                let l = u32::from_le_bytes(take(&mut cur, 4)?.try_into().ok()?);
                v.push((h, l));
            }
            map.insert(path, (size, mt, v));
        }
        Some(map)
    }

    /// Fingerprints of a file's pieces (from the cache if the file did not change).
    pub fn chunks(&mut self, path: &Path, prog: &Rc<Progress>) -> Result<Chunks> {
        let md = fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
        let size = md.len();
        let mt = md.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos() as u64).unwrap_or(0);
        let key = path.to_string_lossy().into_owned();
        if let Some((s, m, v)) = self.map.get(&key) {
            if *s == size && *m == mt {
                prog.add(size);
                return Ok(v.clone());
            }
        }
        let f = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let mut ch = Chunker::new(Counting::new(f, prog.clone()));
        let mut v = Vec::new();
        while let Some(c) = ch.next_chunk()? {
            v.push((sha(c), c.len() as u32));
        }
        self.map.insert(key, (size, mt, v.clone()));
        self.dirty = true;
        Ok(v)
    }

    pub fn save(&mut self) {
        let Some(path) = self.path.clone() else { return };
        if !self.dirty {
            return;
        }
        self.map.retain(|k, _| Path::new(k).exists());
        let mut out: Vec<u8> = Vec::from(MAGIC);
        for (k, (size, mt, v)) in &self.map {
            out.extend((k.len() as u16).to_le_bytes());
            out.extend(k.as_bytes());
            out.extend(size.to_le_bytes());
            out.extend(mt.to_le_bytes());
            out.extend((v.len() as u32).to_le_bytes());
            for (h, l) in v {
                out.extend(h);
                out.extend(l.to_le_bytes());
            }
        }
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("tmp");
        if let Ok(mut f) = File::create(&tmp) {
            if f.write_all(&out).is_ok() {
                let _ = fs::rename(&tmp, &path);
            }
        }
        self.dirty = false;
    }
}
