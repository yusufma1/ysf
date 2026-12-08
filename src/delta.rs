//! DELTA mode: send only what the receiver does not already have.
//! Files are cut into content-defined chunks (so inserting bytes in the middle of a file
//! only changes a few chunks). Chunks that already exist in the receiver's "base" folder
//! are sent as a 32-byte fingerprint instead of the data.

use crate::progress::{human, Counting, Progress};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

const MIN: usize = 16 * 1024;
const MAX: usize = 256 * 1024;
const MASK: u64 = 0xFFFF; // average chunk ~80 KB
const MAX_LITERAL: usize = 16 << 20;

pub(crate) type Hash = [u8; 32];

pub(crate) fn sha(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

fn gear() -> &'static [u64; 256] {
    static G: OnceLock<[u64; 256]> = OnceLock::new();
    G.get_or_init(|| {
        let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut t = [0u64; 256];
        for x in t.iter_mut() {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *x = z ^ (z >> 31);
        }
        t
    })
}

/// Content-defined chunker (gear hash). Same bytes in -> same chunks out.
pub(crate) struct Chunker<R: Read> {
    r: R,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    eof: bool,
}

impl<R: Read> Chunker<R> {
    pub(crate) fn new(r: R) -> Self {
        Self { r, buf: vec![0; MAX * 2], pos: 0, end: 0, eof: false }
    }

    pub(crate) fn next_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        if self.end - self.pos < MAX && !self.eof {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
            while self.end < self.buf.len() {
                let n = self.r.read(&mut self.buf[self.end..])?;
                if n == 0 {
                    self.eof = true;
                    break;
                }
                self.end += n;
            }
        }
        let avail = self.end - self.pos;
        if avail == 0 {
            return Ok(None);
        }
        let lim = avail.min(MAX);
        let data = &self.buf[self.pos..self.pos + lim];
        let mut cut = lim;
        if lim > MIN {
            let g = gear();
            let mut h: u64 = 0;
            for (i, &b) in data.iter().enumerate().skip(MIN) {
                h = (h << 1).wrapping_add(g[b as usize]);
                if h & MASK == 0 {
                    cut = i + 1;
                    break;
                }
            }
        }
        let start = self.pos;
        self.pos += cut;
        Ok(Some(&self.buf[start..start + cut]))
    }
}

pub(crate) fn list_files(p: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let md = fs::symlink_metadata(p)?;
    if md.is_dir() {
        let mut kids: Vec<_> = fs::read_dir(p)?.collect::<io::Result<Vec<_>>>()?;
        kids.sort_by_key(|e| e.file_name());
        for k in kids {
            list_files(&k.path(), out)?;
        }
    } else if md.is_file() {
        out.push(p.to_path_buf());
    }
    Ok(())
}

/// Fingerprints of every chunk of the base folder, and where to find each one.
pub struct Index {
    files: Vec<PathBuf>,
    map: HashMap<Hash, (u32, u64, u32)>,
    open: Option<(u32, File)>,
}

impl Index {
    pub fn build(roots: &[PathBuf]) -> Result<Self> {
        let mut files = Vec::new();
        let mut total = 0u64;
        for r in roots {
            if !r.is_dir() {
                bail!("{} is not a folder", r.display());
            }
            total += crate::total_size(r);
            list_files(r, &mut files)?;
        }
        let prog = Progress::new("Scanning ", total);
        let mut cache = crate::commons::Cache::load();
        let mut map: HashMap<Hash, (u32, u64, u32)> = HashMap::new();
        for (i, p) in files.iter().enumerate() {
            let mut off = 0u64;
            for (h, l) in cache.chunks(p, &prog)? {
                map.entry(h).or_insert((i as u32, off, l));
                off += l as u64;
            }
        }
        prog.finish();
        cache.save();
        Ok(Self { files, map, open: None })
    }

    pub fn stats(&self) -> (usize, usize) {
        (self.files.len(), self.map.len())
    }

    pub(crate) fn has(&self, h: &Hash, len: usize) -> bool {
        matches!(self.map.get(h), Some(&(_, _, l)) if l as usize == len)
    }

    /// Read a piece from the base folders. Ok(false) if nobody has it (or the file changed).
    pub(crate) fn fetch(&mut self, h: &Hash, len: u32, out: &mut Vec<u8>) -> Result<bool> {
        let Some(&(fi, off, l)) = self.map.get(h) else { return Ok(false) };
        if l != len {
            return Ok(false);
        }
        if self.open.as_ref().map(|(i, _)| *i) != Some(fi) {
            match File::open(&self.files[fi as usize]) {
                Ok(f) => self.open = Some((fi, f)),
                Err(_) => return Ok(false),
            }
        }
        let f = &mut self.open.as_mut().unwrap().1;
        out.resize(len as usize, 0);
        if f.seek(SeekFrom::Start(off)).is_err() || f.read_exact(out).is_err() {
            return Ok(false);
        }
        Ok(&sha(out) == h)
    }
}

// ---------- writing ----------

fn rel_str(p: &Path) -> String {
    p.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")
}

pub(crate) fn meta(md: &fs::Metadata) -> (u32, u64) {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode()
    };
    #[cfg(not(unix))]
    let mode = 0o644u32;
    let mtime = md.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
    (mode, mtime)
}

fn header<W: Write>(w: &mut W, kind: u8, rel: &str, mode: u32, mtime: u64) -> Result<()> {
    if rel.len() > u16::MAX as usize {
        bail!("path too long: {rel}");
    }
    w.write_all(&[kind])?;
    w.write_all(&(rel.len() as u16).to_le_bytes())?;
    w.write_all(rel.as_bytes())?;
    w.write_all(&mode.to_le_bytes())?;
    w.write_all(&mtime.to_le_bytes())?;
    Ok(())
}

#[derive(Default)]
struct Stats {
    reused: u64,
    literal: u64,
}

fn emit_path<W: Write>(w: &mut W, path: &Path, rel: &Path, ix: &Index, prog: &Rc<Progress>, st: &mut Stats) -> Result<()> {
    let md = fs::symlink_metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    let (mode, mtime) = meta(&md);
    let rs = rel_str(rel);
    if md.is_dir() {
        header(w, 1, &rs, mode, mtime)?;
        let mut kids: Vec<_> = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
        kids.sort_by_key(|e| e.file_name());
        for k in kids {
            emit_path(w, &k.path(), &rel.join(k.file_name()), ix, prog, st)?;
        }
    } else if md.file_type().is_symlink() {
        header(w, 3, &rs, mode, mtime)?;
        let t = fs::read_link(path)?.to_string_lossy().into_owned();
        w.write_all(&(t.len() as u16).to_le_bytes())?;
        w.write_all(t.as_bytes())?;
    } else if md.is_file() {
        header(w, 2, &rs, mode, mtime)?;
        w.write_all(&md.len().to_le_bytes())?;
        let f = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let mut ch = Chunker::new(Counting::new(f, prog.clone()));
        let mut total = 0u64;
        while let Some(c) = ch.next_chunk()? {
            let h = sha(c);
            if ix.has(&h, c.len()) {
                w.write_all(&[1])?;
                w.write_all(&h)?;
                w.write_all(&(c.len() as u32).to_le_bytes())?;
                st.reused += c.len() as u64;
            } else {
                w.write_all(&[0])?;
                w.write_all(&(c.len() as u32).to_le_bytes())?;
                w.write_all(c)?;
                st.literal += c.len() as u64;
            }
            total += c.len() as u64;
        }
        if total != md.len() {
            bail!("{} changed while it was being packed", path.display());
        }
    }
    Ok(())
}

pub fn write_delta<W: Write>(w: W, abs: &Path, name: &OsStr, level: i32, ix: &Index) -> Result<W> {
    let prog = Progress::new("Packing  ", crate::total_size(abs));
    let mut z = zstd::Encoder::new(w, level)?;
    z.include_checksum(true)?;
    z.long_distance_matching(true)?;
    z.window_log(27)?;
    let threads = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
    z.multithread(threads)?;
    let mut st = Stats::default();
    emit_path(&mut z, abs, Path::new(name), ix, &prog, &mut st)?;
    z.write_all(&[0])?;
    let w = z.finish()?;
    prog.finish();
    println!("Delta: {} found in the base folder (not sent), {} new data stored", human(st.reused as f64), human(st.literal as f64));
    Ok(w)
}

// ---------- reading ----------

fn rd<const N: usize, R: Read>(r: &mut R) -> io::Result<[u8; N]> {
    let mut b = [0u8; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn read_rel<R: Read>(r: &mut R) -> Result<PathBuf> {
    let n = u16::from_le_bytes(rd(r)?) as usize;
    let mut b = vec![0u8; n];
    r.read_exact(&mut b)?;
    let s = String::from_utf8_lossy(&b).into_owned();
    let p = PathBuf::from(&s);
    if s.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) {
        bail!("unsafe path in archive: {s}");
    }
    Ok(p)
}

/// Refuse to write through a symlink that the archive itself created.
fn check_parents(dest: &Path, target: &Path) -> Result<()> {
    let mut cur = dest.to_path_buf();
    if let Some(parent) = target.parent().and_then(|p| p.strip_prefix(dest).ok()) {
        for c in parent.components() {
            cur.push(c);
            if let Ok(md) = fs::symlink_metadata(&cur) {
                if md.file_type().is_symlink() {
                    bail!("unsafe archive: path goes through a symlink");
                }
            }
        }
    }
    Ok(())
}

/// A pre-existing symlink at the target would make us write outside the destination.
fn refuse_symlink(target: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(target) {
        if md.file_type().is_symlink() {
            bail!("unsafe archive: refusing to write through a symlink at {}", target.display());
        }
    }
    Ok(())
}

pub(crate) fn apply_meta(target: &Path, mode: u32, mtime: u64, file: Option<&File>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(target, fs::Permissions::from_mode(mode & 0o777));
    }
    #[cfg(not(unix))]
    let _ = mode;
    let t = UNIX_EPOCH + Duration::from_secs(mtime);
    match file {
        Some(f) => {
            let _ = f.set_modified(t);
        }
        None => {
            if let Ok(f) = File::open(target) {
                let _ = f.set_modified(t);
            }
        }
    }
}

pub fn read_delta<R: Read>(r: R, base: &[PathBuf], dest: &Path) -> Result<()> {
    let mut z = zstd::Decoder::new(r)?;
    z.window_log_max(27)?;
    let msg = "wrong password, or the data is corrupted or incomplete";
    let mut kind = rd::<1, _>(&mut z).context(msg)?[0];
    // Only now (the password was right) spend time reading the base folder.
    let mut ix = Index::build(base)?;
    let mut dirs: Vec<(PathBuf, u32, u64)> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    while kind != 0 {
        let rel = read_rel(&mut z)?;
        let mode = u32::from_le_bytes(rd(&mut z)?);
        let mtime = u64::from_le_bytes(rd(&mut z)?);
        let target = dest.join(&rel);
        check_parents(dest, &target)?;
        refuse_symlink(&target)?;
        match kind {
            1 => {
                fs::create_dir_all(&target)?;
                dirs.push((target, mode, mtime));
            }
            3 => {
                let n = u16::from_le_bytes(rd(&mut z)?) as usize;
                let mut t = vec![0u8; n];
                z.read_exact(&mut t)?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(String::from_utf8_lossy(&t).into_owned(), &target)?;
                #[cfg(not(unix))]
                eprintln!("skipping symlink {} (not supported on this system)", rel.display());
            }
            2 => {
                let size = u64::from_le_bytes(rd(&mut z)?);
                if let Some(p) = target.parent() {
                    fs::create_dir_all(p)?;
                }
                let mut bw = BufWriter::with_capacity(1 << 20, File::create(&target)?);
                let mut got = 0u64;
                while got < size {
                    match rd::<1, _>(&mut z)?[0] {
                        0 => {
                            let len = u32::from_le_bytes(rd(&mut z)?) as usize;
                            if len > MAX_LITERAL {
                                bail!("corrupted data");
                            }
                            buf.resize(len, 0);
                            z.read_exact(&mut buf)?;
                            bw.write_all(&buf)?;
                            got += len as u64;
                        }
                        1 => {
                            let h: Hash = rd(&mut z)?;
                            let len = u32::from_le_bytes(rd(&mut z)?);
                            if !ix.fetch(&h, len, &mut buf)? {
                                bail!(
                                    "the base folder does not match: a piece of {} is missing from it. \
                                     Use the same version of the folder the sender used as the base.",
                                    rel.display()
                                );
                            }
                            bw.write_all(&buf)?;
                            got += len as u64;
                        }
                        _ => bail!("corrupted data"),
                    }
                }
                if got != size {
                    bail!("corrupted data (size mismatch in {})", rel.display());
                }
                let f = bw.into_inner().map_err(|e| e.into_error())?;
                apply_meta(&target, mode, mtime, Some(&f));
            }
            _ => bail!("corrupted data"),
        }
        kind = rd::<1, _>(&mut z)?[0];
    }
    for (p, mode, mtime) in dirs.into_iter().rev() {
        apply_meta(&p, mode, mtime, None);
    }
    io::copy(&mut z, &mut io::sink()).context("check failed: the data is corrupted or incomplete")?;
    Ok(())
}
