mod base85;
mod commons;
mod crypt;
mod delta;
mod net;
mod progress;
mod relay;
mod shrink;
mod split;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use progress::{Counting, Progress};
use shrink::Shrinker;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

const MAGIC_PLAIN: &[u8; 4] = b"YSF1";
const MAGIC_LOCKED: &[u8; 4] = b"YSF2";
const MAGIC_DELTA: &[u8; 4] = b"YSF3";
const MAGIC_DELTA_LOCKED: &[u8; 4] = b"YSF4";
/// Container v2: magic followed by one flags byte (bit 0 = locked, bit 1 = delta).
const MAGIC_V2: &[u8; 4] = b"YSF5";
const FLAG_LOCKED: u8 = 1;
const FLAG_DELTA: u8 = 2;

#[derive(Parser)]
#[command(name = "ysf", version, about = "Pack files/folders into one line of text (.ysf) and back")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum CommonsCmd {
    /// Register a folder (a game, a project, downloads...) as a source of reusable pieces
    Add { folder: PathBuf },
    /// Show registered folders
    List,
    /// Unregister a folder
    Remove { folder: PathBuf },
    /// Scan all registered folders now (so later transfers start instantly)
    Scan,
}

#[derive(Subcommand)]
enum Cmd {
    /// Pack a file or folder into a .ysf
    Pack {
        input: PathBuf,
        /// Output file (default: <name>.ysf in the current folder)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Compression level 1-22 (higher = smaller but slower)
        #[arg(short, long, default_value_t = 9)]
        level: i32,
        /// Protect with a password (asked interactively, or set YSF_PASSWORD)
        #[arg(short, long)]
        password: bool,
        /// Write one line of text (for pasting) instead of a compact binary file. About 25% bigger.
        #[arg(short, long)]
        text: bool,
        /// Smallest possible output (level 19, much slower, uses more memory)
        #[arg(short, long)]
        max: bool,
        /// LOSSY: re-encode videos (mp4/mkv/mov) and JPEG photos to make them much smaller. Needs ffmpeg.
        /// Those files come back lower quality, not identical. Everything else stays exact.
        #[arg(short, long)]
        shrink: bool,
        /// Video quality for --shrink (18 = near original, 28 = default, 34 = very small)
        #[arg(long, default_value_t = 28)]
        crf: u32,
        /// Write a FOLDER of parts instead of one file, each part at most this size (e.g. 500M, 2G, 3.9G)
        #[arg(long)]
        split: Option<String>,
        /// DELTA: a folder the receiver ALREADY has (older version, base game...). Only what differs is stored.
        /// The receiver must unpack with the same --base.
        #[arg(long)]
        base: Vec<PathBuf>,
        /// Also use every folder registered with `ysf commons add` as a base
        #[arg(long)]
        commons: bool,
    },
    /// Unpack a .ysf (also works on a .txt you renamed)
    Unpack {
        input: PathBuf,
        /// Folder to extract into (default: current folder)
        #[arg(short, long, default_value = ".")]
        dest: PathBuf,
        /// Replace files/folders that already exist in the destination
        #[arg(short, long)]
        force: bool,
        /// Split folders only: delete each part right after it is used, to save disk space.
        /// DANGER: if something fails later, the deleted parts must be downloaded again.
        #[arg(long)]
        delete_parts: bool,
        /// For delta .ysf files: your copy of the base folder the sender used
        #[arg(long)]
        base: Vec<PathBuf>,
        /// Also use every folder registered with `ysf commons add`
        #[arg(long)]
        commons: bool,
    },
    /// Send a file or folder directly to another computer (encrypted, needs a one-time code)
    Send {
        path: PathBuf,
        /// Direct port to listen on; in relay mode this is the optional LAN fast path (0 disables it)
        #[arg(long, default_value_t = 7777)]
        port: u16,
        /// Stop after one receiver has finished
        #[arg(long)]
        once: bool,
        /// Send through a relay (host:port) so the receiver needs no port forwarding
        #[arg(long)]
        relay: Option<String>,
        /// Relay mode: how many parallel streams to register (1-32)
        #[arg(long, default_value_t = 8)]
        streams: usize,
    },
    /// Receive what a sender is offering: ysf receive <link>
    Receive {
        /// The link the sender gave you (ysf://...). Old style also works: <address:port> <code>
        link: String,
        code: Option<String>,
        #[arg(short, long, default_value = ".")]
        dest: PathBuf,
        /// Parallel connections (more = faster on slow or far-away links)
        #[arg(long, default_value_t = 8)]
        streams: usize,
        /// Extra folder to look through for pieces you already have (repeatable)
        #[arg(long)]
        from: Vec<PathBuf>,
        /// Do not use the folders registered with `ysf commons add`
        #[arg(long)]
        no_commons: bool,
        /// Show what would be downloaded and what is already on this computer, then stop
        #[arg(long)]
        preview: bool,
    },
    /// Manage the folders whose pieces are reused when you receive something
    Commons {
        #[command(subcommand)]
        cmd: CommonsCmd,
    },
    /// Check every part of a split .ysf folder (reports missing or damaged parts)
    Verify { folder: PathBuf },
    /// Run a rendezvous relay so two computers can reach each other without port forwarding
    Relay {
        /// Address to listen on
        #[arg(long, default_value = "0.0.0.0:9000")]
        listen: String,
    },
}

fn total_size(p: &Path) -> u64 {
    let Ok(md) = std::fs::symlink_metadata(p) else { return 0 };
    if md.is_dir() {
        std::fs::read_dir(p).map(|rd| rd.flatten().map(|e| total_size(&e.path())).sum()).unwrap_or(0)
    } else if md.is_file() {
        md.len()
    } else {
        0
    }
}

fn add_path<W: Write>(tar: &mut tar::Builder<W>, path: &Path, name: &Path, prog: &Rc<Progress>, shrink: Option<&Shrinker>) -> Result<()> {
    let md = std::fs::symlink_metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if md.is_dir() {
        tar.append_dir(name, path)?;
        let mut kids: Vec<_> = std::fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
        kids.sort_by_key(|e| e.file_name());
        for k in kids {
            add_path(tar, &k.path(), &name.join(k.file_name()), prog, shrink)?;
        }
    } else if md.file_type().is_symlink() {
        let mut h = tar::Header::new_gnu();
        h.set_metadata(&md);
        h.set_size(0);
        tar.append_link(&mut h, name, std::fs::read_link(path)?)?;
    } else if md.is_file() {
        let mut h = tar::Header::new_gnu();
        h.set_metadata(&md);
        if let Some(small) = shrink.and_then(|sh| sh.try_shrink(path, md.len())) {
            h.set_size(std::fs::metadata(&small)?.len());
            tar.append_data(&mut h, name, File::open(&small)?)?;
            prog.add(md.len());
            let _ = std::fs::remove_file(&small);
            return Ok(());
        }
        let f = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        tar.append_data(&mut h, name, Counting::new(f, prog.clone()))?;
    }
    Ok(())
}

fn run_pack<W: Write>(w: W, abs: &Path, name: &std::ffi::OsStr, level: i32, shrink: Option<&Shrinker>) -> Result<W> {
    let prog = Progress::new("Packing  ", total_size(abs));
    let mut z = zstd::Encoder::new(w, level)?;
    z.include_checksum(true)?;
    // Look for repeated data far apart (big window), great for large projects.
    z.long_distance_matching(true)?;
    z.window_log(27)?;
    let threads = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
    z.multithread(threads)?;
    let mut tar = tar::Builder::new(z);
    add_path(&mut tar, abs, Path::new(name), &prog, shrink)?;
    let w = tar.into_inner()?.finish()?;
    prog.finish();
    Ok(w)
}

fn run_unpack<R: Read>(r: R, dest: &Path) -> Result<()> {
    let mut z = zstd::Decoder::new(r)?;
    // Never let a tiny malicious frame ask for a multi-gigabyte window.
    z.window_log_max(27)?;
    let mut archive = tar::Archive::new(z);
    std::fs::create_dir_all(dest)?;
    let mut skipped = 0usize;
    for entry in archive.entries()? {
        let mut entry = entry?;
        // `unpack_in` returns false for entries that try to escape the
        // destination (absolute paths, `..`, symlinked parents). Dropping them
        // is correct, but staying silent would make a tampered archive look
        // like a clean extraction.
        if !entry.unpack_in(dest).context("unpack failed (wrong password, or data corrupted or incomplete)")? {
            skipped += 1;
        }
    }
    if skipped > 0 {
        eprintln!("Warning: skipped {skipped} unsafe archive entr{} that pointed outside the destination.", if skipped == 1 { "y" } else { "ies" });
    }
    // tar stops at its end marker; read the rest so the checksums get verified.
    std::io::copy(&mut archive.into_inner(), &mut std::io::sink()).context("check failed: wrong password, or the data is corrupted or incomplete")?;
    // Preserve the executable bit, but never suid/sgid/sticky from an archive
    // that arrived over a chat link.
    strip_special_bits(dest)?;
    Ok(())
}

#[cfg(unix)]
fn strip_special_bits(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        let ft = md.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                for e in rd.flatten() {
                    stack.push(e.path());
                }
            }
        }
        let mode = md.permissions().mode();
        if mode & 0o7000 != 0 {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode & 0o777));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn strip_special_bits(_root: &Path) -> Result<()> {
    Ok(())
}

fn payload<W: Write>(w: W, abs: &Path, name: &std::ffi::OsStr, level: i32, shrink: Option<&Shrinker>, ix: Option<&delta::Index>) -> Result<W> {
    match ix {
        Some(ix) => delta::write_delta(w, abs, name, level, ix),
        None => run_pack(w, abs, name, level, shrink),
    }
}

fn write_layers<W: Write>(
    mut w: W,
    pw: Option<String>,
    abs: &Path,
    name: &std::ffi::OsStr,
    level: i32,
    shrink: Option<&Shrinker>,
    ix: Option<&delta::Index>,
) -> Result<W> {
    let d = ix.is_some();
    let locked = pw.is_some();
    w.write_all(MAGIC_V2)?;
    let flags = (if locked { FLAG_LOCKED } else { 0 }) | (if d { FLAG_DELTA } else { 0 });
    w.write_all(&[flags])?;
    match pw {
        Some(pw) => {
            let e = crypt::EncWriter::new(w, pw.as_bytes())?;
            Ok(payload(e, abs, name, level, shrink, ix)?.finish()?)
        }
        None => payload(w, abs, name, level, shrink, ix),
    }
}

#[allow(clippy::too_many_arguments)]
fn pack(
    input: PathBuf,
    output: Option<PathBuf>,
    level: i32,
    locked: bool,
    text: bool,
    max: bool,
    shrink: bool,
    crf: u32,
    split: Option<String>,
    base: Vec<PathBuf>,
    use_commons: bool,
) -> Result<()> {
    let level = if max { 19 } else { level };
    if !(1..=22).contains(&level) {
        bail!("--level must be between 1 and 22 (got {level})");
    }
    let mut roots = base;
    if use_commons {
        roots.extend(commons::roots());
    }
    if !roots.is_empty() && shrink {
        bail!("--base/--commons cannot be combined with --shrink");
    }
    let shrinker = if shrink { Some(Shrinker::new(crf)?) } else { None };
    let index = if roots.is_empty() { None } else { Some(delta::Index::build(&roots)?) };
    let abs = input.canonicalize().with_context(|| format!("cannot find {}", input.display()))?;
    let name = abs.file_name().context("input has no name")?.to_owned();
    let out_path = output.unwrap_or_else(|| PathBuf::from(format!("{}.ysf", name.to_string_lossy())));

    // Never write the archive over its own input, and never write it inside the
    // folder being packed (it would be read back while it is still growing).
    let out_abs = if out_path.exists() {
        out_path.canonicalize()?
    } else {
        let parent = out_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        parent.canonicalize().with_context(|| format!("cannot use {}", out_path.display()))?.join(out_path.file_name().context("output has no name")?)
    };
    if out_abs == abs {
        bail!("refusing to write the archive over its own input; choose another --output");
    }
    if abs.is_dir() && out_abs.starts_with(&abs) {
        bail!("the output {} is inside the folder being packed; choose another --output", out_path.display());
    }

    let password = if locked {
        Some(match std::env::var("YSF_PASSWORD") {
            Ok(p) => p,
            Err(_) => {
                let p1 = rpassword::prompt_password("Password: ")?;
                let p2 = rpassword::prompt_password("Repeat password: ")?;
                if p1 != p2 {
                    bail!("passwords do not match");
                }
                p1
            }
        })
    } else {
        None
    };
    if matches!(&password, Some(p) if p.is_empty()) {
        bail!("password cannot be empty");
    }

    let mut parts_note = String::new();
    if let Some(sz) = split {
        if text {
            bail!("--split cannot be combined with --text");
        }
        let limit = split::parse_size(&sz).map_err(anyhow::Error::msg)?;
        let w = split::SplitWriter::new(&out_path, limit)?;
        let n = write_layers(w, password, &abs, &name, level, shrinker.as_ref(), index.as_ref())?.finish()?;
        parts_note = format!(" (folder of {} parts)", n);
    } else {
        let file = BufWriter::with_capacity(1 << 20, File::create(&out_path)?);
        if text {
            let enc = write_layers(base85::Encoder::new(file), password, &abs, &name, level, shrinker.as_ref(), index.as_ref())?;
            enc.finish()?.flush()?;
        } else {
            write_layers(file, password, &abs, &name, level, shrinker.as_ref(), index.as_ref())?.flush()?;
        }
    }
    let before = total_size(&abs) as f64;
    let after = total_size(&out_path) as f64;
    println!(
        "Packed{}{} -> {}{}\n{} -> {} ({:.0}% of original)",
        if locked { " (password protected)" } else { "" },
        if text { " (text)" } else { "" },
        out_path.display(),
        parts_note,
        progress::human(before),
        progress::human(after),
        if before > 0.0 { after * 100.0 / before } else { 100.0 }
    );
    if index.is_some() {
        println!(
            "This .ysf only holds what changed. To unpack it, the receiver needs their copy of the base folder:\n  ysf unpack {} --base <their base folder>",
            out_path.display()
        );
    }
    if let Some(sh) = &shrinker {
        println!(
            "Lossy mode: {} media files re-encoded (saved {}), {} could not be converted and were kept exact.",
            sh.count.get(),
            progress::human(sh.saved.get() as f64),
            sh.failed.get()
        );
    }
    Ok(())
}

/// Hidden work folder that is deleted automatically if anything goes wrong.
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Remove a destination folder that this run created, if unpacking fails
/// before it holds anything. Without this a bad archive leaves an empty
/// directory behind even though nothing was extracted.
struct FreshDest {
    path: PathBuf,
    existed: bool,
    armed: bool,
}
impl Drop for FreshDest {
    fn drop(&mut self) {
        if self.armed && !self.existed {
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

fn move_into(temp: &Path, dest: &Path, force: bool) -> Result<()> {
    let entries: Vec<_> = std::fs::read_dir(temp)?.collect::<std::io::Result<Vec<_>>>()?;
    for e in &entries {
        let target = dest.join(e.file_name());
        if target.symlink_metadata().is_ok() && !force {
            bail!("{} already exists (nothing was changed). Use --force to replace it.", target.display());
        }
    }
    for e in entries {
        let target = dest.join(e.file_name());
        if let Ok(md) = target.symlink_metadata() {
            if md.is_dir() {
                std::fs::remove_dir_all(&target)?;
            } else {
                std::fs::remove_file(&target)?;
            }
        }
        std::fs::rename(e.path(), &target)?;
    }
    Ok(())
}

fn unpack_payload<R: Read>(r: R, temp: &Path, base: Option<&[PathBuf]>, delta: bool) -> Result<()> {
    if delta {
        delta::read_delta(r, base.unwrap(), temp)
    } else {
        run_unpack(r, temp)
    }
}

fn unpack_layers<R: Read>(mut r: R, temp: &Path, base: Option<&[PathBuf]>) -> Result<()> {
    let mut magic = [0u8; 4];
    r.read_exact(&mut magic).context("file too short")?;
    let (locked, delta) = if &magic == MAGIC_V2 {
        let mut f = [0u8; 1];
        r.read_exact(&mut f).context("file too short")?;
        if f[0] & !(FLAG_LOCKED | FLAG_DELTA) != 0 {
            bail!("this .ysf was made by a newer version (unknown features)");
        }
        (f[0] & FLAG_LOCKED != 0, f[0] & FLAG_DELTA != 0)
    } else if &magic == MAGIC_PLAIN {
        (false, false)
    } else if &magic == MAGIC_LOCKED {
        (true, false)
    } else if &magic == MAGIC_DELTA {
        (false, true)
    } else if &magic == MAGIC_DELTA_LOCKED {
        (true, true)
    } else {
        bail!("this is not a valid .ysf (bad header, was the line pasted completely?)")
    };
    if delta && base.is_none() {
        bail!("this .ysf only holds what changed since another folder. Unpack it with: ysf unpack <file> --base <your copy of the base folder>");
    }
    if locked {
        let pw = match std::env::var("YSF_PASSWORD") {
            Ok(p) => p,
            Err(_) => rpassword::prompt_password("Password: ")?,
        };
        unpack_payload(crypt::DecReader::new(r, pw.as_bytes())?, temp, base, delta)
    } else {
        unpack_payload(r, temp, base, delta)
    }
}

fn unpack(input: PathBuf, dest: PathBuf, force: bool, delete_parts: bool, base: Vec<PathBuf>, use_commons: bool) -> Result<()> {
    let mut roots = base;
    if use_commons {
        roots.extend(commons::roots());
    }
    let base: Option<&[PathBuf]> = if roots.is_empty() { None } else { Some(&roots) };
    let existed = dest.exists();
    std::fs::create_dir_all(&dest)?;
    let mut fresh = FreshDest { path: dest.clone(), existed, armed: true };
    let temp = TempDir(dest.join(format!(".ysf-tmp-{}", std::process::id())));
    std::fs::create_dir_all(&temp.0)?;
    if input.is_dir() {
        if delete_parts {
            eprintln!("Note: parts are deleted as they are used. If anything fails later, those parts must be downloaded again.");
        }
        let sr = split::SplitReader::open(&input, delete_parts).context("cannot use this folder")?;
        let prog = Progress::new("Unpacking", sr.total());
        let mut br = BufReader::with_capacity(1 << 20, Counting::new(sr, prog.clone()));
        unpack_layers(&mut br, &temp.0, base)
            .with_context(|| format!("unpacking failed. Run `ysf verify {}` to find missing or damaged parts", input.display()))?;
        // read to the very end so the last part is checked too
        std::io::copy(&mut br, &mut std::io::sink()).with_context(|| format!("a part is damaged. Run `ysf verify {}` to find it", input.display()))?;
        move_into(&temp.0, &dest, force)?;
        prog.finish();
        fresh.armed = false;
        println!("Unpacked -> {}", dest.display());
        return Ok(());
    }
    if delete_parts {
        bail!("--delete-parts only works when unpacking a split folder");
    }
    let file = File::open(&input).with_context(|| format!("cannot open {}", input.display()))?;
    let prog = Progress::new("Unpacking", file.metadata()?.len());
    let mut br = BufReader::with_capacity(1 << 20, Counting::new(file, prog.clone()));
    // Binary files start with the raw magic; text files start with its encoded form.
    let head = br.fill_buf()?;
    let binary = head.len() >= 4 && [MAGIC_PLAIN, MAGIC_LOCKED, MAGIC_DELTA, MAGIC_DELTA_LOCKED, MAGIC_V2].iter().any(|m| head[..4] == m[..]);
    if binary {
        unpack_layers(br, &temp.0, base)?;
    } else {
        unpack_layers(base85::Decoder::new(br), &temp.0, base)?;
    }
    move_into(&temp.0, &dest, force)?;
    prog.finish();
    fresh.armed = false;
    println!("Unpacked -> {}", dest.display());
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Pack { input, output, level, password, text, max, shrink, crf, split, base, commons } => {
            pack(input, output, level, password, text, max, shrink, crf, split, base, commons)
        }
        Cmd::Unpack { input, dest, force, delete_parts, base, commons } => unpack(input, dest, force, delete_parts, base, commons),
        Cmd::Send { path, port, once, relay, streams } => {
            let relay = relay.or_else(|| std::env::var("YSF_RELAY").ok().filter(|s| !s.is_empty()));
            net::send(&path, port, once, relay, streams)
        }
        Cmd::Receive { link, code, dest, streams, from, no_commons, preview } => {
            let (target, code) = if link.starts_with("ysf://") {
                let l = net::parse_link(&link)?;
                let t = match (l.relay, l.room) {
                    (Some(relay), Some(room)) => net::Target::Relay { relay, room, hint: l.direct },
                    _ => net::Target::Direct(l.direct.context("the link has no address")?),
                };
                (t, l.code)
            } else {
                (net::Target::Direct(link), code.context("missing the code (or use the full ysf:// link)")?)
            };
            net::receive(target, &code, &dest, streams, from, !no_commons, preview)
        }
        Cmd::Relay { listen } => relay::serve(&listen),
        Cmd::Commons { cmd } => match cmd {
            CommonsCmd::Add { folder } => {
                commons::add(&folder)?;
                println!("Added. Run `ysf commons scan` once so transfers start instantly.");
                Ok(())
            }
            CommonsCmd::Remove { folder } => commons::remove(&folder),
            CommonsCmd::List => {
                for r in commons::roots() {
                    println!("{}", r.display());
                }
                Ok(())
            }
            CommonsCmd::Scan => {
                let roots = commons::roots();
                if roots.is_empty() {
                    bail!("no folders registered yet (use `ysf commons add <folder>`)");
                }
                let ix = delta::Index::build(&roots)?;
                let (nf, nc) = ix.stats();
                println!("Indexed {} files, {} distinct pieces.", nf, nc);
                Ok(())
            }
        },
        Cmd::Verify { folder } => {
            if !split::verify(&folder)? {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}
