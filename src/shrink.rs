//! Optional LOSSY mode: re-encodes videos (HEVC) and JPEG photos with ffmpeg before packing.
//! A converted file is used only if it is smaller than the original.

use anyhow::{bail, Result};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

enum Kind {
    Video,
    Image,
}

pub struct Shrinker {
    crf: u32,
    tmp: PathBuf,
    pub count: Cell<u32>,
    pub saved: Cell<u64>,
    pub failed: Cell<u32>,
}

fn kind(path: &Path) -> Option<(Kind, String)> {
    let ext = path.extension()?.to_string_lossy().to_lowercase();
    match ext.as_str() {
        "mp4" | "mkv" | "mov" | "m4v" => Some((Kind::Video, ext)),
        "jpg" | "jpeg" => Some((Kind::Image, ext)),
        _ => None,
    }
}

impl Shrinker {
    pub fn new(crf: u32) -> Result<Self> {
        let ok = Command::new("ffmpeg").arg("-version").stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
        if !ok {
            bail!("--shrink needs ffmpeg installed and on your PATH (https://ffmpeg.org/download.html)");
        }
        let tmp = std::env::temp_dir().join(format!("ysf-shrink-{}", std::process::id()));
        std::fs::create_dir_all(&tmp)?;
        Ok(Self { crf, tmp, count: Cell::new(0), saved: Cell::new(0), failed: Cell::new(0) })
    }

    /// Returns the path of a smaller converted copy, or None to keep the original.
    /// The returned file is reused by the next call, so the caller must read it first.
    pub fn try_shrink(&self, src: &Path, orig_len: u64) -> Option<PathBuf> {
        let (k, ext) = kind(src)?;
        let out = self.tmp.join(format!("out.{ext}"));
        let _ = std::fs::remove_file(&out);
        let mut cmd = Command::new("ffmpeg");
        cmd.args(["-nostdin", "-y", "-v", "error", "-i"]).arg(src);
        match k {
            Kind::Video => {
                cmd.args(["-map", "0:v:0", "-map", "0:a?", "-map_metadata", "0"]);
                cmd.args(["-c:v", "libx265", "-pix_fmt", "yuv420p", "-preset", "medium"]);
                cmd.args(["-crf", &self.crf.to_string(), "-x265-params", "log-level=error"]);
                if ext == "mp4" || ext == "mov" || ext == "m4v" {
                    cmd.args(["-tag:v", "hvc1"]);
                }
                cmd.args(["-c:a", "aac", "-b:a", "96k"]);
            }
            Kind::Image => {
                cmd.args(["-map_metadata", "0", "-vf", "scale='min(2560,iw)':-2", "-q:v", "5"]);
            }
        }
        cmd.arg(&out).stdout(Stdio::null()).stderr(Stdio::null());
        let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
        if !ok {
            self.failed.set(self.failed.get() + 1);
            let _ = std::fs::remove_file(&out);
            return None;
        }
        let new_len = std::fs::metadata(&out).ok()?.len();
        if new_len > 0 && new_len < orig_len {
            self.count.set(self.count.get() + 1);
            self.saved.set(self.saved.get() + (orig_len - new_len));
            Some(out)
        } else {
            let _ = std::fs::remove_file(&out);
            None
        }
    }
}

impl Drop for Shrinker {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}
