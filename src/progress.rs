//! Tiny terminal progress bar (drawn on stderr, only when it is a terminal).

use std::cell::Cell;
use std::io::{self, IsTerminal, Read, Write};
use std::rc::Rc;
use std::time::{Duration, Instant};

pub struct Progress {
    label: &'static str,
    total: u64,
    done: Cell<u64>,
    start: Instant,
    last: Cell<Instant>,
    enabled: bool,
}

pub fn human(b: f64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{:.1} {}", v, units[i])
}

fn clock(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
    } else {
        format!("{}:{:02}", secs / 60, secs % 60)
    }
}

impl Progress {
    pub fn new(label: &'static str, total: u64) -> Rc<Self> {
        let enabled = io::stderr().is_terminal() || std::env::var_os("YSF_PROGRESS").is_some();
        let now = Instant::now();
        Rc::new(Self { label, total, done: Cell::new(0), start: now, last: Cell::new(now), enabled })
    }

    pub fn add(&self, n: u64) {
        self.done.set(self.done.get() + n);
        if self.enabled && self.last.get().elapsed() >= Duration::from_millis(100) {
            self.last.set(Instant::now());
            self.draw();
        }
    }

    fn draw(&self) {
        let done = self.done.get().min(self.total);
        let pct = done.checked_mul(100).and_then(|d| d.checked_div(self.total)).unwrap_or(100);
        let filled = (pct * 30 / 100) as usize;
        let secs = self.start.elapsed().as_secs_f64().max(0.001);
        let speed = done as f64 / secs;
        let eta = if speed > 0.0 { ((self.total - done) as f64 / speed) as u64 } else { 0 };
        let bar = format!("{}{}", "#".repeat(filled), ".".repeat(30 - filled));
        eprint!("\r{} [{}] {:>3}%  {}/s  ETA {}   ", self.label, bar, pct, human(speed), clock(eta));
        let _ = io::stderr().flush();
    }

    pub fn finish(&self) {
        if self.enabled {
            self.done.set(self.total);
            self.draw();
            eprintln!();
        }
    }
}

/// Wraps a reader and reports how many bytes passed through.
pub struct Counting<R> {
    inner: R,
    prog: Rc<Progress>,
}

impl<R> Counting<R> {
    pub fn new(inner: R, prog: Rc<Progress>) -> Self {
        Self { inner, prog }
    }
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.prog.add(n as u64);
        Ok(n)
    }
}
