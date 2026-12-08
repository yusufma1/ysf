//! Streaming Base85 encoder/decoder (4 bytes -> 5 characters).
//! The decoder ignores whitespace, so chat apps that wrap lines are fine.

use std::io::{self, Read, Write};

const ALPHABET: &[u8; 85] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";

fn emit<W: Write>(w: &mut W, group: &[u8; 4], n: usize) -> io::Result<()> {
    let mut v = u32::from_be_bytes(*group);
    let mut out = [0u8; 5];
    for i in (0..5).rev() {
        out[i] = ALPHABET[(v % 85) as usize];
        v /= 85;
    }
    w.write_all(&out[..n + 1])
}

pub struct Encoder<W: Write> {
    inner: W,
    buf: [u8; 4],
    len: usize,
}

impl<W: Write> Encoder<W> {
    pub fn new(inner: W) -> Self {
        Self { inner, buf: [0; 4], len: 0 }
    }

    /// Flush the last partial group and return the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        if self.len > 0 {
            let mut g = [0u8; 4];
            g[..self.len].copy_from_slice(&self.buf[..self.len]);
            emit(&mut self.inner, &g, self.len)?;
        }
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        for &b in data {
            self.buf[self.len] = b;
            self.len += 1;
            if self.len == 4 {
                let g = self.buf;
                emit(&mut self.inner, &g, 4)?;
                self.len = 0;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub struct Decoder<R: Read> {
    inner: R,
    table: [u8; 256],
    ibuf: Vec<u8>,
    ipos: usize,
    ilen: usize,
    out: [u8; 4],
    opos: usize,
    olen: usize,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

impl<R: Read> Decoder<R> {
    pub fn new(inner: R) -> Self {
        let mut table = [255u8; 256];
        for (i, &c) in ALPHABET.iter().enumerate() {
            table[c as usize] = i as u8;
        }
        Self { inner, table, ibuf: vec![0; 1 << 16], ipos: 0, ilen: 0, out: [0; 4], opos: 0, olen: 0 }
    }

    fn next_char(&mut self) -> io::Result<Option<u8>> {
        loop {
            if self.ipos == self.ilen {
                self.ilen = self.inner.read(&mut self.ibuf)?;
                self.ipos = 0;
                if self.ilen == 0 {
                    return Ok(None);
                }
            }
            let c = self.ibuf[self.ipos];
            self.ipos += 1;
            if !c.is_ascii_whitespace() {
                return Ok(Some(c));
            }
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        let mut v: u64 = 0;
        let mut count = 0usize;
        while count < 5 {
            match self.next_char()? {
                Some(c) => {
                    let d = self.table[c as usize];
                    if d == 255 {
                        return Err(bad("invalid character in .ysf data"));
                    }
                    v = v * 85 + d as u64;
                    count += 1;
                }
                None => break,
            }
        }
        self.opos = 0;
        if count == 0 {
            self.olen = 0;
            return Ok(());
        }
        if count == 1 {
            return Err(bad("truncated .ysf data"));
        }
        for _ in count..5 {
            v = v * 85 + 84; // pad with highest digit
        }
        if v > u32::MAX as u64 {
            return Err(bad("corrupted .ysf data"));
        }
        self.out = (v as u32).to_be_bytes();
        self.olen = if count == 5 { 4 } else { count - 1 };
        Ok(())
    }
}

impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            if self.opos == self.olen {
                self.refill()?;
                if self.olen == 0 {
                    break;
                }
            }
            buf[n] = self.out[self.opos];
            self.opos += 1;
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        let mut enc = Encoder::new(Vec::new());
        enc.write_all(data).unwrap();
        let text = enc.finish().unwrap();
        // The decoder must ignore wrapping and whitespace.
        let mut wrapped = Vec::new();
        for (i, b) in text.iter().enumerate() {
            if i > 0 && i % 40 == 0 {
                wrapped.push(b'\n');
            }
            wrapped.push(*b);
        }
        let mut out = Vec::new();
        Decoder::new(&wrapped[..]).read_to_end(&mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn roundtrips_all_lengths() {
        for n in 0..40 {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            roundtrip(&data);
        }
    }
}
