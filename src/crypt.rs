//! Chunked password encryption (Argon2 key derivation + ChaCha20-Poly1305 STREAM).
//! Layout after the magic: salt(16) | nonce(7) | chunks of (<=64 KiB ciphertext + 16 byte tag).
//! The last chunk is specially marked, so cutting the data short is detected.

use anyhow::{anyhow, Result};
use argon2::Argon2;
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::{KeyInit, OsRng};
use chacha20poly1305::ChaCha20Poly1305;
use std::io::{self, Read, Write};

const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;

fn derive_key(password: &[u8], salt: &[u8; 16]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default().hash_password_into(password, salt, &mut key).map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(key)
}

fn ioerr(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

pub struct EncWriter<W: Write> {
    inner: W,
    enc: Option<EncryptorBE32<ChaCha20Poly1305>>,
    buf: Vec<u8>,
}

impl<W: Write> EncWriter<W> {
    pub fn new(mut inner: W, password: &[u8]) -> Result<Self> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 7];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let key = derive_key(password, &salt)?;
        let cipher = ChaCha20Poly1305::new((&key).into());
        inner.write_all(&salt)?;
        inner.write_all(&nonce)?;
        Ok(Self { inner, enc: Some(EncryptorBE32::from_aead(cipher, (&nonce).into())), buf: Vec::with_capacity(CHUNK) })
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        let ct = self.enc.as_mut().unwrap().encrypt_next(self.buf.as_slice()).map_err(|_| ioerr("encryption failed"))?;
        self.inner.write_all(&ct)?;
        self.buf.clear();
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        let ct = self.enc.take().unwrap().encrypt_last(self.buf.as_slice()).map_err(|_| ioerr("encryption failed"))?;
        self.inner.write_all(&ct)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for EncWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut rest = data;
        while !rest.is_empty() {
            if self.buf.len() == CHUNK {
                self.flush_chunk()?;
            }
            let n = (CHUNK - self.buf.len()).min(rest.len());
            self.buf.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct DecReader<R: Read> {
    inner: R,
    dec: Option<DecryptorBE32<ChaCha20Poly1305>>,
    cur: Vec<u8>,
    plain: Vec<u8>,
    pos: usize,
    done: bool,
}

fn read_chunk<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; CHUNK + TAG];
    let mut n = 0;
    while n < v.len() {
        let k = r.read(&mut v[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    v.truncate(n);
    Ok(v)
}

impl<R: Read> DecReader<R> {
    pub fn new(mut inner: R, password: &[u8]) -> Result<Self> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 7];
        inner.read_exact(&mut salt)?;
        inner.read_exact(&mut nonce)?;
        let key = derive_key(password, &salt)?;
        let cipher = ChaCha20Poly1305::new((&key).into());
        let cur = read_chunk(&mut inner)?;
        Ok(Self { inner, dec: Some(DecryptorBE32::from_aead(cipher, (&nonce).into())), cur, plain: Vec::new(), pos: 0, done: false })
    }

    fn refill(&mut self) -> io::Result<()> {
        let next = read_chunk(&mut self.inner)?;
        let msg = "wrong password, or the data is corrupted or incomplete";
        if next.is_empty() {
            let d = self.dec.take().unwrap();
            self.plain = d.decrypt_last(self.cur.as_slice()).map_err(|_| ioerr(msg))?;
            self.done = true;
        } else {
            self.plain = self.dec.as_mut().unwrap().decrypt_next(self.cur.as_slice()).map_err(|_| ioerr(msg))?;
            self.cur = next;
        }
        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for DecReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.plain.len() {
                let n = buf.len().min(self.plain.len() - self.pos);
                buf[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            self.refill()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn decrypt(blob: &[u8], pw: &[u8]) -> Result<Vec<u8>> {
        let mut d = DecReader::new(blob, pw)?;
        let mut out = Vec::new();
        d.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn encrypts_and_detects_tampering() {
        let plain = b"the quick brown fox jumps over the lazy dog".repeat(100);
        let mut w = EncWriter::new(Vec::new(), b"correct horse battery staple").unwrap();
        w.write_all(&plain).unwrap();
        let mut blob = w.finish().unwrap();

        assert_eq!(decrypt(&blob, b"correct horse battery staple").unwrap(), plain);
        assert!(decrypt(&blob, b"wrong password").is_err());

        // Flipping one ciphertext byte must be caught.
        let n = blob.len();
        blob[n - 1] ^= 1;
        assert!(decrypt(&blob, b"correct horse battery staple").is_err());
    }
}
