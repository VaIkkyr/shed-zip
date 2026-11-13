use crate::index::Entry;
use std::io::{self, Read};
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDeriveKeyPBKDF2, BCryptDestroyHash, BCryptDestroyKey, BCryptEncrypt, BCryptFinishHash, BCryptGenerateSymmetricKey, BCryptHashData, BCryptOpenAlgorithmProvider, BCryptSetProperty,
};

pub const AES_METHOD: u16 = 99;
const BUF: usize = 1 << 20;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn bad(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.into())
}

fn win(what: &str, s: i32) -> io::Result<()> {
    if s < 0 { Err(io::Error::other(format!("Windows could not {what} (0x{:08X})", s as u32))) } else { Ok(()) }
}

pub fn encrypted(e: &Entry) -> bool {
    e.flags & 1 != 0 || e.method == AES_METHOD
}

pub struct Aes {
    pub strength: u8,
    pub method: u16,
    pub ae2: bool,
}

pub fn aes_of(e: &Entry) -> Option<Aes> {
    if e.method != AES_METHOD || e.raw.len() < 46 {
        return None;
    }
    let u16le = |b: &[u8], i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
    let (n, x) = (u16le(&e.raw, 28) as usize, u16le(&e.raw, 30) as usize);
    let extra = e.raw.get(46 + n..46 + n + x)?;
    let mut i = 0;
    while i + 4 <= extra.len() {
        let (id, len) = (u16le(extra, i), u16le(extra, i + 2) as usize);
        let d = extra.get(i + 4..i + 4 + len)?;
        if id == 0x9901 && len >= 7 && &d[2..4] == b"AE" {
            return Some(Aes { strength: d[4], method: u16le(d, 5), ae2: u16le(d, 0) == 2 });
        }
        i += 4 + len;
    }
    None
}

pub fn inner_method(e: &Entry) -> u16 {
    aes_of(e).map(|a| a.method).unwrap_or(e.method)
}

pub fn skips_crc(e: &Entry) -> bool {
    aes_of(e).is_some_and(|a| a.ae2)
}

fn crc_table() -> &'static [u32; 256] {
    static T: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (n, v) in t.iter_mut().enumerate() {
            let mut c = n as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *v = c;
        }
        t
    })
}

struct Keys([u32; 3]);

impl Keys {
    fn new(pw: &[u8]) -> Keys {
        let mut k = Keys([0x1234_5678, 0x2345_6789, 0x3456_7890]);
        for &b in pw {
            k.update(b);
        }
        k
    }
    fn update(&mut self, b: u8) {
        let t = crc_table();
        self.0[0] = t[((self.0[0] ^ b as u32) & 0xff) as usize] ^ (self.0[0] >> 8);
        self.0[1] = self.0[1].wrapping_add(self.0[0] & 0xff).wrapping_mul(134_775_813).wrapping_add(1);
        self.0[2] = t[((self.0[2] ^ (self.0[1] >> 24)) & 0xff) as usize] ^ (self.0[2] >> 8);
    }
    fn byte(&mut self, c: u8) -> u8 {
        let t = (self.0[2] | 2) as u16;
        let p = c ^ ((t.wrapping_mul(t ^ 1) >> 8) as u8);
        self.update(p);
        p
    }
}

fn check_byte(e: &Entry) -> u8 {
    if e.flags & 8 != 0 && e.raw.len() >= 14 {
        e.raw[13]
    } else {
        (e.crc >> 24) as u8
    }
}

struct Alg(*mut core::ffi::c_void);
impl Drop for Alg {
    fn drop(&mut self) {
        unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

fn open_alg(name: &str, flags: u32) -> io::Result<Alg> {
    let mut a = std::ptr::null_mut();
    win("start the decryption", unsafe { BCryptOpenAlgorithmProvider(&mut a, wide(name).as_ptr(), std::ptr::null(), flags) })?;
    Ok(Alg(a))
}

struct Key(*mut core::ffi::c_void);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe { BCryptDestroyKey(self.0) };
    }
}

struct Hmac(*mut core::ffi::c_void, #[allow(dead_code)] Alg);
impl Drop for Hmac {
    fn drop(&mut self) {
        unsafe { BCryptDestroyHash(self.0) };
    }
}

fn derive(pw: &[u8], salt: &[u8], len: usize) -> io::Result<Vec<u8>> {
    let prf = open_alg("SHA1", 8)?;
    let mut out = vec![0u8; len];
    win("derive the key", unsafe { BCryptDeriveKeyPBKDF2(prf.0, pw.as_ptr(), pw.len() as u32, salt.as_ptr(), salt.len() as u32, 1000, out.as_mut_ptr(), len as u32, 0) })?;
    Ok(out)
}

pub fn unlock(file: &std::fs::File, entries: &mut [Entry], problems: &mut Vec<crate::index::Problem>, password: Option<&str>) -> crate::Result<()> {
    let Some(pw) = password.filter(|p| !p.is_empty()) else { return Ok(()) };
    if !entries.iter().any(encrypted) {
        return Ok(());
    }
    let shared: std::sync::Arc<str> = pw.into();
    for e in entries.iter_mut().filter(|e| encrypted(e)) {
        e.password = Some(shared.clone());
    }
    problems.retain(|p| p.kind != "encrypted");
    let probe = entries.iter().filter(|e| encrypted(e) && e.data_start > 0 && !e.is_dir).min_by_key(|e| e.packed);
    if let Some(e) = probe {
        if let Verdict::Wrong = check(file, e, pw).map_err(|x| crate::err(x.to_string()))? {
            return Err(crate::err(crate::rar::WRONG_PASSWORD));
        }
    }
    Ok(())
}

pub enum Verdict {
    Ok,
    Wrong,
}

pub fn check(file: &std::fs::File, e: &Entry, pw: &str) -> io::Result<Verdict> {
    let pw = pw.as_bytes();
    if let Some(a) = aes_of(e) {
        let klen = 8 * (a.strength as usize + 1);
        let salt_len = klen / 2;
        let mut head = vec![0u8; salt_len + 2];
        read_at(file, &mut head, e.data_start)?;
        let k = derive(pw, &head[..salt_len], 2 * klen + 2)?;
        return Ok(if k[2 * klen..] == head[salt_len..] { Verdict::Ok } else { Verdict::Wrong });
    }
    let mut head = [0u8; 12];
    read_at(file, &mut head, e.data_start)?;
    let mut k = Keys::new(pw);
    let mut last = 0;
    for b in head {
        last = k.byte(b);
    }
    Ok(if last == check_byte(e) { Verdict::Ok } else { Verdict::Wrong })
}

enum Mode {
    Zip(Keys),
    Aes { key: Key, _alg: Alg, ctr: u128, stream: Vec<u8>, at: usize, mac: Hmac, tag: [u8; 10] },
}

pub struct Decrypt<R: Read> {
    inner: R,
    mode: Mode,
    left: u64,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    pub mac_ok: Option<bool>,
}

pub fn open<'a, R: Read + 'a>(mut inner: R, e: &Entry, pw: &str) -> io::Result<Decrypt<R>> {
    let pwb = pw.as_bytes();
    if let Some(a) = aes_of(e) {
        if !(1..=3).contains(&a.strength) {
            return Err(bad("unknown AES strength"));
        }
        let klen = 8 * (a.strength as usize + 1);
        let salt_len = klen / 2;
        let mut head = vec![0u8; salt_len + 2];
        inner.read_exact(&mut head)?;
        let k = derive(pwb, &head[..salt_len], 2 * klen + 2)?;
        if k[2 * klen..] != head[salt_len..] {
            return Err(bad(crate::rar::WRONG_PASSWORD));
        }
        let alg = open_alg("AES", 0)?;
        let mode = wide("ChainingModeECB");
        win("set up AES", unsafe { BCryptSetProperty(alg.0, wide("ChainingMode").as_ptr(), mode.as_ptr() as *const u8, (mode.len() * 2) as u32, 0) })?;
        let mut key = std::ptr::null_mut();
        win("load the key", unsafe { BCryptGenerateSymmetricKey(alg.0, &mut key, std::ptr::null_mut(), 0, k.as_ptr(), klen as u32, 0) })?;
        let halg = open_alg("SHA1", 8)?;
        let mut h = std::ptr::null_mut();
        win("start the check", unsafe { BCryptCreateHash(halg.0, &mut h, std::ptr::null_mut(), 0, k[klen..2 * klen].as_ptr(), klen as u32, 0) })?;
        let body = e.packed.checked_sub((salt_len + 2 + 10) as u64).ok_or_else(|| bad("the encrypted data is too short"))?;
        return Ok(Decrypt { inner, mode: Mode::Aes { key: Key(key), _alg: alg, ctr: 1, stream: Vec::new(), at: 0, mac: Hmac(h, halg), tag: [0; 10] }, left: body, buf: vec![0u8; BUF], pos: 0, len: 0, mac_ok: None });
    }
    let mut k = Keys::new(pwb);
    let mut head = [0u8; 12];
    inner.read_exact(&mut head)?;
    let mut last = 0;
    for b in head {
        last = k.byte(b);
    }
    if last != check_byte(e) {
        return Err(bad(crate::rar::WRONG_PASSWORD));
    }
    let body = e.packed.checked_sub(12).ok_or_else(|| bad("the encrypted data is too short"))?;
    Ok(Decrypt { inner, mode: Mode::Zip(k), left: body, buf: vec![0u8; BUF], pos: 0, len: 0, mac_ok: None })
}

impl<R: Read> Read for Decrypt<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.len {
            if self.left == 0 {
                if let Mode::Aes { mac, tag, .. } = &mut self.mode {
                    if self.mac_ok.is_none() {
                        self.inner.read_exact(tag)?;
                        let mut got = [0u8; 20];
                        win("finish the check", unsafe { BCryptFinishHash(mac.0, got.as_mut_ptr(), 20, 0) })?;
                        self.mac_ok = Some(got[..10] == tag[..]);
                        if self.mac_ok == Some(false) {
                            return Err(bad("its AES check code does not match (damaged)"));
                        }
                    }
                }
                return Ok(0);
            }
            let want = (self.buf.len() as u64).min(self.left) as usize;
            let mut n = 0;
            while n < want {
                let k = self.inner.read(&mut self.buf[n..want])?;
                if k == 0 {
                    return Err(bad("the encrypted data ends early"));
                }
                n += k;
            }
            self.left -= n as u64;
            match &mut self.mode {
                Mode::Zip(k) => {
                    for b in &mut self.buf[..n] {
                        *b = k.byte(*b);
                    }
                }
                Mode::Aes { key, ctr, stream, at, mac, .. } => {
                    win("check the data", unsafe { BCryptHashData(mac.0, self.buf.as_ptr(), n as u32, 0) })?;
                    for i in 0..n {
                        if *at == stream.len() {
                            let blocks = 4096;
                            let mut counters = vec![0u8; blocks * 16];
                            for j in 0..blocks {
                                counters[j * 16..j * 16 + 16].copy_from_slice(&(*ctr + j as u128).to_le_bytes());
                            }
                            *ctr += blocks as u128;
                            stream.resize(blocks * 16, 0);
                            let mut got = 0u32;
                            win("decrypt the data", unsafe { BCryptEncrypt(key.0, counters.as_ptr(), counters.len() as u32, std::ptr::null(), std::ptr::null_mut(), 0, stream.as_mut_ptr(), stream.len() as u32, &mut got, 0) })?;
                            *at = 0;
                        }
                        self.buf[i] ^= stream[*at];
                        *at += 1;
                    }
                }
            }
            self.pos = 0;
            self.len = n;
        }
        let n = out.len().min(self.len - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn read_at(f: &std::fs::File, buf: &mut [u8], pos: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut off = 0;
    while off < buf.len() {
        let n = f.seek_read(&mut buf[off..], pos + off as u64)?;
        if n == 0 {
            return Err(bad("the archive ended in the middle of an entry"));
        }
        off += n;
    }
    Ok(())
}
