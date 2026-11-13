use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::sync::Mutex;
use windows_sys::Win32::Security::Cryptography::{BCryptCloseAlgorithmProvider, BCryptDecrypt, BCryptDestroyKey, BCryptGenerateSymmetricKey, BCryptOpenAlgorithmProvider, BCryptSetProperty};

const BUF: usize = 1 << 20;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

pub struct Props {
    cycles: u8,
    salt: Vec<u8>,
    iv: [u8; 16],
}

pub fn props(p: &[u8]) -> io::Result<Props> {
    let b0 = *p.first().ok_or_else(|| bad("the encryption settings are missing"))?;
    let cycles = b0 & 0x3F;
    if b0 & 0xC0 == 0 {
        return Ok(Props { cycles, salt: Vec::new(), iv: [0; 16] });
    }
    let b1 = *p.get(1).ok_or_else(|| bad("the encryption settings are cut short"))?;
    let salt_len = ((b0 >> 7) & 1) as usize + (b1 >> 4) as usize;
    let iv_len = ((b0 >> 6) & 1) as usize + (b1 & 0x0F) as usize;
    if p.len() < 2 + salt_len + iv_len {
        return Err(bad("the encryption settings are cut short"));
    }
    let salt = p[2..2 + salt_len].to_vec();
    let mut iv = [0u8; 16];
    iv[..iv_len].copy_from_slice(&p[2 + salt_len..2 + salt_len + iv_len]);
    Ok(Props { cycles, salt, iv })
}

type Cached = ([u8; 32], Vec<u8>, u8, [u8; 32]);
static KEYS: Mutex<Vec<Cached>> = Mutex::new(Vec::new());

pub fn key(p: &Props, password: &str) -> io::Result<[u8; 32]> {
    let pw: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let tag: [u8; 32] = Sha256::digest(&pw).into();
    if let Some(k) = KEYS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|c| c.0 == tag && c.1 == p.salt && c.2 == p.cycles) {
        return Ok(k.3);
    }
    let mut out = [0u8; 32];
    if p.cycles == 0x3F {
        let joined: Vec<u8> = p.salt.iter().chain(&pw).copied().collect();
        let n = joined.len().min(32);
        out[..n].copy_from_slice(&joined[..n]);
    } else {
        if p.cycles > 24 {
            return Err(bad("the encryption asks for more key rounds than S-Zip allows"));
        }
        let mut h = Sha256::new();
        for i in 0u64..(1u64 << p.cycles) {
            h.update(&p.salt);
            h.update(&pw);
            h.update(i.to_le_bytes());
        }
        out = h.finalize().into();
    }
    let mut cache = KEYS.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() > 16 {
        cache.remove(0);
    }
    cache.push((tag, p.salt.clone(), p.cycles, out));
    Ok(out)
}

pub struct AesReader<R: Read> {
    inner: R,
    alg: *mut core::ffi::c_void,
    key: *mut core::ffi::c_void,
    iv: [u8; 16],
    raw: Vec<u8>,
    out: Vec<u8>,
    pos: usize,
    len: usize,
}

impl<R: Read> AesReader<R> {
    pub fn new(inner: R, settings: &[u8], password: &str) -> io::Result<Self> {
        let p = props(settings)?;
        let k = key(&p, password)?;
        let mut r = AesReader { inner, alg: std::ptr::null_mut(), key: std::ptr::null_mut(), iv: p.iv, raw: vec![0u8; BUF], out: vec![0u8; BUF], pos: 0, len: 0 };
        let failed = |what: &str, s: i32| io::Error::other(format!("Windows could not {what} for decryption (0x{:08X})", s as u32));
        unsafe {
            let s = BCryptOpenAlgorithmProvider(&mut r.alg, wide("AES").as_ptr(), std::ptr::null(), 0);
            if s < 0 {
                return Err(failed("start AES", s));
            }
            let mode = wide("ChainingModeCBC");
            let s = BCryptSetProperty(r.alg, wide("ChainingMode").as_ptr(), mode.as_ptr() as *const u8, (mode.len() * 2) as u32, 0);
            if s < 0 {
                return Err(failed("set up AES", s));
            }
            let s = BCryptGenerateSymmetricKey(r.alg, &mut r.key, std::ptr::null_mut(), 0, k.as_ptr(), 32, 0);
            if s < 0 {
                return Err(failed("load the key", s));
            }
        }
        Ok(r)
    }
}

impl<R: Read> Read for AesReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.len {
            let mut n = 0;
            while n < self.raw.len() {
                let k = self.inner.read(&mut self.raw[n..])?;
                if k == 0 {
                    break;
                }
                n += k;
            }
            let whole = n - n % 16;
            if whole == 0 {
                return Ok(0);
            }
            let mut got = 0u32;
            let s = unsafe { BCryptDecrypt(self.key, self.raw.as_ptr(), whole as u32, std::ptr::null(), self.iv.as_mut_ptr(), 16, self.out.as_mut_ptr(), whole as u32, &mut got, 0) };
            if s < 0 {
                return Err(io::Error::other(format!("Windows could not decrypt the data (0x{:08X})", s as u32)));
            }
            self.pos = 0;
            self.len = got as usize;
        }
        let n = buf.len().min(self.len - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R: Read> Drop for AesReader<R> {
    fn drop(&mut self) {
        unsafe {
            if !self.key.is_null() {
                BCryptDestroyKey(self.key);
            }
            if !self.alg.is_null() {
                BCryptCloseAlgorithmProvider(self.alg, 0);
            }
        }
    }
}
