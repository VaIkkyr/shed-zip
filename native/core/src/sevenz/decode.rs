use super::header::{Coder, Folder, Header, START_LEN};
use crate::index::RangeReader;
use crate::{err, Result};
use std::io::{self, BufReader, Read};

pub const ID_COPY: &[u8] = &[0x00];
pub const ID_DELTA: &[u8] = &[0x03];
pub const ID_LZMA: &[u8] = &[0x03, 0x01, 0x01];
pub const ID_LZMA2: &[u8] = &[0x21];
pub const ID_PPMD: &[u8] = &[0x03, 0x04, 0x01];
pub const ID_BCJ: &[u8] = &[0x03, 0x03, 0x01, 0x03];
pub const ID_BCJ2: &[u8] = &[0x03, 0x03, 0x01, 0x1B];
pub const ID_PPC: &[u8] = &[0x03, 0x03, 0x02, 0x05];
pub const ID_IA64: &[u8] = &[0x03, 0x03, 0x04, 0x01];
pub const ID_ARM: &[u8] = &[0x03, 0x03, 0x05, 0x01];
pub const ID_ARMT: &[u8] = &[0x03, 0x03, 0x07, 0x01];
pub const ID_SPARC: &[u8] = &[0x03, 0x03, 0x08, 0x05];
pub const ID_ARM64: &[u8] = &[0x0A];
pub const ID_RISCV: &[u8] = &[0x0B];
pub const ID_DEFLATE: &[u8] = &[0x04, 0x01, 0x08];
pub const ID_DEFLATE64: &[u8] = &[0x04, 0x01, 0x09];
pub const ID_BZIP2: &[u8] = &[0x04, 0x02, 0x02];
pub const ID_ZSTD: &[u8] = &[0x04, 0xF7, 0x11, 0x01];
pub const ID_AES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];

const MAX_DICT: u64 = 3 << 30;

pub fn lzma2_dict(props: &[u8]) -> Result<u32> {
    let b = *props.first().ok_or_else(|| err("LZMA2 properties are missing"))? as u32;
    if b > 40 {
        return Err(err("LZMA2 dictionary larger than 4 GB"));
    }
    if b == 40 {
        return Ok(u32::MAX);
    }
    Ok((2 | (b & 1)) << (b / 2 + 11))
}

pub fn coder_name(c: &Coder) -> String {
    let id = c.id.as_slice();
    let dict_log = |d: u64| 64 - d.saturating_sub(1).leading_zeros();
    match id {
        ID_COPY => "Copy".into(),
        ID_LZMA if c.props.len() >= 5 => format!("LZMA:{}", dict_log(u32::from_le_bytes(c.props[1..5].try_into().unwrap()) as u64)),
        ID_LZMA => "LZMA".into(),
        ID_LZMA2 => match lzma2_dict(&c.props) {
            Ok(d) => format!("LZMA2:{}", dict_log(d as u64)),
            Err(_) => "LZMA2".into(),
        },
        ID_PPMD if c.props.len() >= 5 => format!("PPMD:o{}:mem{}", c.props[0], dict_log(u32::from_le_bytes(c.props[1..5].try_into().unwrap()) as u64)),
        ID_PPMD => "PPMD".into(),
        ID_BCJ => "BCJ".into(),
        ID_BCJ2 => "BCJ2".into(),
        ID_PPC => "PPC".into(),
        ID_IA64 => "IA64".into(),
        ID_ARM => "ARM".into(),
        ID_ARMT => "ARMT".into(),
        ID_SPARC => "SPARC".into(),
        ID_ARM64 => "ARM64".into(),
        ID_RISCV => "RISCV".into(),
        ID_DELTA => format!("Delta:{}", c.props.first().map(|b| *b as u32 + 1).unwrap_or(1)),
        ID_DEFLATE => "Deflate".into(),
        ID_DEFLATE64 => "Deflate64".into(),
        ID_BZIP2 => "BZip2".into(),
        ID_ZSTD => "ZSTD".into(),
        ID_AES => "7zAES".into(),
        _ => format!("method {}", id.iter().map(|b| format!("{b:02X}")).collect::<String>()),
    }
}

pub fn folder_method(f: &Folder) -> String {
    f.coders.iter().rev().map(coder_name).collect::<Vec<_>>().join(" ")
}

pub fn is_encrypted(f: &Folder) -> bool {
    f.coders.iter().any(|c| c.id == ID_AES)
}

pub fn unsupported(f: &Folder) -> Option<String> {
    for c in &f.coders {
        let id = c.id.as_slice();
        let ok = matches!(id, ID_COPY | ID_LZMA | ID_LZMA2 | ID_PPMD | ID_BCJ | ID_BCJ2 | ID_PPC | ID_IA64 | ID_ARM | ID_ARMT | ID_SPARC | ID_ARM64 | ID_RISCV | ID_DELTA | ID_DEFLATE | ID_BZIP2 | ID_ZSTD | ID_AES);
        if !ok {
            return Some(format!("is compressed with {}, which this version cannot read", coder_name(c)));
        }
        if (id == ID_BCJ2) != (c.ins == 4) {
            return Some("has a coder with an unexpected number of inputs".into());
        }
        if id == ID_LZMA && c.props.len() < 5 || id == ID_PPMD && c.props.len() < 5 || id == ID_LZMA2 && c.props.is_empty() {
            return Some(format!("has {} without its settings", coder_name(c)));
        }
        let mem = match id {
            ID_LZMA => u32::from_le_bytes(c.props[1..5].try_into().unwrap()) as u64,
            ID_LZMA2 => lzma2_dict(&c.props).map(|d| d as u64).unwrap_or(u64::MAX),
            ID_PPMD => u32::from_le_bytes(c.props[1..5].try_into().unwrap()) as u64,
            _ => 0,
        };
        if mem > MAX_DICT {
            return Some(format!("needs {} of memory to decode ({}), more than this version allows", crate::human_bytes(mem), coder_name(c)));
        }
    }
    if f.main_out().is_none() {
        return Some("has no output stream".into());
    }
    None
}

fn bad(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

struct Exact<R> {
    inner: R,
    left: u64,
    what: &'static str,
}

impl<R: Read> Read for Exact<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min(self.left.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("{} ended early", self.what)));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

pub struct Ctx<'a> {
    pub file: &'a dyn crate::index::At,
    pub path: &'a std::path::Path,
    pub header: &'a Header,
    pub pack_offsets: &'a [u64],
    pub threads: u32,
    pub password: Option<&'a str>,
}

fn decoder<'a>(c: &Coder, mut inputs: Vec<Box<dyn Read + 'a>>, size: u64, threads: u32, password: Option<&str>) -> io::Result<Box<dyn Read + 'a>> {
    let id = c.id.as_slice();
    if id == ID_BCJ2 {
        return Ok(Box::new(lzma_rust2::filter::bcj2::Bcj2Reader::try_new(inputs, size).map_err(bad)?));
    }
    let input = inputs.pop().ok_or_else(|| bad("a coder has no input"))?;
    let p = &c.props;
    Ok(match id {
        ID_COPY => input,
        ID_AES => Box::new(super::aes::AesReader::new(input, p, password.ok_or_else(|| bad(crate::rar::NEEDS_PASSWORD))?)?),
        ID_LZMA => {
            let dict = u32::from_le_bytes(p[1..5].try_into().unwrap());
            Box::new(lzma_rust2::LzmaReader::new_with_props(input, size, p[0], dict, None).map_err(bad)?)
        }
        ID_LZMA2 => {
            let dict = lzma2_dict(p).map_err(bad)?;
            let _ = threads;
            Box::new(lzma_rust2::Lzma2Reader::new(input, dict, None))
        }
        ID_PPMD => {
            let mem = u32::from_le_bytes(p[1..5].try_into().unwrap());
            Box::new(ppmd_rust::Ppmd7Decoder::new(input, p[0] as u32, mem).map_err(|e| bad(format!("PPMd: {e:?}")))?)
        }
        ID_BZIP2 => Box::new(bzip2::read::MultiBzDecoder::new(input)),
        ID_DEFLATE => Box::new(flate2::read::DeflateDecoder::new(input)),
        ID_ZSTD => Box::new(zstd::stream::read::Decoder::new(input)?),
        ID_DELTA => Box::new(lzma_rust2::filter::delta::DeltaReader::new(input, p.first().map(|b| *b as usize + 1).unwrap_or(1))),
        ID_BCJ | ID_PPC | ID_IA64 | ID_ARM | ID_ARMT | ID_SPARC | ID_ARM64 | ID_RISCV => {
            use lzma_rust2::filter::bcj::BcjReader;
            let start = if p.len() >= 4 { u32::from_le_bytes(p[..4].try_into().unwrap()) as usize } else { 0 };
            Box::new(match id {
                ID_BCJ => BcjReader::new_x86(input, start),
                ID_PPC => BcjReader::new_ppc(input, start),
                ID_IA64 => BcjReader::new_ia64(input, start),
                ID_ARM => BcjReader::new_arm(input, start),
                ID_ARMT => BcjReader::new_arm_thumb(input, start),
                ID_SPARC => BcjReader::new_sparc(input, start),
                ID_ARM64 => BcjReader::new_arm64(input, start),
                _ => BcjReader::new_riscv(input, start),
            })
        }
        _ => return Err(bad(format!("{} cannot be read", coder_name(c)))),
    })
}

fn out_stream<'a>(cx: &Ctx<'a>, f: &Folder, out: usize, depth: usize) -> io::Result<Box<dyn Read + 'a>> {
    if depth > f.coders.len() {
        return Err(bad("the block's coders form a loop"));
    }
    let c = f.coders.get(out).ok_or_else(|| bad("a block refers to a coder it does not have"))?;
    let first_in: usize = f.coders[..out].iter().map(|c| c.ins).sum();
    let size = *f.unpack.get(out).ok_or_else(|| bad("a block size is missing"))?;
    if c.id == ID_LZMA2 && cx.threads > 1 {
        if let Some(r) = parallel_lzma2(cx, f, c, first_in)? {
            return Ok(Box::new(Exact { inner: r, left: size, what: "a block" }));
        }
    }
    let mut inputs = Vec::with_capacity(c.ins);
    for j in first_in..first_in + c.ins {
        inputs.push(in_stream(cx, f, j, depth)?);
    }
    let d = decoder(c, inputs, size, 1, cx.password)?;
    Ok(Box::new(Exact { inner: d, left: size, what: "a block" }))
}

fn pack_range(cx: &Ctx, k: usize) -> io::Result<(u64, u64)> {
    let h = cx.header;
    match (cx.pack_offsets.get(k), h.pack_sizes.get(k)) {
        (Some(off), Some(len)) => Ok((START_LEN + h.pack_pos + off, *len)),
        _ => Err(bad("a block reads a pack stream that is not there")),
    }
}

fn in_stream<'a>(cx: &Ctx<'a>, f: &Folder, j: usize, depth: usize) -> io::Result<Box<dyn Read + 'a>> {
    if let Some(p) = f.packed.iter().position(|x| *x == j) {
        let (start, len) = pack_range(cx, f.first_pack + p)?;
        return Ok(Box::new(BufReader::with_capacity(1 << 20, RangeReader::new(cx.file, start, len))));
    }
    let b = f.binds.iter().find(|b| b.0 == j).ok_or_else(|| bad("a coder input is not connected"))?;
    out_stream(cx, f, b.1, depth + 1)
}

pub fn folder_reader<'a>(cx: &Ctx<'a>, f: &Folder) -> io::Result<Box<dyn Read + 'a>> {
    let main = f.main_out().ok_or_else(|| bad("the block has no output"))?;
    out_stream(cx, f, main, 0)
}

pub fn memory_budget() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let total = if unsafe { GlobalMemoryStatusEx(&mut m) } != 0 { m.ullTotalPhys } else { 4 << 30 };
    (total / 4).clamp(512 << 20, 8 << 30)
}

#[derive(Clone, Copy, Debug)]
pub struct Piece {
    pub start: u64,
    pub len: u64,
    pub unpacked: u64,
}

pub fn scan_lzma2(file: &dyn crate::index::At, start: u64, len: u64) -> Option<Vec<Piece>> {
    let mut pieces: Vec<Piece> = Vec::new();
    let mut pos = 0u64;
    let mut hdr = [0u8; 6];
    let mut check_props = false;
    while pos < len {
        let n = file.at(&mut hdr, start + pos).ok()?;
        let c = *hdr.first()?;
        if n == 0 {
            return None;
        }
        if c == 0 {
            pos += 1;
            break;
        }
        let (unpacked, packed, head) = if c >= 0x80 {
            if n < 5 {
                return None;
            }
            let u = (((c & 0x1f) as u64) << 16) + ((hdr[1] as u64) << 8) + hdr[2] as u64 + 1;
            let p = ((hdr[3] as u64) << 8) + hdr[4] as u64 + 1;
            (u, p, if c >= 0xC0 { 6 } else { 5 })
        } else if c == 1 || c == 2 {
            if n < 3 {
                return None;
            }
            let u = ((hdr[1] as u64) << 8) + hdr[2] as u64 + 1;
            (u, u, 3)
        } else {
            return None;
        };
        let mut new_piece = c >= 0xE0 || c == 1;
        if c >= 0x80 && check_props {
            check_props = false;
            if c < 0xC0 {
                let last = pieces.pop()?;
                let prev = pieces.last_mut()?;
                prev.len += last.len;
                prev.unpacked += last.unpacked;
                new_piece = false;
            }
        }
        if c == 1 {
            check_props = true;
        }
        if new_piece || pieces.is_empty() {
            pieces.push(Piece { start: start + pos, len: 0, unpacked: 0 });
        }
        let last = pieces.last_mut()?;
        last.len += head + packed;
        last.unpacked += unpacked;
        pos += head + packed;
    }
    if pos > len {
        return None;
    }
    Some(pieces)
}

pub fn lzma2_pieces(cx: &Ctx, f: &Folder, first_in: usize) -> Option<Vec<Piece>> {
    let p = f.packed.iter().position(|x| *x == first_in)?;
    let (start, len) = pack_range(cx, f.first_pack + p).ok()?;
    scan_lzma2(cx.file, start, len)
}

fn parallel_lzma2<'a>(cx: &Ctx<'a>, f: &Folder, c: &Coder, first_in: usize) -> io::Result<Option<Box<dyn Read + 'a>>> {
    let Some(pieces) = lzma2_pieces(cx, f, first_in) else { return Ok(None) };
    if pieces.len() < 2 {
        return Ok(None);
    }
    let biggest = pieces.iter().map(|p| p.unpacked).max().unwrap_or(0).max(1);
    let by_memory = (memory_budget() / biggest).saturating_sub(1);
    let workers = (cx.threads as u64).min(pieces.len() as u64).min(by_memory);
    if std::env::var("SZIP_DEBUG").is_ok() {
        eprintln!("LZMA2: {} pieces, biggest {} MB, {workers} workers", pieces.len(), biggest >> 20);
    }
    if workers < 2 {
        return Ok(None);
    }
    let dict = lzma2_dict(&c.props).map_err(bad)?;
    Ok(Some(Box::new(ParLzma2::start(cx.path.to_path_buf(), pieces, dict, workers as usize))))
}

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

struct Shared {
    done: BTreeMap<usize, io::Result<Vec<u8>>>,
    next_out: usize,
}

pub struct ParLzma2 {
    shared: Arc<(Mutex<Shared>, Condvar)>,
    stop: Arc<AtomicBool>,
    cur: io::Cursor<Vec<u8>>,
    next: usize,
    count: usize,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl ParLzma2 {
    fn start(path: std::path::PathBuf, pieces: Vec<Piece>, dict: u32, workers: usize) -> Self {
        let shared = Arc::new((Mutex::new(Shared { done: BTreeMap::new(), next_out: 0 }), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let taken = Arc::new(AtomicUsize::new(0));
        let pieces = Arc::new(pieces);
        let count = pieces.len();
        let window = workers + 1;
        let handles = (0..workers)
            .map(|_| {
                let (shared, stop, taken, pieces, path) = (shared.clone(), stop.clone(), taken.clone(), pieces.clone(), path.clone());
                std::thread::spawn(move || {
                    let file = crate::index::open_at(&path);
                    loop {
                        let i = taken.fetch_add(1, Ordering::Relaxed);
                        if i >= pieces.len() {
                            return;
                        }
                        {
                            let (m, cv) = &*shared;
                            let mut s = m.lock().unwrap();
                            while i >= s.next_out + window && !stop.load(Ordering::Relaxed) {
                                s = cv.wait(s).unwrap();
                            }
                        }
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        let p = pieces[i];
                        let result = match &file {
                            Ok(file) => decode_piece(&**file, p, dict),
                            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
                        };
                        let (m, cv) = &*shared;
                        m.lock().unwrap().done.insert(i, result);
                        cv.notify_all();
                    }
                })
            })
            .collect();
        ParLzma2 { shared, stop, cur: io::Cursor::new(Vec::new()), next: 0, count, workers: handles }
    }
}

fn decode_piece(file: &dyn crate::index::At, p: Piece, dict: u32) -> io::Result<Vec<u8>> {
    let mut input = BufReader::with_capacity(1 << 20, RangeReader::new(file, p.start, p.len)).chain(&[0u8][..]);
    let mut r = lzma_rust2::Lzma2Reader::new(&mut input, dict, None);
    let mut out = vec![0u8; p.unpacked as usize];
    r.read_exact(&mut out)?;
    Ok(out)
}

impl Read for ParLzma2 {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.cur.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            if self.next >= self.count {
                return Ok(0);
            }
            let (m, cv) = &*self.shared;
            let mut s = m.lock().unwrap();
            let piece = loop {
                if let Some(r) = s.done.remove(&self.next) {
                    break r;
                }
                s = cv.wait(s).unwrap();
            };
            self.next += 1;
            s.next_out = self.next;
            drop(s);
            cv.notify_all();
            self.cur = io::Cursor::new(piece?);
        }
    }
}

impl Drop for ParLzma2 {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.shared.1.notify_all();
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
    }
}
