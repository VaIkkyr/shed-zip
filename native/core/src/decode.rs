use crate::index::{Entry, RangeReader};
use crate::{err, Result};
use flate2::{Decompress, FlushDecompress, Status};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::os::windows::fs::FileExt;

pub const STORED: u16 = 0;
pub const DEFLATE: u16 = 8;
pub const ZSTD: u16 = 93;
pub const BZIP2: u16 = 12;
pub const LZMA: u16 = 14;

pub fn supported(method: u16) -> bool {
    matches!(method, STORED | DEFLATE | ZSTD | BZIP2 | LZMA)
}

fn lzma<'a>(mut r: impl Read + 'a, e: &Entry) -> std::io::Result<Box<dyn Read + 'a>> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head)?;
    let n = u16::from_le_bytes([head[2], head[3]]) as usize;
    if n != 5 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("the LZMA settings are {n} bytes, not 5")));
    }
    let mut props = [0u8; 5];
    r.read_exact(&mut props)?;
    Ok(Box::new(crate::sevenz::sdk::SdkReader::lzma(r, &props, e.size)?))
}

fn other<'a>(method: u16, r: impl Read + 'a, e: &Entry) -> Option<std::io::Result<Box<dyn Read + 'a>>> {
    match method {
        LZMA => Some(lzma(r, e)),
        BZIP2 => Some(Ok(Box::new(bzip2::read::MultiBzDecoder::new(r)))),
        _ => None,
    }
}

pub fn method_name(method: u16) -> String {
    match method {
        0 => "stored".into(),
        1 => "shrink".into(),
        6 => "implode".into(),
        8 => "deflate".into(),
        9 => "deflate64".into(),
        12 => "bzip2".into(),
        14 => "lzma".into(),
        93 => "zstd".into(),
        95 => "xz".into(),
        96 => "jpeg".into(),
        97 => "wavpack".into(),
        98 => "ppmd".into(),
        99 => "aes".into(),
        m => format!("method {m}"),
    }
}

const STREAM_BUF: usize = 1 << 20;
const SMALL_PACKED: u64 = 4 << 20;
const SMALL_SIZE: u64 = 16 << 20;

pub struct Scratch {
    stream: Vec<u8>,
    input: Vec<u8>,
    output: Vec<u8>,
    inflate: Decompress,
    zstd: Option<zstd::bulk::Decompressor<'static>>,
}

impl Default for Scratch {
    fn default() -> Self {
        Scratch {
            stream: vec![0u8; STREAM_BUF],
            input: Vec::new(),
            output: Vec::new(),
            inflate: Decompress::new(false),
            zstd: None,
        }
    }
}

fn damaged(e: &Entry, why: impl std::fmt::Display) -> crate::Error {
    err(format!("\"{}\" is damaged ({why})", e.name))
}

fn too_big(e: &Entry) -> crate::Error {
    err(format!("\"{}\" comes out larger than the archive says (damaged archive)", e.name))
}

fn check(e: &Entry, total: u64, crc: u32) -> Result<()> {
    if total != e.size {
        return Err(err(format!("\"{}\" came out {} bytes, the archive says {} (damaged archive)", e.name, total, e.size)));
    }
    if crc != e.crc {
        return Err(err(format!("\"{}\" failed its CRC check (damaged archive)", e.name)));
    }
    Ok(())
}

fn room(v: &mut Vec<u8>, len: usize) -> &mut [u8] {
    if v.len() < len {
        v.resize(len, 0);
    }
    &mut v[..len]
}

fn read_exact_at(file: &File, buf: &mut [u8], mut pos: u64) -> std::io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = file.seek_read(&mut buf[off..], pos)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "the archive ended in the middle of an entry"));
        }
        off += n;
        pos += n as u64;
    }
    Ok(())
}

fn decode_small(file: &File, e: &Entry, out: &mut dyn Write, s: &mut Scratch) -> Result<()> {
    let packed = e.packed as usize;
    let size = e.size as usize;
    read_exact_at(file, room(&mut s.input, packed), e.data_start)?;
    let input = &s.input[..packed];
    let data: &[u8] = match e.method {
        STORED => input,
        DEFLATE => {
            let dest = room(&mut s.output, size + 1);
            s.inflate.reset(false);
            let status = s.inflate.decompress(input, dest, FlushDecompress::Finish).map_err(|x| damaged(e, x))?;
            let n = s.inflate.total_out() as usize;
            if n > size {
                return Err(too_big(e));
            }
            if status != Status::StreamEnd {
                return Err(damaged(e, "the compressed data ends early"));
            }
            &s.output[..n]
        }
        ZSTD => {
            if s.zstd.is_none() {
                let mut d = zstd::bulk::Decompressor::new()?;
                d.window_log_max(31)?;
                s.zstd = Some(d);
            }
            let d = s.zstd.as_mut().unwrap();
            let dest = room(&mut s.output, size + 1);
            let n = d.decompress_to_buffer(input, dest).map_err(|x| damaged(e, x))?;
            if n > size {
                return Err(too_big(e));
            }
            &s.output[..n]
        }
        m => return Err(err(format!("\"{}\" is compressed with {}, which this version cannot read", e.name, method_name(m)))),
    };
    check(e, data.len() as u64, crc32fast::hash(data))?;
    out.write_all(data)?;
    Ok(())
}

fn pump(e: &Entry, src: &mut dyn Read, out: &mut dyn Write, buf: &mut [u8]) -> Result<()> {
    let mut crc = crc32fast::Hasher::new();
    let mut total = 0u64;
    loop {
        let n = match src.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(x) if x.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(x) => return Err(damaged(e, x)),
        };
        total += n as u64;
        if total > e.size {
            return Err(too_big(e));
        }
        crc.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    check(e, total, crc.finalize())
}

struct Verified<'a> {
    inner: Box<dyn Read + 'a>,
    e: &'a Entry,
    total: u64,
    crc: crc32fast::Hasher,
    checked: bool,
}

impl Verified<'_> {
    fn verify(&mut self) -> std::io::Result<()> {
        if !self.checked {
            self.checked = true;
            check(self.e, self.total, self.crc.clone().finalize()).map_err(|x| std::io::Error::new(std::io::ErrorKind::InvalidData, x.0))?;
        }
        Ok(())
    }
}

impl Read for Verified<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.total == self.e.size && !buf.is_empty() {
            self.verify()?;
            let mut extra = [0u8; 1];
            if self.inner.read(&mut extra)? > 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, too_big(self.e).0));
            }
            return Ok(0);
        }
        let want = buf.len().min((self.e.size - self.total).min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..want]).map_err(|x| std::io::Error::new(std::io::ErrorKind::InvalidData, damaged(self.e, x).0))?;
        if n == 0 {
            self.verify()?;
            return Ok(0);
        }
        self.crc.update(&buf[..n]);
        self.total += n as u64;
        if self.total == self.e.size {
            self.verify()?;
        }
        Ok(n)
    }
}

pub fn reader<'a>(file: &'a File, e: &'a Entry) -> Result<Box<dyn Read + 'a>> {
    if crate::zipcrypt::encrypted(e) {
        return Err(err(format!("\"{}\" is password protected, which does not open as a folder yet", e.name)));
    }
    let inner: Box<dyn Read + 'a> = if e.packed == 0 {
        Box::new(std::io::empty())
    } else {
        let range = BufReader::with_capacity(STREAM_BUF, RangeReader::new(file, e.data_start, e.packed));
        match e.method {
            STORED => Box::new(range),
            DEFLATE => Box::new(flate2::bufread::DeflateDecoder::new(range)),
            ZSTD => {
                let mut d = zstd::stream::read::Decoder::with_buffer(range)?;
                d.window_log_max(31)?;
                Box::new(d)
            }
            m => match other(m, range, e) {
                Some(r) => r.map_err(|x| damaged(e, x))?,
                None => return Err(err(format!("\"{}\" is compressed with {}, which this version cannot read", e.name, method_name(m)))),
            },
        }
    };
    Ok(Box::new(Verified { inner, e, total: 0, crc: crc32fast::Hasher::new(), checked: false }))
}

const SPLIT_MIN: u64 = 32 << 20;
const SPLIT_WINDOW: usize = 256 << 20;
const SPLIT_FRAME_MAX: u64 = 256 << 20;

struct Piece {
    at: usize,
    len: usize,
    out_at: u64,
    size: usize,
}

fn content_size(h: &[u8]) -> Option<u64> {
    let fhd = *h.get(4)?;
    let single = (fhd >> 5) & 1 == 1;
    let fcs_len = [if single { 1 } else { 0 }, 2, 4, 8][(fhd >> 6) as usize];
    if fcs_len == 0 {
        return None;
    }
    let at = 5 + if single { 0 } else { 1 } + [0usize, 1, 2, 4][(fhd & 3) as usize];
    let f = h.get(at..at + fcs_len)?;
    Some(match fcs_len {
        1 => f[0] as u64,
        2 => u16::from_le_bytes([f[0], f[1]]) as u64 + 256,
        4 => u32::from_le_bytes(f.try_into().ok()?) as u64,
        _ => u64::from_le_bytes(f.try_into().ok()?),
    })
}

fn frame_len(b: &[u8]) -> Option<usize> {
    let h = crate::zblock::frame_header(b)?;
    let mut p = h.len;
    loop {
        let head = b.get(p..p + 3)?;
        let bh = crate::zblock::BlockHeader::read(head);
        p += 3 + bh.packed();
        if bh.last {
            break;
        }
    }
    if h.checksum {
        p += 4;
    }
    (p <= b.len()).then_some(p)
}

pub fn splits_into_frames(file: &File, e: &Entry) -> bool {
    if e.method != ZSTD || e.packed < SPLIT_MIN || crate::zipcrypt::encrypted(e) {
        return false;
    }
    let mut head = [0u8; 18];
    if read_exact_at(file, &mut head[..18.min(e.packed as usize)], e.data_start).is_err() {
        return false;
    }
    content_size(&head).is_some_and(|n| n < e.size && n <= SPLIT_FRAME_MAX)
}

pub fn decode_frames_to(file: &File, e: &Entry, out: &File, first_write: &dyn Fn(), on_bytes: &(dyn Fn(u64) + Sync)) -> Result<()> {
    use rayon::prelude::*;
    let mut buf = vec![0u8; SPLIT_WINDOW];
    let mut pos = 0u64;
    let mut out_at = 0u64;
    let mut crc = crc32fast::Hasher::new();
    let mut fired = false;
    while pos < e.packed {
        let n = (buf.len() as u64).min(e.packed - pos) as usize;
        read_exact_at(file, &mut buf[..n], e.data_start + pos)?;
        let mut pieces = Vec::new();
        let mut p = 0usize;
        while p + 8 <= n {
            let magic = u32::from_le_bytes(buf[p..p + 4].try_into().unwrap());
            if crate::zblock::is_skippable(magic) {
                let skip = 8 + u32::from_le_bytes(buf[p + 4..p + 8].try_into().unwrap()) as usize;
                if p + skip > n {
                    break;
                }
                p += skip;
                continue;
            }
            let Some(len) = frame_len(&buf[p..n]) else { break };
            let Some(size) = content_size(&buf[p..n]).filter(|&s| s <= SPLIT_FRAME_MAX) else {
                return Err(damaged(e, "a zstd frame does not state its size"));
            };
            pieces.push(Piece { at: p, len, out_at, size: size as usize });
            out_at += size;
            p += len;
        }
        if pieces.is_empty() {
            return Err(damaged(e, "a zstd frame is larger than S-Zip splits"));
        }
        if out_at > e.size {
            return Err(too_big(e));
        }
        let data = &buf[..n];
        let parts: Vec<Result<crc32fast::Hasher>> = pieces
            .par_iter()
            .map_init(
                || (zstd::bulk::Decompressor::new().ok(), Vec::<u8>::new()),
                |(d, scratch), piece| {
                    let d = d.as_mut().ok_or_else(|| err("out of memory for the zstd decoder"))?;
                    d.window_log_max(31)?;
                    scratch.resize(piece.size, 0);
                    let got = d.decompress_to_buffer(&data[piece.at..piece.at + piece.len], &mut scratch[..]).map_err(|x| damaged(e, x))?;
                    if got != piece.size {
                        return Err(damaged(e, "a zstd frame came out a different size than it states"));
                    }
                    crate::fsx::write_all_at(out, &scratch[..got], piece.out_at)?;
                    on_bytes(got as u64);
                    let mut h = crc32fast::Hasher::new();
                    h.update(&scratch[..got]);
                    Ok(h)
                },
            )
            .collect();
        for h in parts {
            crc.combine(&h?);
        }
        if !fired {
            fired = true;
            first_write();
        }
        pos += p as u64;
    }
    check(e, out_at, crc.finalize())
}

fn decode_locked(file: &File, e: &Entry, out: &mut dyn Write, buf: &mut [u8]) -> Result<()> {
    let pw = e.password.as_deref().ok_or_else(|| err(format!("\"{}\" {}", e.name, crate::rar::NEEDS_PASSWORD)))?;
    let range = BufReader::with_capacity(STREAM_BUF, RangeReader::new(file, e.data_start, e.packed));
    let mut d = crate::zipcrypt::open(range, e, pw).map_err(|x| err(x.to_string()))?;
    let (mut total, mut crc) = (0u64, crc32fast::Hasher::new());
    {
        let mut src: Box<dyn Read + '_> = match crate::zipcrypt::inner_method(e) {
            STORED => Box::new(&mut d),
            DEFLATE => Box::new(flate2::read::DeflateDecoder::new(&mut d)),
            ZSTD => {
                let mut z = zstd::stream::read::Decoder::new(&mut d)?;
                z.window_log_max(31)?;
                Box::new(z)
            }
            m => match other(m, &mut d, e) {
                Some(r) => r.map_err(|x| damaged(e, x))?,
                None => return Err(err(format!("\"{}\" is compressed with {}, which this version cannot read", e.name, method_name(m)))),
            },
        };
        loop {
            let n = match src.read(buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(x) if x.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(x) => return Err(damaged(e, x)),
            };
            total += n as u64;
            if total > e.size {
                return Err(too_big(e));
            }
            crc.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
    }
    std::io::copy(&mut d, &mut std::io::sink()).map_err(|x| damaged(e, x))?;
    if crate::zipcrypt::skips_crc(e) {
        return check(e, total, e.crc);
    }
    check(e, total, crc.finalize())
}

pub fn decode_to(file: &File, e: &Entry, out: &mut dyn Write, s: &mut Scratch) -> Result<()> {
    if crate::zipcrypt::encrypted(e) {
        return decode_locked(file, e, out, &mut s.stream);
    }
    if e.packed == 0 {
        return check(e, 0, 0);
    }
    if e.packed <= SMALL_PACKED && e.size <= SMALL_SIZE && matches!(e.method, STORED | DEFLATE | ZSTD) {
        return decode_small(file, e, out, s);
    }
    let range = BufReader::with_capacity(STREAM_BUF, RangeReader::new(file, e.data_start, e.packed));
    match e.method {
        STORED => pump(e, &mut { range }, out, &mut s.stream),
        DEFLATE => pump(e, &mut flate2::bufread::DeflateDecoder::new(range), out, &mut s.stream),
        ZSTD => {
            let mut d = zstd::stream::read::Decoder::with_buffer(range)?;
            d.window_log_max(31)?;
            pump(e, &mut d, out, &mut s.stream)
        }
        m => match other(m, range, e) {
            Some(r) => pump(e, &mut r.map_err(|x| damaged(e, x))?, out, &mut s.stream),
            None => Err(err(format!("\"{}\" is compressed with {}, which this version cannot read", e.name, method_name(m)))),
        },
    }
}
