use crate::names::decode_name;
use crate::{err, Result};
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::fs::FileExt;

pub const SIG_LOC: u32 = 0x0403_4b50;
pub const SIG_CEN: u32 = 0x0201_4b50;
pub const SIG_EOCD: u32 = 0x0605_4b50;
pub const SIG_Z64_EOCD: u32 = 0x0606_4b50;
pub const SIG_Z64_LOC: u32 = 0x0706_4b50;
pub const SIG_DIGSIG: u32 = 0x0505_4b50;

const SPLIT: &str = "the zip is split across several files (multi-part zip)";

pub(crate) fn u16le(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}

pub(crate) fn u32le(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}

pub(crate) fn u64le(b: &[u8], p: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[p..p + 8]);
    u64::from_le_bytes(a)
}

pub trait At: Sync + Send {
    fn at(&self, buf: &mut [u8], pos: u64) -> io::Result<usize>;
    fn size(&self) -> io::Result<u64>;
}

impl At for File {
    fn at(&self, buf: &mut [u8], pos: u64) -> io::Result<usize> {
        self.seek_read(buf, pos)
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }
}

pub struct Joined {
    parts: Vec<(File, u64, u64)>,
    total: u64,
}

impl At for Joined {
    fn at(&self, buf: &mut [u8], pos: u64) -> io::Result<usize> {
        let i = self.parts.partition_point(|(_, start, len)| start + len <= pos);
        let Some((f, start, len)) = self.parts.get(i) else { return Ok(0) };
        let want = buf.len().min((start + len - pos).min(usize::MAX as u64) as usize);
        f.seek_read(&mut buf[..want], pos - start)
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.total)
    }
}

pub fn split_parts(first: &std::path::Path) -> Vec<std::path::PathBuf> {
    let name = first.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some((stem, ext)) = name.rsplit_once('.') else { return vec![first.to_path_buf()] };
    if ext.len() < 3 || !ext.bytes().all(|b| b.is_ascii_digit()) {
        return vec![first.to_path_buf()];
    }
    let mut v = Vec::new();
    let mut n: usize = ext.parse().unwrap_or(1);
    loop {
        let p = first.with_file_name(format!("{stem}.{n:0w$}", w = ext.len()));
        if !p.exists() {
            break;
        }
        v.push(p);
        n += 1;
    }
    v
}

pub fn open_at(path: &std::path::Path) -> io::Result<Box<dyn At>> {
    let first = match crate::sets::set_of(path) {
        Some(s) if s.parts && s.kind != "rar" => s.first,
        _ => return Ok(Box::new(File::open(path)?)),
    };
    let mut parts = Vec::new();
    let mut total = 0u64;
    for p in split_parts(&first) {
        let f = File::open(&p)?;
        let len = f.metadata()?.len();
        parts.push((f, total, len));
        total += len;
    }
    if parts.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("the first part {} is missing", first.display())));
    }
    Ok(Box::new(Joined { parts, total }))
}

pub fn read_at<F: At + ?Sized>(f: &F, pos: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut off = 0;
    while off < len {
        let n = f.at(&mut buf[off..], pos + off as u64)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the file ended early"));
        }
        off += n;
    }
    Ok(buf)
}

pub trait Source {
    fn read_vec(&self, pos: u64, len: usize) -> io::Result<Vec<u8>>;
}

impl Source for File {
    fn read_vec(&self, pos: u64, len: usize) -> io::Result<Vec<u8>> {
        read_at(self, pos, len)
    }
}

pub struct RangeReader<'a> {
    file: &'a dyn At,
    pos: u64,
    end: u64,
}

impl<'a> RangeReader<'a> {
    pub fn new(file: &'a dyn At, start: u64, len: u64) -> Self {
        RangeReader { file, pos: start, end: start + len }
    }
}

impl Read for RangeReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((self.end - self.pos).min(usize::MAX as u64) as usize);
        let n = self.file.at(&mut buf[..want], self.pos)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the archive ended in the middle of an entry"));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mtime {
    FileTime(u64),
    Unix(i64),
    Dos { time: u16, date: u16 },
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub k: usize,
    pub name: String,
    pub raw_name: Vec<u8>,
    pub flags: u16,
    pub method: u16,
    pub crc: u32,
    pub packed: u64,
    pub size: u64,
    pub lho: u64,
    pub ext_attr: u32,
    pub is_dir: bool,
    pub mtime: Mtime,
    pub raw: Vec<u8>,
    pub data_start: u64,
    pub span_end: u64,
    pub parts: Vec<String>,
    pub password: Option<std::sync::Arc<str>>,
}

#[derive(Clone, Debug)]
pub struct Index {
    pub size: u64,
    pub cd_off: u64,
    pub cd_size: u64,
    pub count: u64,
    pub zip64: bool,
    pub comment: Vec<u8>,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug)]
pub struct Problem {
    pub kind: &'static str,
    pub name: String,
    pub error: String,
}

impl Problem {
    pub fn new(kind: &'static str, name: &str, error: &str) -> Self {
        Problem { kind, name: name.to_string(), error: error.to_string() }
    }
}

pub(crate) fn extra_field(buf: &[u8], id: u16) -> Option<&[u8]> {
    let mut x = 0;
    while x + 4 <= buf.len() {
        let fid = u16le(buf, x);
        let size = u16le(buf, x + 2) as usize;
        if x + 4 + size > buf.len() {
            break;
        }
        if fid == id {
            return Some(&buf[x + 4..x + 4 + size]);
        }
        x += 4 + size;
    }
    None
}

fn mtime_of(extras: &[u8], time: u16, date: u16) -> Mtime {
    if let Some(nt) = extra_field(extras, 0x000a) {
        let mut q = 4;
        while q + 4 <= nt.len() {
            let tag = u16le(nt, q);
            let size = u16le(nt, q + 2) as usize;
            if tag == 1 && size >= 24 && q + 4 + 24 <= nt.len() {
                let ft = u64le(nt, q + 4);
                if ft > 0 {
                    return Mtime::FileTime(ft);
                }
            }
            q += 4 + size;
        }
    }
    if let Some(ut) = extra_field(extras, 0x5455) {
        if ut.len() >= 5 && ut[0] & 1 != 0 {
            return Mtime::Unix(i32::from_le_bytes([ut[1], ut[2], ut[3], ut[4]]) as i64);
        }
    }
    Mtime::Dos { time, date }
}

pub fn parse_central(cd: &[u8], count: u64) -> Result<Vec<Entry>> {
    let mut entries = Vec::with_capacity(count.min(1 << 20) as usize);
    let mut p = 0usize;
    for k in 0..count as usize {
        if p + 46 > cd.len() || u32le(cd, p) != SIG_CEN {
            return Err(err(format!("index record {} of {} is damaged", k + 1, count)));
        }
        let flags = u16le(cd, p + 8);
        let method = u16le(cd, p + 10);
        let time = u16le(cd, p + 12);
        let date = u16le(cd, p + 14);
        let crc = u32le(cd, p + 16);
        let mut packed = u32le(cd, p + 20) as u64;
        let mut size = u32le(cd, p + 24) as u64;
        let nlen = u16le(cd, p + 28) as usize;
        let xlen = u16le(cd, p + 30) as usize;
        let clen = u16le(cd, p + 32) as usize;
        let mut disk = u16le(cd, p + 34) as u32;
        let ext_attr = u32le(cd, p + 38);
        let mut lho = u32le(cd, p + 42) as u64;
        let end = p + 46 + nlen + xlen + clen;
        if end > cd.len() {
            return Err(err(format!("index record {} of {} runs past the index", k + 1, count)));
        }
        let raw_name = cd[p + 46..p + 46 + nlen].to_vec();
        let extras = &cd[p + 46 + nlen..p + 46 + nlen + xlen];
        if size == 0xffff_ffff || packed == 0xffff_ffff || lho == 0xffff_ffff || disk == 0xffff {
            let z = extra_field(extras, 0x0001).ok_or_else(|| err(format!("index record {} needs zip64 sizes but has none", k + 1)))?;
            let short = || err(format!("index record {} has a short zip64 field", k + 1));
            let mut q = 0usize;
            let mut take = || -> Result<u64> {
                if q + 8 > z.len() {
                    return Err(short());
                }
                let v = u64le(z, q);
                q += 8;
                Ok(v)
            };
            if size == 0xffff_ffff {
                size = take()?;
            }
            if packed == 0xffff_ffff {
                packed = take()?;
            }
            if lho == 0xffff_ffff {
                lho = take()?;
            }
            if disk == 0xffff {
                if q + 4 > z.len() {
                    return Err(short());
                }
                disk = u32le(z, q);
            }
        }
        if disk != 0 {
            return Err(err(SPLIT));
        }
        let name = decode_name(&raw_name, flags, extras);
        let is_dir = name.replace('\\', "/").ends_with('/') || (size == 0 && packed == 0 && ext_attr & 0x10 != 0);
        entries.push(Entry {
            k,
            name,
            raw_name,
            flags,
            method,
            crc,
            packed,
            size,
            lho,
            ext_attr,
            is_dir,
            mtime: mtime_of(extras, time, date),
            raw: cd[p..end].to_vec(),
            data_start: 0,
            span_end: 0,
            parts: Vec::new(),
            password: None,
        });
        p = end;
    }
    if p != cd.len() && !(p + 4 <= cd.len() && u32le(cd, p) == SIG_DIGSIG) {
        return Err(err("the index has bytes it does not account for"));
    }
    Ok(entries)
}

pub fn read_index(f: &impl Source, size: u64) -> Result<Index> {
    if size < 22 {
        return Err(err("the file is too small to be a zip"));
    }
    let tail_len = size.min(22 + 0xffff) as usize;
    let tail_pos = size - tail_len as u64;
    let tail = f.read_vec(tail_pos, tail_len)?;
    let i = (0..=tail_len - 22)
        .rev()
        .find(|&i| u32le(&tail, i) == SIG_EOCD && i + 22 + u16le(&tail, i + 20) as usize == tail_len)
        .ok_or_else(|| err("no zip end record at the end of the file (not a zip, damaged, or with data after the zip)"))?;
    let eocd_pos = tail_pos + i as u64;
    let rec = &tail[i..i + 22];
    let comment = tail[i + 22..].to_vec();
    let mut count = u16le(rec, 10) as u64;
    let mut cd_size = u32le(rec, 12) as u64;
    let mut cd_off = u32le(rec, 16) as u64;
    let mut zip64_at = None;
    if eocd_pos >= 20 {
        let loc = f.read_vec(eocd_pos - 20, 20)?;
        if u32le(&loc, 0) == SIG_Z64_LOC {
            if u32le(&loc, 4) != 0 || u32le(&loc, 16) > 1 {
                return Err(err(SPLIT));
            }
            let at = u64le(&loc, 8);
            if at.checked_add(56).map_or(true, |e| e > eocd_pos - 20) {
                return Err(err("the zip64 end record is out of place"));
            }
            let z = f.read_vec(at, 56)?;
            if u32le(&z, 0) != SIG_Z64_EOCD {
                return Err(err("the zip64 end record is missing"));
            }
            if u32le(&z, 16) != 0 || u32le(&z, 20) != 0 {
                return Err(err(SPLIT));
            }
            count = u64le(&z, 32);
            if u64le(&z, 24) != count {
                return Err(err(SPLIT));
            }
            cd_size = u64le(&z, 40);
            cd_off = u64le(&z, 48);
            zip64_at = Some(at);
        }
    }
    if zip64_at.is_none() && (u16le(rec, 4) != 0 || u16le(rec, 6) != 0 || u16le(rec, 8) as u64 != count) {
        return Err(err(SPLIT));
    }
    let cd_end = zip64_at.unwrap_or(eocd_pos);
    if cd_off.checked_add(cd_size) != Some(cd_end) {
        return Err(err("the index is not where the end record says (a self-extracting or shifted zip)"));
    }
    if cd_size > (1u64 << 32) {
        return Err(err("the index is larger than 4 GB"));
    }
    let cd = f.read_vec(cd_off, cd_size as usize)?;
    let entries = parse_central(&cd, count)?;
    Ok(Index { size, cd_off, cd_size, count, zip64: zip64_at.is_some(), comment, entries })
}

pub fn local_data_start(f: &File, e: &Entry) -> Result<u64> {
    let h = read_at(f, e.lho, 30).map_err(|_| err("its local header is past the end of the file"))?;
    if u32le(&h, 0) != SIG_LOC {
        return Err(err("its local header is missing"));
    }
    let flags = u16le(&h, 6);
    let method = u16le(&h, 8);
    let nlen = u16le(&h, 26) as u64;
    let xlen = u16le(&h, 28) as u64;
    if method != e.method {
        return Err(err("its local header names another compression than the index"));
    }
    if (flags & 1) != (e.flags & 1) {
        return Err(err("its local header and the index disagree about encryption"));
    }
    if read_at(f, e.lho + 30, nlen as usize)? != e.raw_name {
        return Err(err("its local header has another name than the index"));
    }
    Ok(e.lho + 30 + nlen + xlen)
}

pub fn set_spans(entries: &mut [Entry], cd_off: u64) {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| entries[i].lho);
    for n in 0..order.len() {
        let end = if n + 1 < order.len() { entries[order[n + 1]].lho } else { cd_off };
        entries[order[n]].span_end = end;
    }
}

pub fn check_layout(f: &File, idx: &mut Index) -> Vec<Problem> {
    let mut order: Vec<usize> = (0..idx.entries.len()).collect();
    order.sort_by_key(|&i| idx.entries[i].lho);
    let mut problems = Vec::new();
    for n in 0..order.len() {
        let span_end = if n + 1 < order.len() { idx.entries[order[n + 1]].lho } else { idx.cd_off };
        let e = &mut idx.entries[order[n]];
        e.span_end = span_end;
        if e.lho + 30 > span_end {
            problems.push(Problem::new("layout", &e.name, "overlaps the next entry or the index"));
            continue;
        }
        match local_data_start(f, e) {
            Ok(ds) => {
                e.data_start = ds;
                if ds + e.packed > span_end {
                    problems.push(Problem::new("layout", &e.name, "its data runs into the next entry (overlapping or damaged)"));
                }
            }
            Err(x) => problems.push(Problem::new("layout", &e.name, &x.0)),
        }
    }
    problems
}
