use crate::crash::crash_point;
use crate::fsx::{remove_retry, write_all_at};
use crate::wintime::dos_from_filetime;
use crate::zipwrite::build_tail;
use crate::{err, Error, Result};
use flate2::{Compress, Compression, FlushCompress, Status};
use rayon::prelude::*;
use std::fs::{self, File};
use std::os::windows::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

pub const NEW_SUFFIX: &str = ".shedzip-new";
const DICT: usize = 32 * 1024;
const REPARSE_POINT: u32 = 0x400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Store,
    Deflate(u32),
    Zstd(i32),
}

impl Method {
    fn code(self) -> u16 {
        match self {
            Method::Store => 0,
            Method::Deflate(_) => 8,
            Method::Zstd(_) => 93,
        }
    }

    fn needed(self) -> u16 {
        match self {
            Method::Zstd(_) => 63,
            _ => 20,
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Item {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: u64,
    pub atime: u64,
    pub ctime: u64,
    pub attrs: u32,
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| p.to_string_lossy().into_owned())
}

fn item(path: &Path, name: String, md: &fs::Metadata) -> Item {
    Item {
        path: path.to_path_buf(),
        name,
        is_dir: md.is_dir(),
        size: if md.is_dir() { 0 } else { md.len() },
        mtime: md.last_write_time(),
        atime: md.last_access_time(),
        ctime: md.creation_time(),
        attrs: md.file_attributes(),
    }
}

fn same(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

fn walk(dir: &Path, prefix: &str, items: &mut Vec<Item>, exclude: &[PathBuf]) -> Result<()> {
    let mut kids: Vec<fs::DirEntry> = fs::read_dir(dir).map_err(|e| err(format!("cannot read \"{}\": {e}", dir.display())))?.filter_map(|d| d.ok()).collect();
    kids.sort_by_key(|d| d.file_name().to_string_lossy().to_lowercase());
    for d in kids {
        let path = d.path();
        if exclude.iter().any(|x| same(x, &path)) {
            continue;
        }
        let md = fs::metadata(&path).map_err(|e| err(format!("cannot read \"{}\": {e}", path.display())))?;
        let name = format!("{prefix}{}", file_name(&path));
        if md.is_dir() {
            if fs::symlink_metadata(&path).map(|m| m.file_attributes() & REPARSE_POINT != 0).unwrap_or(false) {
                continue;
            }
            items.push(item(&path, format!("{name}/"), &md));
            walk(&path, &format!("{name}/"), items, exclude)?;
        } else {
            items.push(item(&path, name, &md));
        }
    }
    Ok(())
}

pub fn collect(sources: &[PathBuf], exclude: &[PathBuf]) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    for src in sources {
        let s = src.to_string_lossy();
        let (base, contents) = match s.strip_suffix("\\*").or_else(|| s.strip_suffix("/*")) {
            Some(b) => (PathBuf::from(b), true),
            None => (src.clone(), false),
        };
        let base = std::path::absolute(&base)?;
        let md = fs::metadata(&base).map_err(|e| err(format!("cannot read \"{}\": {e}", base.display())))?;
        if md.is_dir() {
            let prefix = if contents { String::new() } else { format!("{}/", file_name(&base)) };
            if !contents {
                items.push(item(&base, prefix.clone(), &md));
            }
            walk(&base, &prefix, &mut items, exclude)?;
        } else if !exclude.iter().any(|x| same(x, &base)) {
            items.push(item(&base, file_name(&base), &md));
        }
    }
    let mut seen = std::collections::HashSet::new();
    for it in &items {
        if !seen.insert(it.name.to_lowercase()) {
            return Err(err(format!("two sources would both be stored as \"{}\"", it.name)));
        }
    }
    Ok(items)
}

pub struct Options {
    pub method: Method,
    pub threads: usize,
    pub chunk: u64,
}

impl Options {
    pub fn chunk_from_env(default: u64) -> u64 {
        std::env::var("SHEDZIP_TEST_CHUNK").ok().and_then(|v| v.parse().ok()).filter(|&n| n >= 4096).unwrap_or(default)
    }
}

#[derive(Default)]
pub struct Progress {
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub files: AtomicU64,
}

struct Unit {
    item: usize,
    index: u64,
    offset: u64,
    len: usize,
    last: bool,
}

struct Packed {
    data: Vec<u8>,
    crc: crc32fast::Hasher,
    raw: u64,
    stored: bool,
}

#[derive(Default)]
struct Workspace {
    zstd: Option<zstd::bulk::Compressor<'static>>,
}

fn read_exact_at(f: &File, buf: &mut [u8], mut pos: u64) -> std::io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = f.seek_read(&mut buf[off..], pos)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "it got shorter while being read"));
        }
        off += n;
        pos += n as u64;
    }
    Ok(())
}

fn deflate_chunk(raw: &[u8], dict: &[u8], level: u32, last: bool) -> Result<Vec<u8>> {
    let mut c = Compress::new(Compression::new(level), false);
    if !dict.is_empty() {
        c.set_dictionary(dict).map_err(|e| err(format!("deflate: {e}")))?;
    }
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 16 + 1024);
    let flush = if last { FlushCompress::Finish } else { FlushCompress::Sync };
    loop {
        let used = c.total_in() as usize;
        let status = c.compress_vec(&raw[used..], &mut out, flush).map_err(|e| err(format!("deflate: {e}")))?;
        let all_in = c.total_in() as usize == raw.len();
        if last && status == Status::StreamEnd {
            break;
        }
        if !last && all_in && out.len() < out.capacity() {
            break;
        }
        if out.len() == out.capacity() {
            out.reserve(out.capacity() / 2 + 4096);
        }
    }
    Ok(out)
}

fn pack_unit(it: &Item, u: &Unit, m: Method, ws: &mut Workspace) -> Result<Packed> {
    let named = |e: std::io::Error| err(format!("\"{}\": {e}", it.path.display()));
    let f = File::open(&it.path).map_err(named)?;
    let mut raw = vec![0u8; u.len];
    read_exact_at(&f, &mut raw, u.offset).map_err(named)?;
    let mut crc = crc32fast::Hasher::new();
    crc.update(&raw);
    let whole = u.index == 0 && u.last;
    let data = match m {
        Method::Store => return Ok(Packed { data: raw, crc, raw: u.len as u64, stored: false }),
        Method::Deflate(level) => {
            let mut dict = Vec::new();
            if u.index > 0 {
                let d = (u.offset as usize).min(DICT);
                dict = vec![0u8; d];
                read_exact_at(&f, &mut dict, u.offset - d as u64).map_err(named)?;
            }
            let out = deflate_chunk(&raw, &dict, level, u.last)?;
            if out.len() > raw.len() + 64 { deflate_chunk(&raw, &[], 0, u.last)? } else { out }
        }
        Method::Zstd(level) => {
            if ws.zstd.is_none() {
                ws.zstd = Some(zstd::bulk::Compressor::new(level)?);
            }
            ws.zstd.as_mut().unwrap().compress(&raw).map_err(|e| err(format!("zstd: {e}")))?
        }
    };
    if whole && data.len() >= raw.len() {
        return Ok(Packed { data: raw, crc, raw: u.len as u64, stored: true });
    }
    Ok(Packed { data, crc, raw: u.len as u64, stored: false })
}

fn ntfs_extra(it: &Item) -> Vec<u8> {
    let mut x = Vec::with_capacity(36);
    x.extend_from_slice(&0x000au16.to_le_bytes());
    x.extend_from_slice(&32u16.to_le_bytes());
    x.extend_from_slice(&0u32.to_le_bytes());
    x.extend_from_slice(&1u16.to_le_bytes());
    x.extend_from_slice(&24u16.to_le_bytes());
    for t in [it.mtime, it.atime, it.ctime] {
        x.extend_from_slice(&t.to_le_bytes());
    }
    x
}

fn zip64_extra(values: &[u64]) -> Vec<u8> {
    let mut x = Vec::with_capacity(4 + 8 * values.len());
    x.extend_from_slice(&1u16.to_le_bytes());
    x.extend_from_slice(&((8 * values.len()) as u16).to_le_bytes());
    for v in values {
        x.extend_from_slice(&v.to_le_bytes());
    }
    x
}

const ZIP64_LOCAL: u64 = 0xF000_0000;

struct Head {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    needed: u16,
    time: u16,
    date: u16,
    ntfs: Vec<u8>,
    attrs: u32,
    zip64_local: bool,
}

fn head(it: &Item, m: Method) -> Head {
    let name = it.name.as_bytes().to_vec();
    let flags = if it.name.is_ascii() { 0 } else { 0x800 };
    let method = if it.is_dir || it.size == 0 { Method::Store } else { m };
    let zip64_local = it.size >= ZIP64_LOCAL;
    let (time, date) = dos_from_filetime(it.mtime);
    let needed = method.needed().max(if zip64_local { 45 } else { 20 });
    let attrs = (it.attrs & 0x37) | if it.is_dir { 0x10 } else { 0 };
    Head { name, flags, method: method.code(), needed, time, date, ntfs: ntfs_extra(it), attrs, zip64_local }
}

fn local_header(h: &Head) -> Vec<u8> {
    let mut extra = Vec::new();
    if h.zip64_local {
        extra.extend(zip64_extra(&[0, 0]));
    }
    extra.extend_from_slice(&h.ntfs);
    let mut b = Vec::with_capacity(30 + h.name.len() + extra.len());
    b.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    b.extend_from_slice(&h.needed.to_le_bytes());
    b.extend_from_slice(&h.flags.to_le_bytes());
    b.extend_from_slice(&h.method.to_le_bytes());
    b.extend_from_slice(&h.time.to_le_bytes());
    b.extend_from_slice(&h.date.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    let size_field = if h.zip64_local { 0xffff_ffffu32 } else { 0 };
    b.extend_from_slice(&size_field.to_le_bytes());
    b.extend_from_slice(&size_field.to_le_bytes());
    b.extend_from_slice(&(h.name.len() as u16).to_le_bytes());
    b.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    b.extend_from_slice(&h.name);
    b.extend_from_slice(&extra);
    b
}

fn central_record(h: &Head, crc: u32, packed: u64, size: u64, lho: u64) -> Vec<u8> {
    let mut z = Vec::new();
    if size >= 0xffff_ffff {
        z.push(size);
    }
    if packed >= 0xffff_ffff {
        z.push(packed);
    }
    if lho >= 0xffff_ffff {
        z.push(lho);
    }
    let mut extra = if z.is_empty() { Vec::new() } else { zip64_extra(&z) };
    extra.extend_from_slice(&h.ntfs);
    let needed = h.needed.max(if z.is_empty() { 0 } else { 45 });
    let cap = |v: u64| if v >= 0xffff_ffff { 0xffff_ffffu32 } else { v as u32 };
    let mut b = Vec::with_capacity(46 + h.name.len() + extra.len());
    b.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    b.extend_from_slice(&63u16.to_le_bytes());
    b.extend_from_slice(&needed.to_le_bytes());
    b.extend_from_slice(&h.flags.to_le_bytes());
    b.extend_from_slice(&h.method.to_le_bytes());
    b.extend_from_slice(&h.time.to_le_bytes());
    b.extend_from_slice(&h.date.to_le_bytes());
    b.extend_from_slice(&crc.to_le_bytes());
    b.extend_from_slice(&cap(packed).to_le_bytes());
    b.extend_from_slice(&cap(size).to_le_bytes());
    b.extend_from_slice(&(h.name.len() as u16).to_le_bytes());
    b.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&h.attrs.to_le_bytes());
    b.extend_from_slice(&cap(lho).to_le_bytes());
    b.extend_from_slice(&h.name);
    b.extend_from_slice(&extra);
    b
}

struct Open {
    item: usize,
    head: Head,
    lho: u64,
    crc: crc32fast::Hasher,
    packed: u64,
    size: u64,
}

struct Writer<'a> {
    out: &'a File,
    items: &'a [Item],
    method: Method,
    pos: u64,
    next: usize,
    open: Option<Open>,
    records: Vec<Vec<u8>>,
}

impl Writer<'_> {
    fn catch_up(&mut self, k: usize) -> Result<()> {
        while self.next < k {
            let it = &self.items[self.next];
            let h = head(it, self.method);
            let lho = self.pos;
            let lh = local_header(&h);
            write_all_at(self.out, &lh, self.pos)?;
            self.pos += lh.len() as u64;
            self.records.push(central_record(&h, 0, 0, 0, lho));
            self.next += 1;
        }
        Ok(())
    }

    fn put(&mut self, u: &Unit, p: Packed) -> Result<()> {
        if u.index == 0 {
            self.catch_up(u.item)?;
            let it = &self.items[u.item];
            let mut h = head(it, self.method);
            if p.stored {
                h.method = 0;
                h.needed = if h.zip64_local { 45 } else { 20 };
            }
            let lho = self.pos;
            let lh = local_header(&h);
            write_all_at(self.out, &lh, self.pos)?;
            self.pos += lh.len() as u64;
            self.open = Some(Open { item: u.item, head: h, lho, crc: crc32fast::Hasher::new(), packed: 0, size: 0 });
            self.next = u.item + 1;
        }
        let o = self.open.as_mut().ok_or_else(|| err("a chunk came before its file's start"))?;
        write_all_at(self.out, &p.data, self.pos)?;
        self.pos += p.data.len() as u64;
        o.packed += p.data.len() as u64;
        o.size += p.raw;
        o.crc.combine(&p.crc);
        if u.last {
            let o = self.open.take().unwrap();
            let it = &self.items[o.item];
            if o.size != it.size {
                return Err(err(format!("\"{}\" changed size while it was being compressed", it.path.display())));
            }
            let crc = o.crc.finalize();
            write_all_at(self.out, &crc.to_le_bytes(), o.lho + 14)?;
            if o.head.zip64_local {
                let at = o.lho + 30 + o.head.name.len() as u64 + 4;
                write_all_at(self.out, &o.size.to_le_bytes(), at)?;
                write_all_at(self.out, &o.packed.to_le_bytes(), at + 8)?;
            } else {
                write_all_at(self.out, &(o.packed as u32).to_le_bytes(), o.lho + 18)?;
                write_all_at(self.out, &(o.size as u32).to_le_bytes(), o.lho + 22)?;
            }
            self.records.push(central_record(&o.head, crc, o.packed, o.size, o.lho));
        }
        Ok(())
    }
}

pub struct Written {
    pub end: u64,
    pub records: Vec<Vec<u8>>,
}

pub fn write_items(out: &File, start: u64, items: &[Item], o: &Options, pool: &rayon::ThreadPool, stop: &AtomicBool, progress: &Progress) -> Result<Written> {
    let mut units = Vec::new();
    for (k, it) in items.iter().enumerate() {
        if it.is_dir || it.size == 0 {
            continue;
        }
        let n = it.size.div_ceil(o.chunk);
        for i in 0..n {
            let offset = i * o.chunk;
            units.push(Unit { item: k, index: i, offset, len: (it.size - offset).min(o.chunk) as usize, last: i + 1 == n });
        }
    }
    let mut w = Writer { out, items, method: o.method, pos: start, next: 0, open: None, records: Vec::new() };
    let wave_units = o.threads.max(1) * 4;
    let wave_bytes = o.threads.max(1) as u64 * 8 * o.chunk.max(1 << 20);
    let mut i = 0;
    let mut first = true;
    while i < units.len() {
        if stop.load(Relaxed) {
            return Err(err("stopped as asked"));
        }
        let mut j = i;
        let mut bytes = 0u64;
        while j < units.len() && j - i < wave_units && (j == i || bytes + units[j].len as u64 <= wave_bytes) {
            bytes += units[j].len as u64;
            j += 1;
        }
        let method = o.method;
        let packed: Vec<Result<Packed>> = pool.install(|| units[i..j].par_iter().map_init(Workspace::default, |ws, u| pack_unit(&items[u.item], u, method, ws)).collect());
        for (u, p) in units[i..j].iter().zip(packed) {
            let p = p?;
            progress.bytes_in.fetch_add(p.raw, Relaxed);
            progress.bytes_out.fetch_add(p.data.len() as u64, Relaxed);
            if u.last {
                progress.files.fetch_add(1, Relaxed);
            }
            w.put(u, p)?;
            if first {
                first = false;
                crash_point("mid-append", None);
            }
        }
        i = j;
    }
    w.catch_up(items.len())?;
    Ok(Written { end: w.pos, records: w.records })
}

pub struct Report {
    pub files: usize,
    pub folders: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

pub fn create(archive: &Path, sources: &[PathBuf], o: &Options, stop: &AtomicBool, progress: &Progress) -> Result<Report> {
    let archive = std::path::absolute(archive)?;
    if archive.exists() {
        return Err(err(format!("\"{}\" already exists: pick another name (adding to an existing archive is not supported yet)", archive.display())));
    }
    let items = collect(sources, &[archive.clone(), with_suffix(&archive, ".shedzip-pack")])?;
    if items.is_empty() {
        return Err(err("there is nothing to compress"));
    }
    let pool = rayon::ThreadPoolBuilder::new().num_threads(o.threads.max(1)).build().map_err(|e| err(e.to_string()))?;
    let f = File::options().write(true).create_new(true).open(&archive)?;
    let result = (|| -> Result<u64> {
        let w = write_items(&f, 0, &items, o, &pool, stop, progress)?;
        let tail = build_tail(w.records.iter().map(|r| r.as_slice()), w.end, &[]);
        write_all_at(&f, &tail, w.end)?;
        f.set_len(w.end + tail.len() as u64)?;
        Ok(w.end + tail.len() as u64)
    })();
    drop(f);
    match result {
        Ok(bytes_out) => Ok(Report {
            files: items.iter().filter(|i| !i.is_dir).count(),
            folders: items.iter().filter(|i| i.is_dir).count(),
            bytes_in: items.iter().map(|i| i.size).sum(),
            bytes_out,
        }),
        Err(e) => {
            let _ = remove_retry(&archive);
            Err(e)
        }
    }
}

pub fn parse_method(name: &str, level: Option<i32>) -> std::result::Result<Method, Error> {
    match name {
        "store" | "copy" => Ok(Method::Store),
        "deflate" => Ok(Method::Deflate(level.unwrap_or(6).clamp(0, 9) as u32)),
        "zstd" => Ok(Method::Zstd(level.unwrap_or(3).clamp(1, 22))),
        m => Err(err(format!("unknown method {m}: use deflate, zstd or store"))),
    }
}
