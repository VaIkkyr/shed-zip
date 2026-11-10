use crate::extract::{create_file, ExtractReport, Progress, TestReport, STOPPED};
use crate::index::{read_at, Mtime, Problem};
use crate::names::{collisions, safe_parts};
use crate::pack::{self, collect, Report};
use crate::wintime::system_time;
use crate::{err, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, FileTimes};
use std::io::{Read, Write};
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{mpsc, Condvar, Mutex};

pub const MAGIC: &[u8; 8] = b"SZIPFAST";
const END: &[u8; 4] = b"SZFE";
const VERSION: u32 = 1;
pub const CHUNK: u64 = 16 << 20;
const HEAD: u64 = 16;
const FOOT: u64 = 32;
const DEDUP_MIN: u64 = 4096;

pub fn is_fast(head: &[u8]) -> bool {
    head.starts_with(MAGIC)
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atime: u64,
    pub attrs: u32,
    pub crc: u32,
    pub at: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Chunk {
    pub offset: u64,
    pub packed: u32,
    pub stored: bool,
}

pub struct Opened {
    pub size: u64,
    pub raw: u64,
    pub entries: Vec<Entry>,
    pub chunks: Vec<Chunk>,
    pub parts: Vec<Vec<String>>,
    pub problems: Vec<Problem>,
}

impl Opened {
    pub fn files(&self) -> u64 {
        self.entries.iter().filter(|e| !e.is_dir).count() as u64
    }

    pub fn unpacked(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }

    pub fn raw_len(&self, k: usize) -> usize {
        (self.raw - k as u64 * CHUNK).min(CHUNK) as usize
    }

    pub fn packed_of(&self, e: &Entry) -> u64 {
        if e.size == 0 || self.raw == 0 {
            return 0;
        }
        let total: u64 = self.chunks.iter().map(|c| c.packed as u64).sum();
        (total as u128 * e.size as u128 / self.raw as u128) as u64
    }

    pub fn chunks_of(&self, e: &Entry) -> std::ops::RangeInclusive<usize> {
        let first = (e.at / CHUNK) as usize;
        let last = ((e.at + e.size.max(1) - 1) / CHUNK) as usize;
        first..=last
    }

    pub fn decode(&self, file: &File, k: usize) -> Result<Vec<u8>> {
        let c = self.chunks[k];
        let packed = read_at(file, c.offset, c.packed as usize)?;
        let raw = self.raw_len(k);
        if c.stored {
            if packed.len() != raw {
                return Err(err("a stored chunk has the wrong length"));
            }
            return Ok(packed);
        }
        let out = zstd::bulk::decompress(&packed, raw).map_err(|e| err(format!("a chunk is damaged ({e})")))?;
        if out.len() != raw {
            return Err(err("a chunk decoded to the wrong length"));
        }
        Ok(out)
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let s = self.b.get(self.at..self.at + n).ok_or_else(|| err("the index is cut short"))?;
        self.at += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}

pub fn open(path: &Path) -> Result<Opened> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    if size < HEAD + FOOT {
        return Err(err("the archive is too short"));
    }
    let head = read_at(&file, 0, HEAD as usize)?;
    if !is_fast(&head) {
        return Err(err("not an S-Zip archive"));
    }
    if u32::from_le_bytes(head[8..12].try_into().unwrap()) > VERSION {
        return Err(err("made by a newer S-Zip: update S-Zip to open it"));
    }
    let foot = read_at(&file, size - FOOT, FOOT as usize)?;
    if &foot[28..32] != END {
        return Err(err("the archive's end is missing (a cut or damaged archive)"));
    }
    let mut c = Cursor { b: &foot, at: 0 };
    let (index_at, index_len, index_raw, index_crc) = (c.u64()?, c.u64()?, c.u64()?, c.u32()?);
    if index_at.checked_add(index_len).is_none_or(|e| e > size - FOOT) || index_raw > 1 << 32 {
        return Err(err("the archive's index is out of place"));
    }
    let packed = read_at(&file, index_at, index_len as usize)?;
    if crc32fast::hash(&packed) != index_crc {
        return Err(err("the archive's index is damaged (its checksum does not match)"));
    }
    let raw = zstd::bulk::decompress(&packed, index_raw as usize).map_err(|e| err(format!("the archive's index is damaged ({e})")))?;
    let mut c = Cursor { b: &raw, at: 0 };
    let total = c.u64()?;
    let n = c.u32()? as usize;
    let mut chunks = Vec::with_capacity(n);
    for _ in 0..n {
        chunks.push(Chunk { offset: c.u64()?, packed: c.u32()?, stored: c.u8()? == 1 });
    }
    if n as u64 != total.div_ceil(CHUNK) {
        return Err(err("the archive's chunk table does not match its data"));
    }
    let m = c.u32()? as usize;
    let mut entries = Vec::with_capacity(m);
    for _ in 0..m {
        let len = c.u32()? as usize;
        let name = String::from_utf8(c.take(len)?.to_vec()).map_err(|_| err("a name in the index is not valid text"))?;
        entries.push(Entry { name, is_dir: c.u8()? == 1, size: c.u64()?, mtime: c.u64()?, ctime: c.u64()?, atime: c.u64()?, attrs: c.u32()?, crc: c.u32()?, at: c.u64()? });
    }
    let mut problems = Vec::new();
    let mut parts = Vec::with_capacity(m);
    for e in &entries {
        match safe_parts(&e.name) {
            Ok(p) => parts.push(p),
            Err(why) => {
                problems.push(Problem::new("name", &e.name, why));
                parts.push(Vec::new());
            }
        }
        if !e.is_dir && e.size > 0 && e.at.checked_add(e.size).is_none_or(|end| end > total) {
            problems.push(Problem::new("layout", &e.name, "points past the archive's data"));
        }
    }
    problems.extend(collisions(entries.iter().zip(&parts).map(|(e, p)| (e.name.as_str(), p.as_slice(), e.is_dir))));
    Ok(Opened { size, raw: total, entries, chunks, parts, problems })
}

fn ext(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    base.rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default()
}

fn hash_file(p: &Path) -> Option<[u8; 32]> {
    let mut f = File::open(p).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().into())
}

fn duplicates(items: &[pack::Item], files: &[usize], threads: usize) -> Vec<Option<usize>> {
    let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
    for &i in files {
        if items[i].size >= DEDUP_MIN {
            by_size.entry(items[i].size).or_default().push(i);
        }
    }
    let cands: Vec<usize> = by_size.into_values().filter(|v| v.len() > 1).flatten().collect();
    let mut dup = vec![None; items.len()];
    if cands.is_empty() {
        return dup;
    }
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads.max(1)).build();
    let hashes: Vec<(usize, Option<[u8; 32]>)> = match pool {
        Ok(p) => p.install(|| cands.par_iter().map(|&i| (i, hash_file(&items[i].path))).collect()),
        Err(_) => cands.iter().map(|&i| (i, hash_file(&items[i].path))).collect(),
    };
    let mut first: HashMap<(u64, [u8; 32]), usize> = HashMap::new();
    let order: HashMap<usize, usize> = files.iter().enumerate().map(|(n, &i)| (i, n)).collect();
    let mut sorted = hashes;
    sorted.sort_by_key(|(i, _)| order[i]);
    for (i, h) in sorted {
        if let Some(h) = h {
            match first.get(&(items[i].size, h)) {
                Some(&f) => dup[i] = Some(f),
                None => {
                    first.insert((items[i].size, h), i);
                }
            }
        }
    }
    dup
}

fn worth_compressing(data: &[u8]) -> bool {
    let step = (data.len() / 3).max(1);
    data.chunks(1 << 20).step_by((step >> 20).max(1)).take(3).any(|seg| match zstd::bulk::compress(seg, 1) {
        Ok(z) => (z.len() as u64) * 100 < seg.len() as u64 * 98,
        Err(_) => true,
    })
}

fn pack_chunk(data: &[u8], level: i32) -> Result<(Vec<u8>, bool)> {
    if !worth_compressing(data) {
        return Ok((data.to_vec(), true));
    }
    let mut c = zstd::bulk::Compressor::new(level).map_err(|e| err(e.to_string()))?;
    c.set_parameter(zstd::stream::raw::CParameter::WindowLog(24)).map_err(|e| err(e.to_string()))?;
    let z = c.compress(data).map_err(|e| err(e.to_string()))?;
    if z.len() >= data.len() {
        return Ok((data.to_vec(), true));
    }
    Ok((z, false))
}

struct Flight {
    n: Mutex<usize>,
    cv: Condvar,
    cap: usize,
}

impl Flight {
    fn take(&self, stop: &AtomicBool) {
        let mut n = self.n.lock().unwrap();
        while *n >= self.cap && !stop.load(Relaxed) {
            n = self.cv.wait_timeout(n, std::time::Duration::from_millis(100)).unwrap().0;
        }
        *n += 1;
    }
    fn give(&self) {
        *self.n.lock().unwrap() -= 1;
        self.cv.notify_all();
    }
}

pub fn create(archive: &Path, sources: &[PathBuf], level: i32, threads: usize, stop: &AtomicBool, progress: &pack::Progress) -> Result<Report> {
    let archive = std::path::absolute(archive)?;
    if archive.exists() {
        return Err(err(format!("\"{}\" already exists: pick another name", archive.display())));
    }
    let items = collect(sources, &[archive.clone()])?;
    if items.is_empty() {
        return Err(err("there is nothing to compress"));
    }
    let f = File::options().write(true).create_new(true).open(&archive)?;
    let r = write_all(&f, &items, level, threads.max(1), stop, progress);
    drop(f);
    match r {
        Ok(bytes_out) => Ok(Report {
            files: items.iter().filter(|i| !i.is_dir).count(),
            folders: items.iter().filter(|i| i.is_dir).count(),
            bytes_in: items.iter().map(|i| i.size).sum(),
            bytes_out,
        }),
        Err(e) => {
            let _ = crate::fsx::remove_retry(&archive);
            Err(e)
        }
    }
}

fn write_all(f: &File, items: &[pack::Item], level: i32, threads: usize, stop: &AtomicBool, progress: &pack::Progress) -> Result<u64> {
    let mut files: Vec<usize> = (0..items.len()).filter(|&i| !items[i].is_dir && items[i].size > 0).collect();
    files.sort_by(|&a, &b| ext(&items[a].name).cmp(&ext(&items[b].name)).then_with(|| items[a].name.cmp(&items[b].name)));
    let dup = duplicates(items, &files, threads);
    let mut at = vec![0u64; items.len()];
    let mut total = 0u64;
    let unique: Vec<usize> = files.iter().copied().filter(|&i| dup[i].is_none()).collect();
    for &i in &unique {
        at[i] = total;
        total += items[i].size;
    }
    let mut head = Vec::with_capacity(HEAD as usize);
    head.extend_from_slice(MAGIC);
    head.extend_from_slice(&VERSION.to_le_bytes());
    head.extend_from_slice(&0u32.to_le_bytes());
    f.seek_write(&head, 0)?;
    let mut crcs = vec![0u32; items.len()];
    let failed: Mutex<Option<String>> = Mutex::new(None);
    let fail = |e: String| {
        let mut g = failed.lock().unwrap();
        if g.is_none() {
            *g = Some(e);
        }
    };
    let flight = Flight { n: Mutex::new(0), cv: Condvar::new(), cap: threads * 2 + 2 };
    let (work_tx, work_rx) = mpsc::channel::<(usize, Vec<u8>)>();
    let work_rx = Mutex::new(work_rx);
    let (done_tx, done_rx) = mpsc::channel::<(usize, u64, Result<(Vec<u8>, bool)>)>();
    let table = std::thread::scope(|s| -> Result<Vec<Chunk>> {
        for _ in 0..threads {
            let (work_rx, done_tx) = (&work_rx, done_tx.clone());
            s.spawn(move || loop {
                let job = work_rx.lock().unwrap().recv();
                let Ok((seq, data)) = job else { break };
                let len = data.len() as u64;
                let out = if stop.load(Relaxed) { Err(err(STOPPED)) } else { pack_chunk(&data, level) };
                progress.bytes_in.fetch_add(len, Relaxed);
                if done_tx.send((seq, len, out)).is_err() {
                    break;
                }
            });
        }
        drop(done_tx);
        let (flight, fail) = (&flight, &fail);
        let writer = s.spawn(move || -> Vec<Chunk> {
            let mut pending = std::collections::BTreeMap::new();
            let (mut next, mut pos) = (0usize, HEAD);
            let mut table = Vec::new();
            for (seq, _len, out) in done_rx {
                pending.insert(seq, out);
                while let Some(out) = pending.remove(&next) {
                    match out {
                        Ok((bytes, stored)) => {
                            if let Err(e) = f.seek_write(&bytes, pos).and_then(|n| if n == bytes.len() { Ok(()) } else { crate::fsx::write_all_at(f, &bytes[n..], pos + n as u64) }) {
                                fail(e.to_string());
                            }
                            table.push(Chunk { offset: pos, packed: bytes.len() as u32, stored });
                            pos += bytes.len() as u64;
                            progress.bytes_out.fetch_add(bytes.len() as u64, Relaxed);
                        }
                        Err(e) => fail(e.0),
                    }
                    next += 1;
                    flight.give();
                }
            }
            table
        });
        let mut seq = 0usize;
        let mut cur: Vec<u8> = Vec::with_capacity(CHUNK as usize);
        let mut buf = vec![0u8; 1 << 20];
        let send = |cur: &mut Vec<u8>, seq: &mut usize| -> Result<()> {
            flight.take(stop);
            let data = std::mem::replace(cur, Vec::with_capacity(CHUNK as usize));
            work_tx.send((*seq, data)).map_err(|_| err("the compressors stopped"))?;
            *seq += 1;
            Ok(())
        };
        let read = (|| -> Result<()> {
            for &i in &unique {
                if stop.load(Relaxed) {
                    return Err(err(STOPPED));
                }
                if failed.lock().unwrap().is_some() {
                    return Ok(());
                }
                let it = &items[i];
                let mut src = File::open(&it.path).map_err(|e| err(format!("cannot read \"{}\": {e}", it.path.display())))?;
                let mut h = crc32fast::Hasher::new();
                let mut left = it.size;
                while left > 0 {
                    let want = buf.len().min(left as usize);
                    let n = src.read(&mut buf[..want]).map_err(|e| err(format!("cannot read \"{}\": {e}", it.path.display())))?;
                    if n == 0 {
                        return Err(err(format!("\"{}\" got shorter while it was read", it.path.display())));
                    }
                    h.update(&buf[..n]);
                    let mut rest = &buf[..n];
                    while !rest.is_empty() {
                        let room = CHUNK as usize - cur.len();
                        let take = room.min(rest.len());
                        cur.extend_from_slice(&rest[..take]);
                        rest = &rest[take..];
                        if cur.len() == CHUNK as usize {
                            send(&mut cur, &mut seq)?;
                        }
                    }
                    left -= n as u64;
                }
                crcs[i] = h.finalize();
                progress.files.fetch_add(1, Relaxed);
            }
            if !cur.is_empty() {
                send(&mut cur, &mut seq)?;
            }
            Ok(())
        })();
        drop(work_tx);
        let table = writer.join().map_err(|_| err("the archive writer stopped"))?;
        read?;
        Ok(table)
    })?;
    if stop.load(Relaxed) {
        return Err(err(STOPPED));
    }
    if let Some(e) = failed.into_inner().unwrap() {
        return Err(err(e));
    }
    for &i in &files {
        if let Some(o) = dup[i] {
            at[i] = at[o];
            crcs[i] = crcs[o];
            progress.files.fetch_add(1, Relaxed);
        }
    }
    let mut idx = Vec::new();
    idx.extend_from_slice(&total.to_le_bytes());
    idx.extend_from_slice(&(table.len() as u32).to_le_bytes());
    for c in &table {
        idx.extend_from_slice(&c.offset.to_le_bytes());
        idx.extend_from_slice(&c.packed.to_le_bytes());
        idx.push(c.stored as u8);
    }
    let listed: Vec<usize> = (0..items.len()).collect();
    idx.extend_from_slice(&(listed.len() as u32).to_le_bytes());
    for &i in &listed {
        let it = &items[i];
        let name = it.name.trim_end_matches('/');
        idx.extend_from_slice(&(name.len() as u32).to_le_bytes());
        idx.extend_from_slice(name.as_bytes());
        idx.push(it.is_dir as u8);
        idx.extend_from_slice(&(if it.is_dir { 0 } else { it.size }).to_le_bytes());
        for t in [it.mtime, it.ctime, it.atime] {
            idx.extend_from_slice(&t.to_le_bytes());
        }
        idx.extend_from_slice(&it.attrs.to_le_bytes());
        idx.extend_from_slice(&crcs[i].to_le_bytes());
        idx.extend_from_slice(&at[i].to_le_bytes());
    }
    let packed = zstd::bulk::compress(&idx, 19).map_err(|e| err(e.to_string()))?;
    let end = table.last().map(|c| c.offset + c.packed as u64).unwrap_or(HEAD);
    crate::fsx::write_all_at(f, &packed, end)?;
    let mut foot = Vec::with_capacity(FOOT as usize);
    foot.extend_from_slice(&end.to_le_bytes());
    foot.extend_from_slice(&(packed.len() as u64).to_le_bytes());
    foot.extend_from_slice(&(idx.len() as u64).to_le_bytes());
    foot.extend_from_slice(&crc32fast::hash(&packed).to_le_bytes());
    foot.extend_from_slice(END);
    let total_len = end + packed.len() as u64 + FOOT;
    crate::fsx::write_all_at(f, &foot, end + packed.len() as u64)?;
    f.set_len(total_len)?;
    f.sync_all()?;
    Ok(total_len)
}

fn target(out: &Path, parts: &[String]) -> PathBuf {
    let mut p = out.to_path_buf();
    for part in parts {
        p.push(part);
    }
    p
}

fn set_times(w: &File, e: &Entry) -> std::io::Result<()> {
    use std::os::windows::fs::FileTimesExt;
    let mut t = FileTimes::new();
    if let Some(m) = (e.mtime > 0).then(|| system_time(Mtime::FileTime(e.mtime))).flatten() {
        t = t.set_modified(m);
    }
    if let Some(c) = (e.ctime > 0).then(|| system_time(Mtime::FileTime(e.ctime))).flatten() {
        t = t.set_created(c);
    }
    w.set_times(t)
}

fn pool(threads: usize) -> Result<rayon::ThreadPool> {
    rayon::ThreadPoolBuilder::new().num_threads(threads.max(1)).build().map_err(|e| err(e.to_string()))
}

fn by_chunk(o: &Opened) -> Vec<Vec<usize>> {
    let mut v = vec![Vec::new(); o.chunks.len()];
    for (i, e) in o.entries.iter().enumerate() {
        if !e.is_dir && e.size > 0 {
            for k in o.chunks_of(e) {
                v[k].push(i);
            }
        }
    }
    v
}

fn slice<'a>(o: &Opened, e: &Entry, k: usize, data: &'a [u8]) -> (u64, &'a [u8]) {
    let base = k as u64 * CHUNK;
    let from = e.at.max(base);
    let to = (e.at + e.size).min(base + o.raw_len(k) as u64);
    (from - e.at, &data[(from - base) as usize..(to - base) as usize])
}

fn crc_check(o: &Opened, parts: &Mutex<HashMap<usize, Vec<(usize, crc32fast::Hasher)>>>, i: usize) -> bool {
    let e = &o.entries[i];
    let mut list = parts.lock().unwrap().remove(&i).unwrap_or_default();
    list.sort_by_key(|(k, _)| *k);
    let mut it = list.into_iter();
    let Some((_, mut h)) = it.next() else { return false };
    for (_, x) in it {
        h.combine(&x);
    }
    h.finalize() == e.crc
}

pub fn test(archive: &Path, o: &Opened, threads: usize, progress: &Progress, stop: &AtomicBool) -> Result<TestReport> {
    let lists = by_chunk(o);
    let parts: Mutex<HashMap<usize, Vec<(usize, crc32fast::Hasher)>>> = Mutex::new(HashMap::new());
    let problems: Mutex<Vec<String>> = Mutex::new(o.problems.iter().map(|p| format!("{}: {}", p.name, p.error)).collect());
    pool(threads)?.install(|| {
        (0..o.chunks.len()).into_par_iter().for_each_init(
            || File::open(archive),
            |file, k| {
                if stop.load(Relaxed) {
                    return;
                }
                let data = match file.as_ref().map_err(|e| err(e.to_string())).and_then(|f| o.decode(f, k)) {
                    Ok(d) => d,
                    Err(e) => return problems.lock().unwrap().push(format!("chunk {k}: {}", e.0)),
                };
                for &i in &lists[k] {
                    let (_, s) = slice(o, &o.entries[i], k, &data);
                    let mut h = crc32fast::Hasher::new();
                    h.update(s);
                    parts.lock().unwrap().entry(i).or_default().push((k, h));
                    progress.bytes.fetch_add(s.len() as u64, Relaxed);
                }
            },
        )
    });
    if stop.load(Relaxed) {
        return Err(err(STOPPED));
    }
    let mut problems = problems.into_inner().unwrap();
    let files: Vec<usize> = (0..o.entries.len()).filter(|&i| !o.entries[i].is_dir).collect();
    for &i in &files {
        let e = &o.entries[i];
        let ok = if e.size == 0 { e.crc == 0 } else { crc_check(o, &parts, i) };
        if !ok {
            problems.push(format!("{}: damaged (CRC does not match)", e.name));
        }
        progress.files.fetch_add(1, Relaxed);
    }
    Ok(TestReport { files: files.len() as u64, bytes: o.unpacked(), problems })
}

pub fn extract_to(archive: &Path, o: &Opened, out: &Path, threads: usize, progress: &Progress, stop: &AtomicBool) -> Result<ExtractReport> {
    if !o.problems.is_empty() {
        let list: Vec<String> = o.problems.iter().take(10).map(|p| format!("  {}: {}", p.name, p.error)).collect();
        return Err(err(format!("the archive cannot be extracted safely ({} problems):\n{}", o.problems.len(), list.join("\n"))));
    }
    if out.exists() && fs::read_dir(out)?.next().is_some() {
        return Err(err(format!("the output folder is not empty: {}", out.display())));
    }
    fs::create_dir_all(out)?;
    let mut dirs = BTreeSet::new();
    for (e, parts) in o.entries.iter().zip(&o.parts) {
        if e.is_dir {
            dirs.insert(target(out, parts));
        } else if parts.len() > 1 {
            dirs.insert(target(out, &parts[..parts.len() - 1]));
        }
    }
    for d in &dirs {
        fs::create_dir_all(d)?;
    }
    let mut spanning: HashMap<usize, File> = HashMap::new();
    for (i, e) in o.entries.iter().enumerate() {
        if e.is_dir {
            continue;
        }
        let t = target(out, &o.parts[i]);
        if e.size == 0 {
            let w = create_file(&t)?;
            set_times(&w, e)?;
            progress.files.fetch_add(1, Relaxed);
        } else if o.chunks_of(e).count() > 1 {
            let w = create_file(&t)?;
            w.set_len(e.size)?;
            spanning.insert(i, w);
        }
    }
    let lists = by_chunk(o);
    let parts: Mutex<HashMap<usize, Vec<(usize, crc32fast::Hasher)>>> = Mutex::new(HashMap::new());
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let fail = |name: &str, why: String| failures.lock().unwrap().push(format!("{name}: {why}"));
    pool(threads)?.install(|| {
        (0..o.chunks.len()).into_par_iter().for_each_init(
            || File::open(archive),
            |file, k| {
                if stop.load(Relaxed) {
                    return;
                }
                let data = match file.as_ref().map_err(|e| err(e.to_string())).and_then(|f| o.decode(f, k)) {
                    Ok(d) => d,
                    Err(e) => return fail(&format!("chunk {k}"), e.0),
                };
                for &i in &lists[k] {
                    let e = &o.entries[i];
                    let (pos, s) = slice(o, e, k, &data);
                    if let Some(w) = spanning.get(&i) {
                        let mut h = crc32fast::Hasher::new();
                        h.update(s);
                        if let Err(x) = crate::fsx::write_all_at(w, s, pos) {
                            fail(&e.name, x.to_string());
                        }
                        parts.lock().unwrap().entry(i).or_default().push((k, h));
                        progress.bytes.fetch_add(s.len() as u64, Relaxed);
                        continue;
                    }
                    if crc32fast::hash(s) != e.crc {
                        fail(&e.name, "damaged (CRC does not match)".into());
                        continue;
                    }
                    let t = target(out, &o.parts[i]);
                    let r = (|| -> std::io::Result<()> {
                        let mut w = create_file(&t)?;
                        w.write_all(s)?;
                        set_times(&w, e)
                    })();
                    match r {
                        Ok(()) => {
                            progress.files.fetch_add(1, Relaxed);
                            progress.bytes.fetch_add(e.size, Relaxed);
                        }
                        Err(x) => {
                            let _ = fs::remove_file(&t);
                            fail(&e.name, x.to_string());
                        }
                    }
                }
            },
        )
    });
    if stop.load(Relaxed) {
        return Err(err(STOPPED));
    }
    for (i, w) in spanning {
        let e = &o.entries[i];
        if !crc_check(o, &parts, i) {
            fail(&e.name, "damaged (CRC does not match)".into());
            continue;
        }
        if let Err(x) = set_times(&w, e) {
            fail(&e.name, x.to_string());
        }
        progress.files.fetch_add(1, Relaxed);
    }
    let failures = failures.into_inner().unwrap();
    if !failures.is_empty() {
        return Err(err(format!("{} files could not be extracted:\n  {}", failures.len(), failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n  "))));
    }
    Ok(ExtractReport { files: o.files(), bytes: o.unpacked() })
}
