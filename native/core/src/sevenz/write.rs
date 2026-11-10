use super::decode::{lzma2_dict, ID_BCJ, ID_COPY, ID_LZMA2};
use super::header::{build_header, build_start, put_streams, Coder, Folder, Item, K_ENCODED_HEADER, START_LEN};
use crate::fsx::{remove_retry, write_all_at};
use crate::pack::{self, collect, Progress, Report};
use crate::{err, Result};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{mpsc, Condvar, Mutex};

pub fn is_7z_name(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("szip") || e.eq_ignore_ascii_case("7z"))
}

pub struct Options {
    pub level: u32,
    pub threads: usize,
    pub block: u64,
}

impl Options {
    pub fn new(level: u32, threads: usize) -> Self {
        let block = std::env::var("SHEDZIP_TEST_BLOCK").ok().and_then(|v| v.parse().ok()).filter(|&n: &u64| n >= 1).unwrap_or(512 << 20);
        Options { level: level.min(9), threads: threads.max(1), block }
    }

    fn lzma2(&self) -> lzma_rust2::Lzma2Options {
        lzma_rust2::Lzma2Options::with_preset(self.level.clamp(1, 9))
    }

    fn piece(&self) -> u64 {
        if let Some(p) = std::env::var("SHEDZIP_TEST_PIECE").ok().and_then(|v| v.parse().ok()).filter(|&n: &u64| n >= 4096) {
            return p;
        }
        (sdk_dict(self.level.clamp(1, 9)) as u64 * 4).clamp(4 << 20, 256 << 20)
    }
}

fn is_exe(name: &str) -> bool {
    let low = name.to_lowercase();
    let ext = low.rsplit('.').next().unwrap_or("");
    low.contains('.') && matches!(ext, "exe" | "dll" | "sys" | "ocx" | "cpl" | "scr" | "efi" | "drv" | "ax" | "mui" | "pyd")
}

fn dict_prop(dict: u32) -> u8 {
    (0u8..=40).find(|b| lzma2_dict(&[*b]).map(|d| d >= dict).unwrap_or(false)).unwrap_or(40)
}

fn put_stored(out: &mut Vec<u8>, data: &[u8]) {
    for (i, c) in data.chunks(64 << 10).enumerate() {
        out.push(if i == 0 { 0x01 } else { 0x02 });
        out.extend_from_slice(&((c.len() - 1) as u16).to_be_bytes());
        out.extend_from_slice(c);
    }
}

pub mod prof {
    use std::sync::atomic::AtomicU64;
    pub static STORED: AtomicU64 = AtomicU64::new(0);
    pub static LZMA: AtomicU64 = AtomicU64::new(0);
    pub static LZMA_NS: AtomicU64 = AtomicU64::new(0);
    pub fn report() -> String {
        let g = |a: &AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
        format!("stored {} MB, LZMA {} MB in {:.1} s summed over threads ({:.1} MB/s per thread)", g(&STORED) >> 20, g(&LZMA) >> 20, g(&LZMA_NS) as f64 / 1e9, g(&LZMA) as f64 / 1048576.0 / (g(&LZMA_NS) as f64 / 1e9).max(0.001))
    }
}

struct Elapsed(std::time::Instant);

impl Drop for Elapsed {
    fn drop(&mut self) {
        prof::LZMA_NS.fetch_add(self.0.elapsed().as_nanos() as u64, Relaxed);
    }
}

fn compressible(seg: &[u8]) -> bool {
    match zstd::bulk::compress(seg, 1) {
        Ok(z) => (z.len() as u64) * 100 < seg.len() as u64 * 99,
        Err(_) => true,
    }
}

const SEGMENT: usize = 1 << 20;

fn lzma2_raw(data: &[u8], o: &lzma_rust2::Lzma2Options) -> Result<Vec<u8>> {
    use lzma_sdk_sys as sdk;
    let alloc = sdk::Allocator::default();
    unsafe {
        let mut props: sdk::CLzma2EncProps = std::mem::zeroed();
        sdk::Lzma2EncProps_Init(&mut props);
        props.lzmaProps.level = PRESET.with(|p| p.get()) as i32;
        props.lzmaProps.dictSize = sdk_dict(props.lzmaProps.level as u32);
        let _ = o;
        props.lzmaProps.numThreads = 1;
        props.numBlockThreads_Max = 1;
        props.numBlockThreads_Reduced = 1;
        props.numTotalThreads = 1;
        sdk::Lzma2EncProps_Normalize(&mut props);
        let enc = sdk::Lzma2Enc_Create(alloc.as_ref(), alloc.as_ref());
        if enc.is_null() {
            return Err(err("LZMA2: out of memory"));
        }
        let r = (|| {
            if sdk::Lzma2Enc_SetProps(enc, &props) != 0 {
                return Err(err("LZMA2: bad settings"));
            }
            sdk::Lzma2Enc_SetDataSize(enc, data.len() as u64);
            let mut out = vec![0u8; data.len() + data.len() / 32 + (1 << 16)];
            let mut size = out.len();
            let res = sdk::Lzma2Enc_Encode2(enc, std::ptr::null(), out.as_mut_ptr(), &mut size, std::ptr::null(), data.as_ptr(), data.len(), std::ptr::null());
            if res != 0 {
                return Err(err(format!("LZMA2: the encoder failed ({res})")));
            }
            out.truncate(size);
            if out.last() == Some(&0) {
                out.pop();
            }
            Ok(out)
        })();
        sdk::Lzma2Enc_Destroy(enc);
        r
    }
}
pub fn sdk_dict(level: u32) -> u32 {
    use lzma_sdk_sys as sdk;
    unsafe {
        let mut p: sdk::CLzmaEncProps = std::mem::zeroed();
        sdk::LzmaEncProps_Init(&mut p);
        p.level = level.clamp(1, 9) as i32;
        sdk::LzmaEncProps_Normalize(&mut p);
        p.dictSize
    }
}

thread_local! {
    static PRESET: std::cell::Cell<u32> = const { std::cell::Cell::new(3) };
}

fn compress_piece(data: &[u8], o: &lzma_rust2::Lzma2Options) -> Result<Vec<u8>> {
    let mut runs: Vec<(bool, usize, usize)> = Vec::new();
    for (i, seg) in data.chunks(SEGMENT).enumerate() {
        let c = compressible(seg);
        let start = i * SEGMENT;
        match runs.last_mut() {
            Some(r) if r.0 == c => r.2 = start + seg.len(),
            _ => runs.push((c, start, start + seg.len())),
        }
    }
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    for (c, a, b) in runs {
        if !c {
            prof::STORED.fetch_add((b - a) as u64, Relaxed);
            put_stored(&mut out, &data[a..b]);
            continue;
        }
        prof::LZMA.fetch_add((b - a) as u64, Relaxed);
        let t0 = std::time::Instant::now();
        let _t = Elapsed(t0);
        let v = lzma2_raw(&data[a..b], o)?;
        out.extend_from_slice(&v);
    }
    Ok(out)
}

struct Job {
    seq: usize,
    block: usize,
    last: bool,
    data: Vec<u8>,
}

struct InFlight {
    n: Mutex<usize>,
    cv: Condvar,
    cap: usize,
}

impl InFlight {
    fn take(&self, stop: &AtomicBool) {
        let mut n = self.n.lock().unwrap();
        while *n >= self.cap && !stop.load(Relaxed) {
            n = self.cv.wait(n).unwrap();
        }
        *n += 1;
    }

    fn give(&self) {
        *self.n.lock().unwrap() -= 1;
        self.cv.notify_all();
    }
}

struct BlockPlan {
    files: Vec<usize>,
    exe: bool,
}

fn plan_blocks(items: &[pack::Item], cap: u64) -> Vec<BlockPlan> {
    let mut plain: Vec<BlockPlan> = Vec::new();
    let mut exes: Vec<BlockPlan> = Vec::new();
    let (mut ps, mut es) = (0u64, 0u64);
    for (i, it) in items.iter().enumerate() {
        if it.is_dir || it.size == 0 {
            continue;
        }
        let exe = is_exe(&it.name);
        let (list, size) = if exe { (&mut exes, &mut es) } else { (&mut plain, &mut ps) };
        if list.is_empty() || *size >= cap {
            list.push(BlockPlan { files: Vec::new(), exe });
            *size = 0;
        }
        list.last_mut().unwrap().files.push(i);
        *size += it.size;
    }
    plain.extend(exes);
    plain
}

struct Written {
    end: u64,
    packed: Vec<u64>,
}

pub fn create(archive: &Path, sources: &[PathBuf], o: &Options, stop: &AtomicBool, progress: &Progress) -> Result<Report> {
    let archive = std::path::absolute(archive)?;
    if archive.exists() {
        return Err(err(format!("\"{}\" already exists: pick another name (adding to an existing archive is not supported yet)", archive.display())));
    }
    let items = collect(sources, &[archive.clone()])?;
    if items.is_empty() {
        return Err(err("there is nothing to compress"));
    }
    let f = File::options().write(true).create_new(true).open(&archive)?;
    let result = write_archive(&f, &items, o, stop, progress);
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

pub fn write_to(path: &Path, items: &[pack::Item], o: &Options, stop: &AtomicBool, progress: &Progress) -> Result<u64> {
    let f = File::create(path)?;
    write_archive(&f, items, o, stop, progress)
}

fn write_archive(f: &File, items: &[pack::Item], o: &Options, stop: &AtomicBool, progress: &Progress) -> Result<u64> {
    let blocks = plan_blocks(items, o.block);
    let lz = o.lzma2();
    let piece = o.piece() as usize;
    let store = o.level == 0;
    let threads = o.threads;
    let mut crcs: Vec<u32> = vec![0; items.len()];
    let failed: Mutex<Option<String>> = Mutex::new(None);
    let flight = InFlight { n: Mutex::new(0), cv: Condvar::new(), cap: flight_cap(threads, piece) };
    let (work_tx, work_rx) = mpsc::channel::<Job>();
    let work_rx = Mutex::new(work_rx);
    let (done_tx, done_rx) = mpsc::channel::<(usize, usize, bool, u64, Result<Vec<u8>>)>();
    let fail = |e: String| {
        let mut g = failed.lock().unwrap();
        if g.is_none() {
            *g = Some(e);
        }
    };
    let written = std::thread::scope(|s| -> Result<Written> {
        for _ in 0..threads {
            let (work_rx, done_tx, lz) = (&work_rx, done_tx.clone(), lz.clone());
            let preset = o.level.clamp(1, 9);
            s.spawn(move || loop {
                PRESET.with(|p| p.set(preset));
                let job = work_rx.lock().unwrap().recv();
                let Ok(job) = job else { break };
                let len = job.data.len() as u64;
                let out = if stop.load(Relaxed) { Err(err(crate::extract::STOPPED)) } else if store { Ok(job.data) } else { compress_piece(&job.data, &lz) };
                progress.bytes_in.fetch_add(len, Relaxed);
                if done_tx.send((job.seq, job.block, job.last, len, out)).is_err() {
                    break;
                }
            });
        }
        drop(done_tx);
        let nblocks = blocks.len();
        let flight = &flight;
        let fail = &fail;
        let writer = s.spawn(move || -> Written {
            let mut pending = std::collections::BTreeMap::new();
            let (mut next, mut pos) = (0usize, START_LEN);
            let mut packed = vec![0u64; nblocks];
            for (seq, block, last, len, out) in done_rx {
                pending.insert(seq, (block, last, len, out));
                while let Some((block, last, len, out)) = pending.remove(&next) {
                    let _ = len;
                    match out {
                        Ok(mut bytes) => {
                            if last && !store {
                                bytes.push(0);
                            }
                            if let Err(e) = write_all_at(f, &bytes, pos) {
                                fail(e.to_string());
                            }
                            pos += bytes.len() as u64;
                            packed[block] += bytes.len() as u64;
                            progress.bytes_out.fetch_add(bytes.len() as u64, Relaxed);
                        }
                        Err(e) => fail(e.0),
                    }
                    next += 1;
                    flight.give();
                }
            }
            Written { end: pos, packed }
        });
        let mut seq = 0usize;
        let total_in: u64 = blocks.iter().flat_map(|b| b.files.iter()).map(|&i| items[i].size).sum();
        let tail_from = total_in.saturating_sub(threads as u64 * piece as u64);
        let small = (piece / 4).max(1 << 20).min(piece);
        let mut fed = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        let read = (|| -> Result<()> {
            for (b, bp) in blocks.iter().enumerate() {
                let sink = PieceSink { cur: Vec::with_capacity(piece), piece, small, tail_from, fed: &mut fed, block: b, seq: &mut seq, tx: &work_tx, flight, stop };
                let mut w = if bp.exe && !store { BlockWriter::Bcj(lzma_rust2::filter::bcj::BcjWriter::new_x86(sink, 0)) } else { BlockWriter::Plain(sink) };
                for &i in &bp.files {
                    if stop.load(Relaxed) {
                        return Err(err(crate::extract::STOPPED));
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
                        if stop.load(Relaxed) {
                            return Err(err(crate::extract::STOPPED));
                        }
                        h.update(&buf[..n]);
                        w.write_all(&buf[..n]).map_err(|e| err(e.to_string()))?;
                        left -= n as u64;
                    }
                    crcs[i] = h.finalize();
                    progress.files.fetch_add(1, Relaxed);
                }
                w.finish().map_err(|e| err(e.to_string()))?.send(true).map_err(|e| err(e.to_string()))?;
            }
            Ok(())
        })();
        drop(work_tx);
        let written = writer.join().map_err(|_| err("the archive writer stopped"))?;
        read?;
        Ok(written)
    })?;
    if stop.load(Relaxed) {
        return Err(err(crate::extract::STOPPED));
    }
    if let Some(e) = failed.into_inner().unwrap() {
        return Err(err(e));
    }
    let mut folders = Vec::with_capacity(blocks.len());
    let mut sizes = Vec::with_capacity(blocks.len());
    let mut entries: Vec<Item> = Vec::with_capacity(items.len());
    for (b, bp) in blocks.iter().enumerate() {
        let total: u64 = bp.files.iter().map(|i| items[*i].size).sum();
        let lzma2 = Coder { id: ID_LZMA2.to_vec(), ins: 1, outs: 1, props: vec![dict_prop(sdk_dict(o.level.clamp(1, 9)))] };
        let folder = if store {
            Folder { coders: vec![Coder { id: ID_COPY.to_vec(), ins: 1, outs: 1, props: Vec::new() }], packed: vec![0], unpack: vec![total], subs: bp.files.len(), ..Default::default() }
        } else if bp.exe {
            let bcj = Coder { id: ID_BCJ.to_vec(), ins: 1, outs: 1, props: Vec::new() };
            Folder { coders: vec![bcj, lzma2], binds: vec![(0, 1)], packed: vec![1], unpack: vec![total, total], subs: bp.files.len(), ..Default::default() }
        } else {
            Folder { coders: vec![lzma2], packed: vec![0], unpack: vec![total], subs: bp.files.len(), ..Default::default() }
        };
        folders.push(folder);
        sizes.push(written.packed[b]);
        for &i in &bp.files {
            entries.push(entry(&items[i], Some(crcs[i])));
        }
    }
    for it in items.iter().filter(|i| i.is_dir || i.size == 0) {
        entries.push(entry(it, None));
    }
    let end = written.end;
    let refs: Vec<&Item> = entries.iter().collect();
    let plain = build_header(0, &sizes, &vec![None; sizes.len()], &folders, &refs);
    let (tail, tail_len) = encode_header(&plain, end)?;
    write_all_at(f, &tail, end)?;
    write_all_at(f, &build_start((0, 4), end + tail_len.0 - START_LEN, tail_len.1, crc32fast::hash(&tail[tail_len.0 as usize..])), 0)?;
    let total = end + tail.len() as u64;
    f.set_len(total)?;
    f.sync_all()?;
    Ok(total)
}

fn encode_header(plain: &[u8], at: u64) -> Result<(Vec<u8>, (u64, u64))> {
    let mut o = lzma_rust2::Lzma2Options::with_preset(6);
    o.lzma_options.dict_size = (plain.len() as u32).clamp(1 << 16, 1 << 26);
    let mut w = lzma_rust2::Lzma2Writer::new(Vec::new(), o.clone());
    w.write_all(plain).map_err(|e| err(e.to_string()))?;
    let packed = w.finish().map_err(|e| err(e.to_string()))?;
    let folder = Folder {
        coders: vec![Coder { id: ID_LZMA2.to_vec(), ins: 1, outs: 1, props: vec![dict_prop(o.lzma_options.dict_size)] }],
        packed: vec![0],
        unpack: vec![plain.len() as u64],
        crc: Some(crc32fast::hash(plain)),
        subs: 1,
        ..Default::default()
    };
    let mut enc = vec![K_ENCODED_HEADER];
    put_streams(&mut enc, at - START_LEN, &[packed.len() as u64], &[None], &[folder], None);
    let mut out = packed;
    let off = out.len() as u64;
    out.extend_from_slice(&enc);
    Ok((out, (off, enc.len() as u64)))
}

fn entry(it: &pack::Item, crc: Option<u32>) -> Item {
    let name = it.name.trim_end_matches('/').to_string();
    let t = |v: u64| if v > 0 { Some(v) } else { None };
    Item {
        name,
        has_stream: !it.is_dir && it.size > 0,
        is_dir: it.is_dir,
        size: if it.is_dir { 0 } else { it.size },
        crc,
        mtime: t(it.mtime),
        ctime: t(it.ctime),
        attrib: Some(it.attrs),
        ..Default::default()
    }
}

fn flight_cap(threads: usize, piece: usize) -> usize {
    let by_memory = (2usize << 30) / piece.max(1);
    (threads * 2 + 2).min(by_memory.max(threads + 2))
}

struct PieceSink<'a> {
    cur: Vec<u8>,
    piece: usize,
    small: usize,
    tail_from: u64,
    fed: &'a mut u64,
    block: usize,
    seq: &'a mut usize,
    tx: &'a mpsc::Sender<Job>,
    flight: &'a InFlight,
    stop: &'a AtomicBool,
}

impl PieceSink<'_> {
    fn send(&mut self, last: bool) -> std::io::Result<()> {
        if self.cur.is_empty() && !last {
            return Ok(());
        }
        self.flight.take(self.stop);
        let data = std::mem::replace(&mut self.cur, Vec::with_capacity(self.piece));
        self.tx.send(Job { seq: *self.seq, block: self.block, last, data }).map_err(|_| std::io::Error::other("the compressors stopped"))?;
        *self.seq += 1;
        Ok(())
    }
}

impl Write for PieceSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let limit = if *self.fed >= self.tail_from { self.small } else { self.piece };
        if self.cur.len() >= limit {
            self.send(false)?;
        }
        let n = buf.len().min(limit - self.cur.len());
        self.cur.extend_from_slice(&buf[..n]);
        *self.fed += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum BlockWriter<'a> {
    Plain(PieceSink<'a>),
    Bcj(lzma_rust2::filter::bcj::BcjWriter<PieceSink<'a>>),
}

impl<'a> BlockWriter<'a> {
    fn finish(self) -> std::io::Result<PieceSink<'a>> {
        match self {
            BlockWriter::Plain(s) => Ok(s),
            BlockWriter::Bcj(b) => b.finish(),
        }
    }
}

impl Write for BlockWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            BlockWriter::Plain(s) => s.write(buf),
            BlockWriter::Bcj(b) => b.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}