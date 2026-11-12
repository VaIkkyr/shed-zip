use super::decode::{lzma2_dict, ID_LZMA2};
use super::extract::{set_times, target};
use super::Opened;
use crate::crash::crash_point;
use crate::fsx::{self, fsync_path, rename_retry, write_durable};
use crate::{err, human_bytes, Result};
use lzma_sdk_sys as sdk;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

pub const MARK_FILE: &str = "block.bin";
const MAGIC: &[u8; 4] = b"SZB1";
const BUF: usize = 8 << 20;
const MAX_DICT: u32 = 1536 << 20;
const CONTROL: u32 = 0;
const FINISHED: u32 = 8;

pub fn streamable(o: &Opened, k: usize) -> bool {
    let f = &o.header.folders[k];
    f.coders.len() == 1
        && f.binds.is_empty()
        && f.packed.len() == 1
        && f.coders[0].id == ID_LZMA2
        && f.coders[0].ins == 1
        && f.coders[0].outs == 1
        && lzma2_dict(&f.coders[0].props).is_ok_and(|d| d <= MAX_DICT)
        && !o.folder_items[k].is_empty()
}

pub fn need(o: &Opened, k: usize) -> u64 {
    let size = o.header.folders[k].size();
    let plen = o.header.folder_span(k).1;
    size.saturating_sub(plen) + crate::stream::chunk() + plen / 8192
}

#[derive(Clone)]
pub struct Mark {
    pub k: usize,
    pub read: u64,
    pub written: u64,
    pub done: bool,
    state: Vec<u8>,
}

pub fn load_mark(path: &Path) -> Option<Mark> {
    let b = fs::read(path).ok()?;
    if b.len() < 33 || &b[..4] != MAGIC {
        return None;
    }
    let body = &b[..b.len() - 4];
    if crc32fast::hash(body) != u32::from_le_bytes(b[b.len() - 4..].try_into().ok()?) {
        return None;
    }
    let num = |i: usize| u64::from_le_bytes(body[4 + i * 8..12 + i * 8].try_into().unwrap());
    Some(Mark { k: num(0) as usize, read: num(1), written: num(2), done: body[28] == 1, state: body[29..].to_vec() })
}

fn save_mark(path: &Path, m: &Mark) -> io::Result<()> {
    let mut b = Vec::with_capacity(33 + m.state.len());
    b.extend_from_slice(MAGIC);
    for v in [m.k as u64, m.read, m.written] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.push(m.done as u8);
    b.extend_from_slice(&m.state);
    let c = crc32fast::hash(&b);
    b.extend_from_slice(&c.to_le_bytes());
    let tmp = path.with_extension("new");
    write_durable(&tmp, &b)?;
    rename_retry(&tmp, path)?;
    fsync_path(path)
}

struct Dec {
    p: Box<sdk::CLzma2Dec>,
    alloc: sdk::Allocator,
}

impl Dec {
    fn new(prop: u8) -> Result<Dec> {
        let mut d = Dec { p: Box::new(unsafe { std::mem::zeroed() }), alloc: sdk::Allocator::default() };
        let r = unsafe { sdk::Lzma2Dec_Allocate(&mut *d.p, prop, d.alloc.as_ref()) };
        if r != 0 {
            return Err(err(if r == 2 { "out of memory for the LZMA2 dictionary".to_string() } else { format!("the LZMA2 settings cannot be read ({r})") }));
        }
        unsafe { sdk::Lzma2Dec_Init(&mut *d.p) };
        Ok(d)
    }

    fn size(&self) -> usize {
        self.p.decoder.dicBufSize
    }

    fn save(&self) -> Vec<u8> {
        let d = &self.p.decoder;
        let mut b = Vec::with_capacity(36 + d.numProbs as usize * 2);
        b.extend_from_slice(&[self.p.needInitLevel, d.prop.lc, d.prop.lp, d.prop.pb]);
        for v in [d.reps[0], d.reps[1], d.reps[2], d.reps[3], d.state, d.processedPos, d.checkDicSize, d.numProbs] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        let probs = unsafe { std::slice::from_raw_parts(d.probs, d.numProbs as usize) };
        for p in probs {
            b.extend_from_slice(&p.to_le_bytes());
        }
        b
    }

    fn restore(&mut self, s: &[u8]) -> Result<()> {
        let bad = || err("the saved LZMA2 decoder state does not fit this block");
        if s.len() < 36 {
            return Err(bad());
        }
        let num = |i: usize| u32::from_le_bytes(s[4 + i * 4..8 + i * 4].try_into().unwrap());
        let d = &mut self.p.decoder;
        if num(7) != d.numProbs || s.len() != 36 + d.numProbs as usize * 2 {
            return Err(bad());
        }
        self.p.needInitLevel = s[0];
        d.prop.lc = s[1];
        d.prop.lp = s[2];
        d.prop.pb = s[3];
        d.reps = [num(0), num(1), num(2), num(3)];
        d.state = num(4);
        d.processedPos = num(5);
        d.checkDicSize = num(6);
        let probs = unsafe { std::slice::from_raw_parts_mut(d.probs, d.numProbs as usize) };
        for (i, p) in probs.iter_mut().enumerate() {
            *p = u16::from_le_bytes([s[36 + i * 2], s[37 + i * 2]]);
        }
        Ok(())
    }

    fn dic(&mut self) -> &mut [u8] {
        let n = self.size();
        unsafe { std::slice::from_raw_parts_mut(self.p.decoder.dic, n) }
    }
}

impl Drop for Dec {
    fn drop(&mut self) {
        unsafe { sdk::LzmaDec_Free(&mut self.p.decoder, self.alloc.as_ref()) };
    }
}

struct Input<'a> {
    f: &'a File,
    base: u64,
    end: u64,
    buf: Vec<u8>,
    start: u64,
    len: usize,
}

impl Input<'_> {
    fn get(&mut self, pos: u64, n: usize) -> Result<&[u8]> {
        if pos + n as u64 > self.end {
            return Err(err("its compressed data runs past the end of the block (damaged archive)"));
        }
        if pos < self.start || pos + n as u64 > self.start + self.len as u64 {
            self.start = pos;
            self.len = (self.buf.len() as u64).min(self.end - pos) as usize;
            read_full(self.f, &mut self.buf[..self.len], self.base + pos)?;
        }
        let at = (pos - self.start) as usize;
        Ok(&self.buf[at..at + n])
    }
}

fn read_full(f: &File, buf: &mut [u8], pos: u64) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = f.seek_read(&mut buf[off..], pos + off as u64)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "a file ended before it should"));
        }
        off += n;
    }
    Ok(())
}

struct Slot {
    item: usize,
    start: u64,
    target: PathBuf,
    part: PathBuf,
}

struct Open {
    out: fsx::Out,
    crc: crc32fast::Hasher,
    done: u64,
}

struct Sink<'a> {
    o: &'a Opened,
    slots: Vec<Slot>,
    cur: usize,
    open: Option<Open>,
    written: u64,
}

impl Sink<'_> {
    fn size(&self, i: usize) -> u64 {
        self.o.header.items[self.slots[i].item].size
    }

    fn settle(&mut self) -> Result<()> {
        loop {
            if self.cur >= self.slots.len() {
                return Ok(());
            }
            let size = self.size(self.cur);
            match &self.open {
                Some(f) if f.done < size => return Ok(()),
                Some(_) => self.finish()?,
                None if size == 0 => {
                    self.begin()?;
                    self.finish()?;
                }
                None => return Ok(()),
            }
        }
    }

    fn begin(&mut self) -> Result<()> {
        let s = &self.slots[self.cur];
        crash_point("entry-start", None);
        let out = match fsx::Out::create(&s.target, &s.part) {
            Ok(f) => f,
            Err(x) if x.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = s.target.parent() {
                    fs::create_dir_all(parent)?;
                }
                fsx::Out::create(&s.target, &s.part)?
            }
            Err(x) => return Err(x.into()),
        };
        self.open = Some(Open { out, crc: crc32fast::Hasher::new(), done: 0 });
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        let Some(mut f) = self.open.take() else { return Ok(()) };
        let s = &self.slots[self.cur];
        let it = &self.o.header.items[s.item];
        if it.crc.is_some_and(|c| c != f.crc.clone().finalize()) {
            f.out.abandon();
            return Err(err(format!("\"{}\" failed its CRC check (damaged archive)", it.name)));
        }
        let w = f.out.file();
        set_times(w, it)?;
        fsx::flush_no_sync(w)?;
        crash_point("written", None);
        f.out.finish(&s.target)?;
        crash_point("kept", None);
        self.cur += 1;
        Ok(())
    }

    fn write(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            self.settle()?;
            if self.cur >= self.slots.len() {
                return Err(err("the block holds more data than its files (damaged archive)"));
            }
            if self.open.is_none() {
                self.begin()?;
            }
            let size = self.size(self.cur);
            let f = self.open.as_mut().unwrap();
            let take = data.len().min((size - f.done) as usize);
            fsx::write_all_at(f.out.file(), &data[..take], f.done)?;
            if f.done == 0 {
                crash_point("mid-write", None);
            }
            f.crc.update(&data[..take]);
            f.done += take as u64;
            self.written += take as u64;
            data = &data[take..];
        }
        self.settle()
    }

    fn hold(&mut self) -> Result<()> {
        if let Some(f) = self.open.take() {
            let s = &self.slots[self.cur];
            let mut out = f.out.hold(&s.part)?;
            fsx::flush_no_sync(out.file())?;
            self.open = Some(Open { out, crc: f.crc, done: f.done });
            crash_point("block-held", None);
        }
        Ok(())
    }

    fn at(&self, x: u64) -> usize {
        self.slots.partition_point(|s| s.start <= x).saturating_sub(1)
    }
}

pub struct Job<'a> {
    pub archive: &'a File,
    pub o: &'a Opened,
    pub k: usize,
    pub out: &'a Path,
    pub mark_path: &'a Path,
    pub stop: &'a AtomicBool,
    pub free: &'a dyn Fn() -> u64,
    pub margin: u64,
    pub on_bytes: &'a dyn Fn(u64, usize),
}

fn slots(j: &Job) -> Result<Vec<Slot>> {
    let mut v = Vec::with_capacity(j.o.folder_items[j.k].len());
    let mut at = 0u64;
    for &i in &j.o.folder_items[j.k] {
        let parts = &j.o.parts[i];
        let t = target(j.out, parts);
        match t.strip_prefix(j.out) {
            Ok(rel) if !parts.is_empty() && !rel.as_os_str().is_empty() => {}
            _ => return Err(err(format!("\"{}\" would land outside the output folder", j.o.header.items[i].name))),
        }
        v.push(Slot { item: i, start: at, part: crate::inplace::part_path(&t), target: t });
        at += j.o.header.items[i].size;
    }
    Ok(v)
}

pub fn run(j: &Job) -> Result<()> {
    let r = run_inner(j);
    if r.is_err() && load_mark(j.mark_path).is_some_and(|m| m.k == j.k && m.read == 0 && !m.done) {
        if let Ok(sl) = slots(j) {
            for s in &sl {
                let _ = fs::remove_file(&s.part);
                let _ = fs::remove_file(&s.target);
            }
        }
        let _ = fs::remove_file(j.mark_path);
    }
    r
}

fn run_inner(j: &Job) -> Result<()> {
    let o = j.o;
    let f = &o.header.folders[j.k];
    let total = f.size();
    let (start, plen) = o.header.folder_span(j.k);
    let name = o.folder_items[j.k].first().map(|i| o.header.items[*i].name.as_str()).unwrap_or("");
    let damaged = |why: &str| err(format!("the solid block that starts with \"{name}\" is damaged ({why})"));
    let sl = slots(j)?;
    let resumed = load_mark(j.mark_path).filter(|m| m.k == j.k);
    if resumed.as_ref().is_some_and(|m| m.done) {
        return Ok(());
    }
    let mut dec = Dec::new(f.coders[0].props[0])?;
    let size = dec.size() as u64;
    let mut sink = Sink { o, slots: sl, cur: 0, open: None, written: 0 };
    let mark = match resumed {
        Some(m) => {
            let cur = if m.written == total { sink.slots.len() } else { sink.at(m.written) };
            for (i, s) in sink.slots.iter().enumerate() {
                if i != cur || m.written == s.start {
                    let _ = fs::remove_file(&s.part);
                }
            }
            sink.cur = cur;
            sink.written = m.written;
            if cur < sink.slots.len() && m.written > sink.slots[cur].start {
                let s = &sink.slots[cur];
                let it = &o.header.items[s.item];
                let done = m.written - s.start;
                if !s.part.exists() && fs::metadata(&s.target).is_ok_and(|x| x.is_file() && x.len() >= done) {
                    rename_retry(&s.target, &s.part)?;
                    fsync_path(&s.part)?;
                }
                let w = OpenOptions::new().read(true).write(true).open(&s.part).map_err(|x| err(format!("\"{}\": the half-written file is missing ({x}), and part of its block is already gone from the archive", it.name)))?;
                if w.metadata()?.len() < done {
                    return Err(err(format!("\"{}\": the half-written file is shorter than recorded, and part of its block is already gone from the archive", it.name)));
                }
                w.set_len(done)?;
                let crc = crc_prefix(&w, done)?;
                sink.open = Some(Open { out: fsx::Out::Part(w, s.part.clone()), crc, done });
            }
            if m.read > 0 {
                dec.restore(&m.state)?;
                history(&sink, &mut dec, m.written, size)?;
            }
            m
        }
        None => {
            let m = Mark { k: j.k, read: 0, written: 0, done: false, state: Vec::new() };
            save_mark(j.mark_path, &m)?;
            m
        }
    };
    if mark.read > 0 {
        dec.p.decoder.dicPos = (mark.written % size) as usize;
    }
    let mut last = mark;
    let chunk = crate::stream::chunk();
    let mut input = Input { f: j.archive, base: start, end: plen, buf: vec![0u8; BUF], start: 0, len: 0 };
    let mut pos = last.read;
    let mut checked = None::<u64>;
    loop {
        if j.stop.load(Relaxed) {
            return Err(err(crate::extract::STOPPED));
        }
        if checked.is_none_or(|at| sink.written >= at + (8 << 20)) {
            checked = Some(sink.written);
            let free = (j.free)();
            if free < j.margin && sink.written > last.written {
                return Err(err(format!("not enough free space to go on with the solid block that starts with \"{name}\" ({} free)", human_bytes(free))));
            }
        }
        if pos >= plen {
            break;
        }
        let head = input.get(pos, 1.max((plen - pos).min(6) as usize))?;
        let c = head[0];
        if c == 0 {
            pos += 1;
            break;
        }
        let len = if c >= 0x80 {
            if head.len() < 5 {
                return Err(damaged("an LZMA2 chunk header is cut short"));
            }
            (if c >= 0xC0 { 6 } else { 5 }) + ((head[3] as u64) << 8) + head[4] as u64 + 1
        } else if c == 1 || c == 2 {
            if head.len() < 3 {
                return Err(damaged("an LZMA2 chunk header is cut short"));
            }
            3 + ((head[1] as u64) << 8) + head[2] as u64 + 1
        } else {
            return Err(damaged("an LZMA2 chunk header is invalid"));
        };
        if pos >= last.read + chunk && pos > last.read {
            sink.hold()?;
            let m = Mark { k: j.k, read: pos, written: sink.written, done: false, state: dec.save() };
            save_mark(j.mark_path, &m)?;
            crash_point("block-marked", None);
            crate::stream::release(j.archive, start, start + pos)?;
            crash_point("block-released", None);
            last = m;
        }
        let data = input.get(pos, len as usize)?;
        let mut off = 0usize;
        loop {
            let mut n = data.len() - off;
            let before = dec.p.decoder.dicPos;
            let mut status = sdk::ELzmaStatus::LZMA_STATUS_NOT_SPECIFIED;
            let res = unsafe { sdk::Lzma2Dec_DecodeToDic(&mut *dec.p, size as usize, data.as_ptr().add(off), &mut n, sdk::ELzmaFinishMode::LZMA_FINISH_ANY, &mut status) };
            off += n;
            let now = dec.p.decoder.dicPos;
            let made = now - before;
            if made > 0 {
                if sink.written + made as u64 > total {
                    return Err(damaged("it unpacks to more than the archive says"));
                }
                let out = unsafe { std::slice::from_raw_parts(dec.p.decoder.dic.add(before), made) };
                sink.write(out)?;
                (j.on_bytes)(sink.written, sink.cur);
            }
            if now == size as usize {
                dec.p.decoder.dicPos = 0;
            }
            if res != 0 {
                return Err(damaged("its LZMA2 data is invalid"));
            }
            if off == data.len() && dec.p.state == CONTROL {
                break;
            }
            if dec.p.state == FINISHED {
                return Err(damaged("its LZMA2 data ends inside a chunk"));
            }
            if n == 0 && made == 0 {
                return Err(damaged("its LZMA2 data does not move forward"));
            }
        }
        pos += len;
    }
    if sink.written != total {
        return Err(damaged(&format!("it unpacked to {} bytes, the archive says {total}", sink.written)));
    }
    sink.settle()?;
    if sink.cur != sink.slots.len() {
        return Err(damaged("its files end early"));
    }
    save_mark(j.mark_path, &Mark { k: j.k, read: pos.min(plen), written: total, done: true, state: Vec::new() })?;
    crash_point("block-done", None);
    Ok(())
}

fn crc_prefix(f: &File, len: u64) -> io::Result<crc32fast::Hasher> {
    let mut h = crc32fast::Hasher::new();
    let mut buf = vec![0u8; BUF];
    let mut pos = 0u64;
    while pos < len {
        let want = buf.len().min((len - pos) as usize);
        read_full(f, &mut buf[..want], pos)?;
        h.update(&buf[..want]);
        pos += want as u64;
    }
    Ok(h)
}

fn history(sink: &Sink, dec: &mut Dec, written: u64, size: u64) -> Result<()> {
    let from = written.saturating_sub(size);
    let mut i = sink.at(from);
    let dic = dec.dic();
    while i < sink.slots.len() && sink.slots[i].start < written {
        let s = &sink.slots[i];
        let end = (s.start + sink.size(i)).min(written);
        let lo = from.max(s.start);
        if lo < end {
            let path = if end == s.start + sink.size(i) { &s.target } else { &s.part };
            let f = File::open(path).map_err(|x| err(format!("\"{}\" is needed to carry on with its block but cannot be read ({x})", sink.o.header.items[s.item].name)))?;
            let mut x = lo;
            while x < end {
                let at = (x % size) as usize;
                let n = ((end - x) as usize).min(dic.len() - at);
                read_full(&f, &mut dic[at..at + n], x - s.start).map_err(|e| err(format!("\"{}\" is needed to carry on with its block but is shorter than it was ({e})", sink.o.header.items[s.item].name)))?;
                x += n as u64;
            }
        }
        i += 1;
    }
    Ok(())
}

