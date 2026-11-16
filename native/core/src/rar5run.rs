use crate::crash::crash_point;
use crate::extract::Progress;
use crate::fsx::{fsync_path, rename_retry, write_durable};
use crate::rar::FreeReport;
use crate::rar5::{self, Decoder, Entry, Inside, Sink};
use crate::{err, human_bytes, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

const LIST: &str = "rar5-list.bin";
const MARK: &str = "rar5-mark.bin";
const STATE: &str = "rar5-state.bin";
const CHECK_FREE_EVERY: u64 = 16 << 20;

fn dir(out: &Path) -> PathBuf {
    out.join(crate::names::JOURNAL_DIR)
}

pub fn has_run(out: &Path) -> bool {
    dir(out).join(LIST).is_file()
}

pub fn why_not(archive: &Path) -> Option<String> {
    if !rar5::is_rar5(archive) {
        return Some("it is an older RAR 4 archive".into());
    }
    let a = match rar5::read(archive) {
        Ok(a) => a,
        Err(e) => return Some(e.0),
    };
    if a.volume {
        return Some("it is one part of a multi-part RAR".into());
    }
    if let Some(e) = a.entries.iter().find(|e| e.encrypted || e.split || e.link) {
        return Some(format!("\"{}\" is {}", e.name, if e.encrypted { "password protected" } else if e.link { "a link" } else { "split" }));
    }
    None
}

pub fn need(archive: &Path) -> Option<u64> {
    let a = rar5::read(archive).ok()?;
    let size: u64 = a.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
    let packed = fs::metadata(archive).ok()?.len();
    Some(size.saturating_sub(packed) + crate::stream::chunk() + packed / 8192)
}

fn enc(es: &[Entry]) -> Vec<u8> {
    let mut b = Vec::new();
    let s = |b: &mut Vec<u8>, t: &str| {
        b.extend_from_slice(&(t.len() as u32).to_le_bytes());
        b.extend_from_slice(t.as_bytes());
    };
    b.extend_from_slice(&(es.len() as u64).to_le_bytes());
    for e in es {
        s(&mut b, &e.name);
        for v in [e.size, e.packed, e.data_start, e.crc.map(|c| c as u64 | 1 << 40).unwrap_or(0), e.mtime.unwrap_or(0), e.attr as u64, e.method as u64, e.window] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&[e.is_dir as u8, e.ver7 as u8, e.solid as u8]);
    }
    let c = crc32fast::hash(&b);
    b.extend_from_slice(&c.to_le_bytes());
    b
}

fn dec(b: &[u8]) -> Option<Vec<Entry>> {
    if b.len() < 12 || crc32fast::hash(&b[..b.len() - 4]) != u32::from_le_bytes(b[b.len() - 4..].try_into().ok()?) {
        return None;
    }
    let mut p = 0usize;
    let mut u = |n: usize| -> Option<&[u8]> {
        let s = b.get(p..p + n)?;
        p += n;
        Some(s)
    };
    let count = u64::from_le_bytes(u(8)?.try_into().ok()?) as usize;
    let mut v = Vec::with_capacity(count.min(1 << 20));
    for _ in 0..count {
        let n = u32::from_le_bytes(u(4)?.try_into().ok()?) as usize;
        let name = String::from_utf8(u(n)?.to_vec()).ok()?;
        let mut x = [0u64; 8];
        for slot in &mut x {
            *slot = u64::from_le_bytes(u(8)?.try_into().ok()?);
        }
        let f = u(3)?;
        v.push(Entry {
            name,
            is_dir: f[0] == 1,
            size: x[0],
            packed: x[1],
            data_start: x[2],
            crc: (x[3] >> 40 == 1).then_some(x[3] as u32),
            mtime: (x[4] > 0).then_some(x[4]),
            attr: x[5] as u32,
            windows: false,
            method: x[6] as u32,
            window: x[7],
            ver7: f[1] == 1,
            solid: f[2] == 1,
            encrypted: false,
            split: false,
            link: false,
        });
    }
    Some(v)
}

#[derive(Clone, Copy)]
struct Mark {
    k: u64,
    inside: Option<Inside>,
    state: bool,
}

fn save_mark(out: &Path, m: &Mark) -> Result<()> {
    let mut b = Vec::new();
    let (at, done) = m.inside.map(|i| (i.at, i.done)).unwrap_or((u64::MAX, 0));
    for v in [m.k, at, done, m.state as u64] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    let c = crc32fast::hash(&b);
    b.extend_from_slice(&c.to_le_bytes());
    let p = dir(out).join(MARK);
    let tmp = p.with_extension("new");
    write_durable(&tmp, &b)?;
    rename_retry(&tmp, &p)?;
    fsync_path(&p)?;
    Ok(())
}

fn load_mark(out: &Path) -> Option<Mark> {
    let b = fs::read(dir(out).join(MARK)).ok()?;
    if b.len() != 36 || crc32fast::hash(&b[..32]) != u32::from_le_bytes(b[32..].try_into().ok()?) {
        return None;
    }
    let n = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    Some(Mark { k: n(0), inside: (n(1) != u64::MAX).then_some(Inside { at: n(1), done: n(2) }), state: n(3) == 1 })
}

fn state_path(out: &Path, m: &Mark) -> PathBuf {
    dir(out).join(format!("{STATE}-{}-{}", m.k, m.inside.map(|i| i.at).unwrap_or(u64::MAX)))
}

fn drop_states(out: &Path, keep: &Path) {
    if let Ok(rd) = fs::read_dir(dir(out)) {
        for x in rd.flatten() {
            if x.file_name().to_string_lossy().starts_with(STATE) && x.path() != keep {
                let _ = fs::remove_file(x.path());
            }
        }
    }
}

fn save_state(out: &Path, d: &Decoder, m: &Mark) -> Result<()> {
    let p = state_path(out, m);
    let tmp = p.with_extension("new");
    {
        let mut f = std::io::BufWriter::with_capacity(8 << 20, File::create(&tmp)?);
        d.save(&mut f)?;
        f.flush()?;
        f.get_ref().sync_all()?;
    }
    rename_retry(&tmp, &p)?;
    fsync_path(&p)?;
    Ok(())
}

pub(crate) fn target(out: &Path, name: &str) -> Result<PathBuf> {
    let parts = crate::names::safe_parts(name).map_err(|why| err(format!("\"{name}\" {why}")))?;
    let mut t = out.to_path_buf();
    for p in parts {
        t.push(p);
    }
    Ok(t)
}

struct Part {
    f: File,
    crc: crc32fast::Hasher,
    n: u64,
    bytes: u64,
}

impl Sink for Part {
    fn put(&mut self, data: &[u8]) -> Result<()> {
        self.f.write_all(data)?;
        self.crc.update(data);
        self.n += data.len() as u64;
        self.bytes += data.len() as u64;
        Ok(())
    }
}

struct Live<'a> {
    part: &'a mut Part,
    progress: &'a Progress,
    stop: &'a AtomicBool,
}

impl Sink for Live<'_> {
    fn put(&mut self, data: &[u8]) -> Result<()> {
        if self.stop.load(Relaxed) {
            return Err(err(crate::extract::STOPPED));
        }
        self.part.put(data)?;
        self.progress.bytes.fetch_add(data.len() as u64, Relaxed);
        Ok(())
    }
}

struct Flusher {
    tx: Option<std::sync::mpsc::Sender<File>>,
    left: std::sync::Arc<(std::sync::Mutex<(usize, Option<String>)>, std::sync::Condvar)>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

const FLUSHERS: usize = 4;

impl Flusher {
    fn new() -> Flusher {
        let (tx, rx) = std::sync::mpsc::channel::<File>();
        let left = std::sync::Arc::new((std::sync::Mutex::new((0usize, None)), std::sync::Condvar::new()));
        let rx = std::sync::Arc::new(std::sync::Mutex::new(rx));
        let workers = (0..FLUSHERS)
            .map(|_| {
                let l = left.clone();
                let rx = rx.clone();
                std::thread::spawn(move || loop {
                    let next = rx.lock().unwrap().recv();
                    let Ok(f) = next else { break };
                    let r = crate::fsx::flush_no_sync(&f);
                    drop(f);
                    let mut g = l.0.lock().unwrap();
                    g.0 -= 1;
                    if let Err(e) = r {
                        g.1.get_or_insert(e.to_string());
                    }
                    l.1.notify_all();
                })
            })
            .collect();
        Flusher { tx: Some(tx), left, workers }
    }

    fn send(&self, f: File) -> Result<()> {
        self.left.0.lock().unwrap().0 += 1;
        if self.tx.as_ref().unwrap().send(f).is_err() {
            return Err(err("the file writer stopped"));
        }
        Ok(())
    }

    fn wait(&self) -> Result<()> {
        let mut g = self.left.0.lock().unwrap();
        while g.0 > 0 {
            g = self.left.1.wait(g).unwrap();
        }
        match g.1.take() {
            Some(e) => Err(err(format!("could not save a file to disk: {e}"))),
            None => Ok(()),
        }
    }
}

impl Drop for Flusher {
    fn drop(&mut self) {
        self.tx = None;
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

struct Job {
    t: PathBuf,
    part: PathBuf,
    data: Vec<u8>,
    e: Entry,
}

fn write_job(j: &Job) -> Result<()> {
    match crate::fsx::create_guarded(&j.t)? {
        Some(mut f) => {
            f.write_all(&j.data)?;
            crate::rar5x::times(&f, &j.e)?;
            crate::fsx::keep(&f)?;
            crash_point("written", None);
            crate::fsx::flush_no_sync(&f)?;
        }
        None => {
            let mut f = File::create(&j.part)?;
            f.write_all(&j.data)?;
            crate::rar5x::times(&f, &j.e)?;
            crate::fsx::flush_no_sync(&f)?;
            drop(f);
            crash_point("written", None);
            rename_retry(&j.part, &j.t)?;
        }
    }
    crash_point("kept", None);
    Ok(())
}

struct Writers {
    tx: Option<std::sync::mpsc::SyncSender<Job>>,
    left: std::sync::Arc<(std::sync::Mutex<(usize, Option<String>)>, std::sync::Condvar)>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

const WRITERS: usize = 8;
const QUEUE: usize = 32;

impl Writers {
    fn new() -> Writers {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Job>(QUEUE);
        let left = std::sync::Arc::new((std::sync::Mutex::new((0usize, None)), std::sync::Condvar::new()));
        let rx = std::sync::Arc::new(std::sync::Mutex::new(rx));
        let workers = (0..WRITERS)
            .map(|_| {
                let l = left.clone();
                let rx = rx.clone();
                std::thread::spawn(move || loop {
                    let next = rx.lock().unwrap().recv();
                    let Ok(j) = next else { break };
                    let r = write_job(&j);
                    if r.is_err() {
                        let _ = fs::remove_file(&j.part);
                    }
                    let mut g = l.0.lock().unwrap();
                    g.0 -= 1;
                    if let Err(e) = r {
                        g.1.get_or_insert(format!("\"{}\": {}", j.e.name, e.0));
                    }
                    l.1.notify_all();
                })
            })
            .collect();
        Writers { tx: Some(tx), left, workers }
    }

    fn send(&self, j: Job) -> Result<()> {
        if let Some(e) = self.left.0.lock().unwrap().1.clone() {
            return Err(err(format!("could not write {e}")));
        }
        self.left.0.lock().unwrap().0 += 1;
        if self.tx.as_ref().unwrap().send(j).is_err() {
            return Err(err("the file writers stopped"));
        }
        Ok(())
    }

    fn wait(&self) -> Result<()> {
        let mut g = self.left.0.lock().unwrap();
        while g.0 > 0 {
            g = self.left.1.wait(g).unwrap();
        }
        match g.1.take() {
            Some(e) => Err(err(format!("could not write {e}"))),
            None => Ok(()),
        }
    }
}

impl Drop for Writers {
    fn drop(&mut self) {
        self.tx = None;
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

fn punch_to(fh: &File, upto: u64) -> Result<()> {
    crate::stream::release(fh, 0, upto)?;
    crash_point("rar5-released", None);
    Ok(())
}

fn checkpoint(out: &Path, fh: &File, d: &Decoder, m: Mark, upto: u64) -> Result<()> {
    if m.state {
        save_state(out, d, &m)?;
        crash_point("rar5-state-saved", None);
    }
    save_mark(out, &m)?;
    crash_point("rar5-marked", None);
    drop_states(out, &state_path(out, &m));
    punch_to(fh, upto)
}

pub fn extract(archive: &Path, out: &Path, progress: &Progress, stop: &AtomicBool) -> Result<FreeReport> {
    let _awake = crate::fsx::Awake::new();
    let resumed = has_run(out);
    let entries = if resumed {
        dec(&fs::read(dir(out).join(LIST))?).ok_or_else(|| err("the saved RAR file list is damaged, so nothing was touched"))?
    } else {
        if let Some(why) = why_not(archive) {
            return Err(err(format!("this RAR cannot free space as it goes: {why}")));
        }
        if out.exists() && fs::read_dir(out)?.next().is_some() {
            return Err(err(format!("the output folder is not empty: {}", out.display())));
        }
        let a = rar5::read(archive)?;
        let need = need(archive).unwrap_or(u64::MAX);
        let free = crate::fsx::volume(out).free;
        if need + crate::plan::margin() > free {
            return Err(err(format!("not enough free space: it needs {} with {} spare, and {} is free", human_bytes(need), human_bytes(crate::plan::margin()), human_bytes(free))));
        }
        fs::create_dir_all(dir(out))?;
        let tmp = dir(out).join(LIST).with_extension("new");
        write_durable(&tmp, &enc(&a.entries))?;
        rename_retry(&tmp, &dir(out).join(LIST))?;
        crash_point("rar5-listed", None);
        a.entries
    };
    progress.parts_total.store(1, Relaxed);
    let total_files = entries.iter().filter(|e| !e.is_dir).count() as u64;
    let total_bytes: u64 = entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
    let mark = load_mark(out);
    let mut k = mark.map(|m| m.k as usize).unwrap_or(0);
    let mut from = mark.and_then(|m| m.inside);
    let mut d = if mark.is_some_and(|m| m.state) {
        let mut r = std::io::BufReader::with_capacity(8 << 20, File::open(state_path(out, mark.as_ref().unwrap())).map_err(|e| err(format!("the saved RAR decoder state is missing ({e})")))?);
        Decoder::load(&mut r)?
    } else {
        Decoder::new()
    };
    let done_files = entries[..k.min(entries.len())].iter().filter(|e| !e.is_dir).count() as u64;
    progress.files.store(done_files, Relaxed);
    progress.bytes.store(entries[..k.min(entries.len())].iter().filter(|e| !e.is_dir).map(|e| e.size).sum::<u64>() + from.map(|i| i.done).unwrap_or(0), Relaxed);
    if resumed {
        for (i, e) in entries.iter().enumerate().skip(k) {
            if !e.is_dir && Some(i) != from.map(|_| k) {
                if let Ok(t) = target(out, &e.name) {
                    let _ = fs::remove_file(crate::inplace::part_path(&t));
                }
            }
        }
    }
    if !archive.exists() {
        if k >= entries.len() {
            let _ = fs::remove_dir_all(dir(out));
            return Ok(FreeReport { files: total_files, bytes: total_bytes, deleted: 1, resumed });
        }
        return Err(err("the archive is missing, but the run says some of its files are still in it"));
    }
    let fh = OpenOptions::new().read(true).write(true).open(archive)?;
    let _ = crate::stream::make_sparse(&fh);
    let chunk = crate::stream::chunk();
    let margin = crate::plan::margin().min(256 << 20);
    fs::create_dir_all(out)?;
    crate::fsx::prepare_guard(out);
    let flusher = Flusher::new();
    let writers = Writers::new();
    let mut pipe = rar5::Pipe::new(&fh, &entries, k, from, &d)?;
    let mut last_punch = mark.map(|m| entries.get(m.k as usize).map(|e| e.data_start + m.inside.map(|i| i.at).unwrap_or(0)).unwrap_or(0)).unwrap_or(0);
    let mut made: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut unchecked = u64::MAX;
    let mut sent: std::collections::HashSet<String> = std::collections::HashSet::new();
    while k < entries.len() {
        if stop.load(Relaxed) {
            return Err(err(crate::extract::STOPPED));
        }
        let e = &entries[k];
        let t = target(out, &e.name)?;
        if e.is_dir {
            if made.insert(t.clone()) {
                fs::create_dir_all(&t)?;
            }
            k += 1;
            continue;
        }
        if let Some(p) = t.parent() {
            if made.insert(p.to_path_buf()) {
                fs::create_dir_all(p)?;
            }
        }
        if unchecked >= CHECK_FREE_EVERY {
            let free = crate::fsx::volume(out).free;
            if free < margin.min(64 << 20) {
                return Err(err(format!("not enough free space to go on ({} free)", human_bytes(free))));
            }
            unchecked = 0;
        }
        unchecked = unchecked.saturating_add(e.size);
        let part = crate::inplace::part_path(&t);
        crash_point("entry-start", None);
        if from.is_none() && e.packed < chunk && e.size <= crate::rar5x::WHOLE {
            let mut m = crate::rar5x::Mem { buf: Vec::with_capacity(e.size as usize), crc: crc32fast::Hasher::new(), stop, bytes: &progress.bytes };
            if e.method == 0 {
                rar5::store(&fh, e, &mut m)?;
            } else {
                d.unpack_piped(&mut pipe, k, e, &mut m, None, u64::MAX, &mut |_, _| Ok(()))?;
            }
            crate::rar5x::check(e, m.buf.len() as u64, m.crc)?;
            if !sent.insert(e.name.to_lowercase()) {
                writers.wait()?;
            }
            writers.send(Job { t, part, data: m.buf, e: e.clone() })?;
            progress.files.fetch_add(1, Relaxed);
            k += 1;
            let next = entries.get(k).map(|n| n.data_start).unwrap_or(e.data_start + e.packed);
            if next >= last_punch + chunk && k < entries.len() {
                writers.wait()?;
                flusher.wait()?;
                checkpoint(out, &fh, &d, Mark { k: k as u64, inside: None, state: true }, next)?;
                last_punch = next;
            }
            continue;
        }
        let direct = if from.is_none() && e.packed < chunk { crate::fsx::create_guarded(&t)? } else { None };
        let guarded = direct.is_some();
        let mut p = match (direct, from) {
            (Some(f), _) => Part { f, crc: crc32fast::Hasher::new(), n: 0, bytes: 0 },
            (None, from) => match from {
            Some(i) => {
                if !part.exists() && fs::metadata(&t).is_ok_and(|m| m.is_file() && m.len() >= i.done) {
                    rename_retry(&t, &part)?;
                    fsync_path(&part)?;
                }
                let mut f = OpenOptions::new().read(true).write(true).open(&part).map_err(|x| err(format!("\"{}\": the half-written file is missing ({x}), and part of the archive is already gone", e.name)))?;
                if f.metadata()?.len() < i.done {
                    return Err(err(format!("\"{}\": the half-written file is shorter than recorded", e.name)));
                }
                f.set_len(i.done)?;
                let mut crc = crc32fast::Hasher::new();
                let mut buf = vec![0u8; 8 << 20];
                let mut left = i.done;
                let mut r = std::io::BufReader::new(&f);
                while left > 0 {
                    let n = (buf.len() as u64).min(left) as usize;
                    r.read_exact(&mut buf[..n])?;
                    crc.update(&buf[..n]);
                    left -= n as u64;
                }
                drop(r);
                use std::io::Seek;
                f.seek(std::io::SeekFrom::End(0))?;
                Part { f, crc, n: i.done, bytes: 0 }
            }
            None => Part { f: File::create(&part)?, crc: crc32fast::Hasher::new(), n: 0, bytes: 0 },
            },
        };
        let start_from = from.take();
        if e.method == 0 {
            if start_from.is_some() {
                return Err(err("the saved place points inside a stored file"));
            }
            let mut live = Live { part: &mut p, progress, stop };
            rar5::store(&fh, e, &mut live)?;
        } else {
            let mut live = Live { part: &mut p, progress, stop };
            let kk = k as u64;
            let ds = e.data_start;
            let part_ref = &part;
            let mut on_safe = |dd: &Decoder, i: Inside| -> Result<()> {
                writers.wait()?;
                flusher.wait()?;
                fs::OpenOptions::new().write(true).open(part_ref)?.sync_all()?;
                crash_point("rar5-part-synced", None);
                checkpoint(out, &fh, dd, Mark { k: kk, inside: Some(i), state: true }, ds + i.at)?;
                last_punch = ds + i.at;
                Ok(())
            };
            d.unpack_piped(&mut pipe, k, e, &mut live, start_from, chunk, &mut on_safe)?;
        }
        if p.n != e.size || e.crc.is_some_and(|c| c != p.crc.clone().finalize()) {
            let _ = fs::remove_file(&part);
            return Err(err(format!("\"{}\" failed its check (damaged archive)", e.name)));
        }
        if let Some(m) = e.mtime.and_then(|v| crate::wintime::system_time(crate::index::Mtime::FileTime(v))) {
            p.f.set_times(fs::FileTimes::new().set_modified(m))?;
        }
        if guarded {
            crate::fsx::keep(&p.f)?;
            crash_point("written", None);
            flusher.send(p.f)?;
        } else {
            flusher.send(p.f)?;
            crash_point("written", None);
            rename_retry(&part, &t)?;
        }
        crash_point("kept", None);
        progress.files.fetch_add(1, Relaxed);
        k += 1;
        let next = entries.get(k).map(|n| n.data_start).unwrap_or(e.data_start + e.packed);
        if next >= last_punch + chunk && k < entries.len() {
            writers.wait()?;
            flusher.wait()?;
            checkpoint(out, &fh, &d, Mark { k: k as u64, inside: None, state: true }, next)?;
            last_punch = next;
        }
    }
    writers.wait()?;
    drop(writers);
    flusher.wait()?;
    drop(flusher);
    drop(fh);
    save_mark(out, &Mark { k: entries.len() as u64, inside: None, state: false })?;
    crash_point("rar5-all-out", None);
    crate::fsx::remove_retry(archive)?;
    crash_point("archive-deleted", None);
    fs::remove_dir_all(dir(out))?;
    progress.parts.store(1, Relaxed);
    Ok(FreeReport { files: total_files, bytes: total_bytes, deleted: 1, resumed })
}
