use super::decode::{folder_reader, Ctx, ID_LZMA2};
use super::header::Item;
use super::Opened;
use crate::extract::{create_file, ExtractReport, Progress, TestReport, STOPPED};
use crate::index::{Mtime, Problem};
use crate::wintime::system_time;
use crate::{err, Result};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::fs::{self, File, FileTimes};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Mutex};

const WHOLE: u64 = 256 << 20;

struct Budget {
    used: Mutex<u64>,
    cv: std::sync::Condvar,
    cap: u64,
}

impl Budget {
    fn new(cap: u64) -> Self {
        Budget { used: Mutex::new(0), cv: std::sync::Condvar::new(), cap }
    }

    fn take(&self, n: u64) {
        let _t = Timer(&prof::WAIT);
        let mut u = self.used.lock().unwrap();
        while *u > 0 && *u + n > self.cap {
            u = self.cv.wait(u).unwrap();
        }
        *u += n;
    }

    fn release(&self, n: u64) {
        *self.used.lock().unwrap() -= n;
        self.cv.notify_all();
    }
}

pub mod prof {
    use std::sync::atomic::AtomicU64;
    pub static WAIT: AtomicU64 = AtomicU64::new(0);
    pub static READ: AtomicU64 = AtomicU64::new(0);
    pub static BIG: AtomicU64 = AtomicU64::new(0);
    pub static WRITE: AtomicU64 = AtomicU64::new(0);
    pub static SETUP: AtomicU64 = AtomicU64::new(0);
    pub fn report() -> String {
        let ms = |a: &AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e6;
        format!("setup {:.0} ms, decoder waits for memory {:.0} ms, decode into memory {:.0} ms, big files {:.0} ms, writers busy {:.0} ms", ms(&SETUP), ms(&WAIT), ms(&READ), ms(&BIG), ms(&WRITE))
    }
}

struct Timed(&'static std::sync::atomic::AtomicU64, std::time::Instant);

#[allow(non_snake_case)]
fn Timer(a: &'static std::sync::atomic::AtomicU64) -> Timed {
    Timed(a, std::time::Instant::now())
}

impl Drop for Timed {
    fn drop(&mut self) {
        self.0.fetch_add(self.1.elapsed().as_nanos() as u64, Relaxed);
    }
}

pub fn copy_big(r: &mut dyn Read, w: &mut File, seen: &AtomicU64) -> io::Result<u64> {
    let mut buf = vec![0u8; 4 << 20];
    let mut n = 0u64;
    loop {
        let got = match r.read(&mut buf) {
            Ok(0) => return Ok(n),
            Ok(g) => g,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        w.write_all(&buf[..got])?;
        seen.fetch_add(got as u64, Relaxed);
        n += got as u64;
    }
}

struct Seen<'a, R: Read> {
    inner: R,
    n: &'a AtomicU64,
}

impl<R: Read> Read for Seen<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n.fetch_add(k as u64, Relaxed);
        Ok(k)
    }
}

pub struct Checked<R> {
    inner: R,
    left: u64,
    crc: Option<u32>,
    h: crc32fast::Hasher,
    verified: bool,
}

impl<R: Read> Checked<R> {
    pub fn new(inner: R, it: &Item) -> Self {
        Checked { inner, left: it.size, crc: it.crc, h: crc32fast::Hasher::new(), verified: false }
    }

    fn verify(&mut self) -> io::Result<()> {
        if !self.verified {
            self.verified = true;
            if let Some(c) = self.crc {
                if self.h.clone().finalize() != c {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "its CRC does not match (damaged)"));
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for Checked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            self.verify()?;
            return Ok(0);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min(self.left.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "its block ended before it did"));
        }
        self.h.update(&buf[..n]);
        self.left -= n as u64;
        if self.left == 0 {
            self.verify()?;
        }
        Ok(n)
    }
}

fn block_size(o: &Opened, k: usize) -> u64 {
    o.folder_items[k].iter().map(|&i| o.header.items[i].size).sum::<u64>().max(1)
}

pub fn block_threads(o: &Opened, k: usize, running: &[usize], threads: usize) -> u32 {
    if !o.header.folders[k].coders.iter().any(|c| c.id == ID_LZMA2) {
        return 1;
    }
    let threads = threads.max(1) as u64;
    let total: u64 = running.iter().map(|&b| block_size(o, b)).sum::<u64>().max(1);
    (threads * block_size(o, k)).div_ceil(total).clamp(1, threads) as u32
}
pub fn each_file(o: &Opened, path: &Path, file: &dyn crate::index::At, k: usize, threads: u32, stop: &AtomicBool, mut each: impl FnMut(usize, &mut dyn Read) -> Result<()>) -> Result<()> {
    let offs = o.header.pack_offsets();
    let cx = Ctx { file, path, header: &o.header, pack_offsets: &offs, threads, password: o.password.as_deref() };
    let mut r = folder_reader(&cx, &o.header.folders[k]).map_err(|e| err(e.to_string()))?;
    for &idx in &o.folder_items[k] {
        if stop.load(Relaxed) {
            return Err(err(STOPPED));
        }
        let it = &o.header.items[idx];
        let mut c = Checked::new(Stopper { inner: &mut r, stop }, it);
        let stopped = || if stop.load(Relaxed) { Some(err(STOPPED)) } else { None };
        each(idx, &mut c).map_err(|e| stopped().unwrap_or_else(|| err(format!("{}: {}", it.name, e.0))))?;
        io::copy(&mut c, &mut io::sink()).map_err(|e| stopped().unwrap_or_else(|| err(format!("{}: damaged ({e})", it.name))))?;
    }
    Ok(())
}

struct Stopper<'a, R> {
    inner: R,
    stop: &'a AtomicBool,
}

impl<R: Read> Read for Stopper<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.stop.load(Relaxed) {
            return Err(io::Error::other(STOPPED));
        }
        self.inner.read(buf)
    }
}

fn pool(threads: usize) -> Result<rayon::ThreadPool> {
    rayon::ThreadPoolBuilder::new().num_threads(threads.max(1)).build().map_err(|e| err(e.to_string()))
}

fn readable(o: &Opened) -> Vec<usize> {
    let bad: Vec<&Problem> = o.problems.iter().filter(|p| matches!(p.kind, "method" | "encrypted")).collect();
    let mut v: Vec<usize> = (0..o.header.folders.len())
        .filter(|k| {
            let f = &o.header.folders[*k];
            super::decode::unsupported(f).is_none() && (!super::decode::is_encrypted(f) || o.password.is_some())
        })
        .collect();
    let _ = bad;
    v.sort_by_key(|k| std::cmp::Reverse(o.header.folders[*k].size()));
    v
}

fn done(progress: &Progress) {
    progress.files.fetch_add(1, Relaxed);
}

pub fn test(archive: &Path, o: &Opened, threads: usize, progress: &Progress, stop: &AtomicBool) -> Result<TestReport> {
    let mut problems: Vec<String> = o.problems.iter().filter(|p| matches!(p.kind, "layout" | "method" | "encrypted")).map(|p| format!("{}: {}", p.name, p.error)).collect();
    let blocks = readable(o);
    let found: Vec<String> = pool(threads)?.install(|| {
        blocks
            .par_iter()
            .with_max_len(1)
            .filter_map(|&k| {
                let file = match crate::index::open_at(archive) {
                    Ok(f) => f,
                    Err(x) => return Some(format!("cannot read the archive ({x})")),
                };
                let t = block_threads(o, k, &blocks, threads);
                each_file(o, archive, &*file, k, t, stop, |idx, r| {
                    io::copy(&mut Seen { inner: r, n: &progress.bytes }, &mut io::sink()).map_err(|e| err(format!("damaged ({e})")))?;
                    let _ = idx;
                    done(progress);
                    Ok(())
                })
                .err()
                .map(|e| e.0)
            })
            .collect()
    });
    if stop.load(Relaxed) {
        return Err(err(STOPPED));
    }
    problems.extend(found);
    let tested: Vec<&Item> = blocks.iter().flat_map(|k| o.folder_items[*k].iter().map(|i| &o.header.items[*i])).collect();
    Ok(TestReport { files: tested.len() as u64, bytes: tested.iter().map(|i| i.size).sum(), problems })
}

pub fn target(out: &Path, parts: &[String]) -> PathBuf {
    let mut p = out.to_path_buf();
    for part in parts {
        p.push(part);
    }
    p
}

pub fn set_times(w: &File, it: &Item) -> io::Result<()> {
    use std::os::windows::fs::FileTimesExt;
    let mut t = FileTimes::new();
    let mut any = false;
    if let Some(m) = it.mtime.and_then(|v| system_time(Mtime::FileTime(v))) {
        t = t.set_modified(m);
        any = true;
    }
    if let Some(c) = it.ctime.and_then(|v| system_time(Mtime::FileTime(v))) {
        t = t.set_created(c);
        any = true;
    }
    if any {
        w.set_times(t)?;
    }
    Ok(())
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
    let setup = Timer(&prof::SETUP);
    let items = &o.header.items;
    let mut dirs = BTreeSet::new();
    for (it, parts) in items.iter().zip(&o.parts) {
        if it.is_dir {
            dirs.insert(target(out, parts));
        } else if parts.len() > 1 {
            dirs.insert(target(out, &parts[..parts.len() - 1]));
        }
    }
    for d in &dirs {
        fs::create_dir_all(d)?;
    }
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let fail = |name: &str, why: String| failures.lock().unwrap().push(format!("{name}: {why}"));
    for (k, it) in items.iter().enumerate() {
        if !it.is_dir && !it.has_stream {
            let t = target(out, &o.parts[k]);
            match create_file(&t).and_then(|w| set_times(&w, it)) {
                Ok(()) => done(progress),
                Err(x) => fail(&it.name, x.to_string()),
            }
        }
    }
    drop(setup);
    let blocks = readable(o);
    let writers = (threads / 2).clamp(1, 6);
    let (tx, rx) = mpsc::channel::<(usize, Vec<u8>)>();
    let rx = Mutex::new(rx);
    let budget = Budget::new((super::decode::memory_budget() / 4).max(256 << 20));
    let write_whole = |k: usize, data: &[u8]| -> io::Result<()> {
        let t = target(out, &o.parts[k]);
        let r = (|| {
            let mut w = create_file(&t)?;
            w.write_all(data)?;
            set_times(&w, &items[k])
        })();
        if r.is_err() {
            let _ = fs::remove_file(&t);
        }
        r
    };
    std::thread::scope(|s| -> Result<()> {
        for _ in 0..writers {
            s.spawn(|| loop {
                let job = rx.lock().unwrap().recv();
                let Ok((k, data)) = job else { break };
                let n = data.len() as u64;
                let tw = Timer(&prof::WRITE);
                let wrote = write_whole(k, &data);
                drop(tw);
                match wrote {
                    Ok(()) => done(progress),
                    Err(x) => fail(&items[k].name, x.to_string()),
                }
                drop(data);
                budget.release(n);
            });
        }
        let tx = tx;
        pool(threads)?.install(|| {
            blocks.par_iter().with_max_len(1).for_each(|&k| {
                let file = match crate::index::open_at(archive) {
                    Ok(f) => f,
                    Err(x) => return fail("the archive", format!("cannot be read ({x})")),
                };
                let t = block_threads(o, k, &blocks, threads);
                let r = each_file(o, archive, &*file, k, t, stop, |idx, r| {
                    let it = &items[idx];
                    if it.size <= WHOLE {
                        budget.take(it.size);
                        let mut v = Vec::with_capacity(it.size as usize);
                        let tr = Timer(&prof::READ);
                        let got = Seen { inner: r, n: &progress.bytes }.read_to_end(&mut v);
                        drop(tr);
                        if let Err(e) = got {
                            budget.release(it.size);
                            return Err(err(format!("damaged ({e})")));
                        }
                        tx.send((idx, v)).map_err(|_| err("the writers stopped"))?;
                        return Ok(());
                    }
                    let path = target(out, &o.parts[idx]);
                    let _tb = Timer(&prof::BIG);
                    let w = (|| -> io::Result<u64> {
                        let mut w = create_file(&path)?;
                        let n = copy_big(r, &mut w, &progress.bytes)?;
                        set_times(&w, it)?;
                        Ok(n)
                    })();
                    match w {
                        Ok(_) => {
                            done(progress);
                            Ok(())
                        }
                        Err(x) => {
                            let _ = fs::remove_file(&path);
                            Err(err(x.to_string()))
                        }
                    }
                });
                if let Err(e) = r {
                    if e.0 != STOPPED {
                        failures.lock().unwrap().push(e.0);
                    }
                }
            });
        });
        Ok(())
    })?;
    if stop.load(Relaxed) {
        return Err(err(STOPPED));
    }
    let failures = failures.into_inner().unwrap();
    if !failures.is_empty() {
        return Err(err(format!("{} files could not be extracted:\n  {}", failures.len(), failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n  "))));
    }
    let files: Vec<&Item> = items.iter().filter(|i| !i.is_dir).collect();
    Ok(ExtractReport { files: files.len() as u64, bytes: files.iter().map(|i| i.size).sum() })
}
