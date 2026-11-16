use crate::extract::{ExtractReport, Progress, STOPPED};
use crate::rar5::{self, Decoder, Entry, Pipe, Sink};
use crate::{err, Result};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Mutex};

pub(crate) const WHOLE: u64 = 8 << 20;
const QUEUE: usize = 32;
const MAX_WRITERS: usize = 8;

pub fn can(archive: &Path) -> bool {
    if crate::rar5run::why_not(archive).is_some() {
        return false;
    }
    let Ok(a) = rar5::read(archive) else { return false };
    let mut seen = HashSet::new();
    a.entries.iter().all(|e| e.is_dir || (e.size != u64::MAX && seen.insert(e.name.to_lowercase())))
}

pub(crate) struct Mem<'a> {
    pub(crate) buf: Vec<u8>,
    pub(crate) crc: crc32fast::Hasher,
    pub(crate) stop: &'a AtomicBool,
    pub(crate) bytes: &'a AtomicU64,
}

impl Sink for Mem<'_> {
    fn put(&mut self, data: &[u8]) -> Result<()> {
        if self.stop.load(Relaxed) {
            return Err(err(STOPPED));
        }
        self.buf.extend_from_slice(data);
        self.crc.update(data);
        self.bytes.fetch_add(data.len() as u64, Relaxed);
        Ok(())
    }
}

struct Disk<'a> {
    f: File,
    crc: crc32fast::Hasher,
    n: u64,
    stop: &'a AtomicBool,
    bytes: &'a AtomicU64,
}

impl Sink for Disk<'_> {
    fn put(&mut self, data: &[u8]) -> Result<()> {
        if self.stop.load(Relaxed) {
            return Err(err(STOPPED));
        }
        self.f.write_all(data)?;
        self.crc.update(data);
        self.n += data.len() as u64;
        self.bytes.fetch_add(data.len() as u64, Relaxed);
        Ok(())
    }
}

fn decode(f: &File, d: &mut Decoder, pipe: &mut Pipe, k: usize, e: &Entry, sink: &mut dyn Sink) -> Result<()> {
    if e.method == 0 {
        rar5::store(f, e, sink)
    } else {
        d.unpack_piped(pipe, k, e, sink, None, u64::MAX, &mut |_, _| Ok(()))
    }
}

pub(crate) fn check(e: &Entry, n: u64, crc: crc32fast::Hasher) -> Result<()> {
    if n != e.size || e.crc.is_some_and(|c| c != crc.finalize()) {
        return Err(err(format!("\"{}\" failed its check (damaged archive)", e.name)));
    }
    Ok(())
}

pub(crate) fn times(f: &File, e: &Entry) -> std::io::Result<()> {
    if let Some(m) = e.mtime.and_then(|v| crate::wintime::system_time(crate::index::Mtime::FileTime(v))) {
        f.set_times(fs::FileTimes::new().set_modified(m))?;
    }
    Ok(())
}

fn attrs(path: &Path, e: &Entry) {
    use std::os::windows::ffi::OsStrExt;
    const KEEP: u32 = 0x1 | 0x2 | 0x4;
    if !e.windows || e.attr & KEEP == 0 {
        return;
    }
    let Ok(full) = std::path::absolute(path) else { return };
    let mut w: Vec<u16> = full.as_os_str().encode_wide().collect();
    if !w.starts_with(&r"\\?\".encode_utf16().collect::<Vec<u16>>()) {
        w = r"\\?\".encode_utf16().chain(w).collect();
    }
    w.push(0);
    unsafe { windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(w.as_ptr(), e.attr & (KEEP | 0x20)) };
}

fn write_one(path: &Path, data: &[u8], e: &Entry) -> std::io::Result<()> {
    let mut f = crate::extract::create_file(path)?;
    f.write_all(data)?;
    times(&f, e)?;
    drop(f);
    attrs(path, e);
    Ok(())
}

pub fn extract(archive: &Path, out: &Path, threads: usize, progress: &Progress, stop: &AtomicBool) -> Result<ExtractReport> {
    let entries = rar5::read(archive)?.entries;
    let f = File::open(archive)?;
    let mut d = Decoder::new();
    let mut pipe = Pipe::new(&f, &entries, 0, None, &d)?;
    let failed: Mutex<Option<String>> = Mutex::new(None);
    let (tx, rx) = mpsc::sync_channel::<(PathBuf, Vec<u8>, usize)>(QUEUE);
    let rx = Mutex::new(rx);
    let entries = &entries;
    std::thread::scope(|s| -> Result<ExtractReport> {
        for _ in 0..threads.clamp(1, MAX_WRITERS) {
            s.spawn(|| loop {
                let job = rx.lock().unwrap().recv();
                let Ok((path, data, i)) = job else { break };
                match write_one(&path, &data, &entries[i]) {
                    Ok(()) => {
                        progress.files.fetch_add(1, Relaxed);
                    }
                    Err(x) => {
                        let _ = fs::remove_file(&path);
                        failed.lock().unwrap().get_or_insert(format!("{}: {x}", entries[i].name));
                    }
                }
            });
        }
        let tx = tx;
        let mut made: HashSet<PathBuf> = HashSet::new();
        let (mut files, mut bytes) = (0u64, 0u64);
        for (k, e) in entries.iter().enumerate() {
            if stop.load(Relaxed) {
                return Err(err(STOPPED));
            }
            if let Some(why) = failed.lock().unwrap().clone() {
                return Err(err(why));
            }
            let t = crate::rar5run::target(out, &e.name)?;
            if e.is_dir {
                if made.insert(t.clone()) {
                    fs::create_dir_all(&t)?;
                }
                continue;
            }
            if let Some(p) = t.parent() {
                if made.insert(p.to_path_buf()) {
                    fs::create_dir_all(p)?;
                }
            }
            if e.size <= WHOLE {
                let mut m = Mem { buf: Vec::with_capacity(e.size as usize), crc: crc32fast::Hasher::new(), stop, bytes: &progress.bytes };
                decode(&f, &mut d, &mut pipe, k, e, &mut m)?;
                check(e, m.buf.len() as u64, m.crc)?;
                tx.send((t, m.buf, k)).map_err(|_| err("the file writers stopped"))?;
            } else {
                let held = crate::fsx::create_guarded(&t)?;
                let guarded = held.is_some();
                let file = match held {
                    Some(f) => f,
                    None => crate::extract::create_file(&t)?,
                };
                let mut w = Disk { f: file, crc: crc32fast::Hasher::new(), n: 0, stop, bytes: &progress.bytes };
                let done = decode(&f, &mut d, &mut pipe, k, e, &mut w).and_then(|_| check(e, w.n, w.crc.clone())).and_then(|_| Ok(times(&w.f, e)?)).and_then(|_| if guarded { Ok(crate::fsx::keep(&w.f)?) } else { Ok(()) });
                drop(w);
                if let Err(x) = done {
                    if !guarded {
                        let _ = fs::remove_file(&t);
                    }
                    return Err(x);
                }
                attrs(&t, e);
                progress.files.fetch_add(1, Relaxed);
            }
            files += 1;
            bytes += e.size;
        }
        drop(tx);
        Ok(ExtractReport { files, bytes })
    })
    .and_then(|r| match failed.into_inner().unwrap() {
        Some(why) => Err(err(why)),
        None => Ok(r),
    })
}
