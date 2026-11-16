use crate::decode::{decode_to, supported, Scratch};
use crate::index::{check_layout, read_index, Entry, Index, Problem};
use crate::names::check_entries;
use crate::wintime::system_time;
use crate::{err, Result};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::fs::{self, File, FileTimes};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

pub const STOPPED: &str = "stopped";

pub mod profile {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    use std::time::Duration;
    pub static ON: AtomicBool = AtomicBool::new(false);
    static NS: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    pub fn add(create: Duration, write: Duration, times: Duration, close: Duration) {
        for (i, d) in [create, write, times, close].iter().enumerate() {
            NS[i].fetch_add(d.as_nanos() as u64, Relaxed);
        }
    }
    pub fn report() -> String {
        let ms = |i: usize| NS[i].load(Relaxed) as f64 / 1e6;
        format!("create {:.0} ms, decode+write {:.0} ms, set time {:.0} ms, close {:.0} ms (summed over threads)", ms(0), ms(1), ms(2), ms(3))
    }
}

#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    pub parts: AtomicU64,
    pub parts_total: AtomicU64,
}

pub struct Counted<'a, W: Write> {
    pub inner: W,
    pub n: &'a AtomicU64,
}

impl<W: Write> Write for Counted<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let k = self.inner.write(buf)?;
        self.n.fetch_add(k as u64, Relaxed);
        Ok(k)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub struct Opened {
    pub index: Index,
    pub problems: Vec<Problem>,
}

pub fn open(archive: &Path) -> Result<Opened> {
    open_pw(archive, None)
}

pub fn open_pw(archive: &Path, password: Option<&str>) -> Result<Opened> {
    let file = File::open(archive)?;
    let size = file.metadata()?.len();
    let mut index = read_index(&file, size)?;
    let mut problems = check_entries(&mut index.entries);
    problems.extend(check_layout(&file, &mut index));
    crate::zipcrypt::unlock(&file, &mut index.entries, &mut problems, password)?;
    Ok(Opened { index, problems })
}

fn pool(threads: usize) -> Result<rayon::ThreadPool> {
    rayon::ThreadPoolBuilder::new().num_threads(threads.max(1)).build().map_err(|e| err(e.to_string()))
}

fn biggest_first<'a>(entries: impl Iterator<Item = &'a Entry>) -> Vec<&'a Entry> {
    let mut v: Vec<&Entry> = entries.collect();
    const BIG: u64 = 1 << 20;
    v.sort_by(|a, b| match (a.size >= BIG, b.size >= BIG) {
        (true, true) => b.size.cmp(&a.size),
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.lho.cmp(&b.lho),
    });
    v
}

pub struct TestReport {
    pub files: u64,
    pub bytes: u64,
    pub problems: Vec<String>,
}

pub fn test(archive: &Path, o: &Opened, threads: usize, progress: &Progress, stop: &AtomicBool) -> Result<TestReport> {
    let mut problems: Vec<String> = o
        .problems
        .iter()
        .filter(|p| matches!(p.kind, "layout" | "method" | "encrypted"))
        .map(|p| format!("{}: {}", p.name, p.error))
        .collect();
    let files = biggest_first(
        o.index.entries.iter().filter(|e| !e.is_dir && e.data_start > 0 && supported(crate::zipcrypt::inner_method(e)) && (!crate::zipcrypt::encrypted(e) || e.password.is_some())),
    );
    let found: Vec<String> = pool(threads)?.install(|| {
        files
            .par_iter()
            .with_max_len(1)
            .map_init(
                || (File::open(archive), Scratch::default()),
                |(file, buf), e| {
                    if stop.load(Relaxed) {
                        return Some(STOPPED.to_string());
                    }
                    let file = match file.as_ref() {
                        Ok(f) => f,
                        Err(x) => return Some(format!("{}: cannot read the archive ({x})", e.name)),
                    };
                    match decode_to(file, e, &mut Counted { inner: std::io::sink(), n: &progress.bytes }, buf) {
                        Ok(()) => {
                            progress.files.fetch_add(1, Relaxed);
                            None
                        }
                        Err(x) => Some(format!("{}: damaged ({})", e.name, x.0)),
                    }
                },
            )
            .flatten()
            .collect()
    });
    if stop.load(Relaxed) {
        return Err(err(STOPPED));
    }
    problems.extend(found);
    Ok(TestReport { files: files.len() as u64, bytes: files.iter().map(|e| e.size).sum(), problems })
}

pub(crate) fn create_file(path: &Path) -> std::io::Result<File> {
    create_with(path, 0x4000_0000, 0x80)
}

pub(crate) fn create_with(path: &Path, access: u32, flags: u32) -> std::io::Result<File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::CreateFileW;
    const FILE_SHARE_READ: u32 = 1;
    const CREATE_ALWAYS: u32 = 2;
    let full = std::path::absolute(path)?;
    let mut wide: Vec<u16> = full.as_os_str().encode_wide().collect();
    if wide.len() >= 248 && !full.as_os_str().to_string_lossy().starts_with(r"\\?\") {
        wide = r"\\?\".encode_utf16().chain(wide).collect();
    }
    wide.push(0);
    unsafe {
        let h = CreateFileW(wide.as_ptr(), access, FILE_SHARE_READ, std::ptr::null(), CREATE_ALWAYS, flags, std::ptr::null_mut());
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        Ok(File::from_raw_handle(h as _))
    }
}

pub fn reserve(f: &File, bytes: u64) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FileAllocationInfo, SetFileInformationByHandle, FILE_ALLOCATION_INFO};
    let info = FILE_ALLOCATION_INFO { AllocationSize: bytes as i64 };
    let ok = unsafe {
        SetFileInformationByHandle(f.as_raw_handle() as _, FileAllocationInfo, &info as *const _ as *const _, std::mem::size_of::<FILE_ALLOCATION_INFO>() as u32)
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub fn create_bench(dir: &Path, n: usize, bytes: usize) -> std::io::Result<std::time::Duration> {
    use std::io::Write;
    fs::create_dir_all(dir)?;
    let mut data = vec![0u8; bytes];
    let mut x: u32 = 1;
    for b in data.iter_mut() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x as u8;
    }
    let t = std::time::Instant::now();
    let mode = std::env::var("SZIP_PREALLOC").unwrap_or_default();
    for i in 0..n {
        let mut f = create_file(&dir.join(format!("f{i}.bin")))?;
        if bytes > 0 {
            data[0] = i as u8;
            match mode.as_str() {
                "eof" => f.set_len(bytes as u64)?,
                "alloc" => reserve(&f, bytes as u64)?,
                _ => {}
            }
            f.write_all(&data)?;
        }
    }
    Ok(t.elapsed())
}

fn join(out: &Path, parts: &[String]) -> PathBuf {
    let mut p = out.to_path_buf();
    for part in parts {
        p.push(part);
    }
    p
}

pub struct ExtractReport {
    pub files: u64,
    pub bytes: u64,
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
    for e in &o.index.entries {
        if e.is_dir {
            dirs.insert(join(out, &e.parts));
        } else if e.parts.len() > 1 {
            dirs.insert(join(out, &e.parts[..e.parts.len() - 1]));
        }
    }
    for d in &dirs {
        fs::create_dir_all(d)?;
    }
    let files = biggest_first(o.index.entries.iter().filter(|e| !e.is_dir));
    let total: u64 = files.iter().map(|e| e.size).sum();
    let failures: Vec<String> = pool(threads)?.install(|| {
        files
            .par_iter()
            .with_max_len(1)
            .map_init(
                || (File::open(archive), Scratch::default()),
                |(file, buf), e| {
                    if stop.load(Relaxed) {
                        return Some(STOPPED.to_string());
                    }
                    let file = match file.as_ref() {
                        Ok(f) => f,
                        Err(x) => return Some(format!("{}: cannot read the archive ({x})", e.name)),
                    };
                    let target = join(out, &e.parts);
                    let _boost = (e.size as u128 * threads as u128 > total as u128 && std::ptr::eq(*e, files[0])).then(crate::fsx::Urgent::now);
                    let result = (|| -> Result<()> {
                        let t0 = std::time::Instant::now();
                        let mut w = create_file(&target)?;
                        let t1 = std::time::Instant::now();
                        decode_to(file, e, &mut Counted { inner: &mut w, n: &progress.bytes }, buf)?;
                        let t2 = std::time::Instant::now();
                        if let Some(t) = system_time(e.mtime) {
                            w.set_times(FileTimes::new().set_modified(t))?;
                        }
                        let t3 = std::time::Instant::now();
                        drop(w);
                        let t4 = std::time::Instant::now();
                        if profile::ON.load(Relaxed) {
                            profile::add(t1 - t0, t2 - t1, t3 - t2, t4 - t3);
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            progress.files.fetch_add(1, Relaxed);
                            None
                        }
                        Err(x) => {
                            let _ = fs::remove_file(&target);
                            Some(format!("{}: {}", e.name, x))
                        }
                    }
                },
            )
            .flatten()
            .collect()
    });
    if stop.load(Relaxed) {
        return Err(err(STOPPED));
    }
    if !failures.is_empty() {
        return Err(err(format!("{} files could not be extracted:\n  {}", failures.len(), failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n  "))));
    }
    Ok(ExtractReport { files: files.len() as u64, bytes: files.iter().map(|e| e.size).sum() })
}
