use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::FileExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows_sys::Win32::Storage::FileSystem::{
    FileStandardInfo, GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetFileInformationByHandleEx, GetVolumePathNameW, FILE_STANDARD_INFO,
};

pub fn write_all_at(f: &File, mut buf: &[u8], mut pos: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let n = f.seek_write(buf, pos)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "nothing could be written"));
        }
        buf = &buf[n..];
        pos += n as u64;
    }
    Ok(())
}

pub fn write_durable(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(data)?;
    f.sync_all()
}

pub fn fsync_path(path: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?.sync_all()
}

fn busy(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(5) | Some(32) | Some(33))
}

pub fn retry<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut tries = 0;
    loop {
        match op() {
            Err(e) if tries < 40 && busy(&e) => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            r => return r,
        }
    }
}

pub fn rename_retry(from: &Path, to: &Path) -> io::Result<()> {
    retry(|| fs::rename(from, to))
}

pub fn remove_retry(path: &Path) -> io::Result<()> {
    retry(|| match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    })
}

pub fn existing_ancestor(p: &Path) -> PathBuf {
    let mut cur = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    while !cur.exists() {
        match cur.parent() {
            Some(up) => cur = up.to_path_buf(),
            None => break,
        }
    }
    cur
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

pub fn volume_root(p: &Path) -> Option<String> {
    let w = wide(&existing_ancestor(p));
    let mut buf = vec![0u16; 1024];
    let ok = unsafe { GetVolumePathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if ok == 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]).to_lowercase())
}

pub fn same_volume(a: &Path, b: &Path) -> bool {
    match (volume_root(a), volume_root(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

pub struct Volume {
    pub free: u64,
    pub cluster: u64,
}

pub fn volume(dir: &Path) -> Volume {
    let at = existing_ancestor(dir);
    let mut free = 0u64;
    let w = wide(&at);
    unsafe {
        GetDiskFreeSpaceExW(w.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut());
    }
    let mut cluster = 4096u64;
    if let Some(root) = volume_root(&at) {
        let r: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let (mut spc, mut bps, mut nf, mut tc) = (0u32, 0u32, 0u32, 0u32);
        if unsafe { GetDiskFreeSpaceW(r.as_ptr(), &mut spc, &mut bps, &mut nf, &mut tc) } != 0 && spc > 0 && bps > 0 {
            cluster = spc as u64 * bps as u64;
        }
    }
    if let Some(fake) = std::env::var("SHEDZIP_TEST_FREE").ok().and_then(|v| v.parse().ok()) {
        free = fake;
    }
    Volume { free, cluster }
}

pub fn allocated(path: &Path) -> io::Result<u64> {
    let f = File::open(path)?;
    let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(f.as_raw_handle() as _, FileStandardInfo, &mut info as *mut _ as *mut _, std::mem::size_of::<FILE_STANDARD_INFO>() as u32)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.AllocationSize as u64)
}

pub struct Awake;

impl Awake {
    pub fn new() -> Self {
        use windows_sys::Win32::System::Power::{SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED};
        unsafe {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
        }
        Awake
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Power::{SetThreadExecutionState, ES_CONTINUOUS};
        unsafe {
            SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
}
#[repr(C)]
struct IoStatus {
    status: usize,
    info: usize,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtFlushBuffersFileEx(handle: isize, flags: u32, params: *mut u8, size: u32, io: *mut IoStatus) -> i32;
}

const FLUSH_FLAGS_NO_SYNC: u32 = 2;

pub fn flush_no_sync(f: &File) -> io::Result<()> {
    let mut io = IoStatus { status: 0, info: 0 };
    let r = unsafe { NtFlushBuffersFileEx(f.as_raw_handle() as isize, FLUSH_FLAGS_NO_SYNC, std::ptr::null_mut(), 0, &mut io) };
    if r < 0 { f.sync_all() } else { Ok(()) }
}
static GUARD: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static PROBE: std::sync::Mutex<()> = std::sync::Mutex::new(());
const GUARD_ACCESS: u32 = 0x4000_0000 | 0x0001_0000;
const GUARD_FLAGS: u32 = 0x80 | 0x0400_0000;

fn keep_on_close(f: &File) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FileDispositionInfoEx, SetFileInformationByHandle};
    let flags: u32 = 0x8;
    let ok = unsafe { SetFileInformationByHandle(f.as_raw_handle() as _, FileDispositionInfoEx, &flags as *const u32 as *const _, 4) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn rename_open(f: &File, to: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FileRenameInfo, SetFileInformationByHandle};
    let full: Vec<u16> = std::path::absolute(to)?.as_os_str().encode_wide().collect();
    let pre = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let name: Vec<u16> = if full.starts_with(&pre(r"\\?\")) {
        full
    } else if full.starts_with(&pre(r"\\")) {
        pre(r"\\?\UNC\").into_iter().chain(full[2..].iter().copied()).collect()
    } else {
        pre(r"\\?\").into_iter().chain(full).collect()
    };
    let bytes = name.len() * 2;
    let mut buf = vec![0u64; (20 + bytes + 2).div_ceil(8).max(3)];
    let p = buf.as_mut_ptr() as *mut u8;
    unsafe {
        *p = 1;
        std::ptr::write_unaligned(p.add(16) as *mut u32, bytes as u32);
        std::ptr::copy_nonoverlapping(name.as_ptr() as *const u8, p.add(20), bytes);
    }
    let ok = unsafe { SetFileInformationByHandle(f.as_raw_handle() as _, FileRenameInfo, buf.as_ptr() as *const _, (buf.len() * 8) as u32) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn guard_works(dir: &Path) -> bool {
    let probe = dir.join(format!(".shedzip-probe-{}", std::process::id()));
    let Ok(f) = crate::extract::create_with(&probe, GUARD_ACCESS, GUARD_FLAGS) else { return false };
    let kept = keep_on_close(&f).is_ok();
    drop(f);
    let there = probe.exists();
    let _ = fs::remove_file(&probe);
    kept && there
}

fn guarded(dir: Option<&Path>) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    if std::env::var_os("SHEDZIP_TEST_NO_GUARD").is_some() {
        return false;
    }
    if GUARD.load(Relaxed) == 0 {
        let _one = PROBE.lock().unwrap_or_else(|p| p.into_inner());
        if GUARD.load(Relaxed) == 0 {
            GUARD.store(if dir.is_some_and(guard_works) { 1 } else { 2 }, Relaxed);
        }
    }
    GUARD.load(Relaxed) == 1
}

pub enum Out {
    Guarded(File),
    Part(File, PathBuf),
}

impl Out {
    pub fn create(target: &Path, part: &Path) -> io::Result<Out> {
        if guarded(target.parent()) {
            return Ok(Out::Guarded(crate::extract::create_with(target, GUARD_ACCESS, GUARD_FLAGS)?));
        }
        Ok(Out::Part(crate::extract::create_file(part)?, part.to_path_buf()))
    }

    pub fn file(&mut self) -> &mut File {
        match self {
            Out::Guarded(f) | Out::Part(f, _) => f,
        }
    }

    pub fn finish(self, target: &Path) -> io::Result<()> {
        match self {
            Out::Guarded(f) => keep_on_close(&f),
            Out::Part(f, part) => {
                drop(f);
                rename_retry(&part, target)
            }
        }
    }

    pub fn hold(self, part: &Path) -> io::Result<Out> {
        match self {
            Out::Guarded(f) => {
                rename_open(&f, part)?;
                keep_on_close(&f)?;
                Ok(Out::Part(f, part.to_path_buf()))
            }
            p => Ok(p),
        }
    }

    pub fn abandon(self) {
        if let Out::Part(f, part) = self {
            drop(f);
            let _ = fs::remove_file(part);
        }
    }
}

pub fn make_dirs<'a>(dirs: impl Iterator<Item = &'a Path>) -> io::Result<()> {
    let mut set = std::collections::BTreeSet::new();
    for d in dirs {
        set.insert(d.to_path_buf());
    }
    for d in &set {
        fs::create_dir_all(d)?;
    }
    Ok(())
}