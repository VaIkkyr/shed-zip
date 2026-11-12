use crate::crash::crash_point;
use crate::decode::{STORED, ZSTD};
use crate::extract::create_file;
use crate::fsx::{fsync_path, rename_retry, write_durable};
use crate::index::Entry;
use crate::wintime::system_time;
use crate::{err, human_bytes, Error};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io;
use std::os::windows::fs::FileExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA};
use windows_sys::Win32::System::IO::DeviceIoControl;

const BUF: usize = 8 << 20;
pub const MARK_FILE: &str = "stream.txt";
const FILE_SUPPORTS_SPARSE_FILES: u32 = 0x40;

pub fn chunk() -> u64 {
    std::env::var("SHEDZIP_TEST_CHUNK").ok().and_then(|v| v.parse().ok()).filter(|&n: &u64| n > 0).unwrap_or(1 << 30)
}

fn release_below(margin: u64) -> u64 {
    std::env::var("SHEDZIP_TEST_RELEASE_BELOW").ok().and_then(|v| v.parse().ok()).unwrap_or(margin + 2 * chunk())
}

pub fn streamable(e: &Entry) -> bool {
    !e.is_dir && matches!(e.method, STORED | ZSTD)
}

pub fn need(e: &Entry, largest_frame: u64) -> u64 {
    e.size.saturating_sub(e.packed) + chunk() + largest_frame
}

pub fn largest_frame(f: &File, e: &Entry) -> io::Result<u64> {
    if e.method == STORED {
        return Ok(0);
    }
    let ds = crate::index::local_data_start(f, e).map_err(|x| io::Error::other(x.0))?;
    let end = ds + e.packed;
    let mut buf = vec![0u8; 16 << 20];
    let (mut base, mut have) = (ds, 0usize);
    let mut at = |pos: u64, n: usize, buf: &mut Vec<u8>| -> io::Result<usize> {
        if pos < base || pos + n as u64 > base + have as u64 {
            base = pos;
            let want = (buf.len() as u64).min(end - pos) as usize;
            read_full(f, &mut buf[..want.max(n)], pos)?;
            have = want.max(n);
        }
        Ok((pos - base) as usize)
    };
    let (mut pos, mut largest) = (ds, 0u64);
    while pos < end {
        let start = pos;
        let i = at(pos, 4, &mut buf)?;
        let magic = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
        if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
            let i = at(pos + 4, 4, &mut buf)?;
            pos += 8 + u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) as u64;
            continue;
        }
        if magic != 0xFD2F_B528 {
            return Ok(e.packed);
        }
        let i = at(pos + 4, 1, &mut buf)?;
        let fhd = buf[i];
        let single = (fhd >> 5) & 1 == 1;
        pos += 5 + if single { 0 } else { 1 } + [0u64, 1, 2, 4][(fhd & 3) as usize] + [if single { 1 } else { 0 }, 2, 4, 8][(fhd >> 6) as usize];
        loop {
            if pos + 3 > end {
                return Ok(e.packed);
            }
            let i = at(pos, 3, &mut buf)?;
            let v = buf[i] as u32 | (buf[i + 1] as u32) << 8 | (buf[i + 2] as u32) << 16;
            pos += 3 + if (v >> 1) & 3 == 1 { 1 } else { (v >> 3) as u64 };
            if v & 1 == 1 {
                break;
            }
        }
        if (fhd >> 2) & 1 == 1 {
            pos += 4;
        }
        largest = largest.max(pos - start);
    }
    Ok(largest)
}

pub fn volume_can_free(dir: &Path) -> bool {
    if std::env::var("SHEDZIP_TEST_NO_SPARSE").is_ok() {
        return false;
    }
    let Some(root) = crate::fsx::volume_root(dir) else { return false };
    let r: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    let mut flags = 0u32;
    let ok = unsafe { GetVolumeInformationW(r.as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut flags, std::ptr::null_mut(), 0) };
    ok != 0 && flags & FILE_SUPPORTS_SPARSE_FILES != 0
}

fn ioctl(f: &File, code: u32, input: *const core::ffi::c_void, len: u32) -> io::Result<()> {
    let mut back = 0u32;
    let ok = unsafe { DeviceIoControl(f.as_raw_handle() as _, code, input, len, std::ptr::null_mut(), 0, &mut back, std::ptr::null_mut()) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn make_sparse(f: &File) -> io::Result<()> {
    ioctl(f, FSCTL_SET_SPARSE, std::ptr::null(), 0)
}

fn release(f: &File, from: u64, to: u64) -> io::Result<()> {
    if to <= from {
        return Ok(());
    }
    let z = FILE_ZERO_DATA_INFORMATION { FileOffset: from as i64, BeyondFinalZero: to as i64 };
    ioctl(f, FSCTL_SET_ZERO_DATA, &z as *const _ as *const _, std::mem::size_of::<FILE_ZERO_DATA_INFORMATION>() as u32)?;
    f.sync_all()
}

pub struct Mark {
    pub lho: u64,
    pub data_start: u64,
    pub read: u64,
    pub written: u64,
    pub mid: bool,
}

pub fn load_mark(path: &Path) -> Option<Mark> {
    let t = fs::read_to_string(path).ok()?;
    let v: Vec<u64> = t.split_whitespace().filter_map(|x| x.parse().ok()).collect();
    match v.as_slice() {
        [lho, ds, r, w] => Some(Mark { lho: *lho, data_start: *ds, read: *r, written: *w, mid: false }),
        [lho, ds, r, w, m] => Some(Mark { lho: *lho, data_start: *ds, read: *r, written: *w, mid: *m == 1 }),
        _ => None,
    }
}

fn save_mark(path: &Path, m: &Mark) -> io::Result<()> {
    let tmp = path.with_extension("new");
    write_durable(&tmp, format!("{} {} {} {} {}\n", m.lho, m.data_start, m.read, m.written, m.mid as u8).as_bytes())?;
    rename_retry(&tmp, path)?;
    fsync_path(path)
}

fn crc_prefix(f: &File, len: u64) -> io::Result<crc32fast::Hasher> {
    let mut h = crc32fast::Hasher::new();
    let mut buf = vec![0u8; BUF];
    let mut pos = 0u64;
    while pos < len {
        let want = buf.len().min((len - pos) as usize);
        let n = f.seek_read(&mut buf[..want], pos)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the part file is shorter than recorded"));
        }
        h.update(&buf[..n]);
        pos += n as u64;
    }
    Ok(h)
}

fn read_full(f: &File, buf: &mut [u8], pos: u64) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = f.seek_read(&mut buf[off..], pos + off as u64)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the archive ended in the middle of an entry"));
        }
        off += n;
    }
    Ok(())
}

pub struct Big<'a> {
    pub archive: &'a File,
    pub entry: &'a Entry,
    pub target: &'a Path,
    pub part: &'a Path,
    pub mark_path: &'a Path,
    pub stop: &'a AtomicBool,
    pub free: &'a dyn Fn() -> u64,
    pub margin: u64,
    pub on_bytes: &'a dyn Fn(u64),
    pub solid_ok: bool,
}

struct Run<'a, 'b> {
    b: &'b Big<'a>,
    out: File,
    crc: crc32fast::Hasher,
    mark: Mark,
    written: u64,
    chunk: u64,
}

impl Run<'_, '_> {
    fn emit(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.written + data.len() as u64 > self.b.entry.size {
            return Err(err(format!("\"{}\" comes out larger than the archive says (damaged archive)", self.b.entry.name)));
        }
        crate::fsx::write_all_at(&self.out, data, self.written)?;
        self.crc.update(data);
        self.written += data.len() as u64;
        (self.b.on_bytes)(self.written);
        Ok(())
    }

    fn boundary(&mut self, read: u64, mid: bool) -> Result<(), Error> {
        if read < self.mark.read + self.chunk {
            return Ok(());
        }
        if mid && !self.mark.mid && (self.b.free)() >= release_below(self.b.margin) {
            return Ok(());
        }
        self.out.sync_all()?;
        crash_point("stream-synced", None);
        self.mark.read = read;
        self.mark.written = self.written;
        self.mark.mid = mid;
        save_mark(self.b.mark_path, &self.mark)?;
        crash_point("stream-marked", None);
        release(self.b.archive, self.mark.data_start, self.mark.data_start + read)?;
        crash_point("stream-released", None);
        Ok(())
    }

    fn guard(&self, since_mark: u64) -> Result<(), Error> {
        if self.b.stop.load(Relaxed) {
            return Err(err("stopped"));
        }
        let free = (self.b.free)();
        if free < self.b.margin && since_mark > 0 {
            return Err(err(format!(
                "not enough free space for \"{}\": it is one solid block from {} on, so its space could not be handed back as it was written ({} free)",
                self.b.entry.name,
                human_bytes(self.mark.read),
                human_bytes(free)
            )));
        }
        Ok(())
    }
}

pub fn extract_big(b: &Big) -> Result<bool, Error> {
    let done = fs::metadata(b.target).map(|m| m.is_file() && m.len() == b.entry.size).unwrap_or(false) && crate::inplace::crc_of_file(b.target).ok() == Some(b.entry.crc);
    if !done && load_mark(b.mark_path).is_some_and(|m| m.lho == b.entry.lho && m.mid && m.read > 0) {
        fs::remove_file(b.part).or_else(|x| if x.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(x) })?;
        return Ok(true);
    }
    let r = extract_big_inner(b).map(|_| false);
    if r.is_err() && load_mark(b.mark_path).is_some_and(|m| m.lho == b.entry.lho && m.read == 0) {
        let _ = fs::remove_file(b.part);
        let _ = fs::remove_file(b.mark_path);
    }
    r
}

fn extract_big_inner(b: &Big) -> Result<(), Error> {
    let e = b.entry;
    let resumed = load_mark(b.mark_path).filter(|m| m.lho == e.lho);
    if resumed.is_some() && fs::metadata(b.target).map(|m| m.is_file() && m.len() == e.size).unwrap_or(false) && crate::inplace::crc_of_file(b.target).ok() == Some(e.crc) {
        return Ok(());
    }
    let (mark, out, crc) = match resumed {
        Some(m) => {
            let out = OpenOptions::new().read(true).write(true).open(b.part).map_err(|x| err(format!("\"{}\": the half-written file is missing ({x}), and part of it is already gone from the archive", e.name)))?;
            if out.metadata()?.len() < m.written {
                return Err(err(format!("\"{}\": the half-written file is shorter than recorded, and part of it is already gone from the archive", e.name)));
            }
            out.set_len(m.written)?;
            let crc = crc_prefix(&out, m.written)?;
            (m, out, crc)
        }
        None => {
            let ds = crate::index::local_data_start(b.archive, e).map_err(|x| err(format!("\"{}\": {}", e.name, x)))?;
            if let Some(parent) = b.target.parent() {
                fs::create_dir_all(parent)?;
            }
            let out = create_file(b.part)?;
            drop(out);
            let out = OpenOptions::new().read(true).write(true).open(b.part)?;
            let m = Mark { lho: e.lho, data_start: ds, read: 0, written: 0, mid: false };
            save_mark(b.mark_path, &m)?;
            (m, out, crc32fast::Hasher::new())
        }
    };
    let written = mark.written;
    let mut r = Run { b, out, crc, mark, written, chunk: chunk() };
    let start = r.mark.read;
    let ds = r.mark.data_start;
    let mut buf = vec![0u8; BUF];
    match e.method {
        STORED => {
            let mut pos = start;
            while pos < e.packed {
                r.guard(pos - r.mark.read)?;
                let n = BUF.min((e.packed - pos) as usize);
                read_full(b.archive, &mut buf[..n], ds + pos)?;
                r.emit(&buf[..n])?;
                pos += n as u64;
                r.boundary(pos, false)?;
            }
        }
        ZSTD => {
            use zstd::stream::raw::{Decoder, InBuffer, Operation, OutBuffer};
            let mut d = Decoder::new()?;
            d.set_parameter(zstd::stream::raw::DParameter::WindowLogMax(31))?;
            let mut out_buf = vec![0u8; BUF];
            let mut pos = start;
            let (mut last, mut full) = (0usize, false);
            while pos < e.packed {
                r.guard(pos - r.mark.read)?;
                let n = BUF.min((e.packed - pos) as usize);
                read_full(b.archive, &mut buf[..n], ds + pos)?;
                let mut inb = InBuffer::around(&buf[..n]);
                while inb.pos() < n {
                    let mut ob = OutBuffer::around(&mut out_buf[..]);
                    last = d.run(&mut inb, &mut ob).map_err(|x| err(format!("\"{}\" is damaged ({x})", e.name)))?;
                    let made = ob.pos();
                    full = made == out_buf.len();
                    if made > 0 {
                        r.emit(&out_buf[..made])?;
                    }
                    if last == 0 && !full {
                        r.boundary(pos + inb.pos() as u64, false)?;
                    } else if b.solid_ok && last != 0 {
                        r.boundary(pos + inb.pos() as u64, true)?;
                    }
                }
                pos += n as u64;
            }
            while last != 0 && full {
                let mut ob = OutBuffer::around(&mut out_buf[..]);
                let mut empty = InBuffer::around(&[]);
                last = d.run(&mut empty, &mut ob).map_err(|x| err(format!("\"{}\" is damaged ({x})", e.name)))?;
                let made = ob.pos();
                full = made == out_buf.len();
                if made > 0 {
                    r.emit(&out_buf[..made])?;
                }
            }
            if last != 0 {
                return Err(err(format!("\"{}\" is damaged (the compressed data ends early)", e.name)));
            }
        }
        m => return Err(err(format!("\"{}\" is compressed with method {m}, which cannot be freed as it is written", e.name))),
    }
    if r.written != e.size {
        return Err(err(format!("\"{}\" came out {} bytes, the archive says {} (damaged archive)", e.name, r.written, e.size)));
    }
    if r.crc.clone().finalize() != e.crc {
        return Err(err(format!("\"{}\" failed its CRC check (damaged archive)", e.name)));
    }
    if let Some(t) = system_time(e.mtime) {
        r.out.set_times(FileTimes::new().set_modified(t))?;
    }
    r.out.sync_all()?;
    drop(r);
    rename_retry(b.part, b.target)?;
    fsync_path(b.target)?;
    crash_point("stream-renamed", None);
    Ok(())
}
