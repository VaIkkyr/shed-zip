use crate::crash::crash_point;
use crate::decode::{DEFLATE, STORED, ZSTD};
use crate::extract::create_file;
use crate::fsx::{fsync_path, rename_retry, write_durable};
use crate::index::Entry;
use crate::wintime::system_time;
use crate::zblock::{self, BlockHeader, Blocks, FrameHeader};
use crate::{err, human_bytes, Error};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io;
use std::os::windows::fs::FileExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA};
use windows_sys::Win32::System::IO::DeviceIoControl;

const BUF: usize = 8 << 20;
const WINDOW_32K: u64 = 32 << 10;
pub const MARK_FILE: &str = "stream.txt";
const FILE_SUPPORTS_SPARSE_FILES: u32 = 0x40;

pub fn chunk() -> u64 {
    std::env::var("SHEDZIP_TEST_CHUNK").ok().and_then(|v| v.parse().ok()).filter(|&n: &u64| n > 0).unwrap_or(1 << 30)
}

pub fn streamable(e: &Entry) -> bool {
    !e.is_dir && matches!(e.method, STORED | ZSTD | DEFLATE) && !crate::zipcrypt::encrypted(e)
}

pub fn need(e: &Entry, held: u64) -> u64 {
    e.size.saturating_sub(e.packed) + chunk() + held
}

pub fn held_back(f: &File, e: &Entry) -> io::Result<u64> {
    if e.method == STORED {
        return Ok(0);
    }
    if e.method == DEFLATE {
        return Ok(WINDOW_32K);
    }
    let ds = crate::index::local_data_start(f, e).map_err(|x| io::Error::other(x.0))?;
    let mut head = vec![0u8; 18.min(e.packed as usize)];
    read_full(f, &mut head, ds)?;
    match zblock::frame_header(&head) {
        Some(h) if zblock::available() && !h.dict && h.window <= zblock::MAX_WINDOW => Ok(h.window),
        _ => largest_frame(f, e),
    }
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
        if zblock::is_skippable(magic) {
            let i = at(pos + 4, 4, &mut buf)?;
            pos += 8 + u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) as u64;
            continue;
        }
        if magic != zblock::MAGIC {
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

pub fn punch(f: &File, from: u64, to: u64) -> io::Result<()> {
    if to <= from {
        return Ok(());
    }
    let z = FILE_ZERO_DATA_INFORMATION { FileOffset: from as i64, BeyondFinalZero: to as i64 };
    ioctl(f, FSCTL_SET_ZERO_DATA, &z as *const _ as *const _, std::mem::size_of::<FILE_ZERO_DATA_INFORMATION>() as u32)
}

pub fn shrink(f: &File, end: u64) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let meta = f.metadata()?;
    if meta.len() > end && meta.file_attributes() & 0x200 != 0 {
        let _ = punch(f, end, meta.len());
    }
    f.set_len(end)
}

pub(crate) fn release(f: &File, from: u64, to: u64) -> io::Result<()> {
    if to <= from {
        return Ok(());
    }
    let z = FILE_ZERO_DATA_INFORMATION { FileOffset: from as i64, BeyondFinalZero: to as i64 };
    ioctl(f, FSCTL_SET_ZERO_DATA, &z as *const _ as *const _, std::mem::size_of::<FILE_ZERO_DATA_INFORMATION>() as u32)?;
    f.sync_all()
}

#[derive(Clone)]
pub struct Mark {
    pub lho: u64,
    pub data_start: u64,
    pub read: u64,
    pub written: u64,
    pub paused: bool,
}

pub fn load_mark(path: &Path) -> Option<Mark> {
    let t = fs::read_to_string(path).ok()?;
    let v: Vec<u64> = t.split_whitespace().filter_map(|x| x.parse().ok()).collect();
    match v.as_slice() {
        [lho, ds, r, w, p] => Some(Mark { lho: *lho, data_start: *ds, read: *r, written: *w, paused: *p == 2 }),
        _ => None,
    }
}

fn save_mark(path: &Path, m: &Mark) -> io::Result<()> {
    let tmp = path.with_extension("new");
    write_durable(&tmp, format!("{} {} {} {} {}\n", m.lho, m.data_start, m.read, m.written, if m.paused { 2 } else { 0 }).as_bytes())?;
    rename_retry(&tmp, path)?;
    fsync_path(path)
}

struct Paused {
    window: u64,
    checksum: bool,
    state: Vec<u8>,
}

fn state_path(mark_path: &Path, read: u64) -> PathBuf {
    mark_path.with_file_name(format!("stream-state-{read}.bin"))
}

fn drop_states(mark_path: &Path, keep: Option<u64>) {
    let Some(dir) = mark_path.parent() else { return };
    let Ok(rd) = fs::read_dir(dir) else { return };
    let keep = keep.map(|r| format!("stream-state-{r}.bin"));
    for x in rd.flatten() {
        let n = x.file_name().to_string_lossy().into_owned();
        if n.starts_with("stream-state-") && Some(&n) != keep.as_ref() {
            let _ = fs::remove_file(x.path());
        }
    }
}

fn save_state(path: &Path, m: &Mark, p: &Paused) -> io::Result<()> {
    let mut b = Vec::with_capacity(40 + p.state.len());
    for v in [m.lho, m.read, m.written, p.window] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.push(p.checksum as u8);
    b.extend_from_slice(&p.state);
    let tmp = path.with_extension("new");
    write_durable(&tmp, &b)?;
    rename_retry(&tmp, path)?;
    fsync_path(path)
}

fn load_state(path: &Path, m: &Mark) -> Result<Paused, Error> {
    let b = fs::read(path).map_err(|x| err(format!("the saved decoder state is missing ({x})")))?;
    let num = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    if b.len() < 33 || num(0) != m.lho || num(1) != m.read || num(2) != m.written {
        return Err(err("the saved decoder state does not match the run's record"));
    }
    Ok(Paused { window: num(3), checksum: b[32] == 1, state: b[33..].to_vec() })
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

struct Input<'a> {
    f: &'a File,
    base: u64,
    end: u64,
    buf: Vec<u8>,
    start: u64,
    len: usize,
}

impl Input<'_> {
    fn get(&mut self, pos: u64, n: usize) -> Result<&[u8], Error> {
        if pos + n as u64 > self.end {
            return Err(err("the compressed data runs past the end of the entry (damaged archive)"));
        }
        if pos < self.start || pos + n as u64 > self.start + self.len as u64 {
            self.start = pos;
            self.len = (self.buf.len() as u64).min(self.end - pos) as usize;
            crate::prof::time(crate::prof::BIG_READ, || read_full(self.f, &mut self.buf[..self.len], self.base + pos))?;
        }
        let at = (pos - self.start) as usize;
        Ok(&self.buf[at..at + n])
    }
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
}

struct Run<'a, 'b> {
    b: &'b Big<'a>,
    out: File,
    crc: crc32fast::Hasher,
    mark: Mark,
    written: u64,
    chunk: u64,
    checked: std::cell::Cell<Option<u64>>,
}

impl Run<'_, '_> {
    fn emit(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.written + data.len() as u64 > self.b.entry.size {
            return Err(err(format!("\"{}\" comes out larger than the archive says (damaged archive)", self.b.entry.name)));
        }
        crate::prof::time(crate::prof::BIG_WRITE, || {
            crate::fsx::write_all_at(&self.out, data, self.written)?;
            self.crc.update(data);
            Ok::<(), io::Error>(())
        })?;
        self.written += data.len() as u64;
        (self.b.on_bytes)(self.written);
        Ok(())
    }

    fn due(&self, read: u64) -> bool {
        read >= self.mark.read + self.chunk
    }

    fn checkpoint(&mut self, read: u64, paused: Option<&Paused>) -> Result<(), Error> {
        crate::prof::time(crate::prof::BIG_CHECKPOINT, || self.checkpoint_now(read, paused))
    }

    fn checkpoint_now(&mut self, read: u64, paused: Option<&Paused>) -> Result<(), Error> {
        self.out.sync_all()?;
        crash_point("stream-synced", None);
        let mut m = self.mark.clone();
        m.read = read;
        m.written = self.written;
        m.paused = paused.is_some();
        if let Some(p) = paused {
            save_state(&state_path(self.b.mark_path, read), &m, p)?;
            crash_point("stream-state-saved", None);
        }
        save_mark(self.b.mark_path, &m)?;
        self.mark = m;
        crash_point("stream-marked", None);
        drop_states(self.b.mark_path, if self.mark.paused { Some(read) } else { None });
        release(self.b.archive, self.mark.data_start, self.mark.data_start + read)?;
        crash_point("stream-released", None);
        Ok(())
    }

    fn guard(&self) -> Result<(), Error> {
        if self.b.stop.load(Relaxed) {
            return Err(err("stopped"));
        }
        if self.checked.get().is_some_and(|at| self.written < at + (8 << 20)) {
            return Ok(());
        }
        self.checked.set(Some(self.written));
        let free = (self.b.free)();
        if free < self.b.margin && self.written > self.mark.written {
            return Err(err(format!("not enough free space to go on with \"{}\" ({} free)", self.b.entry.name, human_bytes(free))));
        }
        Ok(())
    }
}

pub fn extract_big(b: &Big) -> Result<(), Error> {
    let r = extract_big_inner(b);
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
            let m = Mark { lho: e.lho, data_start: ds, read: 0, written: 0, paused: false };
            save_mark(b.mark_path, &m)?;
            (m, out, crc32fast::Hasher::new())
        }
    };
    let written = mark.written;
    let mut r = Run { b, out, crc, mark, written, chunk: chunk(), checked: std::cell::Cell::new(None) };
    match e.method {
        STORED => stored(&mut r),
        ZSTD => zstd_blocks(&mut r),
        DEFLATE => deflate_blocks(&mut r),
        m => Err(err(format!("\"{}\" is compressed with method {m}, which cannot be freed as it is written", e.name))),
    }?;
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
    drop_states(b.mark_path, None);
    crash_point("stream-renamed", None);
    Ok(())
}

fn stored(r: &mut Run) -> Result<(), Error> {
    let e = r.b.entry;
    let ds = r.mark.data_start;
    let mut buf = vec![0u8; BUF];
    let mut pos = r.mark.read;
    while pos < e.packed {
        r.guard()?;
        let n = BUF.min((e.packed - pos) as usize);
        crate::prof::time(crate::prof::BIG_READ, || read_full(r.b.archive, &mut buf[..n], ds + pos))?;
        r.emit(&buf[..n])?;
        pos += n as u64;
        if r.due(pos) {
            r.checkpoint(pos, None)?;
        }
    }
    Ok(())
}

fn history(out: &File, written: u64, window: u64) -> io::Result<Vec<u8>> {
    let h = written.min(window);
    let mut v = vec![0u8; h as usize];
    read_full(out, &mut v, written - h)?;
    Ok(v)
}

fn zstd_blocks(r: &mut Run) -> Result<(), Error> {
    let e = r.b.entry;
    let damaged = |x: Error| err(format!("\"{}\" is damaged ({})", e.name, x.0));
    let mut input = Input { f: r.b.archive, base: r.mark.data_start, end: e.packed, buf: vec![0u8; BUF], start: 0, len: 0 };
    let mut pos = r.mark.read;
    let mut frame: Option<(Blocks, u64, bool)> = None;
    if r.mark.paused {
        let p = load_state(&state_path(r.b.mark_path, r.mark.read), &r.mark)?;
        let hist = history(&r.out, r.written, p.window)?;
        frame = Some((Blocks::restore(p.window, &p.state, &hist)?, p.window, p.checksum));
    }
    while pos < e.packed || frame.is_some() {
        r.guard()?;
        let Some((dec, window, checksum)) = frame.as_mut() else {
            if r.due(pos) {
                r.checkpoint(pos, None)?;
            }
            let magic = u32::from_le_bytes(input.get(pos, 4)?.try_into().unwrap());
            if zblock::is_skippable(magic) {
                let len = u32::from_le_bytes(input.get(pos + 4, 4)?.try_into().unwrap()) as u64;
                pos += 8 + len;
                continue;
            }
            let head = input.get(pos, 18.min((e.packed - pos) as usize))?;
            let Some(h) = zblock::frame_header(head) else { return Err(err(format!("\"{}\" is damaged (a zstd frame header is missing)", e.name))) };
            if !zblock::available() || h.dict || h.window > zblock::MAX_WINDOW {
                return zstd_streaming(r, pos);
            }
            let FrameHeader { len, window, checksum, .. } = h;
            let mut d = Blocks::new()?;
            d.begin_frame(&h)?;
            pos += len as u64;
            frame = Some((d, window, checksum));
            continue;
        };
        let bh = BlockHeader::read(input.get(pos, 3)?);
        let content = input.get(pos + 3, bh.packed())?;
        crate::prof::time(crate::prof::BIG_DECODE, || dec.block(&bh, content)).map_err(damaged)?;
        let produced = dec.take();
        r.emit(produced)?;
        pos += 3 + bh.packed() as u64;
        if bh.last {
            if *checksum {
                pos += 4;
            }
            frame = None;
            continue;
        }
        if r.due(pos) {
            let p = Paused { window: *window, checksum: *checksum, state: dec.save() };
            r.checkpoint(pos, Some(&p))?;
        }
    }
    Ok(())
}

fn zstd_streaming(r: &mut Run, from: u64) -> Result<(), Error> {
    use zstd::stream::raw::{Decoder, InBuffer, Operation, OutBuffer};
    let e = r.b.entry;
    let ds = r.mark.data_start;
    let mut d = Decoder::new()?;
    d.set_parameter(zstd::stream::raw::DParameter::WindowLogMax(31))?;
    let mut buf = vec![0u8; BUF];
    let mut out_buf = vec![0u8; BUF];
    let mut pos = from;
    let (mut last, mut full) = (0usize, false);
    while pos < e.packed {
        r.guard()?;
        let n = BUF.min((e.packed - pos) as usize);
        read_full(r.b.archive, &mut buf[..n], ds + pos)?;
        let mut inb = InBuffer::around(&buf[..n]);
        while inb.pos() < n {
            let mut ob = OutBuffer::around(&mut out_buf[..]);
            last = d.run(&mut inb, &mut ob).map_err(|x| err(format!("\"{}\" is damaged ({x})", e.name)))?;
            let made = ob.pos();
            full = made == out_buf.len();
            if made > 0 {
                r.emit(&out_buf[..made])?;
            }
            let at = pos + inb.pos() as u64;
            if last == 0 && !full && r.due(at) {
                r.checkpoint(at, None)?;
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
    Ok(())
}

struct Inflater {
    z: Box<zlib_rs::c_api::z_stream>,
}

impl Inflater {
    fn new() -> Result<Inflater, Error> {
        let mut z = Box::new(zlib_rs::c_api::z_stream::default());
        if zlib_rs::inflate::init(&mut z, zlib_rs::inflate::InflateConfig { window_bits: -15 }) != zlib_rs::ReturnCode::Ok {
            return Err(err("the deflate decoder could not start"));
        }
        Ok(Inflater { z })
    }

    fn st(&mut self) -> &mut zlib_rs::inflate::InflateStream<'static> {
        unsafe { zlib_rs::inflate::InflateStream::from_stream_mut(&mut *self.z) }.expect("an initialised inflate stream")
    }
}

impl Drop for Inflater {
    fn drop(&mut self) {
        if let Some(s) = unsafe { zlib_rs::inflate::InflateStream::from_stream_mut(&mut *self.z) } {
            zlib_rs::inflate::end(s);
        }
    }
}

fn deflate_blocks(r: &mut Run) -> Result<(), Error> {
    use zlib_rs::{InflateFlush, ReturnCode};
    let e = r.b.entry;
    let damaged = |why: &str| err(format!("\"{}\" is damaged ({why})", e.name));
    let mut inf = Inflater::new()?;
    if r.mark.paused {
        let p = load_state(&state_path(r.b.mark_path, r.mark.read), &r.mark)?;
        let hist = history(&r.out, r.written, WINDOW_32K)?;
        if !hist.is_empty() && zlib_rs::inflate::set_dictionary(inf.st(), &hist) != ReturnCode::Ok {
            return Err(damaged("its saved window does not fit"));
        }
        let (bits, value) = (p.state.first().copied().unwrap_or(0), p.state.get(1).copied().unwrap_or(0));
        if bits > 0 && zlib_rs::inflate::prime(inf.st(), bits as i32, value as i32) != ReturnCode::Ok {
            return Err(damaged("its saved bits do not fit"));
        }
    }
    let ds = r.mark.data_start;
    let mut buf = vec![0u8; BUF];
    let mut out = vec![0u8; 1 << 20];
    let (mut win, mut n, mut off) = (r.mark.read, 0usize, 0usize);
    let mut last = 0u8;
    loop {
        r.guard()?;
        if off == n && win + (n as u64) < e.packed {
            win += n as u64;
            n = BUF.min((e.packed - win) as usize);
            off = 0;
            crate::prof::time(crate::prof::BIG_READ, || read_full(r.b.archive, &mut buf[..n], ds + win))?;
        }
        inf.z.next_in = buf[off..n].as_ptr();
        inf.z.avail_in = (n - off) as u32;
        inf.z.next_out = out.as_mut_ptr();
        inf.z.avail_out = out.len() as u32;
        let ret = crate::prof::time(crate::prof::BIG_DECODE, || unsafe { zlib_rs::inflate::inflate(inf.st(), InflateFlush::Block) });
        let used = (n - off) - inf.z.avail_in as usize;
        let made = out.len() - inf.z.avail_out as usize;
        if used > 0 {
            last = buf[off + used - 1];
        }
        off += used;
        if made > 0 {
            r.emit(&out[..made])?;
        }
        match ret {
            ReturnCode::StreamEnd => return Ok(()),
            ReturnCode::Ok | ReturnCode::BufError => {}
            _ => return Err(damaged("its deflate data is invalid")),
        }
        if used == 0 && made == 0 {
            return Err(damaged(if off == n && win + (n as u64) >= e.packed { "the compressed data ends early" } else { "its deflate data does not move forward" }));
        }
        let dt = inf.z.data_type;
        if dt & 128 != 0 && dt & 64 == 0 && inf.z.avail_out > 0 {
            let at = win + off as u64;
            if r.due(at) {
                let bits = (dt & 7) as u8;
                let value = if bits > 0 { last >> (8 - bits) } else { 0 };
                r.checkpoint(at, Some(&Paused { window: WINDOW_32K, checksum: false, state: vec![bits, value] }))?;
                crash_point("deflate-paused", None);
            }
        }
    }
}