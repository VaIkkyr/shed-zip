use crate::extract::{ExtractReport, Progress, TestReport, STOPPED};
use crate::index::Problem;
use crate::names::{collisions, safe_parts};
use crate::{err, Result};
use std::ffi::c_int;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use unrar_sys as u;

#[link(name = "advapi32")]
unsafe extern "system" {}

pub fn is_rar(head: &[u8]) -> bool {
    head.len() >= 7 && &head[..6] == b"Rar!\x1a\x07" && (head[6] == 0 || head[6] == 1)
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed: u64,
    pub crc: u32,
    pub mtime: u64,
    pub ctime: u64,
    pub attrib: u32,
    pub encrypted: bool,
    pub link: bool,
    pub method: u32,
    pub dict: u64,
    pub volume: String,
}

pub struct Opened {
    pub first: PathBuf,
    pub entries: Vec<Entry>,
    pub parts: Vec<Vec<String>>,
    pub problems: Vec<Problem>,
    pub solid: bool,
    pub multi: bool,
    pub volumes: Vec<PathBuf>,
    pub size: u64,
}

impl Opened {
    pub fn files(&self) -> u64 {
        self.entries.iter().filter(|e| !e.is_dir).count() as u64
    }

    pub fn unpacked(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }
}

pub fn method_name(e: &Entry) -> String {
    if e.is_dir {
        return String::new();
    }
    let m = match e.method {
        0x30 => "Store",
        0x31 => "Fastest",
        0x32 => "Fast",
        0x33 => "Normal",
        0x34 => "Good",
        0x35 => "Best",
        _ => "RAR",
    };
    if e.dict > 0 && e.method != 0x30 { format!("RAR {m}:{}", crate::human_bytes(e.dict * 1024).replace(' ', "")) } else { format!("RAR {m}") }
}

pub fn first_volume(p: &Path) -> PathBuf {
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let low = name.to_lowercase();
    if let Some(stem) = low.strip_suffix(".rar") {
        if let Some(i) = stem.rfind(".part") {
            let digits = &stem[i + 5..];
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                let first = format!("{}.part{:0w$}.rar", &name[..i], 1, w = digits.len());
                let cand = p.with_file_name(first);
                if cand.exists() {
                    return cand;
                }
            }
        }
        return p.to_path_buf();
    }
    let ext = low.rsplit('.').next().unwrap_or("");
    if ext.len() == 3 && (ext.starts_with('r') || ext.starts_with('s')) && ext[1..].chars().all(|c| c.is_ascii_digit()) && low.contains('.') {
        let cand = p.with_extension("rar");
        if cand.exists() {
            return cand;
        }
    }
    p.to_path_buf()
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn from_wide(w: &[u16]) -> String {
    let n = w.iter().position(|c| *c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..n])
}

fn code_text(code: c_int) -> &'static str {
    match code {
        u::ERAR_NO_MEMORY => "not enough memory",
        u::ERAR_BAD_DATA => "damaged (its checksum does not match)",
        u::ERAR_BAD_ARCHIVE => "not a valid RAR archive (damaged?)",
        u::ERAR_UNKNOWN_FORMAT => "a RAR format this version does not know",
        u::ERAR_EOPEN => "cannot be opened (a part is missing or in use?)",
        u::ERAR_ECREATE => "a file could not be created",
        u::ERAR_ECLOSE => "a file could not be closed",
        u::ERAR_EREAD => "the archive could not be read",
        u::ERAR_EWRITE => "a file could not be written (disk full?)",
        u::ERAR_MISSING_PASSWORD | u::ERAR_BAD_PASSWORD => "encrypted (password protected)",
        u::ERAR_EREFERENCE => "a file it refers to is missing",
        _ => "unrar reported an unknown error",
    }
}

struct Calls<'a> {
    missing: Option<String>,
    password: bool,
    progress: Option<&'a Progress>,
    stop: Option<&'a AtomicBool>,
}

extern "C" fn callback(msg: u::UINT, user: u::LPARAM, p1: u::LPARAM, p2: u::LPARAM) -> c_int {
    if user == 0 {
        return -1;
    }
    let c = unsafe { &mut *(user as *mut Calls) };
    match msg {
        u::UCM_CHANGEVOLUMEW => {
            if p2 == u::RAR_VOL_ASK {
                let name = unsafe { std::slice::from_raw_parts(p1 as *const u16, 2048) };
                c.missing = Some(from_wide(name));
                -1
            } else {
                1
            }
        }
        u::UCM_CHANGEVOLUME => {
            if p2 == u::RAR_VOL_ASK {
                -1
            } else {
                1
            }
        }
        u::UCM_PROCESSDATA => {
            if let Some(p) = c.progress {
                p.bytes.fetch_add(p2 as u64, Relaxed);
            }
            if c.stop.is_some_and(|s| s.load(Relaxed)) { -1 } else { 1 }
        }
        u::UCM_NEEDPASSWORD | u::UCM_NEEDPASSWORDW => {
            c.password = true;
            -1
        }
        _ => 0,
    }
}

struct Handle(*const u::Handle);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            u::RARCloseArchive(self.0);
        }
    }
}

fn open_handle(path: &Path, mode: u32, calls: &mut Calls) -> Result<(Handle, u32)> {
    let w = wide(path);
    let mut d = u::OpenArchiveDataEx::new(w.as_ptr() as *const _, mode);
    d.callback = Some(callback);
    d.user_data = calls as *mut Calls as u::LPARAM;
    let h = unsafe { u::RAROpenArchiveEx(&mut d) };
    if h.is_null() || d.open_result != 0 {
        if !h.is_null() {
            drop(Handle(h));
        }
        let code = d.open_result as c_int;
        if code == u::ERAR_MISSING_PASSWORD || calls.password {
            return Err(err("the RAR is encrypted (file names need a password)"));
        }
        return Err(err(format!("cannot open the RAR: {}", code_text(code))));
    }
    Ok((Handle(h), d.flags))
}

fn header(h: &Handle) -> std::result::Result<Option<Entry>, c_int> {
    let mut hd = Box::<u::HeaderDataEx>::default();
    let r = unsafe { u::RARReadHeaderEx(h.0, &mut *hd) };
    if r == u::ERAR_END_ARCHIVE {
        return Ok(None);
    }
    if r != u::ERAR_SUCCESS {
        return Err(r);
    }
    let w = |a: &[u::WCHAR]| from_wide(&a.iter().map(|c| *c as u16).collect::<Vec<u16>>());
    let ft = |lo: u32, hi: u32| ((hi as u64) << 32) | lo as u64;
    Ok(Some(Entry {
        name: w(&hd.filename_w).replace('\\', "/"),
        is_dir: hd.flags & u::RHDF_DIRECTORY != 0,
        size: ft(hd.unp_size, hd.unp_size_high),
        packed: ft(hd.pack_size, hd.pack_size_high),
        crc: hd.file_crc,
        mtime: ft(hd.mtime_low, hd.mtime_high),
        ctime: ft(hd.ctime_low, hd.ctime_high),
        attrib: hd.file_attr,
        encrypted: hd.flags & u::RHDF_ENCRYPTED != 0,
        link: hd.redir_type != 0,
        method: hd.method,
        dict: hd.dict_size as u64,
        volume: w(&hd.archive_name_w),
    }))
}

fn process(h: &Handle, op: c_int, dest: Option<&Path>) -> c_int {
    let w = dest.map(wide);
    unsafe { u::RARProcessFileW(h.0, op, std::ptr::null(), w.as_ref().map(|v| v.as_ptr() as *const _).unwrap_or(std::ptr::null())) }
}

pub fn open(path: &Path) -> Result<Opened> {
    let first = first_volume(path);
    let mut calls = Calls { missing: None, password: false, progress: None, stop: None };
    let (h, flags) = open_handle(&first, u::RAR_OM_LIST, &mut calls)?;
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    loop {
        match header(&h) {
            Ok(Some(e)) => entries.push(e),
            Ok(None) => break,
            Err(code) => {
                let why = match &calls.missing {
                    Some(m) => format!("the part \"{}\" is missing, so the files after it cannot be listed", Path::new(m).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| m.clone())),
                    None if calls.password => "the rest is encrypted (password protected)".to_string(),
                    None => format!("listing stopped: {}", code_text(code)),
                };
                problems.push(Problem::new("layout", &first.display().to_string(), &why));
                break;
            }
        }
        let r = process(&h, u::RAR_SKIP, None);
        if r != u::ERAR_SUCCESS {
            let why = match &calls.missing {
                Some(m) => format!("the part \"{}\" is missing", Path::new(m).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| m.clone())),
                None => code_text(r).to_string(),
            };
            problems.push(Problem::new("layout", &entries.last().map(|e: &Entry| e.name.clone()).unwrap_or_default(), &why));
            break;
        }
    }
    drop(h);
    let mut volumes: Vec<PathBuf> = Vec::new();
    for e in &entries {
        let v = PathBuf::from(&e.volume);
        if !e.volume.is_empty() && !volumes.contains(&v) {
            volumes.push(v);
        }
    }
    if volumes.is_empty() {
        volumes.push(first.clone());
    }
    let size = volumes.iter().filter_map(|v| fs::metadata(v).ok()).map(|m| m.len()).sum();
    let mut parts = Vec::with_capacity(entries.len());
    for e in &entries {
        match safe_parts(&e.name) {
            Ok(p) => parts.push(p),
            Err(why) => {
                problems.push(Problem::new("name", &e.name, why));
                parts.push(Vec::new());
            }
        }
        if e.encrypted {
            problems.push(Problem::new("encrypted", &e.name, "is encrypted (password protected)"));
        }
        if e.link {
            problems.push(Problem::new("method", &e.name, "is a link (symbolic link, junction, hard link or file copy), which this version does not create"));
        }
    }
    problems.extend(collisions(entries.iter().zip(&parts).map(|(e, p)| (e.name.as_str(), p.as_slice(), e.is_dir))));
    Ok(Opened { first, entries, parts, problems, solid: flags & u::ROADF_SOLID != 0, multi: flags & u::ROADF_VOLUME != 0, volumes, size })
}

pub fn test(o: &Opened, progress: &Progress, stop: &AtomicBool) -> Result<TestReport> {
    let mut problems: Vec<String> = o.problems.iter().filter(|p| matches!(p.kind, "layout" | "method" | "encrypted")).map(|p| format!("{}: {}", p.name, p.error)).collect();
    let mut calls = Calls { missing: None, password: false, progress: Some(progress), stop: Some(stop) };
    let (h, _) = open_handle(&o.first, u::RAR_OM_EXTRACT, &mut calls)?;
    let (mut files, mut bytes) = (0u64, 0u64);
    while let Ok(Some(e)) = header(&h) {
        if stop.load(Relaxed) {
            return Err(err(STOPPED));
        }
        let op = if e.is_dir || e.link || e.encrypted { u::RAR_SKIP } else { u::RAR_TEST };
        let r = process(&h, op, None);
        if stop.load(Relaxed) {
            return Err(err(STOPPED));
        }
        if r != u::ERAR_SUCCESS {
            if let Some(m) = &calls.missing {
                let part = Path::new(m).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| m.clone());
                problems.push(format!("{}: the part \"{part}\" is missing", e.name));
                break;
            }
            problems.push(format!("{}: {}", e.name, code_text(r)));
            continue;
        }
        if op == u::RAR_TEST {
            files += 1;
            bytes += e.size;
            progress.files.fetch_add(1, Relaxed);
        }
    }
    Ok(TestReport { files, bytes, problems })
}

pub fn extract_to(o: &Opened, out: &Path, progress: &Progress, stop: &AtomicBool) -> Result<ExtractReport> {
    if !o.problems.is_empty() {
        let list: Vec<String> = o.problems.iter().take(10).map(|p| format!("  {}: {}", p.name, p.error)).collect();
        return Err(err(format!("the archive cannot be extracted safely ({} problems):\n{}", o.problems.len(), list.join("\n"))));
    }
    if out.exists() && fs::read_dir(out)?.next().is_some() {
        return Err(err(format!("the output folder is not empty: {}", out.display())));
    }
    fs::create_dir_all(out)?;
    let by_name: std::collections::HashMap<&str, usize> = o.entries.iter().enumerate().map(|(i, e)| (e.name.as_str(), i)).collect();
    let mut calls = Calls { missing: None, password: false, progress: Some(progress), stop: Some(stop) };
    let (h, _) = open_handle(&o.first, u::RAR_OM_EXTRACT, &mut calls)?;
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut dirs: Vec<(PathBuf, Entry)> = Vec::new();
    loop {
        let e = match header(&h) {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(code) => return Err(err(format!("reading the RAR stopped: {}", code_text(code)))),
        };
        if stop.load(Relaxed) {
            return Err(err(STOPPED));
        }
        let Some(&i) = by_name.get(e.name.as_str()) else {
            return Err(err(format!("\"{}\" was not in the list read before (the archive changed?)", e.name)));
        };
        let mut target = out.to_path_buf();
        for p in &o.parts[i] {
            target.push(p);
        }
        if e.is_dir {
            fs::create_dir_all(&target)?;
            process(&h, u::RAR_SKIP, None);
            dirs.push((target, e));
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let r = process(&h, u::RAR_EXTRACT, Some(&target));
        if stop.load(Relaxed) {
            let _ = fs::remove_file(&target);
            return Err(err(STOPPED));
        }
        if r != u::ERAR_SUCCESS {
            let _ = fs::remove_file(&target);
            let why = match &calls.missing {
                Some(m) => format!("the part \"{m}\" is missing"),
                None => code_text(r).to_string(),
            };
            return Err(err(format!("{}: {why}", e.name)));
        }
        if !target.is_file() {
            return Err(err(format!("{}: unrar reported success but wrote no file", e.name)));
        }
        files += 1;
        bytes += e.size;
        progress.files.fetch_add(1, Relaxed);
    }
    let _ = dirs;
    Ok(ExtractReport { files, bytes })
}
