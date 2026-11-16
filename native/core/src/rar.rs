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

pub const NEEDS_PASSWORD: &str = "needs a password";
pub const WRONG_PASSWORD: &str = "the password is wrong";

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
    pub continued: bool,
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
    pub password: Option<String>,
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
        u::ERAR_MISSING_PASSWORD => NEEDS_PASSWORD,
        u::ERAR_BAD_PASSWORD => WRONG_PASSWORD,
        u::ERAR_EREFERENCE => "a file it refers to is missing",
        _ => "unrar reported an unknown error",
    }
}

struct Calls<'a> {
    missing: Option<String>,
    password: bool,
    pw: Option<Vec<u16>>,
    probe: bool,
    seen: bool,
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
                if let Some(p) = c.progress {
                    p.parts.fetch_add(1, Relaxed);
                }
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
            if c.probe {
                c.seen = true;
                return -1;
            }
            if let Some(p) = c.progress {
                p.bytes.fetch_add(p2 as u64, Relaxed);
            }
            if c.stop.is_some_and(|s| s.load(Relaxed)) { -1 } else { 1 }
        }
        u::UCM_NEEDPASSWORDW => {
            c.password = true;
            match &c.pw {
                Some(pw) if p1 != 0 && p2 > 1 => {
                    let n = pw.len().min(p2 as usize - 1);
                    let dst = unsafe { std::slice::from_raw_parts_mut(p1 as *mut u16, n + 1) };
                    dst[..n].copy_from_slice(&pw[..n]);
                    dst[n] = 0;
                    1
                }
                _ => -1,
            }
        }
        u::UCM_NEEDPASSWORD => {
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
        if code == u::ERAR_BAD_PASSWORD || (calls.pw.is_some() && (code == u::ERAR_BAD_DATA || code == u::ERAR_BAD_ARCHIVE)) {
            return Err(err(WRONG_PASSWORD));
        }
        if code == u::ERAR_MISSING_PASSWORD || calls.password {
            return Err(err(NEEDS_PASSWORD));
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
        continued: hd.flags & u::RHDF_SPLITBEFORE != 0,
    }))
}

fn process(h: &Handle, op: c_int, dest: Option<&Path>) -> c_int {
    let w = dest.map(wide);
    unsafe { u::RARProcessFileW(h.0, op, std::ptr::null(), w.as_ref().map(|v| v.as_ptr() as *const _).unwrap_or(std::ptr::null())) }
}

fn wide_pw(pw: Option<&str>) -> Option<Vec<u16>> {
    pw.filter(|s| !s.is_empty()).map(|s| s.encode_utf16().collect())
}

pub fn open(path: &Path) -> Result<Opened> {
    open_pw(path, None)
}

pub fn open_pw(path: &Path, pw: Option<&str>) -> Result<Opened> {
    let first = first_volume(path);
    let mut calls = Calls { missing: None, password: false, pw: wide_pw(pw), probe: false, seen: false, progress: None, stop: None };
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
        if e.encrypted && pw.is_none() {
            problems.push(Problem::new("encrypted", &e.name, NEEDS_PASSWORD));
        }
        if e.link {
            problems.push(Problem::new("method", &e.name, "is a link (symbolic link, junction, hard link or file copy), which this version does not create"));
        }
    }
    problems.extend(collisions(entries.iter().zip(&parts).map(|(e, p)| (e.name.as_str(), p.as_slice(), e.is_dir))));
    Ok(Opened { first, entries, parts, problems, solid: flags & u::ROADF_SOLID != 0, multi: flags & u::ROADF_VOLUME != 0, volumes, size, password: pw.map(str::to_string) })
}

pub fn test(o: &Opened, progress: &Progress, stop: &AtomicBool) -> Result<TestReport> {
    let mut problems: Vec<String> = o.problems.iter().filter(|p| matches!(p.kind, "layout" | "method" | "encrypted")).map(|p| format!("{}: {}", p.name, p.error)).collect();
    let mut calls = Calls { missing: None, password: false, pw: wide_pw(o.password.as_deref()), probe: false, seen: false, progress: Some(progress), stop: Some(stop) };
    let (h, _) = open_handle(&o.first, u::RAR_OM_EXTRACT, &mut calls)?;
    let (mut files, mut bytes) = (0u64, 0u64);
    while let Ok(Some(e)) = header(&h) {
        if stop.load(Relaxed) {
            return Err(err(STOPPED));
        }
        let op = if e.is_dir || e.link || (e.encrypted && calls.pw.is_none()) { u::RAR_SKIP } else { u::RAR_TEST };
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
            let why = if calls.pw.is_some() && e.encrypted && (r == u::ERAR_BAD_DATA || r == u::ERAR_BAD_PASSWORD) { WRONG_PASSWORD } else { code_text(r) };
            problems.push(format!("{}: {why}", e.name));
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

pub fn extract_to(o: &Opened, out: &Path, threads: usize, progress: &Progress, stop: &AtomicBool) -> Result<ExtractReport> {
    if !o.problems.is_empty() {
        let list: Vec<String> = o.problems.iter().take(10).map(|p| format!("  {}: {}", p.name, p.error)).collect();
        return Err(err(format!("the archive cannot be extracted safely ({} problems):\n{}", o.problems.len(), list.join("\n"))));
    }
    if out.exists() && fs::read_dir(out)?.next().is_some() {
        return Err(err(format!("the output folder is not empty: {}", out.display())));
    }
    fs::create_dir_all(out)?;
    if !o.multi && o.password.is_none() && crate::rar5x::can(&o.first) {
        progress.parts_total.store(1, Relaxed);
        progress.parts.store(1, Relaxed);
        return crate::rar5x::extract(&o.first, out, threads, progress, stop);
    }
    let by_name: std::collections::HashMap<&str, usize> = o.entries.iter().enumerate().map(|(i, e)| (e.name.as_str(), i)).collect();
    let mut calls = Calls { missing: None, password: false, pw: wide_pw(o.password.as_deref()), probe: false, seen: false, progress: Some(progress), stop: Some(stop) };
    progress.parts_total.store(volume_files(&o.first).len() as u64, Relaxed);
    progress.parts.store(1, Relaxed);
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
                None if calls.pw.is_some() && e.encrypted && (r == u::ERAR_BAD_DATA || r == u::ERAR_BAD_PASSWORD) => WRONG_PASSWORD.to_string(),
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

pub struct FreeReport {
    pub files: u64,
    pub bytes: u64,
    pub deleted: usize,
    pub resumed: bool,
}

struct Plan {
    vols: Vec<PathBuf>,
    names: Vec<String>,
    dirs: Vec<bool>,
    sizes: Vec<u64>,
    start: Vec<usize>,
    done: std::collections::HashSet<String>,
    gone: std::collections::HashSet<usize>,
}

fn journal(out: &Path) -> PathBuf {
    out.join(crate::names::JOURNAL_DIR).join("rar-parts.txt")
}

struct Notes {
    f: fs::File,
    unsynced: Vec<PathBuf>,
}

impl Notes {
    fn open(out: &Path) -> Result<Notes> {
        Ok(Notes { f: fs::OpenOptions::new().create(true).append(true).open(journal(out))?, unsynced: Vec::new() })
    }

    fn line(&mut self, line: &str) -> Result<()> {
        use std::io::Write;
        self.f.write_all(format!("{line}\n").as_bytes())?;
        Ok(())
    }

    fn durable(&mut self) -> Result<()> {
        for p in self.unsynced.drain(..) {
            let f = fs::OpenOptions::new().write(true).open(&p).map_err(|e| err(format!("{}: cannot reopen it to make it safe ({e})", p.display())))?;
            crate::fsx::flush_no_sync(&f)?;
        }
        self.f.sync_all()?;
        crate::crash::crash_point("rar-durable", None);
        Ok(())
    }
}

fn load(out: &Path) -> Result<Plan> {
    let text = fs::read_to_string(journal(out))?;
    let mut p = Plan { vols: Vec::new(), names: Vec::new(), dirs: Vec::new(), sizes: Vec::new(), start: Vec::new(), done: Default::default(), gone: Default::default() };
    for line in text.lines() {
        let f: Vec<&str> = line.splitn(5, '\t').collect();
        match f.as_slice() {
            ["vol", path] => p.vols.push(PathBuf::from(path)),
            ["file", v, d, s, name] => {
                p.start.push(v.parse().map_err(|_| err("the run's record is damaged"))?);
                p.dirs.push(*d == "1");
                p.sizes.push(s.parse().map_err(|_| err("the run's record is damaged"))?);
                p.names.push(name.to_string());
            }
            ["done", name] => {
                p.done.insert(name.to_string());
            }
            ["gone", v] => {
                p.gone.insert(v.parse().map_err(|_| err("the run's record is damaged"))?);
            }
            _ => {}
        }
    }
    if p.vols.is_empty() || p.names.is_empty() {
        return Err(err("the run's record is empty"));
    }
    Ok(p)
}

pub fn has_run(out: &Path) -> bool {
    journal(out).is_file()
}

pub fn can_free(o: &Opened) -> std::result::Result<(), String> {
    if !o.multi || volume_files(&o.first).len() < 2 {
        if let Some(why) = crate::rar5run::why_not(&o.first) {
            return Err(format!("{why}, which S-Zip can only extract normally"));
        }
        if !crate::stream::volume_can_free(&o.first) {
            return Err("this drive cannot give space back from inside a file (it needs NTFS)".into());
        }
        return Ok(());
    }
    if o.solid {
        return Err("it is a solid RAR: each part depends on the one before, so a stopped run could not carry on once a part is gone".into());
    }
    Ok(())
}

pub fn peak_need(o: &Opened) -> u64 {
    if !o.multi {
        if let Some(n) = crate::rar5run::need(&o.first) {
            return n;
        }
    }
    let vols = volume_files(&o.first);
    let vsize: Vec<u64> = vols.iter().map(|v| fs::metadata(v).map(|m| m.len()).unwrap_or(0)).collect();
    let vix = |e: &Entry| vols.iter().position(|v| v == Path::new(&e.volume)).unwrap_or(0);
    let (mut out, mut freed, mut peak, mut gone) = (0u64, 0u64, 0u64, 0usize);
    for (i, e) in o.entries.iter().enumerate() {
        out += e.size;
        peak = peak.max(out.saturating_sub(freed));
        let next = o.entries.get(i + 1).map(&vix).unwrap_or(vols.len());
        while gone < next {
            freed += vsize[gone];
            gone += 1;
        }
    }
    peak
}

pub fn volume_files(first: &Path) -> Vec<PathBuf> {
    let name = first.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let low = name.to_lowercase();
    let mut v = vec![first.to_path_buf()];
    if let Some(stem) = low.strip_suffix(".rar") {
        if let Some(i) = stem.rfind(".part") {
            let digits = &stem[i + 5..];
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                let start: usize = digits.parse().unwrap_or(1);
                let mut n = start + 1;
                loop {
                    let cand = first.with_file_name(format!("{}.part{:0w$}.rar", &name[..i], n, w = digits.len()));
                    if !cand.exists() {
                        break;
                    }
                    v.push(cand);
                    n += 1;
                }
                return v;
            }
        }
        let mut n = 0;
        loop {
            let ext = if n < 100 { format!("r{n:02}") } else { format!("s{:02}", n - 100) };
            let cand = first.with_extension(ext);
            if !cand.exists() {
                break;
            }
            v.push(cand);
            n += 1;
        }
    }
    v
}
pub fn extract_freeing(archive: &Path, out: &Path, pw: Option<&str>, progress: &Progress, stop: &AtomicBool, deleted: &dyn Fn(&Path)) -> Result<FreeReport> {
    let _awake = crate::fsx::Awake::new();
    if crate::rar5run::has_run(out) || (!has_run(out) && !crate::sets::set_of(archive).is_some_and(|s| s.parts) && crate::stream::volume_can_free(archive) && crate::rar5run::why_not(archive).is_none()) {
        return crate::rar5run::extract(archive, out, progress, stop);
    }
    let resumed = has_run(out);
    if !resumed {
        let o = open_pw(archive, pw)?;
        if !o.problems.is_empty() {
            let list: Vec<String> = o.problems.iter().take(10).map(|p| format!("  {}: {}", p.name, p.error)).collect();
            return Err(err(format!("the archive cannot be extracted safely ({} problems):\n{}", o.problems.len(), list.join("\n"))));
        }
        can_free(&o).map_err(err)?;
        if out.exists() && fs::read_dir(out)?.next().is_some() {
            return Err(err(format!("the output folder is not empty: {}", out.display())));
        }
        fs::create_dir_all(out.join(crate::names::JOURNAL_DIR))?;
        let mut text = String::new();
        let vols = volume_files(&o.first);
        for v in &vols {
            text.push_str(&format!("vol\t{}\n", v.display()));
        }
        for e in &o.entries {
            let v = vols.iter().position(|x| x == Path::new(&e.volume)).ok_or_else(|| err(format!("{}: its part was not found next to the first part", e.name)))?;
            text.push_str(&format!("file\t{v}\t{}\t{}\t{}\n", e.is_dir as u8, e.size, e.name));
        }
        let tmp = journal(out).with_extension("new");
        fs::write(&tmp, text)?;
        fs::OpenOptions::new().write(true).open(&tmp)?.sync_all()?;
        fs::rename(&tmp, journal(out))?;
    }
    let mut plan = load(out)?;
    let order: std::collections::HashMap<String, usize> = plan.names.iter().enumerate().map(|(i, n)| (n.clone(), i)).collect();
    let first_left = (0..plan.vols.len()).find(|v| !plan.gone.contains(v) && plan.vols[*v].exists());
    let mut report = FreeReport { files: 0, bytes: 0, deleted: 0, resumed };
    let mut pending: Vec<usize> = Vec::new();
    let mut notes = Notes::open(out)?;
    let retire = |plan: &mut Plan, upto: usize, pending: &mut Vec<usize>, report: &mut FreeReport, notes: &mut Notes| -> Result<()> {
        for v in 0..upto.min(plan.vols.len()) {
            if !plan.gone.contains(&v) && !pending.contains(&v) {
                pending.push(v);
            }
        }
        if !pending.is_empty() {
            notes.durable()?;
        }
        let mut keep = Vec::new();
        for v in pending.drain(..) {
            match fs::remove_file(&plan.vols[v]) {
                Ok(()) => {
                    notes.line(&format!("gone\t{v}"))?;
                    plan.gone.insert(v);
                    report.deleted += 1;
                    deleted(&plan.vols[v]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    notes.line(&format!("gone\t{v}"))?;
                    plan.gone.insert(v);
                }
                Err(_) => keep.push(v),
            }
        }
        *pending = keep;
        Ok(())
    };
    if let Some(start) = first_left {
        let mut calls = Calls { missing: None, password: false, pw: wide_pw(pw), probe: false, seen: false, progress: Some(progress), stop: Some(stop) };
        progress.parts_total.store(plan.vols.len() as u64, Relaxed);
        progress.parts.store(start as u64 + 1, Relaxed);
        let (h, _) = open_handle(&plan.vols[start], u::RAR_OM_EXTRACT, &mut calls)?;
        loop {
            let e = match header(&h) {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(code) => {
                    let why = match &calls.missing {
                        Some(m) => format!("the part \"{}\" is missing", Path::new(m).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| m.clone())),
                        None => code_text(code).to_string(),
                    };
                    return Err(err(format!("reading the RAR stopped: {why}")));
                }
            };
            if stop.load(Relaxed) {
                return Err(err(STOPPED));
            }
            let Some(&i) = order.get(&e.name) else {
                return Err(err(format!("\"{}\" was not in the list read before (the archive changed?)", e.name)));
            };
            if e.continued || plan.done.contains(&e.name) {
                process(&h, u::RAR_SKIP, None);
                continue;
            }
            let parts = safe_parts(&e.name).map_err(|why| err(format!("{}: {why}", e.name)))?;
            let mut target = out.to_path_buf();
            for p in &parts {
                target.push(p);
            }
            if e.is_dir {
                fs::create_dir_all(&target)?;
                process(&h, u::RAR_SKIP, None);
            } else {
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
                        Some(m) => format!("the part \"{}\" is missing", Path::new(m).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| m.clone())),
                        None if calls.pw.is_some() && e.encrypted && (r == u::ERAR_BAD_DATA || r == u::ERAR_BAD_PASSWORD) => WRONG_PASSWORD.to_string(),
                        None => code_text(r).to_string(),
                    };
                    return Err(err(format!("{}: {why}", e.name)));
                }
                if !target.is_file() {
                    return Err(err(format!("{}: unrar reported success but wrote no file", e.name)));
                }
                report.files += 1;
                report.bytes += e.size;
                progress.files.fetch_add(1, Relaxed);
                notes.unsynced.push(target.clone());
            }
            notes.line(&format!("done\t{}", e.name))?;
            plan.done.insert(e.name.clone());
            let next = plan.start.get(i + 1).copied().unwrap_or(plan.vols.len());
            retire(&mut plan, next, &mut pending, &mut report, &mut notes)?;
        }
        drop(h);
    }
    let missing: Vec<&String> = plan.names.iter().enumerate().filter(|(i, n)| !plan.dirs[*i] && !plan.done.contains(*n)).map(|(_, n)| n).collect();
    if !missing.is_empty() {
        return Err(err(format!("{} files were not extracted (a part is missing?), the first: {}", missing.len(), missing[0])));
    }
    let all = plan.vols.len();
    notes.durable()?;
    retire(&mut plan, all, &mut pending, &mut report, &mut notes)?;
    if !pending.is_empty() {
        return Err(err(format!("everything is out, but {} parts could not be deleted (in use?): run again to finish", pending.len())));
    }
    let _ = fs::remove_dir_all(out.join(crate::names::JOURNAL_DIR));
    let _ = plan.sizes;
    Ok(report)
}
pub fn check_password(o: &Opened) -> Result<()> {
    if o.password.is_none() || !o.entries.iter().any(|e| e.encrypted && !e.is_dir) {
        return Ok(());
    }
    let mut calls = Calls { missing: None, password: false, pw: wide_pw(o.password.as_deref()), probe: true, seen: false, progress: None, stop: None };
    let (h, _) = open_handle(&o.first, u::RAR_OM_EXTRACT, &mut calls)?;
    while let Ok(Some(e)) = header(&h) {
        if !e.encrypted || e.is_dir || e.size == 0 {
            process(&h, u::RAR_SKIP, None);
            continue;
        }
        let r = process(&h, u::RAR_TEST, None);
        if calls.seen || r == u::ERAR_SUCCESS {
            return Ok(());
        }
        return Err(err(WRONG_PASSWORD));
    }
    Ok(())
}