use crate::extract::{Progress, STOPPED};
use crate::sevenz::extract::{block_threads, each_file, set_times, target};
use crate::sevenz::Opened;
use crate::{err, Result};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{mpsc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, NTSTATUS};
use windows::Win32::Storage::CloudFilters::*;
use windows::Win32::Storage::FileSystem::FILE_BASIC_INFO;

const CHUNK: usize = 1 << 20;
const SMALL: u64 = 8 << 20;
const STATUS_SUCCESS: NTSTATUS = NTSTATUS(0);
const STATUS_UNSUCCESSFUL: NTSTATUS = NTSTATUS(0xC000_0001u32 as i32);
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

#[derive(Clone, Copy)]
struct Req {
    conn: i64,
    transfer: i64,
    request: i64,
    offset: i64,
    length: i64,
}

#[derive(Default)]
struct State {
    pending: HashMap<usize, Vec<Req>>,
    urgent: VecDeque<usize>,
    started: HashSet<usize>,
}

struct Shared {
    state: Mutex<State>,
    cv: Condvar,
    block_of: Vec<Option<usize>>,
}

struct Budget {
    used: Mutex<u64>,
    cv: Condvar,
    cap: u64,
}

impl Budget {
    fn take(&self, n: u64) {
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

pub struct Report {
    pub files: u64,
    pub bytes: u64,
    pub ready: Duration,
    pub served: u64,
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn long(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if s.len() >= 240 && !s.starts_with(r"\\?\") { PathBuf::from(format!(r"\\?\{s}")) } else { p.to_path_buf() }
}

fn ident(idx: usize) -> [u8; 8] {
    (idx as u64).to_le_bytes()
}

unsafe extern "system" fn on_fetch(info: *const CF_CALLBACK_INFO, params: *const CF_CALLBACK_PARAMETERS) {
    let info = &*info;
    let shared = &*(info.CallbackContext as *const Shared);
    if info.FileIdentityLength != 8 || info.FileIdentity.is_null() {
        return;
    }
    let mut b = [0u8; 8];
    std::ptr::copy_nonoverlapping(info.FileIdentity as *const u8, b.as_mut_ptr(), 8);
    let idx = u64::from_le_bytes(b) as usize;
    let f = (*params).Anonymous.FetchData;
    let req = Req { conn: info.ConnectionKey.0, transfer: info.TransferKey, request: info.RequestKey, offset: f.RequiredFileOffset, length: f.RequiredLength };
    let mut st = shared.state.lock().unwrap();
    st.pending.entry(idx).or_default().push(req);
    if let Some(Some(k)) = shared.block_of.get(idx) {
        if !st.started.contains(k) {
            st.urgent.push_back(*k);
        }
    }
    drop(st);
    shared.cv.notify_all();
}

unsafe extern "system" fn on_cancel(info: *const CF_CALLBACK_INFO, _params: *const CF_CALLBACK_PARAMETERS) {
    let info = &*info;
    let shared = &*(info.CallbackContext as *const Shared);
    let mut st = shared.state.lock().unwrap();
    for reqs in st.pending.values_mut() {
        reqs.retain(|r| r.transfer != info.TransferKey);
    }
}

fn send(req: &Req, data: Option<&[u8]>, offset: i64, length: i64) -> Result<()> {
    let op = CF_OPERATION_INFO {
        StructSize: std::mem::size_of::<CF_OPERATION_INFO>() as u32,
        Type: CF_OPERATION_TYPE_TRANSFER_DATA,
        ConnectionKey: CF_CONNECTION_KEY(req.conn),
        TransferKey: req.transfer,
        CorrelationVector: std::ptr::null(),
        SyncStatus: std::ptr::null(),
        RequestKey: req.request,
    };
    let mut p = CF_OPERATION_PARAMETERS {
        ParamSize: (std::mem::offset_of!(CF_OPERATION_PARAMETERS, Anonymous) + std::mem::size_of::<CF_OPERATION_PARAMETERS_0_0>()) as u32,
        Anonymous: CF_OPERATION_PARAMETERS_0 {
            TransferData: CF_OPERATION_PARAMETERS_0_0 {
                Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                CompletionStatus: if data.is_some() { STATUS_SUCCESS } else { STATUS_UNSUCCESSFUL },
                Buffer: data.map(|d| d.as_ptr() as *const _).unwrap_or(std::ptr::null()),
                Offset: offset,
                Length: length,
            },
        },
    };
    unsafe { CfExecute(&op, &mut p) }.map_err(|e| err(format!("could not hand the data to Windows ({e})")))
}

fn fail_all(reqs: &[Req]) {
    for r in reqs {
        let _ = send(r, None, r.offset, r.length);
    }
}

fn stream_to(reqs: &[Req], src: &mut dyn Read, size: u64) -> Result<()> {
    let mut buf = vec![0u8; CHUNK.min(size.max(1) as usize)];
    let mut at: u64 = 0;
    while at < size {
        let want = ((size - at) as usize).min(buf.len());
        let mut got = 0;
        while got < want {
            let n = src.read(&mut buf[got..want]).map_err(|e| err(e.to_string()))?;
            if n == 0 {
                return Err(err("the data ended early"));
            }
            got += n;
        }
        for r in reqs {
            send(r, Some(&buf[..got]), at as i64, got as i64)?;
        }
        at += got as u64;
    }
    Ok(())
}

fn take(shared: &Shared, idx: usize) -> Vec<Req> {
    shared.state.lock().unwrap().pending.remove(&idx).unwrap_or_default()
}

fn wait_for(shared: &Shared, idx: usize, limit: Duration) -> Vec<Req> {
    let deadline = Instant::now() + limit;
    let mut st = shared.state.lock().unwrap();
    loop {
        if let Some(v) = st.pending.remove(&idx) {
            return v;
        }
        let now = Instant::now();
        if now >= deadline {
            return Vec::new();
        }
        st = shared.cv.wait_timeout(st, deadline - now).unwrap().0;
    }
}

fn revert(path: &Path) -> io::Result<()> {
    let f = OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES).share_mode(7).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)?;
    unsafe { CfRevertPlaceholder(HANDLE(f.as_raw_handle() as _), CF_REVERT_FLAG_NONE, None) }.map_err(|e| io::Error::other(e.to_string()))
}

fn basic(it: &crate::sevenz::header::Item, dir: bool) -> FILE_BASIC_INFO {
    let t = |v: Option<u64>| v.unwrap_or(0) as i64;
    let mut attrs = it.attrib.map(|a| a & 0x27).unwrap_or(0);
    if dir {
        attrs |= 0x10;
    }
    if attrs == 0 {
        attrs = 0x80;
    }
    FILE_BASIC_INFO { CreationTime: t(it.ctime.or(it.mtime)), LastAccessTime: t(it.atime.or(it.mtime)), LastWriteTime: t(it.mtime), ChangeTime: t(it.mtime), FileAttributes: attrs }
}

fn placeholders(o: &Opened, out: &Path) -> Result<()> {
    let mut by_dir: HashMap<PathBuf, Vec<usize>> = HashMap::new();
    for (k, it) in o.header.items.iter().enumerate() {
        if it.is_dir || !it.has_stream {
            continue;
        }
        let t = target(out, &o.parts[k]);
        by_dir.entry(t.parent().unwrap_or(out).to_path_buf()).or_default().push(k);
    }
    use rayon::prelude::*;
    let jobs: Vec<(PathBuf, Vec<usize>)> = by_dir.into_iter().collect();
    jobs.par_iter().try_for_each(|(dir, list)| -> Result<()> {
        for batch in list.chunks(512) {
            let names: Vec<Vec<u16>> = batch.iter().map(|k| wide(Path::new(o.parts[*k].last().map(String::as_str).unwrap_or("")))).collect();
            let ids: Vec<[u8; 8]> = batch.iter().map(|k| ident(*k)).collect();
            let mut infos: Vec<CF_PLACEHOLDER_CREATE_INFO> = batch
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    let it = &o.header.items[*k];
                    CF_PLACEHOLDER_CREATE_INFO {
                        RelativeFileName: PCWSTR(names[i].as_ptr()),
                        FsMetadata: CF_FS_METADATA { BasicInfo: basic(it, false), FileSize: it.size as i64 },
                        FileIdentity: ids[i].as_ptr() as *const _,
                        FileIdentityLength: 8,
                        Flags: CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
                        Result: Default::default(),
                        CreateUsn: 0,
                    }
                })
                .collect();
            let d = wide(&long(dir));
            unsafe { CfCreatePlaceholders(PCWSTR(d.as_ptr()), &mut infos, CF_CREATE_FLAG_NONE, None) }.map_err(|e| err(format!("could not show the files in {} ({e})", dir.display())))?;
        }
        Ok(())
    })
}

struct Root {
    path: Vec<u16>,
    conn: Option<CF_CONNECTION_KEY>,
}

impl Drop for Root {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            let _ = unsafe { CfDisconnectSyncRoot(c) };
        }
        let _ = unsafe { CfUnregisterSyncRoot(PCWSTR(self.path.as_ptr())) };
    }
}

pub fn mount(archive: &Path, o: &Opened, out: &Path, threads: usize, progress: &Progress, stop: &AtomicBool, ready: impl FnOnce(Duration)) -> Result<Report> {
    let t0 = Instant::now();
    if !o.problems.is_empty() {
        return Err(err(format!("the archive cannot be opened safely ({} problems)", o.problems.len())));
    }
    if out.exists() && fs::read_dir(out)?.next().is_some() {
        return Err(err(format!("the output folder is not empty: {}", out.display())));
    }
    fs::create_dir_all(out)?;
    let out_buf = PathBuf::from(fs::canonicalize(out)?.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    let out = out_buf.as_path();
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
    for (k, it) in items.iter().enumerate() {
        if !it.is_dir && !it.has_stream {
            let w = File::create(target(out, &o.parts[k]))?;
            set_times(&w, it)?;
        }
    }
    let mut block_of = vec![None; items.len()];
    for (k, list) in o.folder_items.iter().enumerate() {
        for &i in list {
            block_of[i] = Some(k);
        }
    }
    let shared = Box::new(Shared { state: Mutex::new(State::default()), cv: Condvar::new(), block_of });
    let provider: Vec<u16> = "S-Zip".encode_utf16().chain(std::iter::once(0)).collect();
    let version: Vec<u16> = env!("CARGO_PKG_VERSION").encode_utf16().chain(std::iter::once(0)).collect();
    let identity = b"szip";
    let reg = CF_SYNC_REGISTRATION {
        StructSize: std::mem::size_of::<CF_SYNC_REGISTRATION>() as u32,
        ProviderName: PCWSTR(provider.as_ptr()),
        ProviderVersion: PCWSTR(version.as_ptr()),
        SyncRootIdentity: identity.as_ptr() as *const _,
        SyncRootIdentityLength: identity.len() as u32,
        FileIdentity: std::ptr::null(),
        FileIdentityLength: 0,
        ProviderId: Default::default(),
    };
    let pol = CF_SYNC_POLICIES {
        StructSize: std::mem::size_of::<CF_SYNC_POLICIES>() as u32,
        Hydration: CF_HYDRATION_POLICY { Primary: CF_HYDRATION_POLICY_FULL, Modifier: CF_HYDRATION_POLICY_MODIFIER_NONE },
        Population: CF_POPULATION_POLICY { Primary: CF_POPULATION_POLICY_ALWAYS_FULL, Modifier: CF_POPULATION_POLICY_MODIFIER_NONE },
        InSync: CF_INSYNC_POLICY_NONE,
        HardLink: CF_HARDLINK_POLICY_NONE,
        PlaceholderManagement: CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    };
    let mut root = Root { path: wide(out), conn: None };
    unsafe { CfRegisterSyncRoot(PCWSTR(root.path.as_ptr()), &reg, &pol, CF_REGISTER_FLAG_NONE) }.map_err(|e| err(format!("Windows did not accept the folder ({e})")))?;
    let table = [
        CF_CALLBACK_REGISTRATION { Type: CF_CALLBACK_TYPE_FETCH_DATA, Callback: Some(on_fetch) },
        CF_CALLBACK_REGISTRATION { Type: CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, Callback: Some(on_cancel) },
        CF_CALLBACK_REGISTRATION { Type: CF_CALLBACK_TYPE_NONE, Callback: None },
    ];
    let ctx = &*shared as *const Shared as *const core::ffi::c_void;
    root.conn = Some(unsafe { CfConnectSyncRoot(PCWSTR(root.path.as_ptr()), table.as_ptr(), Some(ctx), CF_CONNECT_FLAG_NONE) }.map_err(|e| err(format!("could not serve the folder ({e})")))?);
    placeholders(o, out)?;
    let shown = t0.elapsed();
    ready(shown);
    let blocks: Vec<usize> = (0..o.header.folders.len()).filter(|k| !o.folder_items[*k].is_empty()).collect();
    let queue = Mutex::new(blocks.iter().copied().collect::<VecDeque<usize>>());
    let served: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let workers = threads.max(1).min(blocks.len().max(1));
    let side = workers;
    let next = |urgent_only: bool| -> Option<usize> {
        loop {
            let mut st = shared.state.lock().unwrap();
            while let Some(k) = st.urgent.pop_front() {
                if st.started.insert(k) {
                    return Some(k);
                }
            }
            if !urgent_only {
                let mut q = queue.lock().unwrap();
                while let Some(k) = q.pop_front() {
                    if st.started.insert(k) {
                        return Some(k);
                    }
                }
                return None;
            }
            if st.started.len() >= blocks.len() || stop.load(Relaxed) {
                return None;
            }
            let _ = shared.cv.wait_timeout(st, Duration::from_millis(200)).unwrap();
        }
    };
    let budget = Budget { used: Mutex::new(0), cv: Condvar::new(), cap: 512 << 20 };
    let settle = |idx: usize, tmp: &Path| -> Result<()> {
        let it = &items[idx];
        let dest = target(out, &o.parts[idx]);
        let moved = fs::rename(tmp, &dest).is_ok();
        let later = if moved { take(&shared, idx) } else { wait_for(&shared, idx, Duration::from_secs(60)) };
        if !later.is_empty() {
            let from = if moved { dest.as_path() } else { tmp };
            let mut f = File::open(from)?;
            let r = stream_to(&later, &mut f, it.size);
            if r.is_err() {
                fail_all(&later);
            }
            r?;
        }
        if !moved {
            let _ = fs::remove_file(tmp);
            if later.is_empty() {
                return Err(err(format!("{}: it was in use and could not be filled in", it.name)));
            }
            served.lock().unwrap().push(idx);
        }
        progress.files.fetch_add(1, Relaxed);
        progress.bytes.fetch_add(it.size, Relaxed);
        Ok(())
    };
    let part = |idx: usize| -> PathBuf {
        let dest = target(out, &o.parts[idx]);
        dest.with_file_name(format!("{}.szip-part", dest.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()))
    };
    let write_whole = |idx: usize, data: &[u8]| -> Result<()> {
        let it = &items[idx];
        let dest = target(out, &o.parts[idx]);
        let now = take(&shared, idx);
        let waited = if !now.is_empty() {
            now
        } else {
            match fs::remove_file(&dest) {
                Ok(()) => Vec::new(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(_) => wait_for(&shared, idx, Duration::from_secs(60)),
            }
        };
        if !waited.is_empty() {
            let r = stream_to(&waited, &mut &data[..], it.size);
            if r.is_err() {
                fail_all(&waited);
            }
            r?;
            served.lock().unwrap().push(idx);
        } else if dest.exists() {
            return Err(err(format!("{}: it was in use and could not be filled in", it.name)));
        } else {
            let mut w = OpenOptions::new().write(true).create_new(true).share_mode(0).open(&dest)?;
            w.write_all(data)?;
            set_times(&w, it)?;
        }
        progress.files.fetch_add(1, Relaxed);
        progress.bytes.fetch_add(it.size, Relaxed);
        Ok(())
    };
    let run_block = |k: usize, tx: &mpsc::Sender<(usize, Vec<u8>)>| {
        let file = match File::open(archive) {
            Ok(f) => f,
            Err(e) => return failures.lock().unwrap().push(format!("cannot read the archive ({e})")),
        };
        let t = block_threads(o, k, side, threads);
        let r = each_file(o, archive, &file, k, t, stop, |idx, src| {
            let it = &items[idx];
            let now = take(&shared, idx);
            if !now.is_empty() {
                let r = stream_to(&now, src, it.size);
                if r.is_err() {
                    fail_all(&now);
                }
                r?;
                served.lock().unwrap().push(idx);
                progress.files.fetch_add(1, Relaxed);
                progress.bytes.fetch_add(it.size, Relaxed);
                return Ok(());
            }
            if it.size <= SMALL {
                let mut data = Vec::with_capacity(it.size as usize);
                src.read_to_end(&mut data).map_err(|e| err(e.to_string()))?;
                budget.take(data.len() as u64);
                let _ = tx.send((idx, data));
                return Ok(());
            }
            let tmp = part(idx);
            {
                let mut w = File::create(&tmp)?;
                io::copy(src, &mut w).map_err(|e| err(e.to_string()))?;
                set_times(&w, it)?;
            }
            settle(idx, &tmp)
        });
        if let Err(e) = r {
            failures.lock().unwrap().push(e.0);
            for &idx in &o.folder_items[k] {
                fail_all(&take(&shared, idx));
            }
        }
    };
    let (tx, rx) = mpsc::channel::<(usize, Vec<u8>)>();
    let rx = Mutex::new(rx);
    let writers = (threads / 2).clamp(1, 6);
    std::thread::scope(|s| {
        for _ in 0..writers {
            s.spawn(|| loop {
                let job = rx.lock().unwrap().recv();
                let Ok((idx, data)) = job else { break };
                let n = data.len() as u64;
                let r = write_whole(idx, &data);
                drop(data);
                budget.release(n);
                if let Err(e) = r {
                    failures.lock().unwrap().push(format!("{}: {}", items[idx].name, e.0));
                    fail_all(&take(&shared, idx));
                }
            });
        }
        let urgent_tx = tx.clone();
        let (run_block, next) = (&run_block, &next);
        s.spawn(move || {
            while let Some(k) = next(true) {
                run_block(k, &urgent_tx);
            }
        });
        for _ in 0..workers {
            let tx = tx.clone();
            s.spawn(move || {
                while let Some(k) = next(false) {
                    run_block(k, &tx);
                }
            });
        }
        drop(tx);
    });
    let left: Vec<Req> = shared.state.lock().unwrap().pending.drain().flat_map(|(_, v)| v).collect();
    fail_all(&left);
    let served = served.into_inner().unwrap();
    for idx in &served {
        let p = target(out, &o.parts[*idx]);
        if let Err(e) = revert(&p) {
            failures.lock().unwrap().push(format!("{}: could not turn into a normal file ({e})", items[*idx].name));
        }
    }
    drop(root);
    drop(shared);
    if stop.load(Relaxed) {
        return Err(err(STOPPED));
    }
    let failures = failures.into_inner().unwrap();
    if !failures.is_empty() {
        return Err(err(format!("{} problems:\n  {}", failures.len(), failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n  "))));
    }
    let files = items.iter().filter(|i| !i.is_dir).count() as u64;
    Ok(Report { files, bytes: items.iter().map(|i| i.size).sum(), ready: shown, served: served.len() as u64 })
}
