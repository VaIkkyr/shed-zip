#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use szip_core::{any, extract, human_bytes, inplace, journal, pack, packmove, plan, sevenz};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Default)]
struct Jobs {
    next: AtomicU64,
    stops: Mutex<HashMap<u64, Arc<AtomicBool>>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Startup {
    open: Option<String>,
    add: Vec<String>,
    run: Option<String>,
}

fn read_list(f: Option<&String>) -> Vec<String> {
    f.and_then(|f| {
        let text = std::fs::read_to_string(f).ok();
        let _ = std::fs::remove_file(f);
        text
    })
    .map(|t| t.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
    .unwrap_or_default()
}

#[tauri::command]
fn startup() -> Startup {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--add") => Startup { open: None, add: read_list(args.get(1)), run: None },
        Some("--pick") => Startup { open: args.get(1).cloned(), add: Vec::new(), run: Some("pick".into()) },
        Some("--run") => Startup { open: args.get(2).cloned(), add: read_list(args.get(3)), run: args.get(1).cloned() },
        _ => Startup { open: args.into_iter().next(), add: Vec::new(), run: None },
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    name: String,
    dir: bool,
    size: u64,
    packed: u64,
    method: String,
    modified: Option<u64>,
    encrypted: bool,
}

fn default_out_of(archive: &Path) -> PathBuf {
    if let Some(s) = szip_core::sets::set_of(archive) {
        return archive.with_file_name(s.base);
    }
    let stem = archive.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "extracted".into());
    archive.with_file_name(if archive.extension().is_some() { stem } else { format!("{stem} (extracted)") })
}

#[tauri::command]
fn open_archive(path: String, password: Option<String>) -> Result<Value, String> {
    let archive = std::path::absolute(&path).map_err(|e| e.to_string())?;
    let o = any::open_with(&archive, password.as_deref()).map_err(|e| e.0)?;
    if let any::Opened::Rar(r) = &o {
        szip_core::rar::check_password(r).map_err(|e| e.0)?;
    }
    let rows: Vec<Row> = o
        .rows()
        .into_iter()
        .map(|e| Row { name: e.name, dir: e.is_dir, size: e.size, packed: e.packed, method: e.method, modified: e.modified, encrypted: e.encrypted })
        .collect();
    let out = free_out(&archive, default_out_of(&archive));
    let running = match peek(&archive, &out) {
        journal::Peek::Running { done, total, .. } => Some(json!({ "done": done, "total": total })),
        _ => None,
    };
    let zip64 = matches!(&o, any::Opened::Zip(z) if z.index.zip64);
    let solid = match &o {
        any::Opened::SevenZ(s) => s.header.folders.len() < s.files(),
        any::Opened::Rar(r) => r.solid,
        _ => false,
    };
    Ok(json!({
        "path": archive.display().to_string(),
        "name": archive.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        "size": o.size(),
        "zip64": zip64,
        "format": o.kind().name(),
        "solid": solid,
        "inPlace": any::why_not_in_place(Path::new(&path), &o).is_none(),
        "whyNotInPlace": any::why_not_in_place(Path::new(&path), &o),
        "files": rows.iter().filter(|r| !r.dir).count(),
        "unpacked": rows.iter().map(|r| r.size).sum::<u64>(),
        "entries": rows,
        "problems": short_problems(o.problems()),
        "defaultOut": out.display().to_string(),
        "running": running,
    }))
}

fn free_out(archive: &Path, base: PathBuf) -> PathBuf {
    let ours = |p: &Path| {
        szip_core::rar::has_run(p)
            || match peek(archive, p) {
                journal::Peek::Running { archive: a, .. } => journal::same_path(Path::new(&a), archive),
                _ => false,
            }
    };
    let usable = |p: &Path| !p.exists() || std::fs::read_dir(p).map(|mut d| d.next().is_none()).unwrap_or(false) || ours(p);
    if usable(&base) {
        return base;
    }
    let name = base.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    (2..1000).map(|n| base.with_file_name(format!("{name} ({n})"))).find(|c| usable(c)).unwrap_or(base)
}

fn short_problems(ps: &[szip_core::index::Problem]) -> Vec<String> {
    let mut kinds: Vec<&str> = Vec::new();
    for p in ps {
        if !kinds.contains(&p.kind) {
            kinds.push(p.kind);
        }
    }
    kinds
        .into_iter()
        .map(|k| {
            let all: Vec<&szip_core::index::Problem> = ps.iter().filter(|p| p.kind == k).collect();
            let p = all[0];
            if p.error.contains(szip_core::rar::NEEDS_PASSWORD) {
                return "The archive needs a password.".to_string();
            }
            let more = if all.len() > 1 { format!(" ({} more like it)", all.len() - 1) } else { String::new() };
            format!("{}: {}{more}", p.name, p.error.trim_end_matches('.'))
        })
        .collect()
}

fn peek(archive: &Path, out: &Path) -> journal::Peek {
    let jp = journal::paths(out);
    match any::kind_for_run(archive, out) {
        any::Kind::SevenZ => sevenz::inplace::peek(&jp),
        _ => journal::peek(&jp),
    }
}

#[tauri::command]
fn plan_extract(archive: String, out: String, keep: Vec<String>, password: Option<String>) -> Result<Value, String> {
    let (archive, out) = (PathBuf::from(&archive), PathBuf::from(&out));
    match any::kind_for_run(&archive, &out) {
        any::Kind::SevenZ => {
            let r = sevenz::inplace::inspect(&archive, &out, &keep, password.as_deref()).map_err(|e| e.0)?;
            return Ok(json!({
                "fits": r.fits,
                "ready": r.fits && r.problems.is_empty(),
                "need": r.need,
                "free": r.free,
                "freeAfter": r.free_after as i64,
                "unpacked": r.total_u,
                "sameDrive": r.same,
                "peak": r.peak_block.as_ref().map(|(n, s)| json!({ "name": n, "size": s })),
                "keepCount": r.keep_count,
                "keepExtra": r.keep_extra,
                "running": r.running.as_ref().map(|x| json!({ "done": x.done, "total": x.total })),
                "problems": short_problems(&r.problems),
                "text": sevenz::inplace::format_plan(&r),
            }));
        }
        any::Kind::Rar if szip_core::rar::has_run(&out) || szip_core::rar5run::has_run(&out) => {
            return Ok(json!({ "fits": true, "ready": true, "need": 0, "free": szip_core::fsx::volume(&out).free, "freeAfter": 0, "unpacked": 0, "sameDrive": true, "peak": null, "keepCount": 0, "running": { "done": 0, "total": 0 }, "problems": [] }));
        }
        any::Kind::Rar if keep.is_empty() && matches!(any::open_with(&archive, password.as_deref()), Ok(any::Opened::Rar(ref r)) if szip_core::rar::can_free(r).is_ok()) => {
            let Ok(any::Opened::Rar(r)) = any::open_with(&archive, password.as_deref()) else { return Err("cannot open the RAR".into()) };
            let free = szip_core::fsx::volume(&out).free;
            let need = szip_core::rar::peak_need(&r);
            let problems: Vec<String> = short_problems(&r.problems);
            let fits = free >= need + (512 << 20);
            return Ok(json!({
                "fits": fits,
                "ready": fits && problems.is_empty(),
                "need": need,
                "free": free,
                "freeAfter": free as i64 + r.size as i64 - r.unpacked() as i64,
                "unpacked": r.unpacked(),
                "sameDrive": szip_core::fsx::same_volume(&archive, &out),
                "peak": null,
                "keepCount": 0,
                "running": null,
                "problems": problems,
            }));
        }
        any::Kind::Rar | any::Kind::Fast => {
            let o = any::open_with(&archive, password.as_deref()).map_err(|e| e.0)?;
            let free = szip_core::fsx::volume(&out).free;
            return Ok(json!({
                "fits": false,
                "ready": false,
                "need": o.unpacked(),
                "free": free,
                "freeAfter": free as i64 - o.unpacked() as i64,
                "unpacked": o.unpacked(),
                "sameDrive": szip_core::fsx::same_volume(&archive, &out),
                "peak": null,
                "keepCount": 0,
                "running": null,
                "problems": short_problems(o.problems()),
                "text": any::why_not_in_place(&archive, &o),
            }));
        }
        any::Kind::Zip => {}
    }
    let r = plan::inspect_pw(&archive, &out, &keep, password.as_deref()).map_err(|e| e.0)?;
    Ok(json!({
        "fits": r.fits,
        "ready": r.fits && r.problems.is_empty(),
        "need": r.need,
        "free": r.free,
        "freeAfter": r.free_after as i64,
        "unpacked": r.total_u,
        "sameDrive": r.same,
        "peak": r.sim.peak_entry.as_ref().map(|(n, s)| json!({ "name": n, "size": s })),
        "keepCount": r.keep_count,
        "running": r.running.as_ref().map(|x| json!({ "done": x.done, "total": x.total })),
        "problems": short_problems(&r.problems),
        "text": plan::format_plan(&r),
    }))
}

#[tauri::command]
fn free_space(path: String) -> u64 {
    szip_core::fsx::volume(Path::new(&path)).free
}

#[tauri::command]
fn suggest_archive(sources: Vec<String>, ext: Option<String>) -> Option<String> {
    let ext = ext.unwrap_or_else(|| "szip".into());
    let first = PathBuf::from(sources.first()?);
    let dir = first.parent()?.to_path_buf();
    let base = if sources.len() == 1 {
        if first.is_dir() { first.file_name()?.to_string_lossy().into_owned() } else { first.file_stem()?.to_string_lossy().into_owned() }
    } else {
        dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "Archive".into())
    };
    let mut target = dir.join(format!("{base}.{ext}"));
    let mut n = 2;
    while target.exists() {
        target = dir.join(format!("{base} ({n}).{ext}"));
        n += 1;
    }
    Some(target.display().to_string())
}

#[tauri::command]
fn count_sources(sources: Vec<String>) -> Result<Value, String> {
    let paths: Vec<PathBuf> = sources.iter().map(PathBuf::from).collect();
    let items = pack::collect(&paths, &[]).map_err(|e| e.0)?;
    let dir = paths.first().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_default();
    Ok(json!({
        "files": items.iter().filter(|i| !i.is_dir).count(),
        "folders": items.iter().filter(|i| i.is_dir).count(),
        "bytes": items.iter().map(|i| i.size).sum::<u64>(),
        "free": szip_core::fsx::volume(&dir).free,
    }))
}

#[tauri::command]
fn fit_window(window: tauri::WebviewWindow, height: f64) {
    let scale = window.scale_factor().unwrap_or(1.0);
    let width = window.inner_size().map(|s| s.width as f64 / scale).unwrap_or(520.0);
    let h = height.clamp(120.0, 640.0);
    let _ = window.set_min_size(Some(tauri::LogicalSize::new(400.0, 120.0)));
    let _ = window.set_size(tauri::LogicalSize::new(width, h));
}

#[tauri::command]
fn show_window(window: tauri::WebviewWindow) {
    if !window.is_visible().unwrap_or(false) {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[tauri::command]
async fn check_update(app: AppHandle) -> Option<String> {
    let dir = app.path().app_local_data_dir().ok()?;
    tauri::async_runtime::spawn_blocking(move || szip_core::update::check(env!("CARGO_PKG_VERSION"), &dir)).await.ok().flatten()
}

#[tauri::command]
fn open_release() {
    let _ = std::process::Command::new("explorer").arg(szip_core::update::PAGE).spawn();
}

#[tauri::command]
fn stop_job(jobs: State<Jobs>, id: u64) {
    if let Some(s) = jobs.stops.lock().unwrap().get(&id) {
        s.store(true, Relaxed);
    }
}

#[tauri::command]
fn set_title(window: tauri::WebviewWindow, title: String) {
    let _ = window.set_title(&title);
}

#[tauri::command]
fn minimize(window: tauri::WebviewWindow) {
    let _ = window.minimize();
}

#[tauri::command]
fn close_window(window: tauri::WebviewWindow) {
    let _ = window.close();
}

#[derive(Clone, Default)]
struct Sample {
    packed: u64,
    done_bytes: u64,
    total_bytes: u64,
    done_files: u64,
    total_files: u64,
    done_parts: u64,
    total_parts: u64,
    name: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct JobEvent {
    id: u64,
    state: &'static str,
    packed: u64,
    done_bytes: u64,
    total_bytes: u64,
    done_files: u64,
    total_files: u64,
    done_parts: u64,
    total_parts: u64,
    name: String,
    message: String,
    output: Option<String>,
}

enum Outcome {
    Done { message: String, output: Option<String> },
    Stopped(String),
    Failed(String),
}

fn spawn_job(app: AppHandle, jobs: &Jobs, sample: impl Fn() -> Sample + Send + 'static, work: impl FnOnce(Arc<AtomicBool>) -> Outcome + Send + 'static) -> u64 {
    let id = jobs.next.fetch_add(1, Relaxed) + 1;
    let stop = Arc::new(AtomicBool::new(false));
    jobs.stops.lock().unwrap().insert(id, stop.clone());
    let finished = Arc::new(AtomicBool::new(false));
    let (f2, app2) = (finished.clone(), app.clone());
    std::thread::spawn(move || {
        while !f2.load(Relaxed) {
            let s = sample();
            let _ = app2.emit("job", JobEvent { id, state: "running", packed: s.packed, done_bytes: s.done_bytes, total_bytes: s.total_bytes, done_files: s.done_files, total_files: s.total_files, done_parts: s.done_parts, total_parts: s.total_parts, name: s.name, message: String::new(), output: None });
            std::thread::sleep(Duration::from_millis(160));
        }
    });
    std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(stop))).unwrap_or_else(|_| Outcome::Failed("S-Zip hit an internal error; nothing was lost, run it again".into()));
        finished.store(true, Relaxed);
        std::thread::sleep(Duration::from_millis(200));
        let (state, message, output) = match outcome {
            Outcome::Done { message, output } => ("done", message, output),
            Outcome::Stopped(m) => ("stopped", m, None),
            Outcome::Failed(m) => ("failed", m, None),
        };
        let _ = app.emit("job", JobEvent { id, state, packed: 0, done_bytes: 0, total_bytes: 0, done_files: 0, total_files: 0, done_parts: 0, total_parts: 0, name: String::new(), message, output });
    });
    id
}

fn threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
}

fn plain_job(app: AppHandle, jobs: &Jobs, archive: PathBuf, out: Option<PathBuf>, password: Option<String>) -> Result<u64, String> {
    let o = any::open_with(&archive, password.as_deref()).map_err(|e| e.0)?;
    let total_files = o.files();
    let total_bytes = o.unpacked();
    let progress = Arc::new(extract::Progress::default());
    let p2 = progress.clone();
    let sample = move || Sample { packed: 0, done_bytes: p2.bytes.load(Relaxed), total_bytes, done_files: p2.files.load(Relaxed), total_files, done_parts: p2.parts.load(Relaxed), total_parts: p2.parts_total.load(Relaxed), ..Default::default() };
    let zone = szip_core::fsx::zone_of(&archive);
    Ok(spawn_job(app, jobs, sample, move |stop| {
        let stopped = |m: String| if stop.load(Relaxed) { Outcome::Stopped(String::new()) } else { Outcome::Failed(m) };
        match out {
            None => match o.test(&archive, threads(), &progress, &stop) {
                Ok(r) if r.problems.is_empty() => Outcome::Done { message: format!("{} files, {}. No errors.", plan::count(r.files), human_bytes(r.bytes)), output: None },
                Ok(r) => Outcome::Failed(format!("{} problem{}:\n{}", r.problems.len(), if r.problems.len() == 1 { "" } else { "s" }, r.problems.iter().take(30).cloned().collect::<Vec<_>>().join("\n"))),
                Err(e) => stopped(e.0),
            },
            Some(out) => match o.extract_to(&archive, &out, threads(), &progress, &stop) {
                Ok(r) => {
                    if let Some(z) = &zone {
                        szip_core::fsx::mark_tree(&out, z);
                    }
                    Outcome::Done { message: format!("{} files, {}.", plan::count(r.files), human_bytes(r.bytes)), output: Some(out.display().to_string()) }
                }
                Err(e) => stopped(e.0),
            },
        }
    }))
}

trait Problems {
    fn problem_lines(&self) -> Vec<String>;
}

impl Problems for plan::Report {
    fn problem_lines(&self) -> Vec<String> {
        short_problems(&self.problems)
    }
}

impl Problems for sevenz::inplace::Plan {
    fn problem_lines(&self) -> Vec<String> {
        short_problems(&self.problems)
    }
}

fn inplace_job(app: AppHandle, jobs: &Jobs, archive: PathBuf, out: PathBuf, keep: Vec<String>, password: Option<String>) -> u64 {
    let live = Arc::new(Mutex::new(Sample::default()));
    let l2 = live.clone();
    let sample = move || l2.lock().unwrap().clone();
    let kind = any::kind_for_run(&archive, &out);
    let zone = szip_core::fsx::zone_of(&archive);
    spawn_job(app, jobs, sample, move |stop| {
        let r = match kind {
            any::Kind::SevenZ => run_inplace(&live, &stop, &out, keep, password.as_deref(), |o| sevenz::inplace::extract(&archive, &out, o)),
            any::Kind::Rar => run_rar_parts(&live, &stop, &archive, &out, &keep, password.as_deref()),
            any::Kind::Fast => Outcome::Failed(format!("Not started: {}.", any::FAST_IN_PLACE)),
            any::Kind::Zip => run_inplace(&live, &stop, &out, keep, password.as_deref(), |o| inplace::extract(&archive, &out, o)),
        };
        if let (Outcome::Done { .. }, Some(z)) = (&r, &zone) {
            szip_core::fsx::mark_tree(&out, z);
        }
        r
    })
}

fn run_rar_parts(live: &Mutex<Sample>, stop: &AtomicBool, archive: &Path, out: &Path, keep: &[String], password: Option<&str>) -> Outcome {
    if !keep.is_empty() {
        return Outcome::Failed("Not started: keeping files inside a RAR is not supported yet.".into());
    }
    let (files, bytes) = match any::open_with(archive, password) {
        Ok(o) => (o.files(), o.unpacked()),
        Err(_) => (0, 0),
    };
    let progress = Arc::new(szip_core::extract::Progress::default());
    let done = Arc::new(AtomicBool::new(false));
    let r = std::thread::scope(|s| {
        let (p2, d2) = (progress.clone(), done.clone());
        s.spawn(move || {
            while !d2.load(Relaxed) {
                *live.lock().unwrap() = Sample { packed: 0, done_bytes: p2.bytes.load(Relaxed), total_bytes: bytes, done_files: p2.files.load(Relaxed), total_files: files, done_parts: p2.parts.load(Relaxed), total_parts: p2.parts_total.load(Relaxed), ..Default::default() };
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });
        let r = szip_core::rar::extract_freeing(archive, out, password, &progress, stop, &|_| {});
        done.store(true, Relaxed);
        r
    });
    match r {
        Ok(rep) => Outcome::Done { message: format!("{} files, {}. {} parts deleted.", plan::count(rep.files), human_bytes(rep.bytes), rep.deleted), output: Some(out.display().to_string()) },
        Err(_) if stop.load(Relaxed) => Outcome::Stopped("Extract again to continue.".into()),
        Err(e) => Outcome::Failed(format!("{}\nNothing is lost: extract again to continue.", e.0)),
    }
}

fn run_inplace<R: Problems>(live: &Mutex<Sample>, stop: &AtomicBool, out: &Path, keep: Vec<String>, password: Option<&str>, start: impl FnOnce(&inplace::Options<R>) -> std::result::Result<inplace::Done, inplace::Fail<R>>) -> Outcome {
    {
        let notes = Mutex::new(Vec::<String>::new());
        let on_progress = |s: &inplace::Status| {
            *live.lock().unwrap() = Sample { packed: 0, done_bytes: s.out_bytes, total_bytes: s.total_out, done_files: s.done as u64, total_files: s.total as u64, name: s.name.to_string(), ..Default::default() };
        };
        let opts: inplace::Options<R> = inplace::Options {
            keep,
            threads: threads(),
            stop,
            confirm: &|_| true,
            on_resume: &|done, total| notes.lock().unwrap().push(format!("Continued from {} of {}.", plan::count(done as u64), plan::count(total as u64))),
            on_missing: &|names| notes.lock().unwrap().push(format!("{} files finished earlier are no longer in the folder (moved or deleted?).", names.len())),
            on_progress: &on_progress,
            password,
        };
        let result = start(&opts);
        let notes = notes.into_inner().unwrap().join(" ");
        match result {
            Ok(d) => {
                let after = match d.kept {
                    0 => "Archive deleted.".to_string(),
                    1 => "Archive keeps 1 file.".to_string(),
                    k => format!("Archive keeps {} files.", plan::count(k as u64)),
                };
                Outcome::Done { message: format!("{} files, {}. {after} {notes}", plan::count(d.total as u64), human_bytes(d.out_bytes)).trim().to_string(), output: Some(out.display().to_string()) }
            }
            Err(inplace::Fail::Refused { msg, report }) => Outcome::Failed(format!(
                "Not started: {msg}.{}",
                report.map(|r| format!("\n\n{}", r.problem_lines().join("\n"))).unwrap_or_default()
            )),
            Err(inplace::Fail::Stopped { msg, done, total }) => Outcome::Stopped(format!(
                "{}{} of {} out. Extract again to continue.",
                if msg.is_empty() { String::new() } else { format!("{msg}. ") },
                plan::count(done as u64),
                plan::count(total as u64)
            )),
            Err(inplace::Fail::Failed { msg, done, interrupted }) => Outcome::Failed(format!(
                "{msg}.{}{}",
                done.map(|(d, t)| format!(" {} of {} entries are out.", plan::count(d as u64), plan::count(t as u64))).unwrap_or_default(),
                if interrupted { " The archive was being cut: extract again and it finishes that step first." } else { " Everything out so far is complete; the archive is a normal archive of the rest." }
            )),
        }
    }
}

fn pack_job(app: AppHandle, jobs: &Jobs, archive: PathBuf, sources: Vec<PathBuf>, method: pack::Method, level7: Option<i32>, move_files: bool) -> Result<u64, String> {
    let items = pack::collect(&sources, &[archive.clone()]).map_err(|e| e.0)?;
    let total_files = items.iter().filter(|i| !i.is_dir).count() as u64;
    let total_bytes = items.iter().map(|i| i.size).sum();
    let progress = Arc::new(pack::Progress::default());
    let p2 = progress.clone();
    let sample = move || Sample { packed: p2.bytes_out.load(Relaxed), done_bytes: p2.bytes_in.load(Relaxed), total_bytes, done_files: p2.files.load(Relaxed), total_files, ..Default::default() };
    let o = pack::Options { method, threads: threads(), chunk: pack::Options::chunk_from_env(4 << 20) };
    let seven = sevenz::write::is_7z_name(&archive);
    let seven_level = match method {
        pack::Method::Store => 0,
        _ => level7.unwrap_or(1).clamp(1, 9) as u32,
    };
    if seven && move_files {
        return Err("Deleting the originals as they go in works for zip archives only, for now".into());
    }
    Ok(spawn_job(app, jobs, sample, move |stop| {
        let result = if seven {
            sevenz::write::create(&archive, &sources, &sevenz::write::Options::new(seven_level, threads()), &stop, &progress).map(|r| (r, Vec::new()))
        } else if move_files {
            packmove::pack_move(&archive, &sources, &o, &stop, &progress, &|_| true)
        } else {
            pack::create(&archive, &sources, &o, &stop, &progress).map(|r| (r, Vec::new()))
        };
        match result {
            Ok((r, kept_back)) => {
                let pct = if r.bytes_in > 0 { r.bytes_out as f64 * 100.0 / r.bytes_in as f64 } else { 100.0 };
                let mut message = format!(
                    "{} files, {} to {} ({:.0}%).{}",
                    plan::count(r.files as u64),
                    human_bytes(r.bytes_in),
                    human_bytes(r.bytes_out),
                    pct,
                    if move_files { " Originals deleted." } else { "" }
                );
                if !kept_back.is_empty() {
                    message.push_str(&format!("\n\nChanged while read (archive has the older copy):\n{}", kept_back.join("\n")));
                }
                Outcome::Done { message, output: Some(archive.display().to_string()) }
            }
            Err(_) if stop.load(Relaxed) => Outcome::Stopped(if move_files { "Files already moved are safe in the archive. Add again to continue.".into() } else { String::new() }),
            Err(e) => Outcome::Failed(e.0),
        }
    }))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobRequest {
    kind: String,
    archive: String,
    out: Option<String>,
    #[serde(default)]
    keep: Vec<String>,
    #[serde(default)]
    sources: Vec<String>,
    method: Option<String>,
    level: Option<i32>,
    #[serde(default)]
    move_files: bool,
    password: Option<String>,
}

#[tauri::command]
fn start_job(app: AppHandle, jobs: State<Jobs>, req: JobRequest) -> Result<u64, String> {
    let archive = std::path::absolute(&req.archive).map_err(|e| e.to_string())?;
    match req.kind.as_str() {
        "test" => plain_job(app, &jobs, archive, None, req.password),
        "extract" => plain_job(app, &jobs, archive, Some(PathBuf::from(req.out.ok_or("no destination")?)), req.password),
        "inplace" => Ok(inplace_job(app, &jobs, archive, PathBuf::from(req.out.ok_or("no destination")?), req.keep, req.password)),
        "pack" => {
            let name = match req.method.as_deref().unwrap_or("deflate") {
                "lzma2" => "deflate",
                m => m,
            };
            let method = pack::parse_method(name, req.level).map_err(|e| e.0)?;
            pack_job(app, &jobs, archive, req.sources.iter().map(PathBuf::from).collect(), method, req.level, req.move_files)
        }
        k => Err(format!("unknown job {k}")),
    }
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let args: Vec<String> = std::env::args().collect();
            let action = match args.get(1).map(String::as_str) {
                Some("--run") => args.get(2).cloned().unwrap_or_default(),
                Some("--pick") => "pick".into(),
                _ => String::new(),
            };
            let size = match action.as_str() {
                "x" | "test" | "add" | "extract-each" | "x-each" | "test-each" => Some((520.0, 292.0)),
                "extract" | "pick" | "plan" => Some((560.0, 520.0)),
                _ => None,
            };
            if let Some(w) = tauri::Manager::get_webview_window(app, "main") {
                if let Some((wd, ht)) = size {
                    let _ = w.set_size(tauri::LogicalSize::new(wd, ht));
                    let _ = w.set_min_size(Some(tauri::LogicalSize::new(400.0, 120.0)));
                    let _ = w.center();
                }
                if action.is_empty() {
                    let _ = w.show();
                }
            }
            Ok(())
        })
        .plugin(tauri_plugin_dialog::init())
        .manage(Jobs::default())
        .invoke_handler(tauri::generate_handler![set_title, minimize, close_window, startup, open_archive, plan_extract, free_space, suggest_archive, count_sources, show_window, fit_window, start_job, stop_job, check_update, open_release])
        .run(tauri::generate_context!())
        .expect("S-Zip could not start its window");
}
