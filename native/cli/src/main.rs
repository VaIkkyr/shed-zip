use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use szip_core::extract::{self, Progress};
use szip_core::inplace::{self, Fail, Options, Status};
use szip_core::plan::{self, count};
use szip_core::{any, human_bytes, sevenz, Result};

const HELP: &str = "Shed-Zip (S-Zip) native: extract a zip or 7z while it shrinks, so it fits on a nearly full drive

  szip list    <archive.zip> [--json]          what is inside
  szip test    <archive.zip>                   check every file's CRC; changes nothing
  szip plan    <archive.zip> [output folder]   what it needs and checks; changes nothing
  szip extract <archive.zip> [output folder]   extract it, deleting the archive as it goes
      --yes              start without asking
      --keep <name>      also leave this file in the archive (a folder keeps
                         everything under it; * and ** match); repeatable
      --keep-list <file> the names to keep, one per line
  szip x       <archive.zip> [-o folder]       plain extraction; the archive is not touched
  szip a       <archive.szip|.zip|.7z> <files or folders...>   a new archive, on every core
                         (.szip = S-Zip's own format, a 7z container)
      --method deflate|zstd|store   (zip; default deflate)  lzma2|store (.szip/.7z; default lzma2)
      --level <n>        deflate 0-9 (default 6), zstd 1-22 (default 3), lzma2 1-9 (default 1)
      --move             delete each file once it is safely in the archive
                         (compress in place: needs only a little free space)
      --sources-list <file>  more files or folders to add, one per line
      folder  adds the folder itself;  folder\\*  adds what is in it
      --password <p>     the password of an encrypted zip, 7z or RAR
      --threads <n>      worker threads (default: every core)

Everything is extracted. Kept files also stay in the archive, which then
holds only them; with nothing kept, the archive is deleted at the end.
The output folder defaults to a folder named after the archive, next to it,
and must be new or empty. Stop any time with Ctrl+C: the archive is then a
normal zip of the files not yet extracted. Run the same extract command again
to carry on, also after a crash or power cut.";

struct Args {
    cmd: String,
    archive: PathBuf,
    out: Option<PathBuf>,
    sources: Vec<PathBuf>,
    threads: usize,
    yes: bool,
    json: bool,
    keep: Vec<String>,
    method: String,
    level: Option<i32>,
    move_files: bool,
    password: Option<String>,
}

fn parse() -> std::result::Result<Args, (String, i32)> {
    let mut it = std::env::args().skip(1);
    let mut pos: Vec<String> = Vec::new();
    let (mut yes, mut json, mut threads, mut out) = (false, false, 0usize, None);
    let mut keep: Vec<String> = Vec::new();
    let (mut method, mut level, mut move_files) = ("deflate".to_string(), None, false);
    let mut listed: Vec<PathBuf> = Vec::new();
    let mut password: Option<String> = None;
    while let Some(a) = it.next() {
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let mut value = |what: &str| inline.clone().or_else(|| it.next()).ok_or((format!("{what} needs a value"), 1));
        match name.as_str() {
            "--yes" => yes = true,
            "--json" => json = true,
            "--help" | "-h" => return Err((HELP.into(), 0)),
            "--version" => return Err((env!("CARGO_PKG_VERSION").into(), 0)),
            "--keep" => keep.push(value("--keep")?),
            "--keep-list" => {
                let file = value("--keep-list")?;
                let text = std::fs::read_to_string(&file).map_err(|e| (format!("cannot read {file}: {e}"), 1))?;
                keep.extend(text.trim_start_matches('\u{feff}').lines().map(str::to_string).filter(|l| !l.trim().is_empty()));
            }
            "--threads" => threads = value("--threads")?.parse().map_err(|_| ("--threads needs a number".to_string(), 1))?,
            "--method" | "-m" => method = value("--method")?.to_lowercase(),
            "--level" => level = Some(value("--level")?.parse().map_err(|_| ("--level needs a number".to_string(), 1))?),
            "--move" => move_files = true,
            "--password" | "-p" => password = Some(value("--password")?),
            "--sources-list" => {
                let file = value("--sources-list")?;
                let text = std::fs::read_to_string(&file).map_err(|e| (format!("cannot read {file}: {e}"), 1))?;
                listed.extend(text.trim_start_matches('\u{feff}').lines().map(str::trim).filter(|l| !l.is_empty()).map(PathBuf::from));
            }
            "-o" | "--out" => out = Some(PathBuf::from(value("-o")?)),
            n if n.starts_with('-') && n.len() > 1 => return Err((format!("Unknown option {n}\n\n{HELP}"), 1)),
            _ => pos.push(a),
        }
    }
    let (Some(cmd), Some(archive)) = (pos.first().cloned(), pos.get(1).cloned()) else { return Err((HELP.into(), 1)) };
    if !matches!(cmd.as_str(), "list" | "test" | "plan" | "extract" | "x" | "mount" | "a" | "_create-bench" | "_blocks" | "_rar5" | "_latest") || (cmd != "a" && pos.len() > 3) {
        return Err((HELP.into(), 1));
    }
    let sources: Vec<PathBuf> = if cmd == "a" { pos[2..].iter().map(PathBuf::from).chain(listed).collect() } else { Vec::new() };
    if cmd == "a" && sources.is_empty() {
        return Err(("szip a needs files or folders to add after the archive name".into(), 1));
    }
    if out.is_none() && cmd != "a" {
        out = pos.get(2).map(PathBuf::from);
    }
    if threads == 0 {
        threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    }
    Ok(Args { cmd, archive: PathBuf::from(archive), out, sources, threads, yes, json, keep, method, level, move_files, password })
}

fn default_out(archive: &Path) -> PathBuf {
    if let Some(s) = szip_core::sets::set_of(archive) {
        return archive.with_file_name(s.base);
    }
    let stem = archive.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "extracted".into());
    archive.with_file_name(if archive.extension().is_some() { stem } else { format!("{stem} (extracted)") })
}

fn duration(d: Duration) -> String {
    let s = d.as_secs_f64().round() as u64;
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min {} s", s / 60, s % 60)
    } else {
        format!("{} h {} min", s / 3600, s / 60 % 60)
    }
}

struct StatusLine {
    tty: bool,
    last: Mutex<(Instant, usize)>,
}

impl StatusLine {
    fn new() -> Self {
        StatusLine { tty: std::io::stdout().is_terminal(), last: Mutex::new((Instant::now() - Duration::from_secs(60), 0)) }
    }

    fn update(&self, text: &str) {
        let mut last = self.last.lock().unwrap();
        let gap = if self.tty { Duration::from_millis(200) } else { Duration::from_secs(5) };
        if last.0.elapsed() < gap {
            return;
        }
        last.0 = Instant::now();
        let mut out = std::io::stdout();
        if self.tty {
            let t: String = text.chars().take(119).collect();
            let pad = last.1.saturating_sub(t.chars().count());
            let _ = write!(out, "\r{t}{}", " ".repeat(pad));
            last.1 = t.chars().count();
        } else {
            let _ = writeln!(out, "{text}");
        }
        let _ = out.flush();
    }

    fn end(&self) {
        let mut last = self.last.lock().unwrap();
        if self.tty && last.1 > 0 {
            println!();
        }
        last.1 = 0;
    }
}

static STOP: AtomicBool = AtomicBool::new(false);
static CTRL_C: AtomicU32 = AtomicU32::new(0);

unsafe extern "system" fn on_ctrl(_kind: u32) -> i32 {
    if CTRL_C.fetch_add(1, Ordering::SeqCst) > 0 {
        eprintln!("\nStopped hard. Run the same command again: it repairs the interrupted step and carries on.");
        std::process::exit(130);
    }
    eprintln!("\nStopping: finishing the current step so the archive stays a normal zip (Ctrl+C again stops hard)...");
    STOP.store(true, Ordering::SeqCst);
    1
}

trait PlanView {
    fn text(&self) -> String;
    fn lines(&self) -> (PathBuf, PathBuf, u64, u64, u64, u64, i128, usize);
}

impl PlanView for plan::Report {
    fn text(&self) -> String {
        plan::format_plan(self)
    }
    fn lines(&self) -> (PathBuf, PathBuf, u64, u64, u64, u64, i128, usize) {
        let files = self.index.entries.iter().filter(|e| !e.is_dir).count() as u64;
        (self.archive.clone(), self.out.clone(), self.size, files, self.need, self.free, self.free_after, self.keep_count)
    }
}

impl PlanView for sevenz::inplace::Plan {
    fn text(&self) -> String {
        sevenz::inplace::format_plan(self)
    }
    fn lines(&self) -> (PathBuf, PathBuf, u64, u64, u64, u64, i128, usize) {
        (self.archive.clone(), self.out.clone(), self.size, self.opened.files() as u64, self.need, self.free, self.free_after, self.keep_count)
    }
}

fn confirm(r: &dyn PlanView, yes: bool) -> bool {
    let (archive, out, size, files, need, free, free_after, keep_count) = r.lines();
    println!("Archive  {} ({}, {} files)", archive.display(), human_bytes(size), count(files));
    println!("Into     {}", out.display());
    println!(
        "Space    {} needed at peak, {} free, {} free when done",
        human_bytes(need),
        human_bytes(free),
        if free_after < 0 { format!("-{}", human_bytes(free_after.unsigned_abs() as u64)) } else { human_bytes(free_after as u64) }
    );
    println!("{}", if keep_count > 0 { format!("Keeps    {} {} in the archive", count(keep_count as u64), if keep_count == 1 { "entry" } else { "entries" }) } else { "Keeps    nothing: the archive is deleted at the end".into() });
    if yes {
        return true;
    }
    if !std::io::stdin().is_terminal() {
        println!("Add --yes to start. This deletes the archive as it extracts.");
        return false;
    }
    print!("This deletes the archive bit by bit as it extracts. Type YES to start: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    line.trim().eq_ignore_ascii_case("yes")
}

fn cmd_rar_parts(archive: &Path, out: &Path, pw: Option<&str>) -> i32 {
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_ctrl), 1);
    }
    let progress = Progress::default();
    let started = Instant::now();
    let resumed = szip_core::rar::has_run(out) || szip_core::rar5run::has_run(out);
    if !resumed {
        match szip_core::rar::open_pw(archive, pw) {
            Ok(o) => {
                if let Err(why) = szip_core::rar::can_free(&o) {
                    eprintln!("Not started: {why}. Use szip x, which keeps the archive.");
                    return 2;
                }
                let free = szip_core::fsx::volume(out.parent().unwrap_or(out)).free;
                let need = szip_core::rar::peak_need(&o);
                println!("{} parts, {} files, {} out. Needs about {} free at the worst moment, {} is free.", szip_core::rar::volume_files(&o.first).len(), count(o.files()), human_bytes(o.unpacked()), human_bytes(need), human_bytes(free));
                if free < need + (512 << 20) {
                    eprintln!("Not started: not enough free space.");
                    return 2;
                }
            }
            Err(e) => {
                eprintln!("Error: {e}");
                return 1;
            }
        }
    } else {
        println!("Carrying on from where the last run stopped.");
    }
    let r = szip_core::rar::extract_freeing(archive, out, pw, &progress, &STOP, &|p| println!("Deleted {}", p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    match r {
        Ok(rep) => {
            println!("Done: {} files, {} into {} in {:.1} s. {} parts deleted.", count(rep.files), human_bytes(rep.bytes), out.display(), started.elapsed().as_secs_f64(), rep.deleted);
            0
        }
        Err(e) if STOP.load(Ordering::Relaxed) => {
            let _ = e;
            println!("Stopped. Run the same command again to carry on.");
            130
        }
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Nothing is lost: run the same command again to carry on.");
            1
        }
    }
}

fn mark(out: &Path, zone: Option<&[u8]>) {
    if let Some(z) = zone {
        let m = szip_core::fsx::mark_tree(out, z);
        if m.failed > 0 {
            eprintln!("{} of {} files could not be marked as downloaded from the internet.", count(m.failed as u64), count(m.files as u64));
        }
    }
}

fn cmd_extract(args: &Args, archive: &Path, out: &Path) -> i32 {
    if szip_core::rar::has_run(out) || szip_core::rar5run::has_run(out) {
        return cmd_rar_parts(archive, out, args.password.as_deref());
    }
    match any::kind_for_run(archive, out) {
        any::Kind::SevenZ => extract_with(args, out, "7z", |o| sevenz::inplace::extract(archive, out, o)),
        any::Kind::Zip => extract_with(args, out, "zip", |o| inplace::extract(archive, out, o)),
        any::Kind::Rar => cmd_rar_parts(archive, out, args.password.as_deref()),
        any::Kind::Fast => {
            eprintln!("Not started: {}.", any::FAST_IN_PLACE);
            2
        }
    }
}

fn extract_with<R: PlanView>(args: &Args, out: &Path, kind: &str, start: impl FnOnce(&Options<R>) -> std::result::Result<inplace::Done, Fail<R>>) -> i32 {
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_ctrl), 1);
    }
    let status = Arc::new(StatusLine::new());
    let started = Instant::now();
    if std::env::var_os("SHEDZIP_PROFILE").is_some() {
        szip_core::prof::ON.store(true, Ordering::Relaxed);
    }
    let s2 = status.clone();
    let log = std::env::var_os("SHEDZIP_TEST_PROGRESS_LOG").map(PathBuf::from);
    let opts: Options<R> = Options {
        keep: args.keep.clone(),
        threads: args.threads,
        stop: &STOP,
        confirm: &|r: &R| confirm(r, args.yes),
        on_resume: &|done, total| println!("Carrying on: {} of {} entries were already out.", count(done as u64), count(total as u64)),
        on_missing: &|names| {
            let shown: Vec<&str> = names.iter().take(5).map(|s| s.as_str()).collect();
            eprintln!(
                "Warning: {} files finished earlier are no longer in the output folder (moved or deleted?): {}{}",
                count(names.len() as u64),
                shown.join(", "),
                if names.len() > 5 { ", ..." } else { "" }
            );
        },
        on_progress: &move |p: &Status| {
            if let Some(l) = &log {
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(l) {
                    let _ = writeln!(f, "{} {} {} {}", started.elapsed().as_millis(), p.out_bytes, p.done, p.total_out);
                }
            }
            let pct = if p.total_out > 0 { p.out_bytes * 100 / p.total_out } else { 100 };
            s2.update(&format!(
                "{}/{}  {pct}%  out {}  archive {}  free {}  {}",
                count(p.done as u64),
                count(p.total as u64),
                human_bytes(p.out_bytes),
                human_bytes(p.archive_len),
                human_bytes(p.free),
                p.name
            ));
        },
        password: args.password.as_deref(),
    };
    let result = start(&opts);
    status.end();
    if szip_core::prof::on() {
        eprintln!("{}", szip_core::prof::report(started.elapsed()));
    }
    match result {
        Ok(done) => {
            let after = match done.kept { 0 => "The archive is gone.".to_string(), 1 => "The archive now holds only the 1 kept entry.".to_string(), k => format!("The archive now holds only the {} kept entries.", count(k as u64)) };
            println!(
                "Done: {} entries, {} extracted into {} in {}. {after}",
                count(done.total as u64),
                human_bytes(done.out_bytes),
                std::path::absolute(out).unwrap_or_else(|_| out.to_path_buf()).display(),
                duration(started.elapsed())
            );
            0
        }
        Err(Fail::Refused { msg, report }) => {
            if let Some(r) = report {
                println!("{}", r.text());
            }
            eprintln!("Not started: {msg}. The archive was not touched.");
            2
        }
        Err(Fail::Stopped { msg, done, total }) => {
            eprintln!("Stopped{}. {} of {} out; the {kind} holds the rest. Run it again to continue.", if msg.is_empty() { String::new() } else { format!(": {msg}") }, count(done as u64), count(total as u64));
            3
        }
        Err(Fail::Failed { msg, done, interrupted }) => {
            let at = done.map(|(d, t)| format!(" {} of {} entries are out.", count(d as u64), count(t as u64))).unwrap_or_default();
            eprintln!("Error: {msg}.{at}");
            if interrupted {
                eprintln!("The archive was being cut when this happened. Run the same command again: it finishes that step first. Do not open or change the archive until then.");
            } else if done.is_some() {
                eprintln!("Everything extracted so far is complete and checked, and the archive is a normal {kind} of the rest. Run the same command again to retry.");
            }
            1
        }
    }
}
fn cmd_pack(args: &Args, archive: &Path) -> i32 {
    use szip_core::pack;
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_ctrl), 1);
    }
    let fast = args.method == "fast" && szip_core::sevenz::write::is_7z_name(archive);
    let seven = szip_core::sevenz::write::is_7z_name(archive) && !fast;
    let seven_level = match (seven, args.method.as_str()) {
        (false, _) => 0,
        (true, "store" | "copy") => 0,
        (true, "deflate" | "lzma2" | "lzma") => args.level.unwrap_or(1).clamp(1, 9) as u32,
        (true, m) => {
            eprintln!("A 7z is made with lzma2 (the default) or store, not {m}");
            return 1;
        }
    };
    if seven && args.move_files {
        eprintln!("--move does not work for 7z yet: name the archive .zip, or leave --move out");
        return 1;
    }
    let method = match pack::parse_method(if seven || fast { "store" } else { &args.method }, args.level) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let o = pack::Options { method, threads: args.threads, chunk: pack::Options::chunk_from_env(4 << 20) };
    let progress = Arc::new(pack::Progress::default());
    let started = Instant::now();
    let done = Arc::new(AtomicBool::new(false));
    let (p2, d2) = (progress.clone(), done.clone());
    let tty = std::io::stderr().is_terminal();
    let watcher = std::thread::spawn(move || {
        while !d2.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
            if tty {
                let i = p2.bytes_in.load(Ordering::Relaxed);
                let secs = started.elapsed().as_secs_f64().max(0.001);
                eprint!("\r{} files  in {}  out {}  {:.0} MB/s   ", p2.files.load(Ordering::Relaxed), human_bytes(i), human_bytes(p2.bytes_out.load(Ordering::Relaxed)), i as f64 / 1048576.0 / secs);
                let _ = std::io::stderr().flush();
            }
        }
        if tty {
            eprint!("\r{:70}\r", "");
        }
    });
    let result = if fast {
        szip_core::fast::create(archive, &args.sources, args.level.unwrap_or(9).clamp(1, 22), args.threads, &STOP, &progress).map(|r| (r, Vec::new()))
    } else if seven {
        sevenz::write::create(archive, &args.sources, &sevenz::write::Options::new(seven_level, args.threads), &STOP, &progress).map(|r| (r, Vec::new()))
    } else if args.move_files {
        szip_core::packmove::pack_move(archive, &args.sources, &o, &STOP, &progress, &|r| confirm_pack(r, args.yes))
    } else {
        pack::create(archive, &args.sources, &o, &STOP, &progress).map(|r| (r, Vec::new()))
    };
    done.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    if seven && std::env::var("SZIP_PROFILE").as_deref() == Ok("1") {
        println!("7z: {}", sevenz::write::prof::report());
    }
    match result {
        Ok((r, kept_back)) => {
            let secs = started.elapsed().as_secs_f64();
            let pct = if r.bytes_in > 0 { r.bytes_out as f64 * 100.0 / r.bytes_in as f64 } else { 100.0 };
            println!(
                "Compressed {} files and {} folders, {} into {} ({}, {:.1}% of the original) in {:.1} s ({:.0} MB/s, {} threads).{}",
                count(r.files as u64),
                count(r.folders as u64),
                human_bytes(r.bytes_in),
                archive.display(),
                human_bytes(r.bytes_out),
                pct,
                secs,
                r.bytes_in as f64 / 1048576.0 / secs.max(0.001),
                args.threads,
                if args.move_files { " The originals are deleted." } else { "" }
            );
            for k in &kept_back {
                eprintln!("Kept (it changed after it was read, so the archive holds an older copy): {k}");
            }
            0
        }
        Err(e) => {
            eprintln!("Error: {e}");
            if args.move_files {
                eprintln!("Files already in the archive are safe there; the rest are untouched. Run the same command again to carry on.");
            }
            if STOP.load(Ordering::Relaxed) { 3 } else { 1 }
        }
    }
}

fn confirm_pack(r: &szip_core::packmove::MovePlan, yes: bool) -> bool {
    println!("Compress {} files, {} into {}", count(r.files as u64), human_bytes(r.bytes), r.archive.display());
    println!("Each file is deleted once it is safely in the archive.");
    if yes {
        return true;
    }
    if !std::io::stdin().is_terminal() {
        println!("Add --yes to start. This deletes the files as it compresses them.");
        return false;
    }
    print!("This deletes the files as it compresses them. Type YES to start: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    line.trim().eq_ignore_ascii_case("yes")
}

fn watch(progress: Arc<Progress>, total_files: u64, total_bytes: u64) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let done = Arc::new(AtomicBool::new(false));
    let stop = done.clone();
    let tty = std::io::stderr().is_terminal();
    let started = Instant::now();
    let handle = std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
            if !tty {
                continue;
            }
            let b = progress.bytes.load(Ordering::Relaxed);
            let f = progress.files.load(Ordering::Relaxed);
            let secs = started.elapsed().as_secs_f64().max(0.001);
            let pct = if total_bytes > 0 { b * 100 / total_bytes } else { 100 };
            eprint!("\r{f}/{total_files} files  {pct}%  {}  {:.0} MB/s   ", human_bytes(b), b as f64 / 1048576.0 / secs);
            let _ = std::io::stderr().flush();
        }
        if tty {
            eprint!("\r{:70}\r", "");
        }
    });
    (done, handle)
}

fn run() -> Result<i32> {
    let args = match parse() {
        Ok(a) => a,
        Err((msg, code)) => {
            if code == 0 { println!("{msg}") } else { eprintln!("{msg}") }
            return Ok(code);
        }
    };
    let archive = std::path::absolute(&args.archive)?;
    let out = std::path::absolute(args.out.clone().unwrap_or_else(|| default_out(&archive)))?;
    let progress = Arc::new(Progress::default());
    let started = Instant::now();
    match args.cmd.as_str() {
        "_create-bench" => {
            let n = args.threads.max(1);
            let bytes: usize = std::env::var("SZIP_BENCH_BYTES").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
            let took = extract::create_bench(&args.archive, n, bytes)?;
            println!("created {n} files of {bytes} bytes in {:.2} s ({:.3} ms each)", took.as_secs_f64(), took.as_secs_f64() * 1000.0 / n as f64);
            Ok(0)
        }
        "_latest" => {
            let current = args.archive.to_string_lossy().into_owned();
            let latest = match &args.out {
                Some(repo) => szip_core::update::latest_from(&repo.to_string_lossy())?,
                None => szip_core::update::latest()?,
            };
            println!("latest {latest}; newer than {current}: {}", szip_core::update::newer(&current, &latest));
            Ok(0)
        }
        "_rar5" => {
            let t = Instant::now();
            let n = szip_core::rar5::extract_all(&archive, &out)?;
            println!("rar5: {n} files in {:.2} s", t.elapsed().as_secs_f64());
            Ok(0)
        }
        "_blocks" => {
            let o = sevenz::open(&archive)?;
            let spans = o.header.spans();
            let rows: Vec<serde_json::Value> = spans
                .iter()
                .enumerate()
                .map(|(k, (s, l))| serde_json::json!({ "start": s, "len": l, "files": o.folder_items[k].iter().map(|i| o.header.items[*i].name.clone()).collect::<Vec<_>>() }))
                .collect();
            println!("{}", serde_json::Value::Array(rows));
            Ok(0)
        }
        "list" => {
            let o = match any::open_with(&archive, args.password.as_deref()) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("Cannot list: {e}");
                    return Ok(1);
                }
            };
            let rows = o.rows();
            if args.json {
                let rows: Vec<serde_json::Value> =
                    rows.iter().map(|e| serde_json::json!({ "name": e.name, "dir": e.is_dir, "size": e.size, "packed": e.packed, "method": e.method })).collect();
                println!("{}", serde_json::Value::Array(rows));
            } else {
                for e in &rows {
                    let size = if e.is_dir { "folder".to_string() } else { human_bytes(e.size) };
                    println!("{size:>10}  {}", e.name);
                }
                println!("{} files, {}", count(o.files()), human_bytes(o.unpacked()));
            }
            Ok(0)
        }
        "test" => {
            let o = match any::open_with(&archive, args.password.as_deref()) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("Cannot test: {e}");
                    return Ok(1);
                }
            };
            let (done, h) = watch(progress.clone(), o.files(), o.unpacked());
            let report = o.test(&archive, args.threads, &progress, &STOP);
            done.store(true, Ordering::Relaxed);
            let _ = h.join();
            let report = report?;
            let secs = started.elapsed().as_secs_f64();
            if report.problems.is_empty() {
                println!(
                    "Everything is OK: {} files, {} in {:.1} s ({:.0} MB/s, {} threads).",
                    count(report.files),
                    human_bytes(report.bytes),
                    secs,
                    report.bytes as f64 / 1048576.0 / secs.max(0.001),
                    args.threads
                );
                Ok(0)
            } else {
                println!("{} problem{}:", count(report.problems.len() as u64), if report.problems.len() == 1 { "" } else { "s" });
                for p in report.problems.iter().take(50) {
                    println!("  {p}");
                }
                Ok(2)
            }
        }
        "plan" if any::kind_for_run(&archive, &out) == any::Kind::Rar => {
            let o = any::open_with(&archive, args.password.as_deref())?;
            let any::Opened::Rar(r) = &o else { return Err(szip_core::err("this is not a RAR")) };
            if let Err(why) = szip_core::rar::can_free(r) {
                eprintln!("Cannot free space as it goes: {why}. Use szip x, which keeps the archive.");
                return Ok(2);
            }
            let free = szip_core::fsx::volume(out.parent().unwrap_or(&out)).free;
            println!("{} files, {} out. Needs about {} free at the worst moment, {} is free.", count(o.files()), human_bytes(o.unpacked()), human_bytes(szip_core::rar::peak_need(r)), human_bytes(free));
            Ok(0)
        }
        "plan" if any::kind_for_run(&archive, &out) == any::Kind::SevenZ => match sevenz::inplace::inspect(&archive, &out, &args.keep, args.password.as_deref()) {
            Ok(r) => {
                println!("{}", sevenz::inplace::format_plan(&r));
                Ok(if r.problems.is_empty() && r.fits { 0 } else { 2 })
            }
            Err(e) => {
                eprintln!("Cannot plan: {e}");
                Ok(1)
            }
        },
        "plan" => match plan::inspect_pw(&archive, &out, &args.keep, args.password.as_deref()) {
            Ok(r) => {
                println!("{}", plan::format_plan(&r));
                Ok(if r.problems.is_empty() && r.fits { 0 } else { 2 })
            }
            Err(e) => {
                eprintln!("Cannot plan: {e}");
                if matches!(szip_core::journal::peek(&szip_core::journal::paths(&out)), szip_core::journal::Peek::Running { .. }) {
                    eprintln!("A run on this archive was interrupted while cutting it. Run extract with the same folders to finish that step first.");
                }
                Ok(1)
            }
        },
        "extract" => {
            let zone = szip_core::fsx::zone_of(&archive);
            let code = cmd_extract(&args, &archive, &out);
            if code == 0 {
                mark(&out, zone.as_deref());
            }
            Ok(code)
        }
        "a" => Ok(cmd_pack(&args, &archive)),
        "x" => {
            let zone = szip_core::fsx::zone_of(&archive);
            let o = any::open_with(&archive, args.password.as_deref())?;
            let profiling = std::env::var("SZIP_PROFILE").as_deref() == Ok("1");
            extract::profile::ON.store(profiling, Ordering::Relaxed);
            let (done, h) = watch(progress.clone(), o.files(), o.unpacked());
            let report = o.extract_to(&archive, &out, args.threads, &progress, &STOP);
            done.store(true, Ordering::Relaxed);
            let _ = h.join();
            let report = report?;
            mark(&out, zone.as_deref());
            if profiling {
                println!("{}", extract::profile::report());
                println!("7z: {}", szip_core::sevenz::extract::prof::report());
            }
            let secs = started.elapsed().as_secs_f64();
            println!(
                "Extracted {} files, {} into {} in {:.1} s ({:.0} MB/s, {} threads).",
                count(report.files),
                human_bytes(report.bytes),
                out.display(),
                secs,
                report.bytes as f64 / 1048576.0 / secs.max(0.001),
                args.threads
            );
            Ok(0)
        }
        "mount" => {
            let o = any::open_with(&archive, args.password.as_deref())?;
            if !o.problems().is_empty() {
                eprintln!("The archive cannot be opened safely ({} problems).", o.problems().len());
                return Ok(2);
            }
            let (done, h) = watch(progress.clone(), o.files(), o.unpacked());
            let files = o.files();
            let ready = |d: Duration| println!("Ready: {} files shown in {} after {:.2} s", count(files), out.display(), d.as_secs_f64());
            let report = match &o {
                any::Opened::SevenZ(s) => szip_core::ondemand::mount(&archive, &szip_core::ondemand::SevenSource::new(s), &out, args.threads, &progress, &STOP, ready),
                any::Opened::Fast(f) => szip_core::ondemand::mount(&archive, &szip_core::ondemand::FastSource::new(f), &out, args.threads, &progress, &STOP, ready),
                any::Opened::Zip(z) => szip_core::ondemand::mount(&archive, &szip_core::ondemand::ZipSource::new(&z.index), &out, args.threads, &progress, &STOP, ready),
                _ => Err(szip_core::err("a RAR does not open as a folder yet: use szip x")),
            };
            done.store(true, Ordering::Relaxed);
            let _ = h.join();
            let report = report?;
            let secs = started.elapsed().as_secs_f64();
            println!(
                "Filled in {} files, {} in {:.1} s ({} opened before they were reached; shown after {:.2} s).",
                count(report.files),
                human_bytes(report.bytes),
                secs,
                count(report.served),
                report.ready.as_secs_f64()
            );
            Ok(0)
        }
        _ => {
            eprintln!("{HELP}");
            Ok(1)
        }
    }
}

fn main() {
    let code = match run() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    };
    std::process::exit(code);
}
