use crate::crash::{crash_point, observe_archive};
use crate::decode::{decode_to, Scratch};
use crate::fsx::{self, fsync_path, remove_retry, rename_retry, write_all_at};
use crate::index::{local_data_start, read_at, set_spans, Entry};
use crate::journal::{self, Loaded, Meta, Paths, Phase, ProgressWriter, State};
use crate::names::{windows_parts, PART_SUFFIX};
use crate::plan::{self, keep_path, limits, resolve_keep, should_cut, Report};
use crate::prof;
use crate::stream;
use crate::wintime::system_time;
use crate::zipwrite::{build_tail, with_offset};
use crate::{err, human_bytes, Error};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

fn entry_margin() -> u64 {
    std::env::var("SHEDZIP_TEST_MARGIN").ok().and_then(|v| v.parse().ok()).unwrap_or(256 << 20)
}

pub enum Fail<R = Report> {
    Refused { msg: String, report: Option<Box<R>> },
    Stopped { msg: String, done: usize, total: usize },
    Failed { msg: String, done: Option<(usize, usize)>, interrupted: bool },
}

impl<R> From<Error> for Fail<R> {
    fn from(e: Error) -> Self {
        Fail::Failed { msg: e.0, done: None, interrupted: false }
    }
}

impl<R> From<io::Error> for Fail<R> {
    fn from(e: io::Error) -> Self {
        Fail::Failed { msg: e.to_string(), done: None, interrupted: false }
    }
}

pub struct Done {
    pub total: usize,
    pub out_bytes: u64,
    pub kept: usize,
}

pub struct Status<'a> {
    pub done: usize,
    pub total: usize,
    pub out_bytes: u64,
    pub total_out: u64,
    pub archive_len: u64,
    pub free: u64,
    pub name: &'a str,
}

pub struct Options<'a, R = Report> {
    pub keep: Vec<String>,
    pub threads: usize,
    pub stop: &'a AtomicBool,
    pub confirm: &'a dyn Fn(&R) -> bool,
    pub on_resume: &'a dyn Fn(usize, usize),
    pub on_missing: &'a dyn Fn(&[String]),
    pub on_progress: &'a dyn Fn(&Status),
    pub password: Option<&'a str>,
}

fn refused(msg: &str, report: Report) -> Fail {
    Fail::Refused { msg: msg.into(), report: Some(Box::new(report)) }
}

pub fn extract(archive: &Path, out: &Path, o: &Options) -> Result<Done, Fail> {
    let _awake = crate::fsx::Awake::new();
    let archive = std::path::absolute(archive)?;
    let out = std::path::absolute(out)?;
    let jp = journal::paths(&out);
    let state = match journal::load(&jp, Some(&archive))? {
        Loaded::Stale => {
            fs::remove_dir_all(&jp.dir)?;
            None
        }
        Loaded::None => None,
        Loaded::State(s) => Some(s),
    };
    let resumed = state.is_some();
    let state = match state {
        Some(s) => {
            if !o.keep.is_empty() {
                let (asked, _) = resolve_keep(&s.entries, &o.keep);
                let a: HashSet<&String> = asked.iter().collect();
                let had: HashSet<&String> = s.meta.keep.iter().collect();
                if a != had {
                    return Err(Fail::Failed {
                        msg: "a run on this archive is already in progress with other files to keep; run it again without --keep to carry on".into(),
                        done: None,
                        interrupted: false,
                    });
                }
            }
            (o.on_resume)(s.entries.iter().filter(|e| e.lho >= s.progress.cut_at).count(), s.entries.len());
            s
        }
        None => {
            let report = plan::inspect_pw(&archive, &out, &o.keep, o.password)?;
            if !report.problems.is_empty() {
                return Err(refused("the archive cannot be extracted safely", report));
            }
            if !report.fits {
                return Err(refused("there is not enough free space", report));
            }
            if report.index.entries.is_empty() {
                return Err(refused("the archive is empty", report));
            }
            if !(o.confirm)(&report) {
                return Err(Fail::Refused { msg: "cancelled".into(), report: None });
            }
            fs::create_dir_all(&out)?;
            remove_retry(&keep_path(&archive))?;
            journal::create(&jp, &archive, &report.index, &report.keep_names)?
        }
    };
    let mut state = state;
    if let Some(pw) = o.password.filter(|p| !p.is_empty()) {
        let pw: std::sync::Arc<str> = pw.into();
        for e in state.entries.iter_mut().filter(|e| crate::zipcrypt::encrypted(e)) {
            e.password = Some(pw.clone());
        }
    }
    run(&archive, &out, &jp, state, o, resumed)
}

enum Res {
    Ok,
    Skipped,
    Err(Error),
}

fn run(archive: &Path, out: &Path, jp: &Paths, state: State, o: &Options, resumed: bool) -> Result<Done, Fail> {
    let State { meta, index_bytes, mut entries, progress: last } = state;
    let comment = journal::hex_decode(&meta.comment);
    set_spans(&mut entries, meta.cd_off);
    for e in entries.iter_mut() {
        let parts = windows_parts(&e.name).map_err(|why| err(format!("\"{}\" {}", e.name, why)))?;
        e.parts = parts;
    }
    let entries = entries;
    let keep: HashSet<String> = meta.keep.iter().cloned().collect();
    let total = entries.len();
    let total_out: u64 = entries.iter().map(|e| e.size).sum();
    let lim = limits();
    let kp = keep_path(archive);
    let in_order = entries.windows(2).all(|w| w[0].lho <= w[1].lho);
    let below = |x: u64| if in_order { entries.partition_point(|e| e.lho < x) } else { entries.iter().filter(|e| e.lho < x).count() };
    let remaining = |x: u64| -> Box<dyn Iterator<Item = &[u8]> + '_> {
        if in_order {
            Box::new(entries[..entries.partition_point(|e| e.lho < x)].iter().map(|e| e.raw.as_slice()))
        } else {
            Box::new(entries.iter().filter(move |e| e.lho < x).map(|e| e.raw.as_slice()))
        }
    };
    let done_count = |x: u64| total - below(x);
    let kept_from = |x: u64| {
        let mut v: Vec<&Entry> = entries.iter().filter(|e| keep.contains(&e.name) && e.lho >= x).collect();
        v.sort_by(|a, b| b.lho.cmp(&a.lho));
        v
    };
    let keep_len = |x: u64| kept_from(x).iter().map(|e| e.span_end - e.lho).sum::<u64>();
    let mut progress = ProgressWriter::open(jp, last)?;
    let (mut phase, mut cut_at) = (last.phase, last.cut_at);

    if phase == Phase::Finishing {
        swap_in_keep(archive, &kp)?;
        drop(progress);
        fs::remove_dir_all(&jp.dir)?;
        return Ok(Done { total, out_bytes: total_out, kept: keep.len() });
    }
    if !archive.exists() {
        if phase == Phase::Sealed && done_count(cut_at) == total && keep.is_empty() {
            finish(archive, jp, progress)?;
            return Ok(Done { total, out_bytes: total_out, kept: 0 });
        }
        return Err(err("the archive is missing, but the journal says some of its files are still in it").into());
    }
    let mut fh = open_rw(archive)?;
    if phase == Phase::Cutting {
        seal(&fh, cut_at, remaining(cut_at), &comment).map_err(|e| Fail::Failed { msg: e.0, done: None, interrupted: true })?;
        progress.write(Phase::Sealed, cut_at)?;
        phase = Phase::Sealed;
        fh = reopen(fh, archive)?;
    }
    verify_archive(&fh, &meta, &index_bytes, phase, cut_at, remaining(cut_at), &comment)?;
    let missing = recover_done(out, &entries, cut_at);
    if !missing.is_empty() {
        (o.on_missing)(&missing);
    }
    let mut keep_file: Option<File> = None;
    let mut keep_pos = 0;
    if !keep.is_empty() {
        keep_pos = keep_len(cut_at);
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&kp)?;
        if f.metadata()?.len() < keep_pos {
            return Err(err(format!("\"{}\" is shorter than the journal says: kept files may be missing from it, so nothing was touched", kp.display())).into());
        }
        f.set_len(keep_pos)?;
        f.sync_all()?;
        keep_file = Some(f);
    }

    let mut todo: Vec<&Entry> = entries.iter().filter(|e| e.lho < cut_at).collect();
    todo.sort_by(|a, b| b.lho.cmp(&a.lho));
    let mut tail_after = vec![0u64; todo.len() + 1];
    for j in (0..todo.len()).rev() {
        tail_after[j] = tail_after[j + 1] + todo[j].raw.len() as u64;
    }
    tail_after.remove(0);
    tail_after.push(0);
    let dirs: Vec<PathBuf> = todo.iter().filter_map(|e| target_path(out, e).ok().and_then(|t| if e.is_dir { Some(t) } else { t.parent().map(Path::to_path_buf) })).collect();
    fsx::make_dirs(dirs.iter().map(|p| p.as_path()))?;
    if resumed {
        let marked = stream::load_mark(&jp.dir.join(stream::MARK_FILE)).map(|m| m.lho);
        for e in todo.iter().filter(|e| !e.is_dir && Some(e.lho) != marked) {
            if let Ok(t) = target_path(out, e) {
                let _ = fs::remove_file(part_path(&t));
            }
        }
    }
    let mut out_bytes: u64 = entries.iter().filter(|e| e.lho >= cut_at).map(|e| e.size).sum();
    fsx::prepare_guard(out);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(o.threads.max(1)).build().map_err(|e| err(e.to_string()))?;
    let stop = o.stop;
    let mark_path = jp.dir.join(stream::MARK_FILE);
    let can_free = stream::volume_can_free(archive);
    let mut sparse = can_free && stream::make_sparse(&fh).is_ok();
    (o.on_progress)(&Status { done: done_count(cut_at), total, out_bytes, total_out, archive_len: fh.metadata().map(|m| m.len()).unwrap_or(0), free: fsx::volume(out).free, name: "" });
    let mut i = 0;
    while i < todo.len() {
        if stop.load(Relaxed) {
            return Err(Fail::Stopped { msg: String::new(), done: done_count(cut_at), total });
        }
        let free = prof::time(prof::FREE, || fsx::volume(out).free);
        let e0 = todo[i];
        let marked = stream::load_mark(&mark_path).is_some_and(|m| m.lho == e0.lho);
        if marked || (can_free && stream::streamable(e0) && !keep.contains(&e0.name) && e0.size + entry_margin() > free) {
            if !marked && stream::need(e0, 0) + entry_margin() > free {
                let msg = format!("not enough free space for \"{}\": even freed as it is written it needs {}, and {} is free", e0.name, human_bytes(stream::need(e0, 0) + entry_margin()), human_bytes(free));
                return Err(Fail::Stopped { msg, done: done_count(cut_at), total });
            }
            if !sparse {
                stream::make_sparse(&fh)?;
                sparse = true;
            }
            observe_archive(archive);
            let target = target_path(out, e0)?;
            let part = part_path(&target);
            let base = out_bytes;
            let done_now = done_count(cut_at);
            let free_now = || fsx::volume(out).free;
            let archive_len = fh.metadata().map(|m| m.len()).unwrap_or(0);
            let shown = std::cell::Cell::new((0u64, fsx::volume(out).free));
            let on_bytes = |n: u64| {
                let (at, mut free) = shown.get();
                if n >= at + (256 << 20) {
                    free = fsx::volume(out).free;
                    shown.set((n, free));
                }
                (o.on_progress)(&Status { done: done_now, total, out_bytes: base + n, total_out, archive_len, free, name: &e0.name });
            };
            let big = stream::Big { archive: &fh, entry: e0, target: &target, part: &part, mark_path: &mark_path, stop, free: &free_now, margin: entry_margin(), on_bytes: &on_bytes };
            if let Err(x) = stream::extract_big(&big) {
                if stop.load(Relaxed) {
                    return Err(Fail::Stopped { msg: String::new(), done: done_count(cut_at), total });
                }
                return Err(Fail::Failed { msg: x.0, done: Some((done_count(cut_at), total)), interrupted: false });
            }
            out_bytes += e0.size;
            let x = if below(e0.lho) > 0 { e0.lho } else { 0 };
            progress.write(Phase::Cutting, x)?;
            let cut = seal(&fh, x, remaining(x), &comment).and_then(|_| progress.write(Phase::Sealed, x));
            if let Err(e) = cut {
                return Err(Fail::Failed { msg: e.0, done: Some((done_count(cut_at), total)), interrupted: true });
            }
            cut_at = x;
            fh = reopen(fh, archive)?;
            remove_retry(&mark_path)?;
            crash_point("stream-sealed", None);
            (o.on_progress)(&Status { done: done_count(cut_at), total, out_bytes, total_out, archive_len: fh.metadata().map(|m| m.len()).unwrap_or(0), free: fsx::volume(out).free, name: &e0.name });
            i += 1;
            continue;
        }
        let mut batch: Vec<&Entry> = Vec::new();
        let (mut span, mut need) = (0u64, entry_margin());
        while i + batch.len() < todo.len() {
            let e = todo[i + batch.len()];
            let add = if e.is_dir { 0 } else { e.size } + if keep.contains(&e.name) { e.span_end - e.lho } else { 0 };
            if need + add > free {
                if batch.is_empty() {
                    let msg = format!(
                        "not enough free space for \"{}\": it needs {} with {} spare, and {} is free",
                        e.name,
                        human_bytes(add + entry_margin()),
                        human_bytes(entry_margin()),
                        human_bytes(free)
                    );
                    return Err(Fail::Stopped { msg, done: done_count(cut_at), total });
                }
                break;
            }
            batch.push(e);
            span += e.span_end - e.lho;
            need += add;
            if should_cut(span, batch.len(), tail_after[i + batch.len() - 1], &lim) {
                break;
            }
        }
        for _ in &batch {
            observe_archive(archive);
        }
        let slowest = std::sync::atomic::AtomicU64::new(0);
        let live = std::sync::atomic::AtomicU64::new(0);
        let live_n = std::sync::atomic::AtomicUsize::new(0);
        let first = batch.first().map(|e| e.name.as_str()).unwrap_or("");
        let results: Vec<Res> = std::thread::scope(|sc| {
            let (tx, rx) = std::sync::mpsc::channel::<Vec<Res>>();
            let (pool, batch, slowest, live, live_n) = (&pool, &batch, &slowest, &live, &live_n);
            sc.spawn(move || {
                let r = prof::time(prof::BATCH, || pool.install(|| {
                    batch
                        .par_iter()
                        .map_init(
                            || (File::open(archive), Scratch::default()),
                            |(f, s), e| {
                                if stop.load(Relaxed) {
                                    return Res::Skipped;
                                }
                                let f = match f.as_ref() {
                                    Ok(f) => f,
                                    Err(x) => return Res::Err(err(format!("cannot read the archive ({x})"))),
                                };
                                let t0 = std::time::Instant::now();
                                let r = match extract_one(f, s, e, out, live) {
                                    Ok(()) => {
                                        live_n.fetch_add(1, Relaxed);
                                        Res::Ok
                                    }
                                    Err(x) => Res::Err(x),
                                };
                                slowest.fetch_max(t0.elapsed().as_nanos() as u64, Relaxed);
                                r
                            },
                        )
                        .collect()
                }));
                let _ = tx.send(r);
            });
            loop {
                match rx.recv_timeout(std::time::Duration::from_millis(200)) {
                    Ok(r) => break r,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => (o.on_progress)(&Status {
                        done: (done_count(cut_at) + live_n.load(Relaxed)).min(total),
                        total,
                        out_bytes: out_bytes + live.load(Relaxed),
                        total_out,
                        archive_len: fh.metadata().map(|m| m.len()).unwrap_or(0),
                        free: fsx::volume(out).free,
                        name: first,
                    }),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break Vec::new(),
                }
            }
        });
        prof::add(prof::SLOWEST, std::time::Duration::from_nanos(slowest.load(Relaxed)));
        let good = results.iter().take_while(|r| matches!(r, Res::Ok)).count();
        for (k, e) in batch.iter().enumerate().skip(good) {
            if matches!(results[k], Res::Ok) && !e.is_dir {
                if let Ok(t) = target_path(out, e) {
                    let _ = remove_retry(&t);
                }
            }
        }
        for e in &batch[..good] {
            if keep.contains(&e.name) {
                let kf = keep_file.as_ref().expect("keep file is open while entries are kept");
                let len = e.span_end - e.lho;
                copy_range(&fh, e.lho, len, kf, keep_pos)?;
                kf.sync_all()?;
                keep_pos += len;
                crash_point("kept-copied", None);
            }
            out_bytes += e.size;
        }
        if good > 0 {
            let lowest = batch[good - 1].lho;
            let x = if below(lowest) > 0 { lowest } else { 0 };
            prof::time(prof::RECORD, || progress.write(Phase::Cutting, x))?;
            crash_point("cutting-recorded", None);
            let cut = prof::time(prof::SEAL, || seal(&fh, x, remaining(x), &comment)).and_then(|_| prof::time(prof::RECORD, || progress.write(Phase::Sealed, x)));
            if let Err(e) = cut {
                return Err(Fail::Failed { msg: e.0, done: Some((done_count(cut_at), total)), interrupted: true });
            }
            cut_at = x;
            fh = prof::time(prof::REOPEN, || reopen(fh, archive))?;
            crash_point("sealed-recorded", Some(archive));
        }
        let name = batch.get(good.max(1) - 1).map(|e| e.name.as_str()).unwrap_or("");
        (o.on_progress)(&Status {
            done: done_count(cut_at),
            total,
            out_bytes,
            total_out,
            archive_len: fh.metadata().map(|m| m.len()).unwrap_or(0),
            free: fsx::volume(out).free,
            name,
        });
        if good < batch.len() {
            return Err(match &results[good] {
                Res::Err(e) => Fail::Failed { msg: e.0.clone(), done: Some((done_count(cut_at), total)), interrupted: false },
                _ => Fail::Stopped { msg: String::new(), done: done_count(cut_at), total },
            });
        }
        i += batch.len();
    }
    drop(fh);
    if let Some(kf) = keep_file {
        let mut raws: Vec<Vec<u8>> = Vec::new();
        let mut off = 0u64;
        for e in kept_from(0) {
            raws.push(with_offset(e, off));
            off += e.span_end - e.lho;
        }
        let tail = build_tail(raws.iter().map(|r| r.as_slice()), off, &comment);
        write_all_at(&kf, &tail, off)?;
        kf.sync_all()?;
        kf.set_len(off + tail.len() as u64)?;
        kf.sync_all()?;
        drop(kf);
        crash_point("keep-sealed", None);
        progress.write(Phase::Finishing, 0)?;
        crash_point("finishing-recorded", None);
        swap_in_keep(archive, &kp)?;
        drop(progress);
        fs::remove_dir_all(&jp.dir)?;
        return Ok(Done { total, out_bytes, kept: raws.len() });
    }
    finish(archive, jp, progress)?;
    Ok(Done { total, out_bytes, kept: 0 })
}

struct FirstWrite<'a> {
    inner: &'a mut dyn Write,
    fired: bool,
    live: &'a std::sync::atomic::AtomicU64,
}

impl Write for FirstWrite<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.live.fetch_add(n as u64, Relaxed);
        if !self.fired {
            self.fired = true;
            crash_point("mid-write", None);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn target_path(out: &Path, e: &Entry) -> Result<PathBuf, Error> {
    let mut t = out.to_path_buf();
    for p in &e.parts {
        t.push(p);
    }
    match t.strip_prefix(out) {
        Ok(rel) if !rel.as_os_str().is_empty() => Ok(t),
        _ => Err(err(format!("\"{}\" would land outside the output folder", e.name))),
    }
}

pub fn part_path(target: &Path) -> PathBuf {
    let mut s = target.as_os_str().to_os_string();
    s.push(PART_SUFFIX);
    PathBuf::from(s)
}

fn extract_one(f: &File, s: &mut Scratch, e: &Entry, out: &Path, live: &std::sync::atomic::AtomicU64) -> Result<(), Error> {
    let ds = local_data_start(f, e).map_err(|x| err(format!("\"{}\": {}", e.name, x)))?;
    crash_point("entry-start", None);
    let target = target_path(out, e)?;
    if e.is_dir {
        fs::create_dir_all(&target)?;
        return Ok(());
    }
    let part = part_path(&target);
    let mut entry = e.clone();
    entry.data_start = ds;
    let frames = crate::decode::splits_into_frames(f, &entry);
    let big = !frames && e.size >= fsx::DIRECT_MIN;
    let open = || if big { fsx::Out::create_direct(&target, &part) } else { fsx::Out::create(&target, &part).map(|o| (o, false)) };
    let (mut out_f, direct) = match prof::time(prof::CREATE, open) {
        Ok(o) => o,
        Err(x) if x.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            prof::time(prof::CREATE, open)?
        }
        Err(x) => return Err(x.into()),
    };
    let written = (|| -> Result<(), Error> {
        let w = out_f.file();
        if frames {
            prof::time(prof::DECODE, || crate::decode::decode_frames_to(f, &entry, w, &|| crash_point("frames-written", None), &|n| {
                live.fetch_add(n, Relaxed);
            }))?;
        } else if direct {
            let mut d = fsx::Direct::new(w)?;
            {
                let mut fw = FirstWrite { inner: &mut d, fired: false, live };
                prof::time(prof::DECODE, || decode_to(f, &entry, &mut fw, s))?;
            }
            prof::time(prof::DECODE, || d.end())?;
        } else {
            let mut fw = FirstWrite { inner: w, fired: false, live };
            prof::time(prof::DECODE, || decode_to(f, &entry, &mut fw, s))?;
        }
        if let Some(t) = system_time(e.mtime) {
            w.set_times(FileTimes::new().set_modified(t))?;
        }
        prof::time(prof::FLUSH, || fsx::flush_no_sync(w))?;
        Ok(())
    })();
    if let Err(x) = written {
        out_f.abandon();
        return Err(x);
    }
    crash_point("written", None);
    prof::time(prof::RENAME, || out_f.finish(&target))?;
    crash_point("kept", None);
    Ok(())
}

fn open_rw(p: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(p)
}

fn reopen(fh: File, p: &Path) -> io::Result<File> {
    drop(fh);
    open_rw(p)
}

fn seal<'a>(fh: &File, cut: u64, raws: impl Iterator<Item = &'a [u8]>, comment: &[u8]) -> Result<(), Error> {
    let tail = build_tail(raws, cut, comment);
    let half = tail.len() / 2;
    write_all_at(fh, &tail[..half], cut)?;
    crash_point("tail-half", None);
    write_all_at(fh, &tail[half..], cut + half as u64)?;
    fh.sync_all()?;
    crash_point("tail-written", None);
    stream::shrink(fh, cut + tail.len() as u64)?;
    fh.sync_all()?;
    crash_point("truncated", None);
    Ok(())
}

fn verify_archive<'a>(fh: &File, meta: &Meta, index_bytes: &[u8], phase: Phase, cut_at: u64, raws: impl Iterator<Item = &'a [u8]>, comment: &[u8]) -> Result<(), Error> {
    let size = fh.metadata()?.len();
    let (at, expected) = if phase == Phase::Original { (meta.cd_off, index_bytes.to_vec()) } else { (cut_at, build_tail(raws, cut_at, comment)) };
    let ok = size == at + expected.len() as u64 && read_at(fh, at, expected.len()).map(|b| b == expected).unwrap_or(false);
    if !ok {
        return Err(err("the archive is not as the last run left it (changed or replaced?), so nothing was touched"));
    }
    Ok(())
}

pub fn crc_of_file(p: &Path) -> io::Result<u32> {
    let f = File::open(p)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut h = crc32fast::Hasher::new();
    let mut pos = 0u64;
    loop {
        let n = f.seek_read(&mut buf, pos)?;
        if n == 0 {
            return Ok(h.finalize());
        }
        h.update(&buf[..n]);
        pos += n as u64;
    }
}

fn recover_done(out: &Path, entries: &[Entry], cut_at: u64) -> Vec<String> {
    let mut missing = Vec::new();
    for e in entries.iter().filter(|e| e.lho >= cut_at && !e.is_dir) {
        let Ok(target) = target_path(out, e) else { continue };
        if fs::metadata(&target).map(|m| m.is_file() && m.len() == e.size).unwrap_or(false) {
            continue;
        }
        let part = part_path(&target);
        let part_ok = fs::metadata(&part).map(|m| m.len() == e.size).unwrap_or(false) && crc_of_file(&part).ok() == Some(e.crc);
        if part_ok && rename_retry(&part, &target).is_ok() && fsync_path(&target).is_ok() {
            continue;
        }
        missing.push(e.name.clone());
    }
    missing
}

fn finish(archive: &Path, jp: &Paths, progress: ProgressWriter) -> Result<(), Fail> {
    crash_point("before-delete", None);
    remove_retry(archive)?;
    crash_point("archive-deleted", None);
    drop(progress);
    fs::remove_dir_all(&jp.dir)?;
    Ok(())
}

pub fn swap_in_keep(archive: &Path, kp: &Path) -> io::Result<()> {
    if !kp.exists() {
        return Ok(());
    }
    remove_retry(archive)?;
    crash_point("archive-deleted", None);
    rename_retry(kp, archive)?;
    fsync_path(archive)?;
    crash_point("keep-renamed", None);
    Ok(())
}

pub fn copy_range(from: &File, pos: u64, len: u64, to: &File, to_pos: u64) -> Result<(), Error> {
    let mut buf = vec![0u8; (8u64 << 20).min(len.max(1)) as usize];
    let mut done = 0u64;
    while done < len {
        let want = buf.len().min((len - done) as usize);
        let n = from.seek_read(&mut buf[..want], pos + done)?;
        if n == 0 {
            return Err(err("the archive ended in the middle of an entry to keep"));
        }
        write_all_at(to, &buf[..n], to_pos + done)?;
        done += n as u64;
    }
    Ok(())
}
