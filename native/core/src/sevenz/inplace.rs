use super::extract::{block_threads, each_file, set_times, target};
use super::header::{build_header, build_start, header_for, parse_header, parse_start, Header, Item, START_LEN};
use super::stream as sstream;
use super::{analyze, Opened};
use crate::crash::{crash_point, observe_archive};
use crate::extract::create_file;
use crate::fsx::{self, fsync_path, remove_retry, rename_retry, write_all_at, write_durable};
use crate::index::{read_at, Problem};
use crate::inplace::{crc_of_file, part_path, swap_in_keep, Done, Fail, Options, Status};
use crate::journal::{self, init_progress, read_progress, sha256_hex, Paths, Phase, ProgressWriter};
use crate::plan::{count, keep_path, limits, margin, match_keep, out_dir_problems, should_seal, Running};
use crate::{err, human_bytes, Error, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};

fn block_margin() -> u64 {
    std::env::var("SHEDZIP_TEST_MARGIN").ok().and_then(|v| v.parse().ok()).unwrap_or(256 << 20)
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub tool: String,
    pub format: u32,
    pub kind: String,
    pub archive: String,
    pub size: u64,
    pub start: String,
    pub tail_at: u64,
    pub header_sha256: String,
    #[serde(default)]
    pub keep: Vec<String>,
    #[serde(default)]
    pub started_at: String,
}

pub struct State {
    pub meta: Meta,
    pub opened: Opened,
    pub progress: journal::Progress,
}

pub enum Loaded {
    None,
    Stale,
    State(Box<State>),
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn load(jp: &Paths, archive: Option<&Path>) -> Result<Loaded> {
    if !jp.dir.exists() {
        return Ok(Loaded::None);
    }
    let Some(progress) = read_progress(&jp.progress) else { return Ok(Loaded::Stale) };
    let damaged = |why: String| err(format!("the journal in \"{}\" is damaged ({why}). The archive may be part way through: do not delete it or that folder.", jp.dir.display()));
    if journal::meta_kind(jp).as_deref() != Some("7z") {
        return Err(err("this output folder holds a run on another kind of archive, not this 7z"));
    }
    let meta: Meta = serde_json::from_slice(&fs::read(&jp.meta).map_err(|e| damaged(e.to_string()))?).map_err(|e| damaged(e.to_string()))?;
    let bytes = fs::read(&jp.index).map_err(|e| damaged(e.to_string()))?;
    if sha256_hex(&bytes) != meta.header_sha256 {
        return Err(damaged("its saved header does not match its checksum".into()));
    }
    if let Some(a) = archive {
        if !journal::same_path(Path::new(&meta.archive), a) {
            return Err(err(format!("this output folder is in use for another archive: \"{}\"", meta.archive)));
        }
    }
    let start = parse_start(&journal::hex_decode(&meta.start))?;
    let header = parse_header(&bytes)?;
    let opened = analyze(Path::new(&meta.archive), meta.size, start, header, meta.tail_at, meta.tail_at, false);
    Ok(Loaded::State(Box::new(State { meta, opened, progress })))
}

fn create(jp: &Paths, archive: &Path, o: &Opened, keep: &[String]) -> Result<State> {
    fs::create_dir_all(&jp.dir)?;
    let all: Vec<&Item> = o.header.items.iter().collect();
    let h = &o.header;
    let bytes = build_header(h.pack_pos, &h.pack_sizes, &h.pack_crcs, &h.folders, &all);
    write_durable(&jp.index, &bytes)?;
    crash_point("index-saved", None);
    let f = File::open(archive)?;
    let start = read_at(&f, 0, 32)?;
    drop(f);
    let meta = Meta {
        tool: "shedzip".into(),
        format: 1,
        kind: "7z".into(),
        archive: std::path::absolute(archive)?.to_string_lossy().into_owned(),
        size: o.size,
        start: hex(&start),
        tail_at: o.tail_at,
        header_sha256: sha256_hex(&bytes),
        keep: keep.to_vec(),
        started_at: journal::iso_now(),
    };
    let json = serde_json::to_string_pretty(&meta).map_err(|e| err(e.to_string()))? + "\n";
    write_durable(&jp.meta, json.as_bytes())?;
    crash_point("meta-saved", None);
    init_progress(&jp.progress, o.tail_at)?;
    match load(jp, Some(archive))? {
        Loaded::State(s) => Ok(*s),
        _ => Err(err("the journal just written cannot be read back")),
    }
}

fn starts(h: &Header) -> Vec<u64> {
    h.spans().into_iter().map(|s| s.0).collect()
}

fn blocks_left(st: &[u64], x: u64) -> usize {
    st.iter().take_while(|s| **s < x).count()
}

fn block_size(o: &Opened, k: usize) -> u64 {
    o.folder_items[k].iter().map(|i| o.header.items[*i].size).sum()
}

pub struct Plan {
    pub archive: PathBuf,
    pub out: PathBuf,
    pub size: u64,
    pub opened: Opened,
    pub problems: Vec<Problem>,
    pub running: Option<Running>,
    pub free: u64,
    pub same: bool,
    pub peak: u64,
    pub peak_block: Option<(String, u64)>,
    pub seals: u64,
    pub need: u64,
    pub total_u: u64,
    pub fits: bool,
    pub free_after: i128,
    pub keep_names: Vec<String>,
    pub keep_count: usize,
    pub keep_extra: usize,
    pub keep_bytes: u64,
}

pub fn peek(jp: &Paths) -> journal::Peek {
    match load(jp, None) {
        Ok(Loaded::State(s)) => {
            let st = starts(&s.opened.header);
            let left = blocks_left(&st, s.progress.cut_at);
            let total = s.opened.header.items.len();
            let in_left: usize = s.opened.folder_items[..left].iter().map(|v| v.len()).sum();
            journal::Peek::Running { archive: s.meta.archive.clone(), done: total - in_left, total, keep: s.meta.keep.clone() }
        }
        Ok(_) => journal::Peek::None,
        Err(e) => journal::Peek::Damaged(e.0),
    }
}

fn self_check(o: &Opened) -> Option<String> {
    let h = &o.header;
    let all: Vec<&Item> = h.items.iter().collect();
    let again = match parse_header(&build_header(h.pack_pos, &h.pack_sizes, &h.pack_crcs, &h.folders, &all)) {
        Ok(x) => x,
        Err(e) => return Some(format!("the header rewritten by S-Zip does not read back ({e})")),
    };
    let same_items = again.items.len() == h.items.len()
        && again.items.iter().zip(&h.items).all(|(a, b)| {
            a.name == b.name && a.size == b.size && a.crc == b.crc && a.folder == b.folder && a.offset == b.offset && a.is_dir == b.is_dir && a.has_stream == b.has_stream && a.mtime == b.mtime && a.ctime == b.ctime && a.attrib == b.attrib
        });
    let same_blocks = again.folders.len() == h.folders.len() && again.folders.iter().zip(&h.folders).all(|(a, b)| a.coders == b.coders && a.binds == b.binds && a.packed == b.packed && a.unpack == b.unpack && a.crc == b.crc && a.subs == b.subs);
    if !(same_items && same_blocks && again.pack_sizes == h.pack_sizes && again.pack_pos == h.pack_pos) {
        return Some("the header rewritten by S-Zip reads back differently".into());
    }
    if !h.folders.is_empty() {
        let n = h.folders.len() - 1;
        match parse_header(&header_for(h, n, &|_| true)) {
            Ok(cut) if cut.folders.len() == n => {}
            _ => return Some("the header for what is left after the first cut does not read back".into()),
        }
    }
    None
}

fn layout_problems(o: &Opened, name: &str) -> Vec<Problem> {
    let h = &o.header;
    let used: usize = h.folders.iter().map(|f| f.packed.len()).sum();
    if used != h.pack_sizes.len() {
        return vec![Problem::new("layout", name, "has packed data that belongs to no block")];
    }
    Vec::new()
}

fn simulate(o: &Opened, cluster: u64, journal_bytes: u64, kept: &[bool], streamed: &[bool]) -> (u64, Option<(String, u64)>, u64, u64) {
    let h = &o.header;
    let round = |n: u64| if n == 0 { 0 } else { n.div_ceil(cluster) * cluster };
    let lim = limits();
    let spans = h.spans();
    let (mut written, mut freed, mut len) = (journal_bytes as i128, 0i128, o.size as i128);
    let (mut peak, mut peak_block, mut out, mut seals) = (written, None, 0u64, 0u64);
    let (mut span, mut n) = (0u64, 0usize);
    let cut_len = |k: usize| ((if k == 0 { START_LEN } else { spans[k].0 }) + header_for(h, k, &|_| true).len() as u64) as i128;
    for k in (0..h.folders.len()).rev() {
        let files = &o.folder_items[k];
        let size: u64 = files.iter().map(|i| round(h.items[*i].size)).sum();
        let plen = spans[k].1;
        if streamed[k] {
            if n > 0 {
                let new_len = cut_len(k + 1);
                freed += len - new_len;
                len = new_len;
                span = 0;
                n = 0;
                seals += 1;
            }
            let during = written - freed + round(super::stream::need(o, k)) as i128;
            if during > peak {
                peak = during;
                peak_block = Some((files.first().map(|i| h.items[*i].name.clone()).unwrap_or_default(), block_size(o, k)));
            }
            written += size as i128;
            out += size;
            let new_len = cut_len(k);
            freed += len - new_len;
            len = new_len;
            seals += 1;
            continue;
        }
        written += size as i128 + if kept[k] { plen as i128 } else { 0 };
        out += size;
        if written - freed > peak {
            peak = written - freed;
            peak_block = Some((files.first().map(|i| h.items[*i].name.clone()).unwrap_or_default(), block_size(o, k)));
        }
        span += plen;
        n += files.len();
        if k == 0 || should_seal(span, n, &lim) {
            let new_len = cut_len(k);
            freed += len - new_len;
            len = new_len;
            span = 0;
            n = 0;
            seals += 1;
        }
    }
    (peak.max(0) as u64, peak_block, out, seals)
}

fn not_split(archive: &Path) -> Result<()> {
    if crate::sets::set_of(archive).is_some_and(|s| s.parts) {
        return Err(crate::err("a 7z split into parts (.001, .002 ...) cannot free space as it goes yet: use szip x, which keeps the parts"));
    }
    Ok(())
}

pub fn inspect(archive: &Path, out: &Path, keep_specs: &[String], password: Option<&str>) -> Result<Plan> {
    not_split(archive)?;
    let archive = std::path::absolute(archive)?;
    let out = std::path::absolute(out)?;
    let jp = journal::paths(&out);
    let state = match load(&jp, None) {
        Ok(Loaded::State(s)) => Some(s),
        Ok(_) => None,
        Err(e) if jp.dir.exists() => return Err(e),
        Err(_) => None,
    };
    let (opened, mut problems, running, from_run) = match state {
        Some(s) => {
            let mut problems = Vec::new();
            if !journal::same_path(Path::new(&s.meta.archive), &archive) {
                problems.push(Problem::new("output", &out.display().to_string(), &format!("holds a run for another archive: {}", s.meta.archive)));
            }
            let st = starts(&s.opened.header);
            let left = blocks_left(&st, s.progress.cut_at);
            let total = s.opened.header.items.len();
            let in_left: usize = s.opened.folder_items[..left].iter().map(|v| v.len()).sum();
            (super::with_password(s.opened, password), problems, Some(Running { done: total - in_left, total }), Some(s.meta.keep))
        }
        None => {
            let o = super::open_pw(&archive, password)?;
            let mut problems = o.problems.clone();
            problems.extend(out_dir_problems(&out));
            let kp = keep_path(&archive);
            if kp.exists() {
                problems.push(Problem::new("output", &kp.display().to_string(), "is left from another run: move or delete it first"));
            }
            (o, problems, None, None)
        }
    };
    let name = archive.display().to_string();
    problems.extend(layout_problems(&opened, &name));
    if from_run.is_none() {
        if let Some(why) = self_check(&opened) {
            problems.push(Problem::new("selfcheck", &name, &why));
        }
    }
    let names: Vec<&str> = opened.header.items.iter().map(|i| i.name.as_str()).collect();
    let specs = match (&from_run, keep_specs.is_empty()) {
        (Some(run_keep), true) => run_keep.clone(),
        _ => keep_specs.to_vec(),
    };
    let (keep_names, keep_problems) = match_keep(&names, &specs);
    if from_run.is_none() {
        problems.extend(keep_problems);
    }
    let keep: HashSet<String> = keep_names.iter().cloned().collect();
    let kept = vec![false; opened.header.folders.len()];
    let vol = fsx::volume(&out);
    let same = fsx::same_volume(&archive, &out);
    let journal_bytes = if running.is_some() { 0 } else { (opened.size - opened.tail_at) * 2 + 3 * vol.cluster };
    let mut streamed = vec![false; opened.header.folders.len()];
    let mut sim = simulate(&opened, vol.cluster, journal_bytes, &kept, &streamed);
    if same && crate::stream::volume_can_free(&archive) {
        let mut big: Vec<usize> = (0..streamed.len()).filter(|&k| super::stream::streamable(&opened, k) && super::stream::need(&opened, k) < block_size(&opened, k)).collect();
        big.sort_by_key(|&k| std::cmp::Reverse(block_size(&opened, k)));
        for k in big {
            if sim.0 + margin() <= vol.free {
                break;
            }
            streamed[k] = true;
            sim = simulate(&opened, vol.cluster, journal_bytes, &kept, &streamed);
        }
    }
    let (peak, peak_block, out_bytes, seals) = sim;
    let need = if same { peak } else { out_bytes + journal_bytes };
    let keep_bytes: u64 = opened.header.items.iter().filter(|i| keep.contains(&i.name)).map(|i| i.size).sum();
    let need = need + keep_bytes;
    let keep_count = opened.header.items.iter().filter(|i| keep.contains(&i.name)).count();    let size = std::fs::metadata(&archive).map(|m| m.len()).unwrap_or(opened.size);
    let free_after = if same { vol.free as i128 - out_bytes as i128 + size as i128 - keep_bytes as i128 } else { vol.free as i128 - out_bytes as i128 };
    Ok(Plan {
        archive,
        out,
        size,
        total_u: opened.unpacked(),
        problems,
        running,
        free: vol.free,
        same,
        peak,
        peak_block,
        seals,
        need,
        fits: vol.free >= need + margin(),
        free_after,
        keep_count,
        keep_extra: 0,
        keep_bytes,
        keep_names,
        opened,
    })
}

fn signed_bytes(n: i128) -> String {
    if n < 0 { format!("-{}", human_bytes(n.unsigned_abs() as u64)) } else { human_bytes(n as u64) }
}

pub fn format_plan(r: &Plan) -> String {
    let o = &r.opened;
    let mut l: Vec<String> = Vec::new();
    let row = |label: &str, value: String, note: &str| format!("  {label:<26}{value:>10}  {note}").trim_end().to_string();
    let mut methods: Vec<(String, u64)> = Vec::new();
    for f in &o.header.folders {
        let m = super::decode::folder_method(f);
        match methods.iter_mut().find(|(n, _)| *n == m) {
            Some(x) => x.1 += 1,
            None => methods.push((m, 1)),
        }
    }
    l.push("S-ZIP PLAN (read only: nothing is changed)".into());
    l.push(String::new());
    l.push(format!("Archive  {}", r.archive.display()));
    let how = methods.iter().map(|(m, c)| format!("{m} x{}", count(*c))).collect::<Vec<_>>().join(", ");
    l.push(format!("         7z, {}, {} files in {} blocks{}", human_bytes(r.size), count(o.files() as u64), count(o.header.folders.len() as u64), if how.is_empty() { String::new() } else { format!(" ({how})") }));
    l.push(format!("Output   {} ({})", r.out.display(), if r.same { "same drive" } else { "another drive" }));
    l.push(format!("         {} once extracted", human_bytes(r.total_u)));
    if let Some(run) = &r.running {
        l.push(format!("Running  {} of {} entries are already out; extract carries on from there", count(run.done as u64), count(run.total as u64)));
    }
    l.push(if r.keep_count > 0 {
        let extra = if r.keep_extra > 0 { format!(" ({} of them only because they share a solid block with a file to keep)", count(r.keep_extra as u64)) } else { String::new() };
        format!("Keeps    {} entries ({}) in the archive{extra}; everything else leaves it", count(r.keep_count as u64), human_bytes(r.keep_bytes))
    } else {
        "Keeps    nothing: the archive is deleted once everything is out".into()
    });
    l.push(String::new());
    l.push(format!("Free space on the output drive: {}", human_bytes(r.free)));
    l.push(row("normal extraction needs", human_bytes(r.total_u), if r.free >= r.total_u { "fits" } else { "does not fit" }));
    let spare = format!("does not fit (it keeps {} spare)", human_bytes(margin()));
    l.push(row("S-Zip needs at peak", human_bytes(r.need), if r.fits { "fits" } else { &spare }));
    if let (true, Some((name, size))) = (r.same, &r.peak_block) {
        l.push(format!("  (peak while writing the solid block that starts with {name}, {} unpacked)", human_bytes(*size)));
    }
    l.push(row("free when done", signed_bytes(r.free_after), ""));
    l.push(String::new());
    l.push("Checks".into());
    let kinds: [(&str, &str); 8] = [
        ("method", "every block uses a method this version reads"),
        ("encrypted", "nothing is encrypted"),
        ("name", "every name is a safe Windows path"),
        ("collision", "no two entries land on the same path"),
        ("layout", "the blocks lie back to back and match the header"),
        ("selfcheck", "the header rewritten after each cut reads back the same"),
        ("keep", "every file to keep is in the archive"),
        ("output", if r.running.is_some() { "the output folder holds this archive's run" } else { "the output folder is new or empty" }),
    ];
    for (kind, text) in kinds {
        let n = r.problems.iter().filter(|p| p.kind == kind).count();
        l.push(if n > 0 { format!("  NO  {text}: {} problem{}", count(n as u64), if n == 1 { "" } else { "s" }) } else { format!("  ok  {text}") });
    }
    l.push(if r.fits { "  ok  there is enough free space".into() } else { "  NO  there is enough free space".into() });
    if !r.problems.is_empty() {
        l.push(String::new());
        l.push("Problems".into());
        for p in r.problems.iter().take(15) {
            l.push(format!("  {}: {}", p.name, p.error));
        }
        if r.problems.len() > 15 {
            l.push(format!("  ... and {} more", count((r.problems.len() - 15) as u64)));
        }
    }
    l.push(String::new());
    l.push(if r.problems.is_empty() && r.fits {
        format!("Ready. To start: szip extract \"{}\" \"{}\"", r.archive.display(), r.out.display())
    } else {
        "Not ready: nothing will be extracted until the checks above pass.".into()
    });
    l.join("\n")
}

fn refused(msg: &str, report: Plan) -> Fail<Plan> {
    Fail::Refused { msg: msg.into(), report: Some(Box::new(report)) }
}

pub fn extract(archive: &Path, out: &Path, o: &Options<Plan>) -> std::result::Result<Done, Fail<Plan>> {
    let _awake = crate::fsx::Awake::new();
    not_split(archive)?;
    let archive = std::path::absolute(archive)?;
    let out = std::path::absolute(out)?;
    let jp = journal::paths(&out);
    let state = match load(&jp, Some(&archive))? {
        Loaded::Stale => {
            fs::remove_dir_all(&jp.dir)?;
            None
        }
        Loaded::None => None,
        Loaded::State(s) => Some(*s),
    };
    let resumed = state.is_some();
    let state = match state {
        Some(s) => {
            if !o.keep.is_empty() {
                let names: Vec<&str> = s.opened.header.items.iter().map(|i| i.name.as_str()).collect();
                let (asked, _) = match_keep(&names, &o.keep);
                let a: HashSet<&String> = asked.iter().collect();
                let had: HashSet<&String> = s.meta.keep.iter().collect();
                if a != had {
                    return Err(Fail::Failed { msg: "a run on this archive is already in progress with other files to keep; run it again without --keep to carry on".into(), done: None, interrupted: false });
                }
            }
            let st = starts(&s.opened.header);
            let left = blocks_left(&st, s.progress.cut_at);
            let total = s.opened.header.items.len();
            let in_left: usize = s.opened.folder_items[..left].iter().map(|v| v.len()).sum();
            (o.on_resume)(total - in_left, total);
            State { opened: super::with_password(s.opened, o.password), ..s }
        }
        None => {
            let report = inspect(&archive, &out, &o.keep, o.password)?;
            if !report.problems.is_empty() {
                return Err(refused("the archive cannot be extracted safely", report));
            }
            if !report.fits {
                return Err(refused("there is not enough free space", report));
            }
            if report.opened.header.items.is_empty() {
                return Err(refused("the archive is empty", report));
            }
            if !(o.confirm)(&report) {
                return Err(Fail::Refused { msg: "cancelled".into(), report: None });
            }
            fs::create_dir_all(&out)?;
            remove_retry(&keep_path(&archive))?;
            let s = create(&jp, &archive, &report.opened, &report.keep_names)?;
            State { opened: super::with_password(s.opened, o.password), ..s }
        }
    };
    run(&archive, &out, &jp, state, o, resumed)
}

enum Res {
    Ok,
    Skipped,
    Err(Error),
}

fn tail_for(h: &Header, left: usize) -> Vec<u8> {
    header_for(h, left, &|_| true)
}

fn seal(fh: &File, h: &Header, version: (u8, u8), cut: u64, left: usize) -> Result<()> {
    let hb = tail_for(h, left);
    let half = hb.len() / 2;
    write_all_at(fh, &hb[..half], cut)?;
    crash_point("tail-half", None);
    write_all_at(fh, &hb[half..], cut + half as u64)?;
    fh.sync_all()?;
    crash_point("tail-written", None);
    write_all_at(fh, &build_start(version, cut - START_LEN, hb.len() as u64, crc32fast::hash(&hb)), 0)?;
    fh.sync_all()?;
    crash_point("start-written", None);
    crate::stream::shrink(fh, cut + hb.len() as u64)?;
    fh.sync_all()?;
    crash_point("truncated", None);
    Ok(())
}

fn verify_archive(fh: &File, meta: &Meta, h: &Header, version: (u8, u8), phase: Phase, cut_at: u64, left: usize) -> Result<()> {
    let size = fh.metadata()?.len();
    let ok = if phase == Phase::Original {
        size == meta.size && read_at(fh, 0, 32).map(|b| hex(&b) == meta.start).unwrap_or(false)
    } else {
        let hb = tail_for(h, left);
        size == cut_at + hb.len() as u64
            && read_at(fh, cut_at, hb.len()).map(|b| b == hb).unwrap_or(false)
            && read_at(fh, 0, 32).map(|b| b == build_start(version, cut_at - START_LEN, hb.len() as u64, crc32fast::hash(&hb))).unwrap_or(false)
    };
    if !ok {
        return Err(err("the archive is not as the last run left it (changed or replaced?), so nothing was touched"));
    }
    Ok(())
}

struct FirstWrite<'a> {
    inner: &'a mut dyn Write,
    fired: bool,
    live: &'a AtomicU64,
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

fn file_target(out: &Path, o: &Opened, i: usize) -> Result<PathBuf> {
    let parts = &o.parts[i];
    let t = target(out, parts);
    match t.strip_prefix(out) {
        Ok(rel) if !parts.is_empty() && !rel.as_os_str().is_empty() => Ok(t),
        _ => Err(err(format!("\"{}\" would land outside the output folder", o.header.items[i].name))),
    }
}

fn extract_block(archive: &Path, o: &Opened, out: &Path, k: usize, threads: u32, stop: &AtomicBool, live: &AtomicU64, live_n: &AtomicUsize) -> Res {
    let file = match File::open(archive) {
        Ok(f) => f,
        Err(x) => return Res::Err(err(format!("cannot read the archive ({x})"))),
    };
    let mut done: Vec<PathBuf> = Vec::new();
    let r = each_file(o, archive, &file, k, threads, stop, |i, r| {
        crash_point("entry-start", None);
        let target = file_target(out, o, i)?;
        let part = part_path(&target);
        let big = o.header.items[i].size >= fsx::DIRECT_MIN;
        let open = || if big { fsx::Out::create_direct(&target, &part) } else { fsx::Out::create(&target, &part).map(|o| (o, false)) };
        let (mut out_f, direct) = match open() {
            Ok(f) => f,
            Err(x) if x.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                open()?
            }
            Err(x) => return Err(x.into()),
        };
        let written = (|| -> Result<()> {
            let w = out_f.file();
            if direct {
                let mut d = fsx::Direct::new(w)?;
                {
                    let mut fw = FirstWrite { inner: &mut d, fired: false, live };
                    copy_all(r, &mut fw)?;
                }
                d.end()?;
            } else {
                let mut fw = FirstWrite { inner: w, fired: false, live };
                copy_all(r, &mut fw)?;
            }
            set_times(w, &o.header.items[i])?;
            fsx::flush_no_sync(w)?;
            Ok(())
        })();
        if let Err(x) = written {
            out_f.abandon();
            return Err(x);
        }
        crash_point("written", None);
        out_f.finish(&target)?;
        crash_point("kept", None);
        live_n.fetch_add(1, Relaxed);
        done.push(target);
        Ok(())
    });
    match r {
        Ok(()) => Res::Ok,
        Err(e) => {
            for t in &done {
                let _ = remove_retry(t);
            }
            if e.0 == crate::extract::STOPPED { Res::Skipped } else { Res::Err(e) }
        }
    }
}

fn copy_all(r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(err(format!("damaged ({e})"))),
        };
        w.write_all(&buf[..n])?;
    }
}

fn recover_done(out: &Path, o: &Opened, from_block: usize) -> Vec<String> {
    let mut missing = Vec::new();
    for items in &o.folder_items[from_block..] {
        for &i in items {
            let it = &o.header.items[i];
            let Ok(target) = file_target(out, o, i) else { continue };
            if fs::metadata(&target).map(|m| m.is_file() && m.len() == it.size).unwrap_or(false) {
                continue;
            }
            let part = part_path(&target);
            let part_ok = fs::metadata(&part).map(|m| m.len() == it.size).unwrap_or(false) && it.crc.is_none_or(|c| crc_of_file(&part).ok() == Some(c));
            if part_ok && rename_retry(&part, &target).is_ok() && fsync_path(&target).is_ok() {
                continue;
            }
            missing.push(it.name.clone());
        }
    }
    missing
}

fn make_empty_items(out: &Path, o: &Opened) -> Result<()> {
    for (i, it) in o.header.items.iter().enumerate() {
        if it.has_stream {
            continue;
        }
        let t = file_target(out, o, i)?;
        if it.is_dir {
            fs::create_dir_all(&t)?;
            continue;
        }
        if t.is_file() {
            continue;
        }
        if let Some(parent) = t.parent() {
            fs::create_dir_all(parent)?;
        }
        let w = create_file(&t)?;
        set_times(&w, it)?;
        w.sync_all()?;
    }
    Ok(())
}

fn run(archive: &Path, out: &Path, jp: &Paths, state: State, opt: &Options<Plan>, resumed: bool) -> std::result::Result<Done, Fail<Plan>> {
    let State { meta, opened: o, progress: last } = state;
    let h = &o.header;
    let version = o.start.version;
    let spans = h.spans();
    let st: Vec<u64> = spans.iter().map(|s| s.0).collect();
    let n_blocks = h.folders.len();
    let keep: HashSet<String> = meta.keep.iter().cloned().collect();
    let kept = vec![false; n_blocks];
    let total = h.items.len();
    let total_out: u64 = o.unpacked();
    let empties = h.items.iter().filter(|i| i.folder.is_none()).count();
    let done_count = |x: u64| -> usize { empties + o.folder_items[blocks_left(&st, x)..].iter().map(|v| v.len()).sum::<usize>() };
    let kp = keep_path(archive);

    let lim = limits();
    let mut progress = ProgressWriter::open(jp, last)?;
    let (mut phase, mut cut_at) = (last.phase, last.cut_at);
    let any_kept = h.items.iter().any(|i| keep.contains(&i.name));

    if phase == Phase::Finishing {
        swap_in_keep(archive, &kp)?;
        drop(progress);
        fs::remove_dir_all(&jp.dir)?;
        return Ok(Done { total, out_bytes: total_out, kept: keep.len() });
    }
    if !archive.exists() {
        if phase == Phase::Sealed && blocks_left(&st, cut_at) == 0 && !any_kept {
            finish(archive, jp, progress)?;
            return Ok(Done { total, out_bytes: total_out, kept: 0 });
        }
        return Err(err("the archive is missing, but the journal says some of its files are still in it").into());
    }
    let mut fh = OpenOptions::new().read(true).write(true).open(archive)?;
    if phase == Phase::Cutting {
        seal(&fh, h, version, cut_at, blocks_left(&st, cut_at)).map_err(|e| Fail::Failed { msg: e.0, done: None, interrupted: true })?;
        progress.write(Phase::Sealed, cut_at)?;
        phase = Phase::Sealed;
        drop(fh);
        fh = OpenOptions::new().read(true).write(true).open(archive)?;
    }
    verify_archive(&fh, &meta, h, version, phase, cut_at, blocks_left(&st, cut_at))?;
    let can_stream = crate::stream::volume_can_free(archive) && crate::stream::make_sparse(&fh).is_ok() && fsx::same_volume(archive, out);
    let missing = recover_done(out, &o, blocks_left(&st, cut_at));
    if !missing.is_empty() {
        (opt.on_missing)(&missing);
    }
    make_empty_items(out, &o)?;

    let mut next = blocks_left(&st, cut_at);
    let mark_path = jp.dir.join(sstream::MARK_FILE);
    if mark_path.exists() && sstream::load_mark(&mark_path).is_none() {
        return Err(err(format!("the record of where the run stopped inside a solid block is damaged (\"{}\"), so nothing was touched", mark_path.display())).into());
    }
    if sstream::load_mark(&mark_path).is_some_and(|m| m.k >= next) {
        remove_retry(&mark_path)?;
    }
    let marked = sstream::load_mark(&mark_path).map(|m| m.k);
    let todo: Vec<usize> = o.folder_items[..next].iter().flatten().copied().collect();
    let dirs: Vec<PathBuf> = todo.iter().filter_map(|&i| file_target(out, &o, i).ok().and_then(|t| t.parent().map(Path::to_path_buf))).collect();
    fsx::make_dirs(dirs.iter().map(|p| p.as_path()))?;
    if resumed {
        for (k, items) in o.folder_items[..next].iter().enumerate() {
            if Some(k) == marked {
                continue;
            }
            for &i in items {
                if let Ok(t) = file_target(out, &o, i) {
                    let _ = fs::remove_file(part_path(&t));
                }
            }
        }
    }
    let mut out_bytes: u64 = o.folder_items[next..].iter().flatten().map(|i| h.items[*i].size).sum();
    let pool = rayon::ThreadPoolBuilder::new().num_threads(opt.threads.max(1)).build().map_err(|e| err(e.to_string()))?;
    let stop = opt.stop;
    (opt.on_progress)(&Status { done: done_count(cut_at), total, out_bytes, total_out, archive_len: fh.metadata().map(|m| m.len()).unwrap_or(0), free: fsx::volume(out).free, name: "" });
    while next > 0 {
        if stop.load(Relaxed) {
            return Err(Fail::Stopped { msg: String::new(), done: done_count(cut_at), total });
        }
        let free = fsx::volume(out).free;
        let k0 = next - 1;
        let first0 = o.folder_items[k0].first().map(|i| h.items[*i].name.as_str()).unwrap_or("");
        let marked = sstream::load_mark(&mark_path).is_some_and(|m| m.k == k0);
        if marked || (can_stream && sstream::streamable(&o, k0) && block_size(&o, k0) + block_margin() > free) {
            if !marked && sstream::need(&o, k0) + block_margin() > free {
                let msg = format!(
                    "not enough free space for the solid block that starts with \"{first0}\": even freed as it is written it needs {}, and {} is free",
                    human_bytes(sstream::need(&o, k0) + block_margin()),
                    human_bytes(free)
                );
                return Err(Fail::Stopped { msg, done: done_count(cut_at), total });
            }
            observe_archive(archive);
            let base = out_bytes;
            let done_now = done_count(cut_at);
            let archive_len = fh.metadata().map(|m| m.len()).unwrap_or(0);
            let shown = std::cell::Cell::new((0u64, free));
            let free_now = || fsx::volume(out).free;
            let on_bytes = |n: u64, files: usize| {
                let (at, mut free) = shown.get();
                if n >= at + (256 << 20) {
                    free = fsx::volume(out).free;
                    shown.set((n, free));
                }
                (opt.on_progress)(&Status { done: (done_now + files).min(total), total, out_bytes: base + n, total_out, archive_len, free, name: first0 });
            };
            let job = sstream::Job { archive: &fh, o: &o, k: k0, out, mark_path: &mark_path, stop, free: &free_now, margin: block_margin(), on_bytes: &on_bytes };
            if let Err(x) = sstream::run(&job) {
                if stop.load(Relaxed) {
                    return Err(Fail::Stopped { msg: String::new(), done: done_count(cut_at), total });
                }
                return Err(Fail::Failed { msg: x.0, done: Some((done_count(cut_at), total)), interrupted: false });
            }
            out_bytes += block_size(&o, k0);
            let x = if k0 == 0 { START_LEN } else { st[k0] };
            progress.write(Phase::Cutting, x)?;
            crash_point("cutting-recorded", None);
            let cut = seal(&fh, h, version, x, k0).and_then(|_| progress.write(Phase::Sealed, x));
            if let Err(e) = cut {
                return Err(Fail::Failed { msg: e.0, done: Some((done_count(cut_at), total)), interrupted: true });
            }
            cut_at = x;
            next = k0;
            drop(fh);
            fh = OpenOptions::new().read(true).write(true).open(archive)?;
            remove_retry(&mark_path)?;
            crash_point("sealed-recorded", Some(archive));
            (opt.on_progress)(&Status { done: done_count(cut_at), total, out_bytes, total_out, archive_len: fh.metadata().map(|m| m.len()).unwrap_or(0), free: fsx::volume(out).free, name: first0 });
            continue;
        }
        let mut batch: Vec<usize> = Vec::new();
        let (mut span, mut files, mut need) = (0u64, 0usize, block_margin());
        while batch.len() < next {
            let k = next - 1 - batch.len();
            let add = block_size(&o, k) + if kept[k] { spans[k].1 } else { 0 };
            if need + add > free {
                if batch.is_empty() {
                    let first = o.folder_items[k].first().map(|i| h.items[*i].name.as_str()).unwrap_or("");
                    let msg = format!(
                        "not enough free space for the solid block that starts with \"{first}\": it needs {} with {} spare, and {} is free",
                        human_bytes(add + block_margin()),
                        human_bytes(block_margin()),
                        human_bytes(free)
                    );
                    return Err(Fail::Stopped { msg, done: done_count(cut_at), total });
                }
                break;
            }
            batch.push(k);
            span += spans[k].1;
            files += o.folder_items[k].len();
            need += add;
            if should_seal(span, files, &lim) {
                break;
            }
        }
        observe_archive(archive);
        let threads = opt.threads;
        let side = batch.len().min(threads.max(1));
        let live = AtomicU64::new(0);
        let live_n = AtomicUsize::new(0);
        let results: Vec<Res> = std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::channel::<Vec<Res>>();
            let (pool, batch, o, live, live_n) = (&pool, &batch, &o, &live, &live_n);
            s.spawn(move || {
                let r: Vec<Res> = pool.install(|| batch.par_iter().map(|&k| if stop.load(Relaxed) { Res::Skipped } else { extract_block(archive, o, out, k, block_threads(o, k, side, threads), stop, live, live_n) }).collect());
                let _ = tx.send(r);
            });
            let first = batch.last().and_then(|k| o.folder_items[*k].first()).map(|i| h.items[*i].name.as_str()).unwrap_or("");
            loop {
                match rx.recv_timeout(std::time::Duration::from_millis(200)) {
                    Ok(r) => break r,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        (opt.on_progress)(&Status { done: (done_count(cut_at) + live_n.load(Relaxed)).min(total), total, out_bytes: out_bytes + live.load(Relaxed), total_out, archive_len: fh.metadata().map(|m| m.len()).unwrap_or(0), free: fsx::volume(out).free, name: first })
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break Vec::new(),
                }
            }
        });
        let good = results.iter().take_while(|r| matches!(r, Res::Ok)).count();
        for (j, &k) in batch.iter().enumerate().skip(good) {
            if matches!(results[j], Res::Ok) {
                for &i in &o.folder_items[k] {
                    if let Ok(t) = file_target(out, &o, i) {
                        let _ = remove_retry(&t);
                    }
                }
            }
        }
        for &k in &batch[..good] {
            out_bytes += block_size(&o, k);
        }
        if good > 0 {
            let lowest = batch[good - 1];
            let x = if lowest == 0 { START_LEN } else { st[lowest] };
            progress.write(Phase::Cutting, x)?;
            crash_point("cutting-recorded", None);
            let cut = seal(&fh, h, version, x, lowest).and_then(|_| progress.write(Phase::Sealed, x));
            if let Err(e) = cut {
                return Err(Fail::Failed { msg: e.0, done: Some((done_count(cut_at), total)), interrupted: true });
            }
            cut_at = x;
            next = lowest;
            drop(fh);
            fh = OpenOptions::new().read(true).write(true).open(archive)?;
            crash_point("sealed-recorded", Some(archive));
        }
        let name = batch.get(good.max(1) - 1).and_then(|k| o.folder_items[*k].first()).map(|i| h.items[*i].name.as_str()).unwrap_or("");
        (opt.on_progress)(&Status { done: done_count(cut_at), total, out_bytes, total_out, archive_len: fh.metadata().map(|m| m.len()).unwrap_or(0), free: fsx::volume(out).free, name });
        if good < batch.len() {
            return Err(match &results[good] {
                Res::Err(e) => Fail::Failed { msg: e.0.clone(), done: Some((done_count(cut_at), total)), interrupted: false },
                _ => Fail::Stopped { msg: String::new(), done: done_count(cut_at), total },
            });
        }
    }
    drop(fh);
    if any_kept {
        let mut items: Vec<crate::pack::Item> = Vec::new();
        for (i, it) in h.items.iter().enumerate() {
            if !keep.contains(&it.name) {
                continue;
            }
            let path = file_target(out, &o, i)?;
            let size = if it.is_dir { 0 } else { fs::metadata(&path).map(|m| m.len()).map_err(|e| err(format!("\"{}\" to keep is not in the output folder ({e})", it.name)))? };
            items.push(crate::pack::Item {
                path,
                name: if it.is_dir { format!("{}/", it.name.trim_end_matches('/')) } else { it.name.clone() },
                is_dir: it.is_dir,
                size,
                mtime: it.mtime.unwrap_or(0),
                atime: it.atime.unwrap_or(0),
                ctime: it.ctime.unwrap_or(0),
                attrs: it.attrib.unwrap_or(if it.is_dir { 0x10 } else { 0x20 }) & 0xffff,
            });
        }
        let none = AtomicBool::new(false);
        super::write::write_to(&kp, &items, &super::write::Options::new(1, opt.threads.max(1)), &none, &crate::pack::Progress::default())?;
        crash_point("keep-sealed", None);
        progress.write(Phase::Finishing, 0)?;
        crash_point("finishing-recorded", None);
        swap_in_keep(archive, &kp)?;
        drop(progress);
        fs::remove_dir_all(&jp.dir)?;
        return Ok(Done { total, out_bytes, kept: items.len() });
    }    finish(archive, jp, progress)?;
    Ok(Done { total, out_bytes, kept: 0 })
}

fn finish(archive: &Path, jp: &Paths, progress: ProgressWriter) -> std::result::Result<(), Fail<Plan>> {
    crash_point("before-delete", None);
    remove_retry(archive)?;
    crash_point("archive-deleted", None);
    drop(progress);
    fs::remove_dir_all(&jp.dir)?;
    Ok(())
}
