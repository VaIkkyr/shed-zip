use crate::decode::method_name;
use crate::fsx;
use crate::index::{check_layout, read_at, read_index, Entry, Index, Problem, Source};
use crate::journal::{self, Peek};
use crate::names::check_entries;
use crate::zipwrite::{build_tail, tail_length};
use crate::{human_bytes, Result};
use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

pub const MARGIN: u64 = 512 << 20;

pub fn margin() -> u64 {
    std::env::var("SHEDZIP_TEST_MARGIN").ok().and_then(|v| v.parse().ok()).unwrap_or(MARGIN)
}
pub const KEEP_SUFFIX: &str = ".shedzip-keep";

pub struct Limits {
    pub batch_bytes: u64,
    pub batch_count: usize,
}

pub fn limits() -> Limits {
    let num = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok()).filter(|&n| n > 0);
    Limits {
        batch_bytes: num("SHEDZIP_TEST_BATCH_BYTES").unwrap_or(256 << 20),
        batch_count: num("SHEDZIP_TEST_BATCH_COUNT").unwrap_or(256) as usize,
    }
}

pub fn should_seal(span: u64, n: usize, l: &Limits) -> bool {
    span >= l.batch_bytes || n >= l.batch_count
}

pub fn keep_path(archive: &Path) -> PathBuf {
    let mut s = archive.as_os_str().to_os_string();
    s.push(KEEP_SUFFIX);
    PathBuf::from(s)
}

enum Tok {
    Lit(char),
    Star,
    DStar,
}

fn tokens(spec: &str) -> Vec<Tok> {
    let c: Vec<char> = spec.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '*' && i + 1 < c.len() && c[i + 1] == '*' {
            out.push(Tok::DStar);
            i += 2;
        } else if c[i] == '*' {
            out.push(Tok::Star);
            i += 1;
        } else {
            out.push(Tok::Lit(c[i]));
            i += 1;
        }
    }
    out
}

fn glob(t: &[Tok], s: &[char]) -> bool {
    match t.first() {
        None => s.is_empty(),
        Some(Tok::Lit(c)) => !s.is_empty() && s[0] == *c && glob(&t[1..], &s[1..]),
        Some(Tok::Star) => {
            for i in 0..=s.len() {
                if glob(&t[1..], &s[i..]) {
                    return true;
                }
                if i < s.len() && s[i] == '/' {
                    break;
                }
            }
            false
        }
        Some(Tok::DStar) => (0..=s.len()).any(|i| glob(&t[1..], &s[i..])),
    }
}

pub fn resolve_keep(entries: &[Entry], specs: &[String]) -> (Vec<String>, Vec<Problem>) {
    match_keep(&entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), specs)
}

pub fn match_keep(all: &[&str], specs: &[String]) -> (Vec<String>, Vec<Problem>) {
    let mut names: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut problems = Vec::new();
    for raw in specs {
        let spec = raw.replace('\\', "/").trim().to_string();
        if spec.is_empty() {
            continue;
        }
        let low = spec.to_lowercase();
        let test: Box<dyn Fn(&str) -> bool> = if spec.contains('*') {
            let t = tokens(&low);
            Box::new(move |n: &str| {
                let s: Vec<char> = n.chars().collect();
                glob(&t, &s) || (s.last() == Some(&'/') && glob(&t, &s[..s.len() - 1]))
            })
        } else {
            let dir = if low.ends_with('/') { low.clone() } else { format!("{low}/") };
            let exact = low.clone();
            Box::new(move |n: &str| n == exact || n.starts_with(&dir))
        };
        let mut hits = 0;
        for name in all {
            if test(&name.replace('\\', "/").to_lowercase()) {
                hits += 1;
                if seen.insert(name.to_string()) {
                    names.push(name.to_string());
                }
            }
        }
        if hits == 0 {
            problems.push(Problem::new("keep", &spec, "matches nothing in the archive"));
        }
    }
    (names, problems)
}

pub fn out_dir_problems(out: &Path) -> Vec<Problem> {
    let name = out.display().to_string();
    if !out.exists() {
        return Vec::new();
    }
    if !out.is_dir() {
        return vec![Problem::new("output", &name, "exists and is a file")];
    }
    let left = std::fs::read_dir(out).map(|d| d.filter_map(|x| x.ok()).filter(|x| x.file_name() != journal::DIR).count()).unwrap_or(0);
    if left == 0 {
        return Vec::new();
    }
    vec![Problem::new("output", &name, &format!("is not empty ({} items): pick a new or empty folder", count(left as u64)))]
}

pub struct Sim {
    pub peak: u64,
    pub peak_entry: Option<(String, u64)>,
    pub out: u64,
    pub seals: u64,
    pub streamed: usize,
}

pub fn simulate(asc: &[&Entry], archive_len: u64, cluster: u64, journal_bytes: u64, comment_len: u64, keep: &HashSet<String>, l: &Limits, frames: &std::collections::HashMap<u64, u64>) -> Sim {
    let round = |n: u64| if n == 0 { 0 } else { n.div_ceil(cluster) * cluster };
    let mut raw_before = vec![0u64];
    for e in asc {
        raw_before.push(raw_before.last().unwrap() + e.raw.len() as u64);
    }
    let (mut written, mut freed, mut len, mut out) = (journal_bytes as i128, 0i128, archive_len as i128, 0u64);
    let mut peak = written;
    let mut peak_entry = None;
    let (mut span, mut n, mut seals, mut streamed) = (0u64, 0usize, 0u64, 0usize);
    let seal_at = |k: usize, len: &mut i128, freed: &mut i128, holes: i128| {
        let cut = if k == 0 { 0 } else { asc[k].lho };
        let new_len = (cut + tail_length(raw_before[k], k as u64, cut, comment_len)) as i128;
        *freed += *len - new_len - holes;
        *len = new_len;
    };
    for k in (0..asc.len()).rev() {
        let e = asc[k];
        let size = if e.is_dir { 0 } else { round(e.size) };
        let frame = frames.get(&e.lho).copied();
        let big = frame.is_some_and(|f| crate::stream::need(e, f) < e.size) && !keep.contains(&e.name);
        if big {
            let frame = frame.unwrap_or(0);
            if n > 0 {
                seal_at(k + 1, &mut len, &mut freed, 0);
                span = 0;
                n = 0;
                seals += 1;
            }
            let during = written - freed + round(crate::stream::need(e, frame)) as i128;
            if during > peak {
                peak = during;
                peak_entry = Some((e.name.clone(), e.size));
            }
            let holes = e.packed.saturating_sub(crate::stream::chunk()) as i128;
            written += size as i128;
            freed += holes;
            out += size;
            seal_at(k, &mut len, &mut freed, holes);
            seals += 1;
            streamed += 1;
            continue;
        }
        written += size as i128 + if keep.contains(&e.name) { round(e.span_end - e.lho) as i128 } else { 0 };
        out += size;
        if written - freed > peak {
            peak = written - freed;
            peak_entry = Some((e.name.clone(), e.size));
        }
        span += e.span_end - e.lho;
        n += 1;
        if k == 0 || should_seal(span, n, l) {
            seal_at(k, &mut len, &mut freed, 0);
            span = 0;
            n = 0;
            seals += 1;
        }
    }
    Sim { peak: peak.max(0) as u64, peak_entry, out, seals, streamed }
}

struct Overlay<'a> {
    base: &'a File,
    cut: u64,
    tail: &'a [u8],
}

impl Source for Overlay<'_> {
    fn read_vec(&self, pos: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        let mut o = 0usize;
        if pos < self.cut {
            let n = len.min((self.cut - pos) as usize);
            out[..n].copy_from_slice(&read_at(self.base, pos, n)?);
            o = n;
        }
        if o < len {
            let from = (pos + o as u64 - self.cut) as usize;
            if from + (len - o) > self.tail.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the file ended early"));
            }
            out[o..].copy_from_slice(&self.tail[from..from + (len - o)]);
        }
        Ok(out)
    }
}

fn self_check(f: &File, index: &Index) -> Option<String> {
    let last = index.entries.iter().max_by_key(|e| e.lho)?;
    let remaining: Vec<&Entry> = index.entries.iter().filter(|e| e.lho < last.lho).collect();
    let tail = build_tail(remaining.iter().map(|e| e.raw.as_slice()), last.lho, &index.comment);
    let again = match read_index(&Overlay { base: f, cut: last.lho, tail: &tail }, last.lho + tail.len() as u64) {
        Ok(x) => x,
        Err(e) => return Some(format!("the rebuilt index does not read back ({e})")),
    };
    let same = again.entries.len() == remaining.len()
        && again.entries.iter().zip(&remaining).all(|(a, b)| a.raw == b.raw && a.name == b.name && a.lho == b.lho && a.packed == b.packed && a.size == b.size);
    if same { None } else { Some("the rebuilt index reads back differently".into()) }
}

pub struct Running {
    pub done: usize,
    pub total: usize,
}

pub struct Report {
    pub archive: PathBuf,
    pub out: PathBuf,
    pub size: u64,
    pub index: Index,
    pub problems: Vec<Problem>,
    pub running: Option<Running>,
    pub free: u64,
    pub same: bool,
    pub sim: Sim,
    pub need: u64,
    pub total_u: u64,
    pub fits: bool,
    pub free_after: i128,
    pub keep_names: Vec<String>,
    pub keep_count: usize,
    pub keep_bytes: u64,
    pub solid: Vec<String>,
    pub need_solid: u64,
    pub fits_solid: bool,
}

pub fn inspect(archive: &Path, out: &Path, keep_specs: &[String]) -> Result<Report> {
    let archive = std::path::absolute(archive)?;
    let out = std::path::absolute(out)?;
    let peek = journal::peek(&journal::paths(&out));
    let f = File::open(&archive)?;
    let size = f.metadata()?.len();
    let mut index = read_index(&f, size)?;
    let mut problems = check_entries(&mut index.entries);
    problems.extend(check_layout(&f, &mut index));
    let (running_keep, running_archive) = match &peek {
        Peek::Running { keep, archive: a, .. } => (Some(keep.clone()), Some(a.clone())),
        _ => (None, None),
    };
    let from_run = keep_specs.is_empty() && running_keep.is_some();
    let specs = if from_run { running_keep.unwrap_or_default() } else { keep_specs.to_vec() };
    let (keep_names, keep_problems) = resolve_keep(&index.entries, &specs);
    if !from_run {
        problems.extend(keep_problems);
    }
    let mut running = None;
    match &peek {
        Peek::Damaged(msg) => problems.push(Problem::new("output", &out.display().to_string(), msg)),
        Peek::Running { done, total, .. } => {
            if !journal::same_path(Path::new(running_archive.as_deref().unwrap_or("")), &archive) {
                problems.push(Problem::new("output", &out.display().to_string(), &format!("holds a run for another archive: {}", running_archive.unwrap_or_default())));
            }
            running = Some(Running { done: *done, total: *total });
        }
        Peek::None => {
            problems.extend(out_dir_problems(&out));
            let kp = keep_path(&archive);
            if kp.exists() {
                problems.push(Problem::new("output", &kp.display().to_string(), "is left from another run: move or delete it first"));
            }
        }
    }
    if let Some(why) = self_check(&f, &index) {
        problems.push(Problem::new("selfcheck", &archive.display().to_string(), &why));
    }
    let vol = fsx::volume(&out);
    let same = fsx::same_volume(&archive, &out);
    let mut asc: Vec<&Entry> = index.entries.iter().collect();
    asc.sort_by_key(|e| e.lho);
    let journal_bytes = if running.is_some() { 0 } else { size - index.cd_off + 3 * vol.cluster };
    let keep_set: HashSet<String> = keep_names.iter().cloned().collect();
    let mut frames = std::collections::HashMap::new();
    let mut sim = simulate(&asc, size, vol.cluster, journal_bytes, index.comment.len() as u64, &keep_set, &limits(), &frames);
    let mut sim_solid = simulate(&asc, size, vol.cluster, journal_bytes, index.comment.len() as u64, &keep_set, &limits(), &frames);
    let mut solid_frames = std::collections::HashMap::new();
    let mut solid: Vec<String> = Vec::new();
    let mut hopeless = false;
    if same && crate::stream::volume_can_free(&archive) {
        let mut big: Vec<&Entry> = index.entries.iter().filter(|e| crate::stream::streamable(e) && !keep_set.contains(&e.name) && e.size > 2 * crate::stream::chunk()).collect();
        big.sort_by(|a, b| b.size.cmp(&a.size));
        for e in big {
            if sim.peak + margin() <= vol.free || (hopeless && sim_solid.peak + margin() <= vol.free) {
                break;
            }
            let fr = crate::stream::largest_frame(&f, e).unwrap_or(e.packed);
            frames.insert(e.lho, fr);
            if crate::stream::need(e, fr) >= e.size {
                solid.push(e.name.clone());
                hopeless |= e.size + margin() > vol.free;
                solid_frames.insert(e.lho, 0);
            } else {
                solid_frames.insert(e.lho, fr);
            }
            sim = simulate(&asc, size, vol.cluster, journal_bytes, index.comment.len() as u64, &keep_set, &limits(), &frames);
            sim_solid = simulate(&asc, size, vol.cluster, journal_bytes, index.comment.len() as u64, &keep_set, &limits(), &solid_frames);
        }
    }
    let need_solid = if same { sim_solid.peak } else { sim_solid.out + journal_bytes };
    let fits_solid = !solid.is_empty() && vol.free >= need_solid + margin();
    let need = if same { sim.peak } else { sim.out + journal_bytes };
    let total_u = index.entries.iter().map(|e| e.size).sum();
    let kept: Vec<&Entry> = index.entries.iter().filter(|e| keep_set.contains(&e.name)).collect();
    let keep_bytes = kept.iter().map(|e| e.span_end - e.lho).sum::<u64>();
    let free_after = if same { vol.free as i128 - sim.out as i128 + size as i128 - keep_bytes as i128 } else { vol.free as i128 - sim.out as i128 };
    Ok(Report {
        archive,
        out,
        size,
        problems,
        running,
        free: vol.free,
        same,
        need,
        total_u,
        fits: vol.free >= need + margin(),
        free_after,
        keep_count: kept.len(),
        keep_bytes,
        keep_names,
        solid,
        need_solid,
        fits_solid,
        sim,
        index,
    })
}

pub fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn signed_bytes(n: i128) -> String {
    if n < 0 { format!("-{}", human_bytes(n.unsigned_abs() as u64)) } else { human_bytes(n as u64) }
}

pub fn format_plan(r: &Report) -> String {
    let mut l: Vec<String> = Vec::new();
    let files: Vec<&Entry> = r.index.entries.iter().filter(|e| !e.is_dir).collect();
    let mut methods: Vec<(String, u64)> = Vec::new();
    for e in &files {
        let m = method_name(e.method);
        match methods.iter_mut().find(|(n, _)| *n == m) {
            Some(x) => x.1 += 1,
            None => methods.push((m, 1)),
        }
    }
    let row = |label: &str, value: String, note: &str| format!("  {label:<26}{value:>10}  {note}").trim_end().to_string();
    l.push("S-ZIP PLAN (read only: nothing is changed)".into());
    l.push(String::new());
    l.push(format!("Archive  {}", r.archive.display()));
    let how = methods.iter().map(|(m, c)| format!("{m} {}", count(*c))).collect::<Vec<_>>().join(", ");
    l.push(format!(
        "         {}, {} files{}{}",
        human_bytes(r.size),
        count(files.len() as u64),
        if r.index.zip64 { ", zip64" } else { "" },
        if how.is_empty() { String::new() } else { format!(" ({how})") }
    ));
    l.push(format!("Output   {} ({})", r.out.display(), if r.same { "same drive" } else { "another drive" }));
    l.push(format!("         {} once extracted", human_bytes(r.total_u)));
    if let Some(run) = &r.running {
        l.push(format!("Running  {} of {} entries are already out; extract carries on from there", count(run.done as u64), count(run.total as u64)));
    }
    l.push(if r.keep_count > 0 {
        format!("Keeps    {} {} ({}) in the archive; everything else leaves it", count(r.keep_count as u64), if r.keep_count == 1 { "entry" } else { "entries" }, human_bytes(r.keep_bytes))
    } else {
        "Keeps    nothing: the archive is deleted once everything is out".into()
    });
    l.push(String::new());
    l.push(format!("Free space on the output drive: {}", human_bytes(r.free)));
    l.push(row("normal extraction needs", human_bytes(r.total_u), if r.free >= r.total_u { "fits" } else { "does not fit" }));
    let spare = format!("does not fit (it keeps {} spare)", human_bytes(margin()));
    l.push(row("S-Zip needs at peak", human_bytes(r.need), if r.fits { "fits" } else { &spare }));
    if let (true, Some((name, size))) = (r.same, &r.sim.peak_entry) {
        l.push(format!("  (peak while writing {name}, {})", human_bytes(*size)));
    }
    if !r.fits && r.fits_solid {
        l.push(row("with --risk-solid", human_bytes(r.need_solid), "fits"));
        for name in &r.solid {
            l.push(format!("  {name} is one solid block: a crash while it is written loses that file"));
        }
    }
    l.push(row("free when done", signed_bytes(r.free_after), ""));
    l.push(String::new());
    l.push("Checks".into());
    let kinds: [(&str, &str); 8] = [
        ("method", "every file is stored, deflate or zstd"),
        ("encrypted", "nothing is encrypted"),
        ("name", "every name is a safe Windows path"),
        ("collision", "no two entries land on the same path"),
        ("layout", "entries do not overlap and match the index"),
        ("selfcheck", "the index rebuilt after the first cut reads back the same"),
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
    } else if r.problems.is_empty() && r.fits_solid {
        format!("Ready only at a risk. To start: szip extract \"{}\" \"{}\" --risk-solid", r.archive.display(), r.out.display())
    } else {
        "Not ready: nothing will be extracted until the checks above pass.".into()
    });
    l.join("\n")
}
