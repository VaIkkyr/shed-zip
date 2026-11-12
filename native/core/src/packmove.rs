use crate::crash::crash_point;
use crate::decode::{decode_to, Scratch};
use crate::fsx::{fsync_path, remove_retry, write_all_at, write_durable};
use crate::index::{local_data_start, parse_central, read_at};
use crate::journal::same_path;
use crate::pack::{collect, write_items, Item, Method, Options, Progress, Report};
use crate::plan::{limits, should_seal};
use crate::zipwrite::build_tail;
use crate::{err, human_bytes, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

const SLOT: usize = 32;
const MAGIC: u32 = 0x4b50_5a53;
const COMMITTED: u8 = 0;
const APPENDING: u8 = 1;
const MARGIN: u64 = 256 << 20;
pub const JOURNAL_SUFFIX: &str = ".shedzip-pack";

pub struct MovePlan {
    pub archive: PathBuf,
    pub files: usize,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct Plan {
    tool: String,
    format: u32,
    archive: String,
    sources: Vec<String>,
    method: String,
    level: i32,
    chunk: u64,
    items: Vec<Item>,
}

#[derive(Clone, Copy)]
struct Slot {
    seq: u32,
    phase: u8,
    count: u64,
    end: u64,
}

fn encode(s: Slot) -> [u8; SLOT] {
    let mut b = [0u8; SLOT];
    b[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&s.seq.to_le_bytes());
    b[8] = s.phase;
    b[12..20].copy_from_slice(&s.count.to_le_bytes());
    b[20..28].copy_from_slice(&s.end.to_le_bytes());
    let crc = crc32fast::hash(&b[0..28]);
    b[28..32].copy_from_slice(&crc.to_le_bytes());
    b
}

fn decode(b: &[u8]) -> Option<Slot> {
    if b.len() < SLOT || u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != MAGIC || crc32fast::hash(&b[0..28]) != u32::from_le_bytes([b[28], b[29], b[30], b[31]]) {
        return None;
    }
    let u64at = |p: usize| {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[p..p + 8]);
        u64::from_le_bytes(a)
    };
    Some(Slot { seq: u32::from_le_bytes([b[4], b[5], b[6], b[7]]), phase: b[8], count: u64at(12), end: u64at(20) })
}

struct Journal {
    dir: PathBuf,
    plan: PathBuf,
    index: PathBuf,
    progress: PathBuf,
}

fn journal(archive: &Path) -> Journal {
    let mut s = archive.as_os_str().to_os_string();
    s.push(JOURNAL_SUFFIX);
    let dir = PathBuf::from(s);
    Journal { plan: dir.join("plan.json"), index: dir.join("index.bin"), progress: dir.join("progress.bin"), dir }
}

struct ProgressFile {
    file: File,
    seq: u32,
}

impl ProgressFile {
    fn write(&mut self, phase: u8, count: u64, end: u64) -> Result<()> {
        self.seq += 1;
        write_all_at(&self.file, &encode(Slot { seq: self.seq, phase, count, end }), ((self.seq % 2) as usize * SLOT) as u64)?;
        self.file.sync_all()?;
        Ok(())
    }
}

fn read_slot(path: &Path) -> Option<Slot> {
    let b = fs::read(path).ok()?;
    let a = decode(b.get(0..SLOT)?);
    let c = b.get(SLOT..2 * SLOT).and_then(decode);
    match (a, c) {
        (Some(a), Some(c)) => Some(if c.seq > a.seq { c } else { a }),
        (a, c) => a.or(c),
    }
}

fn split_records(bytes: &[u8], max: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while (out.len() as u64) < max && p + 46 <= bytes.len() {
        let n = u16::from_le_bytes([bytes[p + 28], bytes[p + 29]]) as usize;
        let x = u16::from_le_bytes([bytes[p + 30], bytes[p + 31]]) as usize;
        let c = u16::from_le_bytes([bytes[p + 32], bytes[p + 33]]) as usize;
        let end = p + 46 + n + x + c;
        if end > bytes.len() {
            break;
        }
        out.push(bytes[p..end].to_vec());
        p = end;
    }
    out
}

fn method_of(name: &str, level: i32) -> Method {
    match name {
        "store" => Method::Store,
        "zstd" => Method::Zstd(level),
        _ => Method::Deflate(level.clamp(0, 9) as u32),
    }
}

fn method_name(m: Method) -> (String, i32) {
    match m {
        Method::Store => ("store".into(), 0),
        Method::Deflate(l) => ("deflate".into(), l as i32),
        Method::Zstd(l) => ("zstd".into(), l),
    }
}

fn unchanged(it: &Item) -> bool {
    fs::metadata(&it.path).map(|m| m.len() == it.size && m.last_write_time() == it.mtime).unwrap_or(false)
}

fn delete_source(it: &Item) -> Option<String> {
    if !it.path.exists() {
        return None;
    }
    if !unchanged(it) {
        return Some(format!("{} (changed after it was read)", it.path.display()));
    }
    match remove_retry(&it.path) {
        Ok(()) => None,
        Err(e) => Some(format!("{} (could not delete: {e})", it.path.display())),
    }
}

fn write_tail(f: &File, records: &[Vec<u8>], end: u64) -> Result<()> {
    let tail = build_tail(records.iter().map(|r| r.as_slice()), end, &[]);
    write_all_at(f, &tail, end)?;
    f.set_len(end + tail.len() as u64)?;
    f.sync_all()?;
    Ok(())
}

fn verify(archive: &Path, records: &[Vec<u8>], pool: &rayon::ThreadPool) -> Result<()> {
    let cd: Vec<u8> = records.concat();
    let entries = parse_central(&cd, records.len() as u64)?;
    let bad: Vec<String> = pool.install(|| {
        entries
            .par_iter()
            .filter(|e| !e.is_dir)
            .map_init(
                || (File::open(archive), Scratch::default()),
                |(f, s), e| {
                    let Ok(f) = f.as_ref() else { return Some(format!("{}: cannot read the archive back", e.name)) };
                    let mut e2 = e.clone();
                    match local_data_start(f, e) {
                        Ok(ds) => e2.data_start = ds,
                        Err(x) => return Some(format!("{}: {x}", e.name)),
                    }
                    decode_to(f, &e2, &mut std::io::sink(), s).err().map(|x| x.0)
                },
            )
            .flatten()
            .collect()
    });
    if bad.is_empty() {
        Ok(())
    } else {
        Err(err(format!("what was just written does not read back right, so nothing was deleted: {}", bad.join("; "))))
    }
}

pub fn pack_move(archive: &Path, sources: &[PathBuf], o: &Options, stop: &AtomicBool, progress: &Progress, confirm: &dyn Fn(&MovePlan) -> bool) -> Result<(Report, Vec<String>)> {
    let _awake = crate::fsx::Awake::new();
    let archive = std::path::absolute(archive)?;
    let j = journal(&archive);
    let abs: Vec<String> = sources.iter().map(|s| std::path::absolute(s).map(|p| p.to_string_lossy().into_owned())).collect::<std::io::Result<_>>()?;
    let pool = rayon::ThreadPoolBuilder::new().num_threads(o.threads.max(1)).build().map_err(|e| err(e.to_string()))?;
    let resumed = read_slot(&j.progress).is_some() && j.plan.exists();
    let (plan, mut slot) = if resumed {
        let plan: Plan = serde_json::from_slice(&fs::read(&j.plan)?).map_err(|e| err(format!("the journal in \"{}\" is damaged ({e})", j.dir.display())))?;
        let same_sources = plan.sources.len() == abs.len() && plan.sources.iter().zip(&abs).all(|(a, b)| a.eq_ignore_ascii_case(b));
        if !same_sources || !same_path(Path::new(&plan.archive), &archive) {
            return Err(err(format!("a run compressing other files into this archive is in progress; run it again with the same files: {}", plan.sources.join(" "))));
        }
        let slot = read_slot(&j.progress).unwrap();
        (plan, slot)
    } else {
        if archive.exists() {
            return Err(err(format!("\"{}\" already exists: pick another name (adding to an existing archive is not supported yet)", archive.display())));
        }
        let mut tmp = archive.as_os_str().to_os_string();
        tmp.push(crate::pack::NEW_SUFFIX);
        let items = collect(sources, &[archive.clone(), PathBuf::from(tmp), j.dir.clone()])?;
        if items.is_empty() {
            return Err(err("there is nothing to compress"));
        }
        let mp = MovePlan { archive: archive.clone(), files: items.iter().filter(|i| !i.is_dir).count(), bytes: items.iter().map(|i| i.size).sum() };
        if !confirm(&mp) {
            return Err(err("cancelled; nothing was changed"));
        }
        if j.dir.exists() {
            fs::remove_dir_all(&j.dir)?;
        }
        fs::create_dir_all(&j.dir)?;
        let (method, level) = method_name(o.method);
        let plan = Plan { tool: "shedzip".into(), format: 1, archive: archive.to_string_lossy().into_owned(), sources: abs.clone(), method, level, chunk: o.chunk, items };
        write_durable(&j.plan, &serde_json::to_vec(&plan).map_err(|e| err(e.to_string()))?)?;
        crash_point("pack-planned", None);
        write_durable(&j.index, &[])?;
        let f = File::create(&archive)?;
        write_tail(&f, &[], 0)?;
        drop(f);
        fsync_path(&archive)?;
        let mut slots = [0u8; 2 * SLOT];
        let first = Slot { seq: 1, phase: COMMITTED, count: 0, end: 0 };
        slots[SLOT..].copy_from_slice(&encode(first));
        write_durable(&j.progress, &slots)?;
        (plan, first)
    };
    let items = plan.items;
    let o = Options { method: method_of(&plan.method, plan.level), threads: o.threads, chunk: plan.chunk };
    let mut progress_file = ProgressFile { file: OpenOptions::new().read(true).write(true).open(&j.progress)?, seq: slot.seq };

    let mut records = split_records(&fs::read(&j.index)?, slot.count);
    if (records.len() as u64) < slot.count {
        return Err(err(format!("the journal in \"{}\" is short of records, so nothing was touched", j.dir.display())));
    }
    write_durable(&j.index, &records.concat())?;
    let f = OpenOptions::new().read(true).write(true).open(&archive).map_err(|e| err(format!("cannot open the archive \"{}\": {e}", archive.display())))?;
    let expected = build_tail(records.iter().map(|r| r.as_slice()), slot.end, &[]);
    let size = f.metadata()?.len();
    let tail_ok = slot.phase == COMMITTED && size == slot.end + expected.len() as u64 && read_at(&f, slot.end, expected.len()).map(|b| b == expected).unwrap_or(false);
    if !tail_ok {
        if size < slot.end {
            return Err(err("the archive is shorter than the journal says (changed or replaced?), so nothing was touched"));
        }
        write_tail(&f, &records, slot.end)?;
        progress_file.write(COMMITTED, slot.count, slot.end)?;
        slot.phase = COMMITTED;
    }
    let mut kept_back = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for it in items.iter().take(slot.count as usize).filter(|i| !i.is_dir) {
        if let Some(why) = delete_source(it) {
            if seen.insert(why.clone()) {
                kept_back.push(why);
            }
        }
    }

    let lim = limits();
    let dir = archive.parent().unwrap_or(Path::new("."));
    let mut i = slot.count as usize;
    let mut end = slot.end;
    let mut f = f;
    while i < items.len() {
        if stop.load(Relaxed) {
            return Err(err("stopped as asked; files already in the archive are safe there, the rest are untouched"));
        }
        let free = crate::fsx::volume(dir).free;
        let (mut n, mut span, mut need) = (0usize, 0u64, MARGIN);
        while i + n < items.len() {
            let it = &items[i + n];
            if !it.is_dir && !it.path.exists() {
                return Err(err(format!("\"{}\" is gone since the run started", it.path.display())));
            }
            let add = it.size + it.size / 64 + 4096;
            if need + add > free {
                if n == 0 {
                    return Err(err(format!("not enough free space for \"{}\": it needs about {} with {} spare, and {} is free", it.path.display(), human_bytes(add + MARGIN), human_bytes(MARGIN), human_bytes(free))));
                }
                break;
            }
            n += 1;
            span += it.size;
            need += add;
            if should_seal(span, n, &lim) {
                break;
            }
        }
        let batch = &items[i..i + n];
        progress_file.write(APPENDING, i as u64, end)?;
        crash_point("appending-recorded", None);
        let w = write_items(&f, end, batch, &o, &pool, stop, progress)?;
        f.sync_all()?;
        crash_point("appended", None);
        verify(&archive, &w.records, &pool)?;
        crash_point("verified", None);
        records.extend(w.records);
        write_durable(&j.index, &records.concat())?;
        crash_point("index-saved", None);
        write_tail(&f, &records, w.end)?;
        crash_point("tail-written", None);
        progress_file.write(COMMITTED, (i + n) as u64, w.end)?;
        crash_point("committed-recorded", Some(&archive));
        drop(f);
        f = OpenOptions::new().read(true).write(true).open(&archive)?;
        for it in batch.iter().filter(|i| !i.is_dir) {
            if let Some(why) = delete_source(it) {
                kept_back.push(why);
            }
            crash_point("source-deleted", None);
        }
        end = w.end;
        i += n;
    }
    drop(f);
    for it in items.iter().rev().filter(|i| i.is_dir) {
        let _ = fs::remove_dir(&it.path);
    }
    crash_point("folders-removed", None);
    drop(progress_file);
    fs::remove_dir_all(&j.dir)?;
    let bytes_out = fs::metadata(&archive)?.len();
    Ok((
        Report { files: items.iter().filter(|i| !i.is_dir).count(), folders: items.iter().filter(|i| i.is_dir).count(), bytes_in: items.iter().map(|i| i.size).sum(), bytes_out },
        kept_back,
    ))
}
