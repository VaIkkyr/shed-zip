use crate::crash::crash_point;
use crate::fsx::{write_all_at, write_durable};
use crate::index::{parse_central, read_at, Entry, Index};
use crate::{err, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

pub const DIR: &str = ".shedzip";
const SLOT: usize = 32;
const MAGIC: u32 = 0x5049_5a5a;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Original = 0,
    Cutting = 1,
    Sealed = 2,
    Finishing = 3,
}

impl Phase {
    fn from(b: u8) -> Option<Phase> {
        Some(match b {
            0 => Phase::Original,
            1 => Phase::Cutting,
            2 => Phase::Sealed,
            3 => Phase::Finishing,
            _ => return None,
        })
    }
}

pub struct Paths {
    pub dir: PathBuf,
    pub index: PathBuf,
    pub meta: PathBuf,
    pub progress: PathBuf,
}

pub fn paths(out: &Path) -> Paths {
    let dir = out.join(DIR);
    Paths { index: dir.join("index.bin"), meta: dir.join("meta.json"), progress: dir.join("progress.bin"), dir }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub tool: String,
    pub format: u32,
    pub archive: String,
    pub size: u64,
    pub cd_off: u64,
    pub cd_size: u64,
    pub count: u64,
    pub comment: String,
    pub index_sha256: String,
    #[serde(default)]
    pub keep: Vec<String>,
    #[serde(default)]
    pub started_at: String,
}

#[derive(Clone, Copy, Debug)]
pub struct Progress {
    pub seq: u32,
    pub phase: Phase,
    pub cut_at: u64,
}

pub struct State {
    pub meta: Meta,
    pub index_bytes: Vec<u8>,
    pub entries: Vec<Entry>,
    pub progress: Progress,
}

pub enum Loaded {
    None,
    Stale,
    State(State),
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).as_slice().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    let x = std::path::absolute(a).unwrap_or_else(|_| a.to_path_buf());
    let y = std::path::absolute(b).unwrap_or_else(|_| b.to_path_buf());
    x.to_string_lossy().to_lowercase() == y.to_string_lossy().to_lowercase()
}

fn encode_slot(seq: u32, phase: Phase, cut_at: u64) -> [u8; SLOT] {
    let mut b = [0u8; SLOT];
    b[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&seq.to_le_bytes());
    b[8] = phase as u8;
    b[12..20].copy_from_slice(&cut_at.to_le_bytes());
    let crc = crc32fast::hash(&b[0..28]);
    b[28..32].copy_from_slice(&crc.to_le_bytes());
    b
}

fn decode_slot(b: &[u8]) -> Option<Progress> {
    if b.len() < SLOT || u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != MAGIC {
        return None;
    }
    if crc32fast::hash(&b[0..28]) != u32::from_le_bytes([b[28], b[29], b[30], b[31]]) {
        return None;
    }
    let mut cut = [0u8; 8];
    cut.copy_from_slice(&b[12..20]);
    Some(Progress { seq: u32::from_le_bytes([b[4], b[5], b[6], b[7]]), phase: Phase::from(b[8])?, cut_at: u64::from_le_bytes(cut) })
}

pub fn init_progress(path: &Path, cut_at: u64) -> Result<()> {
    let mut slots = [0u8; 2 * SLOT];
    slots[SLOT..].copy_from_slice(&encode_slot(1, Phase::Original, cut_at));
    write_durable(path, &slots)?;
    Ok(())
}

pub fn meta_kind(jp: &Paths) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&fs::read(&jp.meta).ok()?).ok()?;
    Some(v.get("kind").and_then(|k| k.as_str()).unwrap_or("zip").to_string())
}

pub fn read_progress(path: &Path) -> Option<Progress> {
    let b = fs::read(path).ok()?;
    if b.len() < 2 * SLOT {
        return decode_slot(&b);
    }
    match (decode_slot(&b[0..SLOT]), decode_slot(&b[SLOT..2 * SLOT])) {
        (Some(a), Some(c)) => Some(if c.seq > a.seq { c } else { a }),
        (a, c) => a.or(c),
    }
}

pub fn iso_now() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

pub fn create(jp: &Paths, archive: &Path, index: &Index, keep: &[String]) -> Result<State> {
    fs::create_dir_all(&jp.dir)?;
    let f = File::open(archive)?;
    let tail = read_at(&f, index.cd_off, (index.size - index.cd_off) as usize)?;
    drop(f);
    write_durable(&jp.index, &tail)?;
    crash_point("index-saved", None);
    let meta = Meta {
        tool: "shedzip".into(),
        format: 1,
        archive: std::path::absolute(archive)?.to_string_lossy().into_owned(),
        size: index.size,
        cd_off: index.cd_off,
        cd_size: index.cd_size,
        count: index.count,
        comment: hex(&index.comment),
        index_sha256: sha256_hex(&tail),
        keep: keep.to_vec(),
        started_at: iso_now(),
    };
    let json = serde_json::to_string_pretty(&meta).map_err(|e| err(e.to_string()))? + "\n";
    write_durable(&jp.meta, json.as_bytes())?;
    crash_point("meta-saved", None);
    let mut slots = [0u8; 2 * SLOT];
    slots[SLOT..].copy_from_slice(&encode_slot(1, Phase::Original, index.cd_off));
    write_durable(&jp.progress, &slots)?;
    match load(jp, Some(archive))? {
        Loaded::State(s) => Ok(s),
        _ => Err(err("the journal just written cannot be read back")),
    }
}

pub fn load(jp: &Paths, archive: Option<&Path>) -> Result<Loaded> {
    if !jp.dir.exists() {
        return Ok(Loaded::None);
    }
    let Some(progress) = read_progress(&jp.progress) else { return Ok(Loaded::Stale) };
    let damaged = |why: String| {
        err(format!(
            "the journal in \"{}\" is damaged ({why}). The archive may be part way through: do not delete it or that folder.",
            jp.dir.display()
        ))
    };
    if let Some(kind) = meta_kind(jp).filter(|k| k != "zip") {
        return Err(err(format!("this output folder holds a run on a {kind} archive, not this zip")));
    }
    let meta: Meta = serde_json::from_slice(&fs::read(&jp.meta).map_err(|e| damaged(e.to_string()))?).map_err(|e| damaged(e.to_string()))?;
    let index_bytes = fs::read(&jp.index).map_err(|e| damaged(e.to_string()))?;
    if sha256_hex(&index_bytes) != meta.index_sha256 {
        return Err(damaged("its saved index does not match its checksum".into()));
    }
    if let Some(a) = archive {
        if !same_path(Path::new(&meta.archive), a) {
            return Err(err(format!("this output folder is in use for another archive: \"{}\"", meta.archive)));
        }
    }
    if (meta.cd_size as usize) > index_bytes.len() {
        return Err(damaged("its saved index is short".into()));
    }
    let entries = parse_central(&index_bytes[..meta.cd_size as usize], meta.count)?;
    Ok(Loaded::State(State { meta, index_bytes, entries, progress }))
}

pub enum Peek {
    None,
    Damaged(String),
    Running { archive: String, done: usize, total: usize, keep: Vec<String> },
}

pub fn peek(jp: &Paths) -> Peek {
    match load(jp, None) {
        Ok(Loaded::State(s)) => Peek::Running {
            archive: s.meta.archive.clone(),
            done: s.entries.iter().filter(|e| e.lho >= s.progress.cut_at).count(),
            total: s.entries.len(),
            keep: s.meta.keep.clone(),
        },
        Ok(_) => Peek::None,
        Err(e) => Peek::Damaged(e.0),
    }
}

pub struct ProgressWriter {
    file: File,
    seq: u32,
}

impl ProgressWriter {
    pub fn open(jp: &Paths, last: Progress) -> Result<Self> {
        Ok(ProgressWriter { file: OpenOptions::new().read(true).write(true).open(&jp.progress)?, seq: last.seq })
    }

    pub fn write(&mut self, phase: Phase, cut_at: u64) -> Result<()> {
        self.seq += 1;
        write_all_at(&self.file, &encode_slot(self.seq, phase, cut_at), ((self.seq % 2) as usize * SLOT) as u64)?;
        self.file.sync_all()?;
        Ok(())
    }
}
