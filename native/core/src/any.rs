use crate::extract::{self, ExtractReport, Progress, TestReport};
use crate::index::{read_at, Mtime, Problem};
use crate::wintime::system_time;
use crate::{decode, fast, rar, sevenz, Result};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::UNIX_EPOCH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Zip,
    SevenZ,
    Rar,
    Fast,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Zip => "zip",
            Kind::SevenZ => "7z",
            Kind::Rar => "RAR",
            Kind::Fast => "S-Zip",
        }
    }

    pub fn in_place(self) -> bool {
        !matches!(self, Kind::Rar | Kind::Fast)
    }
}

fn start_of(path: &Path) -> std::path::PathBuf {
    match crate::sets::set_of(path) {
        Some(s) if s.parts => s.first,
        _ => path.to_path_buf(),
    }
}

pub fn kind_of(path: &Path) -> Result<Kind> {
    let path = &start_of(path);
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    let head = read_at(&f, 0, len.min(32) as usize)?;
    Ok(if fast::is_fast(&head) {
        Kind::Fast
    } else if sevenz::header::is_7z(&head) {
        Kind::SevenZ
    } else if rar::is_rar(&head) {
        Kind::Rar
    } else {
        Kind::Zip
    })
}

pub fn kind_for_run(archive: &Path, out: &Path) -> Kind {
    if rar::has_run(out) || crate::rar5run::has_run(out) {
        return Kind::Rar;
    }
    let jp = crate::journal::paths(out);
    match crate::journal::meta_kind(&jp).as_deref() {
        Some("7z") => return Kind::SevenZ,
        Some(_) => return Kind::Zip,
        None => {}
    }
    kind_of(archive).unwrap_or(Kind::Zip)
}

pub const FAST_IN_PLACE: &str = "freeing space while extracting is not ready yet for this kind of .szip. Use szip x, which keeps the archive";
pub fn why_not_in_place(path: &Path, o: &Opened) -> Option<String> {
    match o {
        Opened::Rar(r) => rar::can_free(r).err().map(str::to_string),
        Opened::Fast(_) => Some(FAST_IN_PLACE.to_string()),
        Opened::SevenZ(_) if crate::sets::set_of(path).is_some_and(|s| s.parts) => Some("a 7z split into parts (.001, .002 ...) cannot free space as it goes yet".to_string()),
        _ => None,
    }
}

pub const RAR_IN_PLACE: &str = "a RAR is extracted normally: S-Zip can read RAR but not change it (RAR's license forbids writing RAR files), so it cannot shrink one as it goes. Use szip x, which keeps the archive";

pub struct Row {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed: u64,
    pub method: String,
    pub modified: Option<u64>,
    pub encrypted: bool,
}

pub enum Opened {
    Zip(extract::Opened),
    SevenZ(sevenz::Opened),
    Rar(rar::Opened),
    Fast(fast::Opened),
}

fn millis(m: Mtime) -> Option<u64> {
    system_time(m).and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64)
}

pub fn open(path: &Path) -> Result<Opened> {
    open_with(path, None)
}

pub fn needs_password(e: &str) -> bool {
    e.contains(rar::NEEDS_PASSWORD) || e.contains(rar::WRONG_PASSWORD)
}

pub fn open_with(path: &Path, password: Option<&str>) -> Result<Opened> {
    let path = &start_of(path);
    Ok(match kind_of(path)? {
        Kind::Zip => Opened::Zip(extract::open_pw(path, password)?),
        Kind::SevenZ => Opened::SevenZ(sevenz::open_pw(path, password)?),
        Kind::Rar => Opened::Rar(rar::open_pw(path, password)?),
        Kind::Fast => Opened::Fast(fast::open(path)?),
    })
}

impl Opened {
    pub fn kind(&self) -> Kind {
        match self {
            Opened::Zip(_) => Kind::Zip,
            Opened::SevenZ(_) => Kind::SevenZ,
            Opened::Rar(_) => Kind::Rar,
            Opened::Fast(_) => Kind::Fast,
        }
    }

    pub fn rows(&self) -> Vec<Row> {
        match self {
            Opened::Zip(o) => o
                .index
                .entries
                .iter()
                .map(|e| Row {
                    name: e.name.replace('\\', "/"),
                    is_dir: e.is_dir,
                    size: e.size,
                    packed: e.packed,
                    method: decode::method_name(e.method),
                    modified: millis(e.mtime),
                    encrypted: e.flags & 1 != 0,
                })
                .collect(),
            Opened::SevenZ(o) => o
                .header
                .items
                .iter()
                .enumerate()
                .map(|(k, it)| Row {
                    name: it.name.replace('\\', "/"),
                    is_dir: it.is_dir,
                    size: it.size,
                    packed: o.packed_of(k),
                    method: sevenz::method_of(o, it),
                    modified: it.mtime.and_then(|v| millis(Mtime::FileTime(v))),
                    encrypted: it.folder.is_some_and(|f| sevenz::decode::is_encrypted(&o.header.folders[f])),
                })
                .collect(),
            Opened::Rar(o) => o
                .entries
                .iter()
                .map(|e| Row {
                    name: e.name.clone(),
                    is_dir: e.is_dir,
                    size: e.size,
                    packed: e.packed,
                    method: rar::method_name(e),
                    modified: if e.mtime > 0 { millis(Mtime::FileTime(e.mtime)) } else { None },
                    encrypted: e.encrypted,
                })
                .collect(),
            Opened::Fast(o) => o
                .entries
                .iter()
                .map(|e| Row {
                    name: e.name.clone(),
                    is_dir: e.is_dir,
                    size: e.size,
                    packed: o.packed_of(e),
                    method: "zstd".into(),
                    modified: if e.mtime > 0 { millis(Mtime::FileTime(e.mtime)) } else { None },
                    encrypted: false,
                })
                .collect(),
        }
    }

    pub fn problems(&self) -> &[Problem] {
        match self {
            Opened::Zip(o) => &o.problems,
            Opened::SevenZ(o) => &o.problems,
            Opened::Rar(o) => &o.problems,
            Opened::Fast(o) => &o.problems,
        }
    }

    pub fn size(&self) -> u64 {
        match self {
            Opened::Zip(o) => o.index.size,
            Opened::SevenZ(o) => o.size,
            Opened::Rar(o) => o.size,
            Opened::Fast(o) => o.size,
        }
    }

    pub fn files(&self) -> u64 {
        match self {
            Opened::Zip(o) => o.index.entries.iter().filter(|e| !e.is_dir).count() as u64,
            Opened::SevenZ(o) => o.files() as u64,
            Opened::Rar(o) => o.files(),
            Opened::Fast(o) => o.files(),
        }
    }

    pub fn unpacked(&self) -> u64 {
        match self {
            Opened::Zip(o) => o.index.entries.iter().map(|e| e.size).sum(),
            Opened::SevenZ(o) => o.unpacked(),
            Opened::Rar(o) => o.unpacked(),
            Opened::Fast(o) => o.unpacked(),
        }
    }

    pub fn test(&self, path: &Path, threads: usize, progress: &Progress, stop: &AtomicBool) -> Result<TestReport> {
        match self {
            Opened::Zip(o) => extract::test(path, o, threads, progress, stop),
            Opened::SevenZ(o) => sevenz::extract::test(path, o, threads, progress, stop),
            Opened::Rar(o) => rar::test(o, progress, stop),
            Opened::Fast(o) => fast::test(path, o, threads, progress, stop),
        }
    }

    pub fn extract_to(&self, path: &Path, out: &Path, threads: usize, progress: &Progress, stop: &AtomicBool) -> Result<ExtractReport> {
        match self {
            Opened::Zip(o) => extract::extract_to(path, o, out, threads, progress, stop),
            Opened::SevenZ(o) => sevenz::extract::extract_to(path, o, out, threads, progress, stop),
            Opened::Rar(o) => rar::extract_to(o, out, progress, stop),
            Opened::Fast(o) => fast::extract_to(path, o, out, threads, progress, stop),
        }
    }
}
