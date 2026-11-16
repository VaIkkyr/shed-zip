pub mod aes;
pub mod decode;
pub mod extract;
pub mod header;
pub mod inplace;
pub mod sdk;
pub mod stream;
pub mod write;

use crate::index::{read_at, Problem};
use crate::names::{collisions, safe_parts};
use crate::{err, Result};
use decode::{folder_reader, is_encrypted, unsupported, Ctx};
use header::{parse_encoded, parse_header, parse_start, Header, Item, Start, K_ENCODED_HEADER, MAX_HEADER, START_LEN};
use std::io::Read;
use std::path::Path;

pub struct Opened {
    pub size: u64,
    pub start: Start,
    pub header: Header,
    pub header_at: u64,
    pub tail_at: u64,
    pub encoded: bool,
    pub parts: Vec<Vec<String>>,
    pub folder_items: Vec<Vec<usize>>,
    pub problems: Vec<Problem>,
    pub password: Option<String>,
}

impl Opened {
    pub fn files(&self) -> usize {
        self.header.items.iter().filter(|i| !i.is_dir).count()
    }

    pub fn unpacked(&self) -> u64 {
        self.header.items.iter().map(|i| i.size).sum()
    }

    pub fn packed(&self) -> u64 {
        self.header.pack_sizes.iter().sum()
    }

    pub fn packed_of(&self, k: usize) -> u64 {
        let it = &self.header.items[k];
        let Some(f) = it.folder else { return 0 };
        let (_, len) = self.header.folder_span(f);
        let size = self.header.folders[f].size().max(1);
        (len as u128 * it.size as u128 / size as u128) as u64
    }
}

fn header_bytes(path: &Path, file: &dyn crate::index::At, size: u64, start: &Start, password: Option<&str>) -> Result<(Vec<u8>, u64, u64, bool)> {
    let at = START_LEN.checked_add(start.next_off).filter(|a| a.checked_add(start.next_size).is_some_and(|e| e <= size));
    let at = at.ok_or_else(|| err("the 7z header is past the end of the file (a damaged or cut archive, or one part of a multi-part 7z)"))?;
    if start.next_size > MAX_HEADER {
        return Err(err("the 7z header is larger than 1 GB"));
    }
    let raw = read_at(file, at, start.next_size as usize)?;
    if crc32fast::hash(&raw) != start.next_crc {
        return Err(err("the 7z header is damaged (its checksum does not match)"));
    }
    let mut bytes = raw;
    let mut tail_at = at;
    let mut encoded = false;
    for _ in 0..4 {
        if bytes.first() != Some(&K_ENCODED_HEADER) {
            return Ok((bytes, at, tail_at, encoded));
        }
        encoded = true;
        let s = parse_encoded(&bytes)?;
        let h = Header { pack_pos: s.pack_pos, pack_sizes: s.pack_sizes, pack_crcs: s.pack_crcs, folders: s.folders, items: Vec::new() };
        let f = &h.folders[0];
        if let Some(why) = unsupported(f) {
            return Err(err(format!("the 7z header {why}")));
        }
        let locked = is_encrypted(f);
        if locked && password.is_none() {
            return Err(err(format!("even the file names are encrypted: the archive {}", crate::rar::NEEDS_PASSWORD)));
        }
        let (fstart, flen) = h.folder_span(0);
        if fstart.checked_add(flen).is_none_or(|e| e > at) {
            return Err(err("the 7z header's packed data is out of place"));
        }
        tail_at = tail_at.min(fstart);
        let usize_ = f.size();
        if usize_ > MAX_HEADER {
            return Err(err("the 7z header is larger than 1 GB"));
        }
        let offs = h.pack_offsets();
        let cx = Ctx { file, path, header: &h, pack_offsets: &offs, threads: 1, password };
        let mut out = Vec::with_capacity(usize_ as usize);
        let read = folder_reader(&cx, f).and_then(|mut r| r.read_to_end(&mut out));
        if locked && (read.is_err() || f.crc.is_some_and(|c| c != crc32fast::hash(&out))) {
            return Err(err(crate::rar::WRONG_PASSWORD));
        }
        read.map_err(|e| err(format!("the 7z header cannot be unpacked ({e})")))?;
        if f.crc.is_some_and(|c| c != crc32fast::hash(&out)) {
            return Err(err("the 7z header is damaged (its unpacked checksum does not match)"));
        }
        bytes = out;
    }
    Err(err("the 7z header is packed too many times over"))
}

pub fn open(path: &Path) -> Result<Opened> {
    open_pw(path, None)
}

pub fn open_pw(path: &Path, password: Option<&str>) -> Result<Opened> {
    let password = password.filter(|p| !p.is_empty());
    let file = crate::index::open_at(path)?;
    let size = file.size()?;
    let head = read_at(&*file, 0, 32.min(size as usize)).map_err(|_| err("not a 7z archive"))?;
    let start = parse_start(&head)?;
    let (header, header_at, tail_at, encoded) = if start.next_size == 0 {
        (Header::default(), START_LEN, START_LEN, false)
    } else {
        let (bytes, at, tail_at, encoded) = header_bytes(path, &*file, size, &start, password)?;
        (parse_header(&bytes)?, at, tail_at, encoded)
    };
    let mut o = analyze(path, size, start, header, header_at, tail_at, encoded);
    if let Some(pw) = password {
        o.password = Some(pw.to_string());
        if o.problems.iter().any(|p| p.kind == "encrypted") {
            o.problems.retain(|p| p.kind != "encrypted");
            check_password(path, &*file, &o)?;
        }
    }
    Ok(o)
}

pub fn with_password(mut o: Opened, password: Option<&str>) -> Opened {
    if let Some(pw) = password.filter(|p| !p.is_empty()) {
        o.password = Some(pw.to_string());
        o.problems.retain(|p| p.kind != "encrypted");
    }
    o
}

fn check_password(path: &Path, file: &dyn crate::index::At, o: &Opened) -> Result<()> {
    const ENOUGH: &str = "the password was checked";
    let Some(k) = (0..o.header.folders.len()).filter(|&k| is_encrypted(&o.header.folders[k]) && !o.folder_items[k].is_empty()).min_by_key(|&k| o.header.folders[k].size()) else { return Ok(()) };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let r = extract::each_file(o, path, file, k, 1, &stop, |_, r| {
        std::io::copy(&mut r.take(16 << 20), &mut std::io::sink()).map_err(|e| err(e.to_string()))?;
        Err(err(ENOUGH))
    });
    match r {
        Err(e) if !e.0.ends_with(ENOUGH) => Err(err(crate::rar::WRONG_PASSWORD)),
        _ => Ok(()),
    }
}

pub fn analyze(path: &Path, size: u64, start: Start, header: Header, header_at: u64, tail_at: u64, encoded: bool) -> Opened {
    let mut problems = Vec::new();
    let pack_end = START_LEN.checked_add(header.pack_pos).and_then(|p| header.pack_sizes.iter().try_fold(p, |a, s| a.checked_add(*s)));
    if pack_end.is_none_or(|e| e > tail_at) {
        problems.push(Problem::new("layout", &path.display().to_string(), "its compressed data runs past the end of the file or into its header"));
    }
    let mut parts = Vec::with_capacity(header.items.len());
    for it in &header.items {
        match safe_parts(&it.name) {
            Ok(p) => parts.push(p),
            Err(why) => {
                problems.push(Problem::new("name", &it.name, why));
                parts.push(Vec::new());
            }
        }
        if it.anti {
            problems.push(Problem::new("layout", &it.name, "is a deletion marker left by an update, not a file"));
        }
    }
    problems.extend(collisions(header.items.iter().zip(&parts).map(|(i, p)| (i.name.as_str(), p.as_slice(), i.is_dir))));
    let mut folder_items = vec![Vec::new(); header.folders.len()];
    for (k, it) in header.items.iter().enumerate() {
        if let Some(f) = it.folder {
            folder_items[f].push(k);
        }
    }
    let mut locked = false;
    for (f, items) in header.folders.iter().zip(&folder_items) {
        let first = items.first().map(|k| header.items[*k].name.as_str()).unwrap_or("(a block without files)");
        let others = if items.len() > 1 { format!(" (and the {} other files in its block)", items.len() - 1) } else { String::new() };
        locked |= is_encrypted(f);
        if let Some(why) = unsupported(f) {
            problems.push(Problem::new("method", first, &format!("{why}{others}")));
        }
    }
    if locked {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        problems.push(Problem::new("encrypted", &name, crate::rar::NEEDS_PASSWORD));
    }
    Opened { size, start, header, header_at, tail_at, encoded, parts, folder_items, problems, password: None }
}

pub fn method_of(o: &Opened, it: &Item) -> String {
    match it.folder {
        Some(f) => decode::folder_method(&o.header.folders[f]),
        None => String::new(),
    }
}
