pub mod decode;
pub mod extract;
pub mod header;
pub mod inplace;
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

fn header_bytes(path: &Path, file: &dyn crate::index::At, size: u64, start: &Start) -> Result<(Vec<u8>, u64, u64, bool)> {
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
            return Err(err(if is_encrypted(f) { "the 7z header is encrypted (file names need a password)".to_string() } else { format!("the 7z header {why}") }));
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
        let cx = Ctx { file, path, header: &h, pack_offsets: &offs, threads: 1 };
        let mut out = Vec::with_capacity(usize_ as usize);
        folder_reader(&cx, f)?.read_to_end(&mut out).map_err(|e| err(format!("the 7z header cannot be unpacked ({e})")))?;
        if f.crc.is_some_and(|c| c != crc32fast::hash(&out)) {
            return Err(err("the 7z header is damaged (its unpacked checksum does not match)"));
        }
        bytes = out;
    }
    Err(err("the 7z header is packed too many times over"))
}

pub fn open(path: &Path) -> Result<Opened> {
    let file = crate::index::open_at(path)?;
    let size = file.size()?;
    let head = read_at(&*file, 0, 32.min(size as usize)).map_err(|_| err("not a 7z archive"))?;
    let start = parse_start(&head)?;
    let (header, header_at, tail_at, encoded) = if start.next_size == 0 {
        (Header::default(), START_LEN, START_LEN, false)
    } else {
        let (bytes, at, tail_at, encoded) = header_bytes(path, &*file, size, &start)?;
        (parse_header(&bytes)?, at, tail_at, encoded)
    };
    Ok(analyze(path, size, start, header, header_at, tail_at, encoded))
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
    for (f, items) in header.folders.iter().zip(&folder_items) {
        let first = items.first().map(|k| header.items[*k].name.as_str()).unwrap_or("(a block without files)");
        let others = if items.len() > 1 { format!(" (and the {} other files in its block)", items.len() - 1) } else { String::new() };
        if is_encrypted(f) {
            problems.push(Problem::new("encrypted", first, &format!("is encrypted (password protected){others}")));
        } else if let Some(why) = unsupported(f) {
            problems.push(Problem::new("method", first, &format!("{why}{others}")));
        }
    }
    Opened { size, start, header, header_at, tail_at, encoded, parts, folder_items, problems }
}

pub fn method_of(o: &Opened, it: &Item) -> String {
    match it.folder {
        Some(f) => decode::folder_method(&o.header.folders[f]),
        None => String::new(),
    }
}
