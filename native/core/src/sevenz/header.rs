use crate::{err, Error, Result};

pub const SIG: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
pub const START_LEN: u64 = 32;

const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_ADDITIONAL_STREAMS: u8 = 0x03;
const K_MAIN_STREAMS: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUBSTREAMS: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ANTI: u8 = 0x10;
const K_NAME: u8 = 0x11;
const K_CTIME: u8 = 0x12;
const K_ATIME: u8 = 0x13;
const K_MTIME: u8 = 0x14;
const K_ATTRIBUTES: u8 = 0x15;
pub const K_ENCODED_HEADER: u8 = 0x17;
const K_DUMMY: u8 = 0x19;

pub const MAX_HEADER: u64 = 1 << 30;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coder {
    pub id: Vec<u8>,
    pub ins: usize,
    pub outs: usize,
    pub props: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct Folder {
    pub coders: Vec<Coder>,
    pub binds: Vec<(usize, usize)>,
    pub packed: Vec<usize>,
    pub unpack: Vec<u64>,
    pub crc: Option<u32>,
    pub first_pack: usize,
    pub subs: usize,
}

impl Folder {
    pub fn main_out(&self) -> Option<usize> {
        (0..self.unpack.len()).find(|o| !self.binds.iter().any(|b| b.1 == *o))
    }

    pub fn size(&self) -> u64 {
        self.main_out().and_then(|o| self.unpack.get(o).copied()).unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Item {
    pub name: String,
    pub has_stream: bool,
    pub is_dir: bool,
    pub anti: bool,
    pub size: u64,
    pub crc: Option<u32>,
    pub ctime: Option<u64>,
    pub atime: Option<u64>,
    pub mtime: Option<u64>,
    pub attrib: Option<u32>,
    pub folder: Option<usize>,
    pub offset: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Header {
    pub pack_pos: u64,
    pub pack_sizes: Vec<u64>,
    pub pack_crcs: Vec<Option<u32>>,
    pub folders: Vec<Folder>,
    pub items: Vec<Item>,
}

impl Header {
    pub fn pack_offsets(&self) -> Vec<u64> {
        let mut v = Vec::with_capacity(self.pack_sizes.len());
        let mut o = 0u64;
        for s in &self.pack_sizes {
            v.push(o);
            o = o.saturating_add(*s);
        }
        v
    }

    pub fn spans(&self) -> Vec<(u64, u64)> {
        let offs = self.pack_offsets();
        self.folders
            .iter()
            .map(|f| {
                let start = START_LEN + self.pack_pos + offs.get(f.first_pack).copied().unwrap_or(0);
                let len = (f.first_pack..f.first_pack + f.packed.len()).map(|i| self.pack_sizes.get(i).copied().unwrap_or(0)).sum();
                (start, len)
            })
            .collect()
    }

    pub fn folder_span(&self, k: usize) -> (u64, u64) {
        let f = &self.folders[k];
        let offs = self.pack_offsets();
        let start = START_LEN + self.pack_pos + offs.get(f.first_pack).copied().unwrap_or(0);
        let len = (f.first_pack..f.first_pack + f.packed.len()).map(|i| self.pack_sizes.get(i).copied().unwrap_or(0)).sum();
        (start, len)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub version: (u8, u8),
    pub next_off: u64,
    pub next_size: u64,
    pub next_crc: u32,
}

pub fn is_7z(head: &[u8]) -> bool {
    head.len() >= 6 && head[..6] == SIG
}

pub fn parse_start(b: &[u8]) -> Result<Start> {
    if b.len() < 32 || !is_7z(b) {
        return Err(err("not a 7z archive"));
    }
    if b[6] != 0 {
        return Err(err(format!("7z format version {}.{} is newer than this version reads", b[6], b[7])));
    }
    let crc = u32::from_le_bytes(b[8..12].try_into().unwrap());
    if crc32fast::hash(&b[12..32]) != crc {
        return Err(err("the 7z start header is damaged (its checksum does not match)"));
    }
    Ok(Start {
        version: (b[6], b[7]),
        next_off: u64::from_le_bytes(b[12..20].try_into().unwrap()),
        next_size: u64::from_le_bytes(b[20..28].try_into().unwrap()),
        next_crc: u32::from_le_bytes(b[28..32].try_into().unwrap()),
    })
}

pub fn build_start(version: (u8, u8), next_off: u64, next_size: u64, next_crc: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..6].copy_from_slice(&SIG);
    b[6] = version.0;
    b[7] = version.1;
    b[12..20].copy_from_slice(&next_off.to_le_bytes());
    b[20..28].copy_from_slice(&next_size.to_le_bytes());
    b[28..32].copy_from_slice(&next_crc.to_le_bytes());
    let crc = crc32fast::hash(&b[12..32]);
    b[8..12].copy_from_slice(&crc.to_le_bytes());
    b
}

fn damaged(why: &str) -> Error {
    err(format!("the 7z header is damaged ({why})"))
}

pub struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Rd { b, p: 0 }
    }

    fn byte(&mut self) -> Result<u8> {
        let v = *self.b.get(self.p).ok_or_else(|| damaged("it ends early"))?;
        self.p += 1;
        Ok(v)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.b.len() - self.p {
            return Err(damaged("it ends early"));
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }

    pub fn num(&mut self) -> Result<u64> {
        let first = self.byte()?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8 {
            if first & mask == 0 {
                let high = (first & mask.wrapping_sub(1)) as u64;
                return Ok(value | (high << (8 * i)));
            }
            value |= (self.byte()? as u64) << (8 * i);
            mask >>= 1;
        }
        Ok(value)
    }

    fn count(&mut self, min: usize) -> Result<usize> {
        let n = self.num()?;
        if n > ((self.b.len() - self.p) / min.max(1) + 1) as u64 || n > 1 << 28 {
            return Err(damaged("a count is larger than the header could hold"));
        }
        Ok(n as usize)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn bits(&mut self, n: usize) -> Result<Vec<bool>> {
        let bytes = self.take(n.div_ceil(8))?;
        Ok((0..n).map(|i| bytes[i / 8] & (0x80 >> (i % 8)) != 0).collect())
    }

    fn defined(&mut self, n: usize) -> Result<Vec<bool>> {
        if self.byte()? != 0 {
            Ok(vec![true; n])
        } else {
            self.bits(n)
        }
    }

    fn digests(&mut self, n: usize) -> Result<Vec<Option<u32>>> {
        let def = self.defined(n)?;
        def.into_iter().map(|d| if d { self.u32().map(Some) } else { Ok(None) }).collect()
    }

    fn done(&self) -> bool {
        self.p >= self.b.len()
    }
}

#[derive(Default, Debug)]
pub struct Streams {
    pub pack_pos: u64,
    pub pack_sizes: Vec<u64>,
    pub pack_crcs: Vec<Option<u32>>,
    pub folders: Vec<Folder>,
    pub sub_sizes: Vec<u64>,
    pub sub_crcs: Vec<Option<u32>>,
}

fn read_folder(r: &mut Rd) -> Result<Folder> {
    let n = r.count(2)?;
    if n == 0 || n > 32 {
        return Err(damaged("a block has no coders or too many"));
    }
    let mut coders = Vec::with_capacity(n);
    for _ in 0..n {
        let flags = r.byte()?;
        if flags & 0x80 != 0 {
            return Err(err("the archive uses 7z's old alternative-methods form, which this version does not read"));
        }
        let id = r.take((flags & 0x0f) as usize)?.to_vec();
        let (ins, outs) = if flags & 0x10 != 0 { (r.num()? as usize, r.num()? as usize) } else { (1, 1) };
        if ins == 0 || ins > 32 || outs != 1 {
            return Err(err("a block uses a coder with several outputs, which this version does not read"));
        }
        let props = if flags & 0x20 != 0 {
            let len = r.count(1)?;
            r.take(len)?.to_vec()
        } else {
            Vec::new()
        };
        coders.push(Coder { id, ins, outs, props });
    }
    let total_out = coders.len();
    let total_in: usize = coders.iter().map(|c| c.ins).sum();
    let mut binds = Vec::with_capacity(total_out - 1);
    for _ in 0..total_out - 1 {
        let i = r.num()? as usize;
        let o = r.num()? as usize;
        if i >= total_in || o >= total_out {
            return Err(damaged("a block binds a stream it does not have"));
        }
        binds.push((i, o));
    }
    if total_in < binds.len() {
        return Err(damaged("a block has more bindings than inputs"));
    }
    let n_packed = total_in - binds.len();
    let packed = if n_packed == 1 {
        let free = (0..total_in).find(|i| !binds.iter().any(|b| b.0 == *i)).ok_or_else(|| damaged("a block reads nothing from the archive"))?;
        vec![free]
    } else {
        let mut v = Vec::with_capacity(n_packed);
        for _ in 0..n_packed {
            let i = r.num()? as usize;
            if i >= total_in {
                return Err(damaged("a block reads a stream it does not have"));
            }
            v.push(i);
        }
        v
    };
    let f = Folder { coders, binds, packed, ..Default::default() };
    Ok(f)
}

fn read_streams(r: &mut Rd) -> Result<Streams> {
    let mut s = Streams::default();
    let mut t = r.byte()?;
    if t == K_PACK_INFO {
        s.pack_pos = r.num()?;
        let n = r.count(1)?;
        loop {
            t = r.byte()?;
            match t {
                K_END => break,
                K_SIZE => s.pack_sizes = (0..n).map(|_| r.num()).collect::<Result<_>>()?,
                K_CRC => s.pack_crcs = r.digests(n)?,
                _ => return Err(damaged("unknown part in the pack info")),
            }
        }
        if s.pack_sizes.len() != n {
            return Err(damaged("pack stream sizes are missing"));
        }
        if s.pack_crcs.is_empty() {
            s.pack_crcs = vec![None; n];
        }
        t = r.byte()?;
    }
    if t == K_UNPACK_INFO {
        if r.byte()? != K_FOLDER {
            return Err(damaged("the block list is missing"));
        }
        let n = r.count(2)?;
        if r.byte()? != 0 {
            return Err(err("the archive keeps its block list in a separate stream, which this version does not read"));
        }
        for _ in 0..n {
            s.folders.push(read_folder(r)?);
        }
        if r.byte()? != K_CODERS_UNPACK_SIZE {
            return Err(damaged("block sizes are missing"));
        }
        for f in s.folders.iter_mut() {
            f.unpack = (0..f.coders.len()).map(|_| r.num()).collect::<Result<_>>()?;
        }
        loop {
            t = r.byte()?;
            match t {
                K_END => break,
                K_CRC => {
                    let crcs = r.digests(n)?;
                    for (f, c) in s.folders.iter_mut().zip(crcs) {
                        f.crc = c;
                    }
                }
                _ => return Err(damaged("unknown part in the block list")),
            }
        }
        t = r.byte()?;
    }
    let mut first = 0usize;
    for f in s.folders.iter_mut() {
        f.first_pack = first;
        f.subs = 1;
        first += f.packed.len();
    }
    if first > s.pack_sizes.len() {
        return Err(damaged("blocks read more pack streams than there are"));
    }
    let mut have_sizes = false;
    if t == K_SUBSTREAMS {
        t = r.byte()?;
        if t == K_NUM_UNPACK_STREAM {
            for f in s.folders.iter_mut() {
                f.subs = r.count(1)?;
            }
            t = r.byte()?;
        }
        if t == K_SIZE {
            for f in &s.folders {
                if f.subs == 0 {
                    continue;
                }
                let mut sum = 0u64;
                for _ in 0..f.subs - 1 {
                    let v = r.num()?;
                    sum = sum.checked_add(v).ok_or_else(|| damaged("file sizes overflow"))?;
                    s.sub_sizes.push(v);
                }
                let total = f.size();
                if sum > total {
                    return Err(damaged("a block's files are larger than the block"));
                }
                s.sub_sizes.push(total - sum);
            }
            have_sizes = true;
            t = r.byte()?;
        }
        if !have_sizes {
            for f in &s.folders {
                if f.subs > 1 {
                    return Err(damaged("file sizes are missing"));
                }
                if f.subs == 1 {
                    s.sub_sizes.push(f.size());
                }
            }
            have_sizes = true;
        }
        let unknown: usize = s.folders.iter().map(|f| if f.subs == 1 && f.crc.is_some() { 0 } else { f.subs }).sum();
        let mut crcs: Vec<Option<u32>> = Vec::new();
        while t != K_END {
            if t == K_CRC {
                crcs = r.digests(unknown)?;
            } else {
                let len = r.count(1)?;
                r.take(len)?;
            }
            t = r.byte()?;
        }
        let mut it = crcs.into_iter();
        for f in &s.folders {
            if f.subs == 1 && f.crc.is_some() {
                s.sub_crcs.push(f.crc);
            } else {
                for _ in 0..f.subs {
                    s.sub_crcs.push(it.next().flatten());
                }
            }
        }
        t = r.byte()?;
    }
    if !have_sizes {
        for f in &s.folders {
            s.sub_sizes.push(f.size());
            s.sub_crcs.push(f.crc);
        }
    }
    if t != K_END {
        return Err(damaged("unknown part in the streams info"));
    }
    Ok(s)
}

fn names(data: &[u8], n: usize) -> Result<Vec<String>> {
    if data.len() % 2 != 0 {
        return Err(damaged("file names have an odd length"));
    }
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut out = Vec::with_capacity(n);
    let mut start = 0;
    for (i, u) in units.iter().enumerate() {
        if *u == 0 {
            out.push(String::from_utf16_lossy(&units[start..i]));
            start = i + 1;
        }
    }
    if out.len() != n || start != units.len() {
        return Err(damaged("the number of file names does not match"));
    }
    Ok(out)
}

fn read_files(r: &mut Rd, items: &mut Vec<Item>) -> Result<()> {
    let n = r.count(1)?;
    *items = vec![Item::default(); n];
    let mut empty_stream = vec![false; n];
    let mut empty_file: Vec<bool> = Vec::new();
    let mut anti: Vec<bool> = Vec::new();
    let mut got_names = false;
    loop {
        let t = r.byte()?;
        if t == K_END {
            break;
        }
        let size = r.count(1)?;
        let data = r.take(size)?;
        let mut d = Rd::new(data);
        let n_empty = empty_stream.iter().filter(|x| **x).count();
        match t {
            K_EMPTY_STREAM => empty_stream = d.bits(n)?,
            K_EMPTY_FILE => empty_file = d.bits(n_empty)?,
            K_ANTI => anti = d.bits(n_empty)?,
            K_NAME => {
                if d.byte()? != 0 {
                    return Err(err("the archive keeps its names in a separate stream, which this version does not read"));
                }
                for (it, name) in items.iter_mut().zip(names(&data[1..], n)?) {
                    it.name = name;
                }
                got_names = true;
            }
            K_CTIME | K_ATIME | K_MTIME => {
                let def = d.defined(n)?;
                if d.byte()? != 0 {
                    return Err(err("the archive keeps file times in a separate stream, which this version does not read"));
                }
                for (it, def) in items.iter_mut().zip(def) {
                    if def {
                        let v = Some(d.u64()?);
                        match t {
                            K_CTIME => it.ctime = v,
                            K_ATIME => it.atime = v,
                            _ => it.mtime = v,
                        }
                    }
                }
            }
            K_ATTRIBUTES => {
                let def = d.defined(n)?;
                if d.byte()? != 0 {
                    return Err(err("the archive keeps attributes in a separate stream, which this version does not read"));
                }
                for (it, def) in items.iter_mut().zip(def) {
                    if def {
                        it.attrib = Some(d.u32()?);
                    }
                }
            }
            _ => {}
        }
        let _ = K_DUMMY;
    }
    if !got_names && n > 0 {
        return Err(damaged("file names are missing"));
    }
    let mut e = 0;
    for (k, it) in items.iter_mut().enumerate() {
        it.has_stream = !empty_stream[k];
        if !it.has_stream {
            let is_file = empty_file.get(e).copied().unwrap_or(false);
            it.anti = anti.get(e).copied().unwrap_or(false);
            it.is_dir = !is_file;
            e += 1;
        }
    }
    Ok(())
}

fn assign(h: &mut Header, s: &Streams) -> Result<()> {
    let mut folder = 0usize;
    let mut in_folder = 0usize;
    let mut sub = 0usize;
    let mut offset = 0u64;
    for it in h.items.iter_mut() {
        if !it.has_stream {
            continue;
        }
        while folder < h.folders.len() && in_folder >= h.folders[folder].subs {
            folder += 1;
            in_folder = 0;
            offset = 0;
        }
        if folder >= h.folders.len() || sub >= s.sub_sizes.len() {
            return Err(damaged("more files have data than the blocks hold"));
        }
        it.folder = Some(folder);
        it.offset = offset;
        it.size = s.sub_sizes[sub];
        it.crc = s.sub_crcs.get(sub).copied().flatten();
        offset += it.size;
        in_folder += 1;
        sub += 1;
    }
    if sub != s.sub_sizes.len() {
        return Err(damaged("the blocks hold more files than are listed"));
    }
    Ok(())
}

pub fn parse_header(b: &[u8]) -> Result<Header> {
    let mut r = Rd::new(b);
    if r.byte()? != K_HEADER {
        return Err(damaged("it does not start as a header"));
    }
    let mut h = Header::default();
    let mut s = Streams::default();
    let mut t = r.byte()?;
    if t == K_ARCHIVE_PROPERTIES {
        loop {
            if r.byte()? == 0 {
                break;
            }
            let len = r.count(1)?;
            r.take(len)?;
        }
        t = r.byte()?;
    }
    if t == K_ADDITIONAL_STREAMS {
        return Err(err("the archive has additional header streams, which this version does not read"));
    }
    if t == K_MAIN_STREAMS {
        s = read_streams(&mut r)?;
        t = r.byte()?;
    }
    if t == K_FILES_INFO {
        read_files(&mut r, &mut h.items)?;
        t = r.byte()?;
    }
    if t != K_END {
        return Err(damaged("unknown part in the header"));
    }
    h.pack_pos = s.pack_pos;
    h.pack_sizes = std::mem::take(&mut s.pack_sizes);
    h.pack_crcs = std::mem::take(&mut s.pack_crcs);
    h.folders = std::mem::take(&mut s.folders);
    assign(&mut h, &s)?;
    let _ = r.done();
    Ok(h)
}

pub fn parse_encoded(b: &[u8]) -> Result<Streams> {
    let mut r = Rd::new(b);
    if r.byte()? != K_ENCODED_HEADER {
        return Err(damaged("it does not start as an encoded header"));
    }
    let s = read_streams(&mut r)?;
    if s.folders.is_empty() {
        return Err(damaged("the encoded header has no block"));
    }
    Ok(s)
}

pub fn put_num(out: &mut Vec<u8>, v: u64) {
    let mut first = 0u8;
    let mut mask = 0x80u8;
    let mut i = 0;
    while i < 8 {
        if v < (1u64 << (7 * (i + 1))) {
            first |= (v >> (8 * i)) as u8;
            break;
        }
        first |= mask;
        mask >>= 1;
        i += 1;
    }
    out.push(first);
    for j in 0..i {
        out.push((v >> (8 * j)) as u8);
    }
}

fn put_bits(out: &mut Vec<u8>, bits: &[bool]) {
    let mut b = 0u8;
    for (i, x) in bits.iter().enumerate() {
        if *x {
            b |= 0x80 >> (i % 8);
        }
        if i % 8 == 7 {
            out.push(b);
            b = 0;
        }
    }
    if bits.len() % 8 != 0 {
        out.push(b);
    }
}

fn put_defined(out: &mut Vec<u8>, def: &[bool]) {
    if def.iter().all(|x| *x) {
        out.push(1);
    } else {
        out.push(0);
        put_bits(out, def);
    }
}

fn put_digests(out: &mut Vec<u8>, crcs: &[Option<u32>]) {
    put_defined(out, &crcs.iter().map(|c| c.is_some()).collect::<Vec<_>>());
    for c in crcs.iter().flatten() {
        out.extend_from_slice(&c.to_le_bytes());
    }
}

fn put_folder(out: &mut Vec<u8>, f: &Folder) {
    put_num(out, f.coders.len() as u64);
    for c in &f.coders {
        let complex = c.ins != 1 || c.outs != 1;
        let mut flags = c.id.len() as u8;
        if complex {
            flags |= 0x10;
        }
        if !c.props.is_empty() {
            flags |= 0x20;
        }
        out.push(flags);
        out.extend_from_slice(&c.id);
        if complex {
            put_num(out, c.ins as u64);
            put_num(out, c.outs as u64);
        }
        if !c.props.is_empty() {
            put_num(out, c.props.len() as u64);
            out.extend_from_slice(&c.props);
        }
    }
    for (i, o) in &f.binds {
        put_num(out, *i as u64);
        put_num(out, *o as u64);
    }
    if f.packed.len() > 1 {
        for p in &f.packed {
            put_num(out, *p as u64);
        }
    }
}

pub fn put_streams(out: &mut Vec<u8>, pack_pos: u64, pack_sizes: &[u64], pack_crcs: &[Option<u32>], folders: &[Folder], files: Option<&[&Item]>) {
    out.push(K_PACK_INFO);
    put_num(out, pack_pos);
    put_num(out, pack_sizes.len() as u64);
    out.push(K_SIZE);
    for s in pack_sizes {
        put_num(out, *s);
    }
    if pack_crcs.iter().any(|c| c.is_some()) {
        out.push(K_CRC);
        put_digests(out, pack_crcs);
    }
    out.push(K_END);
    out.push(K_UNPACK_INFO);
    out.push(K_FOLDER);
    put_num(out, folders.len() as u64);
    out.push(0);
    for f in folders {
        put_folder(out, f);
    }
    out.push(K_CODERS_UNPACK_SIZE);
    for f in folders {
        for u in &f.unpack {
            put_num(out, *u);
        }
    }
    if folders.iter().any(|f| f.crc.is_some()) {
        out.push(K_CRC);
        put_digests(out, &folders.iter().map(|f| f.crc).collect::<Vec<_>>());
    }
    out.push(K_END);
    if let Some(files) = files {
        out.push(K_SUBSTREAMS);
        if folders.iter().any(|f| f.subs != 1) {
            out.push(K_NUM_UNPACK_STREAM);
            for f in folders {
                put_num(out, f.subs as u64);
            }
        }
        let mut by_folder: Vec<Vec<&Item>> = vec![Vec::new(); folders.len()];
        let mut fi = 0usize;
        let mut left = folders.first().map(|f| f.subs).unwrap_or(0);
        for it in files.iter().filter(|i| i.has_stream) {
            while left == 0 && fi + 1 < folders.len() {
                fi += 1;
                left = folders[fi].subs;
            }
            by_folder[fi].push(it);
            left = left.saturating_sub(1);
        }
        if folders.iter().any(|f| f.subs > 1) {
            out.push(K_SIZE);
            for v in &by_folder {
                if v.len() > 1 {
                    for it in &v[..v.len() - 1] {
                        put_num(out, it.size);
                    }
                }
            }
        }
        let mut crcs: Vec<Option<u32>> = Vec::new();
        for (f, v) in folders.iter().zip(&by_folder) {
            if !(f.subs == 1 && f.crc.is_some()) {
                crcs.extend(v.iter().map(|it| it.crc));
            }
        }
        if crcs.iter().any(|c| c.is_some()) {
            out.push(K_CRC);
            put_digests(out, &crcs);
        }
        out.push(K_END);
    }
    out.push(K_END);
}

fn put_prop(out: &mut Vec<u8>, t: u8, body: &[u8]) {
    out.push(t);
    put_num(out, body.len() as u64);
    out.extend_from_slice(body);
}

fn put_times(out: &mut Vec<u8>, t: u8, items: &[&Item], get: impl Fn(&Item) -> Option<u64>) {
    let def: Vec<bool> = items.iter().map(|i| get(i).is_some()).collect();
    if !def.iter().any(|x| *x) {
        return;
    }
    let mut body = Vec::new();
    put_defined(&mut body, &def);
    body.push(0);
    for i in items {
        if let Some(v) = get(i) {
            body.extend_from_slice(&v.to_le_bytes());
        }
    }
    put_prop(out, t, &body);
}

pub fn build_header(pack_pos: u64, pack_sizes: &[u64], pack_crcs: &[Option<u32>], folders: &[Folder], items: &[&Item]) -> Vec<u8> {
    let mut out = vec![K_HEADER];
    if !folders.is_empty() {
        out.push(K_MAIN_STREAMS);
        put_streams(&mut out, pack_pos, pack_sizes, pack_crcs, folders, Some(items));
    }
    if !items.is_empty() {
        out.push(K_FILES_INFO);
        put_num(&mut out, items.len() as u64);
        let empty: Vec<bool> = items.iter().map(|i| !i.has_stream).collect();
        if empty.iter().any(|x| *x) {
            let mut b = Vec::new();
            put_bits(&mut b, &empty);
            put_prop(&mut out, K_EMPTY_STREAM, &b);
            let files: Vec<bool> = items.iter().filter(|i| !i.has_stream).map(|i| !i.is_dir).collect();
            if files.iter().any(|x| *x) {
                let mut b = Vec::new();
                put_bits(&mut b, &files);
                put_prop(&mut out, K_EMPTY_FILE, &b);
            }
        }
        let mut b = vec![0u8];
        for i in items {
            for u in i.name.encode_utf16() {
                b.extend_from_slice(&u.to_le_bytes());
            }
            b.extend_from_slice(&[0, 0]);
        }
        put_prop(&mut out, K_NAME, &b);
        put_times(&mut out, K_CTIME, items, |i| i.ctime);
        put_times(&mut out, K_ATIME, items, |i| i.atime);
        put_times(&mut out, K_MTIME, items, |i| i.mtime);
        let def: Vec<bool> = items.iter().map(|i| i.attrib.is_some()).collect();
        if def.iter().any(|x| *x) {
            let mut b = Vec::new();
            put_defined(&mut b, &def);
            b.push(0);
            for i in items {
                if let Some(a) = i.attrib {
                    b.extend_from_slice(&a.to_le_bytes());
                }
            }
            put_prop(&mut out, K_ATTRIBUTES, &b);
        }
        out.push(K_END);
    }
    out.push(K_END);
    out
}

pub fn header_for(h: &Header, folders: usize, keep_empty: &dyn Fn(&Item) -> bool) -> Vec<u8> {
    let items: Vec<&Item> = h.items.iter().filter(|i| match i.folder {
        Some(f) => f < folders,
        None => !i.has_stream && keep_empty(i),
    }).collect();
    let packs = h.folders[..folders].iter().map(|f| f.packed.len()).sum::<usize>();
    build_header(h.pack_pos, &h.pack_sizes[..packs], &h.pack_crcs[..packs.min(h.pack_crcs.len())], &h.folders[..folders], &items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_round_trip() {
        for v in [0u64, 1, 0x7f, 0x80, 0x3fff, 0x4000, 0x1f_ffff, 1 << 21, (1 << 56) - 1, 1 << 56, u64::MAX] {
            let mut b = Vec::new();
            put_num(&mut b, v);
            assert_eq!(Rd::new(&b).num().unwrap(), v, "{v:#x}");
        }
    }

    #[test]
    fn header_round_trip() {
        let lz = Coder { id: vec![0x21], ins: 1, outs: 1, props: vec![24] };
        let f0 = Folder { coders: vec![lz.clone()], packed: vec![0], unpack: vec![30], subs: 3, ..Default::default() };
        let f1 = Folder { coders: vec![lz], packed: vec![0], unpack: vec![7], crc: Some(9), subs: 1, ..Default::default() };
        let mk = |name: &str, has: bool, dir: bool, size: u64, crc: Option<u32>| Item {
            name: name.into(),
            has_stream: has,
            is_dir: dir,
            size,
            crc,
            mtime: Some(133_000_000_000_000_000),
            attrib: Some(0x20),
            ..Default::default()
        };
        let items = [mk("d", false, true, 0, None), mk("a", true, false, 10, Some(1)), mk("e", false, false, 0, None), mk("d/b", true, false, 15, Some(2)), mk("c", true, false, 5, None), mk("z", true, false, 7, Some(9))];
        let refs: Vec<&Item> = items.iter().collect();
        let b = build_header(5, &[100, 50], &[None, None], &[f0, f1], &refs);
        let h = parse_header(&b).unwrap();
        assert_eq!(h.items.len(), 6);
        assert_eq!(h.pack_pos, 5);
        assert_eq!(h.pack_sizes, vec![100, 50]);
        assert_eq!(h.folders[1].first_pack, 1);
        let got: Vec<(String, bool, bool, u64, Option<u32>, Option<usize>, u64)> = h.items.iter().map(|i| (i.name.clone(), i.has_stream, i.is_dir, i.size, i.crc, i.folder, i.offset)).collect();
        assert_eq!(
            got,
            vec![
                ("d".into(), false, true, 0, None, None, 0),
                ("a".into(), true, false, 10, Some(1), Some(0), 0),
                ("e".into(), false, false, 0, None, None, 0),
                ("d/b".into(), true, false, 15, Some(2), Some(0), 10),
                ("c".into(), true, false, 5, None, Some(0), 25),
                ("z".into(), true, false, 7, Some(9), Some(1), 0),
            ]
        );
        assert!(h.items.iter().all(|i| i.mtime == Some(133_000_000_000_000_000) && i.attrib == Some(0x20)));
        let cut = parse_header(&header_for(&h, 1, &|_| true)).unwrap();
        assert_eq!(cut.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), vec!["d", "a", "e", "d/b", "c"]);
        assert_eq!(cut.pack_sizes, vec![100]);
    }

    #[test]
    fn start_header_round_trip() {
        let b = build_start((0, 4), 1234, 56, 0xdead_beef);
        let s = parse_start(&b).unwrap();
        assert_eq!((s.next_off, s.next_size, s.next_crc, s.version), (1234, 56, 0xdead_beef, (0, 4)));
        let mut bad = b;
        bad[15] ^= 1;
        assert!(parse_start(&bad).is_err());
    }
}
