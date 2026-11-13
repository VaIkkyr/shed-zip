use crate::{err, Result};
use std::fs::File;
use std::io;
use std::os::windows::fs::FileExt;
use std::path::Path;

const SIG: &[u8] = b"Rar!\x1a\x07\x01\x00";
const NC: usize = 306;
const DCB: usize = 64;
const DCX: usize = 80;
const LDC: usize = 16;
const RC: usize = 44;
const BC: usize = 20;
const MAX_MATCH: u64 = 0x1001 + 3;
const MAX_FILTER: u64 = 0x40_0000;
const MIN_WINDOW: u64 = 0x4_0000;

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed: u64,
    pub data_start: u64,
    pub crc: Option<u32>,
    pub mtime: Option<u64>,
    pub attr: u32,
    pub method: u32,
    pub ver7: bool,
    pub solid: bool,
    pub window: u64,
    pub encrypted: bool,
    pub split: bool,
    pub link: bool,
}

pub struct Archive {
    pub entries: Vec<Entry>,
    pub solid: bool,
    pub volume: bool,
    pub size: u64,
}

fn read_at(f: &File, buf: &mut [u8], pos: u64) -> io::Result<usize> {
    let mut off = 0;
    while off < buf.len() {
        let n = f.seek_read(&mut buf[off..], pos + off as u64)?;
        if n == 0 {
            break;
        }
        off += n;
    }
    Ok(off)
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl Cur<'_> {
    fn v(&mut self) -> Result<u64> {
        let mut x = 0u64;
        for i in 0..10 {
            let c = *self.b.get(self.p).ok_or_else(|| err("a RAR header is cut short"))?;
            self.p += 1;
            x |= ((c & 0x7f) as u64) << (7 * i);
            if c & 0x80 == 0 {
                return Ok(x);
            }
        }
        Err(err("a RAR header number is too long"))
    }
    fn n(&mut self, k: usize) -> Result<&[u8]> {
        let s = self.b.get(self.p..self.p + k).ok_or_else(|| err("a RAR header is cut short"))?;
        self.p += k;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.n(4)?.try_into().unwrap()))
    }
}

pub fn is_rar5(path: &Path) -> bool {
    let Ok(f) = File::open(path) else { return false };
    let mut head = vec![0u8; 1 << 20];
    let n = read_at(&f, &mut head, 0).unwrap_or(0);
    find_sig(&head[..n]).is_some()
}

fn find_sig(b: &[u8]) -> Option<usize> {
    b.windows(SIG.len()).position(|w| w == SIG)
}

pub fn read(path: &Path) -> Result<Archive> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut head = vec![0u8; (1u64 << 20).min(size) as usize];
    read_at(&f, &mut head, 0)?;
    let mut pos = (find_sig(&head).ok_or_else(|| err("not a RAR 5 archive"))? + SIG.len()) as u64;
    let (mut entries, mut solid, mut volume) = (Vec::new(), false, false);
    loop {
        let mut pre = [0u8; 16];
        let got = read_at(&f, &mut pre, pos)?;
        if got < 7 {
            break;
        }
        let mut c = Cur { b: &pre[..got], p: 4 };
        let hsize = c.v()?;
        if hsize == 0 || hsize > (2 << 20) {
            return Err(err("a RAR header has an impossible size"));
        }
        let hstart = pos + 4;
        let body_at = pos + 4 + c.p as u64 - 4;
        let total = (c.p as u64 - 4) + hsize;
        let mut hb = vec![0u8; total as usize];
        if read_at(&f, &mut hb, hstart)? < hb.len() {
            return Err(err("the RAR archive is cut short"));
        }
        if crc32fast::hash(&hb) != u32::from_le_bytes(pre[..4].try_into().unwrap()) {
            return Err(err("a RAR header is damaged (its checksum does not match)"));
        }
        let _ = body_at;
        let mut c = Cur { b: &hb, p: (total - hsize) as usize };
        let kind = c.v()?;
        let flags = c.v()?;
        let extra = if flags & 1 != 0 { c.v()? } else { 0 };
        let data = if flags & 2 != 0 { c.v()? } else { 0 };
        let data_start = hstart + total;
        let end = hb.len() - extra as usize;
        match kind {
            1 => {
                let af = c.v()?;
                solid = af & 4 != 0;
                volume = af & 1 != 0;
            }
            2 => {
                let ff = c.v()?;
                let usize_ = c.v()?;
                let attr = c.v()? as u32;
                let mut mtime = if ff & 2 != 0 { Some(c.u32()? as u64 * 10_000_000 + 116_444_736_000_000_000) } else { None };
                let crc = if ff & 4 != 0 { Some(c.u32()?) } else { None };
                let ci = c.v()?;
                let _host = c.v()?;
                let nlen = c.v()? as usize;
                let name = String::from_utf8_lossy(c.n(nlen)?).replace('\\', "/");
                let ver = ci & 0x3f;
                let mut window = 0u64;
                if ff & 1 == 0 && ver <= 1 {
                    window = 0x20000u64 << ((ci >> 10) & if ver == 0 { 0x0f } else { 0x1f });
                    if ver == 1 {
                        window += window / 32 * ((ci >> 15) & 0x1f);
                    }
                }
                let ver7 = ver == 1 && ci & 0x10_0000 == 0;
                let (mut encrypted, mut link) = (false, false);
                let mut x = Cur { b: &hb[..], p: end };
                while x.p < hb.len() {
                    let rs = x.v()? as usize;
                    let at = x.p;
                    let rt = x.v()?;
                    match rt {
                        1 => encrypted = true,
                        3 => {
                            let tf = x.v()?;
                            if tf & 2 != 0 {
                                mtime = Some(if tf & 1 != 0 { x.u32()? as u64 * 10_000_000 + 116_444_736_000_000_000 } else { u64::from_le_bytes(x.n(8)?.try_into().unwrap()) });
                            }
                        }
                        5 => link = true,
                        _ => {}
                    }
                    x.p = at + rs;
                }
                if ver > 1 {
                    return Err(err(format!("\"{name}\" uses a RAR compression version S-Zip does not know")));
                }
                entries.push(Entry {
                    name,
                    is_dir: ff & 1 != 0,
                    size: if ff & 8 != 0 { u64::MAX } else { usize_ },
                    packed: data,
                    data_start,
                    crc,
                    mtime,
                    attr,
                    method: ((ci >> 7) & 7) as u32,
                    ver7,
                    solid: ci & 0x40 != 0,
                    window,
                    encrypted,
                    split: flags & 0x18 != 0,
                    link,
                });
            }
            4 => return Err(err("the RAR file list is encrypted")),
            5 => break,
            _ => {}
        }
        pos = data_start + data;
    }
    Ok(Archive { entries, solid, volume, size })
}

#[derive(Clone)]
struct Table {
    max: usize,
    len: [u32; 16],
    pos: [u32; 16],
    qbits: u32,
    qlen: Vec<u8>,
    qnum: Vec<u16>,
    num: Vec<u16>,
}

impl Table {
    fn new(lengths: &[u8], big: bool) -> Table {
        let size = lengths.len();
        let mut count = [0u32; 16];
        for &l in lengths {
            count[(l & 0xf) as usize] += 1;
        }
        count[0] = 0;
        let mut t = Table { max: size, len: [0; 16], pos: [0; 16], qbits: if big { 9 } else { 6 }, qlen: Vec::new(), qnum: Vec::new(), num: vec![0; size] };
        let mut upper = 0u32;
        for i in 1..16 {
            upper += count[i];
            t.len[i] = upper << (16 - i);
            upper *= 2;
            t.pos[i] = t.pos[i - 1] + count[i - 1];
        }
        let mut cp = t.pos;
        for (i, &l) in lengths.iter().enumerate() {
            let l = (l & 0xf) as usize;
            if l != 0 {
                t.num[cp[l] as usize] = i as u16;
                cp[l] += 1;
            }
        }
        let q = 1usize << t.qbits;
        t.qlen = vec![0; q];
        t.qnum = vec![0; q];
        let mut cur = 1usize;
        for code in 0..q {
            let field = (code as u32) << (16 - t.qbits);
            while cur < 16 && field >= t.len[cur] {
                cur += 1;
            }
            t.qlen[code] = cur as u8;
            let dist = (field - t.len[cur - 1]) >> (16 - cur);
            t.qnum[code] = if cur < 16 { t.num.get((t.pos[cur] + dist) as usize).copied().unwrap_or(0) } else { 0 };
        }
        t
    }
}

struct Bits<'a> {
    f: &'a File,
    from: u64,
    end: u64,
    buf: Vec<u8>,
    base: u64,
    have: usize,
    addr: usize,
    bit: u32,
}

const INBUF: usize = 4 << 20;

impl Bits<'_> {
    fn fill(&mut self) -> io::Result<()> {
        if self.addr + 64 < self.have || self.base + self.have as u64 >= self.end - self.from {
            return Ok(());
        }
        self.buf.copy_within(self.addr..self.have, 0);
        self.base += self.addr as u64;
        self.have -= self.addr;
        self.addr = 0;
        let want = (INBUF - self.have).min((self.end - self.from - self.base - self.have as u64) as usize);
        let n = read_at(self.f, &mut self.buf[self.have..self.have + want], self.from + self.base + self.have as u64)?;
        self.have += n;
        for b in &mut self.buf[self.have..self.have + 64] {
            *b = 0;
        }
        Ok(())
    }
    fn at(&self) -> u64 {
        self.base + self.addr as u64
    }
    fn get(&self) -> u32 {
        let b = &self.buf[self.addr..];
        ((((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32) >> (8 - self.bit)) & 0xffff
    }
    fn get32(&self) -> u32 {
        let b = &self.buf[self.addr..];
        (u32::from_be_bytes([b[0], b[1], b[2], b[3]]) << self.bit) | ((b[4] as u32) >> (8 - self.bit))
    }
    fn get64(&self) -> u64 {
        let b = &self.buf[self.addr..];
        (u64::from_be_bytes(b[..8].try_into().unwrap()) << self.bit) | ((b[8] as u64) >> (8 - self.bit))
    }
    fn add(&mut self, n: u32) {
        let n = n + self.bit;
        self.addr += (n >> 3) as usize;
        self.bit = n & 7;
    }
    fn decode(&mut self, t: &Table) -> usize {
        let field = self.get() & 0xfffe;
        if field < t.len[t.qbits as usize] {
            let code = (field >> (16 - t.qbits)) as usize;
            self.add(t.qlen[code] as u32);
            return t.qnum[code] as usize;
        }
        let mut bits = 15usize;
        for i in t.qbits as usize + 1..15 {
            if field < t.len[i] {
                bits = i;
                break;
            }
        }
        self.add(bits as u32);
        let dist = (field - t.len[bits - 1]) >> (16 - bits);
        let pos = (t.pos[bits] + dist) as usize;
        if pos >= t.max { t.num[0] as usize } else { t.num[pos] as usize }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Delta(u32),
    E8,
    E8E9,
    Arm,
}

#[derive(Clone, Copy)]
struct Filter {
    start: u64,
    len: u64,
    kind: Kind,
}

#[derive(Clone)]
struct Tables {
    raw: Vec<u8>,
    ld: Table,
    dd: Table,
    ldd: Table,
    rd: Table,
}

pub struct Decoder {
    window: Vec<u8>,
    total: u64,
    reset_at: u64,
    old: [u64; 4],
    last_len: u32,
    tables: Option<Tables>,
    ver7: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inside {
    pub at: u64,
    pub done: u64,
}

impl Decoder {
    pub fn save(&self, out: &mut dyn std::io::Write) -> Result<()> {
        let keep = self.w().min(self.total - self.reset_at);
        let mut h = Vec::with_capacity(128);
        h.extend_from_slice(b"SZR5");
        for v in [self.w(), self.total, self.reset_at, self.old[0], self.old[1], self.old[2], self.old[3], keep] {
            h.extend_from_slice(&v.to_le_bytes());
        }
        h.extend_from_slice(&self.last_len.to_le_bytes());
        h.push(self.ver7 as u8);
        let raw: &[u8] = self.tables.as_ref().map(|t| t.raw.as_slice()).unwrap_or(&[]);
        h.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        h.extend_from_slice(raw);
        out.write_all(&h)?;
        let w = self.w();
        let mut a = self.total - keep;
        while a < self.total {
            let i = (a % w) as usize;
            let n = ((self.total - a) as usize).min(self.window.len() - i);
            out.write_all(&self.window[i..i + n])?;
            a += n as u64;
        }
        Ok(())
    }

    pub fn load(r: &mut dyn std::io::Read) -> Result<Decoder> {
        let bad = || err("the saved RAR decoder state is damaged");
        let mut h = [0u8; 4 + 8 * 8 + 4 + 1 + 4];
        r.read_exact(&mut h).map_err(|_| bad())?;
        if &h[..4] != b"SZR5" {
            return Err(bad());
        }
        let n = |i: usize| u64::from_le_bytes(h[4 + i * 8..12 + i * 8].try_into().unwrap());
        let (w, total, reset_at, keep) = (n(0), n(1), n(2), n(7));
        let last_len = u32::from_le_bytes(h[68..72].try_into().unwrap());
        let ver7 = h[72] == 1;
        let rl = u32::from_le_bytes(h[73..77].try_into().unwrap()) as usize;
        if w > (8u64 << 30) || keep > w || rl > NC + DCX + LDC + RC {
            return Err(bad());
        }
        let mut raw = vec![0u8; rl];
        r.read_exact(&mut raw).map_err(|_| bad())?;
        let mut d = Decoder::new();
        d.window = vec![0u8; w as usize];
        let mut a = total - keep;
        while a < total {
            let i = (a % w) as usize;
            let k = ((total - a) as usize).min(w as usize - i);
            r.read_exact(&mut d.window[i..i + k]).map_err(|_| bad())?;
            a += k as u64;
        }
        d.total = total;
        d.reset_at = reset_at;
        d.old = [n(3), n(4), n(5), n(6)];
        d.last_len = last_len;
        d.ver7 = ver7;
        if rl > 0 {
            d.tables = Some(build(raw, if ver7 { DCX } else { DCB }));
        }
        Ok(d)
    }
}

pub trait Sink {
    fn put(&mut self, data: &[u8]) -> Result<()>;
}

struct Out<'a> {
    sink: &'a mut dyn Sink,
    file_start: u64,
    size: u64,
    done: u64,
}

impl Out<'_> {
    fn put(&mut self, data: &[u8]) -> Result<()> {
        let left = self.size.saturating_sub(self.done);
        let n = (data.len() as u64).min(left) as usize;
        if n > 0 {
            self.sink.put(&data[..n])?;
        }
        self.done += data.len() as u64;
        Ok(())
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder { window: Vec::new(), total: 0, reset_at: 0, old: [u64::MAX; 4], last_len: 0, tables: None, ver7: false }
    }

    fn reset(&mut self, window: u64) -> Result<()> {
        let w = window.max(MIN_WINDOW);
        if w > (8u64 << 30) {
            return Err(err("the RAR dictionary is larger than S-Zip allows (8 GB)"));
        }
        if self.window.len() as u64 != w {
            self.window = Vec::new();
            self.window.try_reserve_exact(w as usize).map_err(|_| err("not enough memory for the RAR dictionary"))?;
            self.window.resize(w as usize, 0);
        }
        self.reset_at = self.total;
        self.old = [u64::MAX; 4];
        self.last_len = 0;
        self.tables = None;
        Ok(())
    }

    fn w(&self) -> u64 {
        self.window.len() as u64
    }

    fn put_byte(&mut self, b: u8) {
        let w = self.w();
        self.window[(self.total % w) as usize] = b;
        self.total += 1;
    }

    fn copy(&mut self, len: u32, dist: u64) {
        let w = self.w();
        if dist == 0 || dist > w || dist > self.total - self.reset_at {
            for _ in 0..len {
                self.put_byte(0);
            }
            return;
        }
        let mut src = ((self.total - dist) % w) as usize;
        let mut dst = (self.total % w) as usize;
        let wl = w as usize;
        let l = len as usize;
        if src + l <= wl && dst + l <= wl && (dist as usize >= l) {
            self.window.copy_within(src..src + l, dst);
        } else {
            for _ in 0..l {
                self.window[dst] = self.window[src];
                src += 1;
                dst += 1;
                if src == wl {
                    src = 0;
                }
                if dst == wl {
                    dst = 0;
                }
            }
        }
        self.total += len as u64;
    }

    fn slice_out(&self, from: u64, to: u64, out: &mut Out) -> Result<()> {
        let w = self.w();
        let mut a = from;
        while a < to {
            let i = (a % w) as usize;
            let n = ((to - a) as usize).min(self.window.len() - i);
            out.put(&self.window[i..i + n])?;
            a += n as u64;
        }
        Ok(())
    }

    fn flush(&self, written: &mut u64, filters: &mut Vec<Filter>, out: &mut Out) -> Result<()> {
        while let Some(f) = filters.first().copied() {
            if f.start < *written {
                filters.remove(0);
                continue;
            }
            if f.start >= self.total {
                break;
            }
            if f.start + f.len > self.total {
                self.slice_out(*written, f.start, out)?;
                *written = f.start;
                return Ok(());
            }
            self.slice_out(*written, f.start, out)?;
            let mut mem = Vec::with_capacity(f.len as usize);
            let w = self.w();
            let mut a = f.start;
            while a < f.start + f.len {
                let i = (a % w) as usize;
                let n = ((f.start + f.len - a) as usize).min(self.window.len() - i);
                mem.extend_from_slice(&self.window[i..i + n]);
                a += n as u64;
            }
            let pos = (f.start - out.file_start) as u32;
            let done = apply(&mut mem, f.kind, pos);
            out.put(&done)?;
            *written = f.start + f.len;
            filters.remove(0);
        }
        self.slice_out(*written, self.total, out)?;
        *written = self.total;
        Ok(())
    }

    pub fn unpack(&mut self, f: &File, e: &Entry, sink: &mut dyn Sink) -> Result<()> {
        self.unpack_at(f, e, sink, None, u64::MAX, &mut |_, _| Ok(()))
    }

    pub fn unpack_at(&mut self, f: &File, e: &Entry, sink: &mut dyn Sink, from: Option<Inside>, every: u64, safe: &mut dyn FnMut(&Decoder, Inside) -> Result<()>) -> Result<()> {
        if from.is_none() && (!e.solid || self.window.is_empty()) {
            self.reset(e.window)?;
        }
        self.ver7 = e.ver7;
        let start_at = from.map(|i| i.at).unwrap_or(0);
        let done = from.map(|i| i.done).unwrap_or(0);
        let file_start = self.total - done;
        let mut out = Out { sink, file_start, size: e.size, done };
        let mut inp = Bits { f, from: e.data_start, end: e.data_start + e.packed, buf: vec![0u8; INBUF + 64], base: start_at, have: 0, addr: 0, bit: 0 };
        inp.fill()?;
        let mut filters: Vec<Filter> = Vec::new();
        let mut written = self.total;
        let mut last_safe = start_at;
        let damaged = |why: &str| err(format!("\"{}\" is damaged ({why})", e.name));
        let (mut bstart, mut bsize, mut bbits, mut last) = self.block(&mut inp).ok_or_else(|| damaged("a block header is broken"))?;
        if self.tables.is_none() {
            return Err(damaged("it has no Huffman tables"));
        }
        loop {
            inp.fill()?;
            let at = inp.at();
            if at > bstart + bsize - 1 || (at == bstart + bsize - 1 && inp.bit >= bbits) || bsize == 0 {
                if last {
                    break;
                }
                let edge = at + if inp.bit > 0 { 1 } else { 0 };
                if edge >= last_safe.saturating_add(every) {
                    self.flush(&mut written, &mut filters, &mut out)?;
                    if filters.is_empty() {
                        safe(self, Inside { at: edge, done: out.done })?;
                        last_safe = edge;
                    }
                }
                let b = self.block(&mut inp).ok_or_else(|| damaged("a block header is broken"))?;
                (bstart, bsize, bbits, last) = b;
                continue;
            }
            if at >= e.packed + 8 {
                return Err(damaged("its compressed data runs past its end"));
            }
            if self.total - written >= (self.w() / 2).min(UNPACK_WRITE) {
                self.flush(&mut written, &mut filters, &mut out)?;
            }
            let t = self.tables.as_ref().unwrap();
            let slot = inp.decode(&t.ld);
            if slot < 256 {
                self.put_byte(slot as u8);
                continue;
            }
            if slot >= 262 {
                let mut len = slot_len(&mut inp, (slot - 262) as u32);
                let ds = inp.decode(&self.tables.as_ref().unwrap().dd) as u32;
                let mut dist: u64 = 1;
                let dbits;
                if ds < 4 {
                    dbits = 0;
                    dist += ds as u64;
                } else {
                    dbits = ds / 2 - 1;
                    dist += ((2 | (ds & 1)) as u64) << dbits;
                }
                if dbits > 0 {
                    if dbits >= 4 {
                        if dbits > 4 {
                            if dbits > 36 {
                                dist += (inp.get64() >> (68 - dbits)) << 4;
                            } else {
                                dist += ((inp.get32() as u64) >> (36 - dbits)) << 4;
                            }
                            inp.add(dbits - 4);
                        }
                        dist += inp.decode(&self.tables.as_ref().unwrap().ldd) as u64;
                    } else {
                        dist += (inp.get() >> (16 - dbits)) as u64;
                        inp.add(dbits);
                    }
                }
                if dist > 0x100 {
                    len += 1;
                    if dist > 0x2000 {
                        len += 1;
                        if dist > 0x40000 {
                            len += 1;
                        }
                    }
                }
                self.old = [dist, self.old[0], self.old[1], self.old[2]];
                self.last_len = len;
                self.copy(len, dist);
                continue;
            }
            if slot == 256 {
                let start = filter_data(&mut inp) as u64;
                let mut len = filter_data(&mut inp) as u64;
                if len > MAX_FILTER {
                    len = 0;
                }
                let ty = inp.get() >> 13;
                inp.add(3);
                let kind = match ty {
                    0 => {
                        let ch = (inp.get() >> 11) + 1;
                        inp.add(5);
                        Some(Kind::Delta(ch))
                    }
                    1 => Some(Kind::E8),
                    2 => Some(Kind::E8E9),
                    3 => Some(Kind::Arm),
                    _ => None,
                };
                if let (Some(kind), true) = (kind, len > 0) {
                    filters.push(Filter { start: self.total + start, len, kind });
                    filters.sort_by_key(|f| f.start);
                }
                continue;
            }
            if slot == 257 {
                if self.last_len != 0 {
                    let d = self.old[0];
                    self.copy(self.last_len, d);
                }
                continue;
            }
            let n = slot - 258;
            let dist = self.old[n];
            for i in (1..=n).rev() {
                self.old[i] = self.old[i - 1];
            }
            self.old[0] = dist;
            let ls = inp.decode(&self.tables.as_ref().unwrap().rd) as u32;
            let len = slot_len(&mut inp, ls);
            self.last_len = len;
            self.copy(len, dist);
        }
        self.flush(&mut written, &mut filters, &mut out)?;
        if out.done < e.size && e.size != u64::MAX {
            return Err(damaged("it unpacks to less than its size"));
        }
        Ok(())
    }

    fn block(&mut self, inp: &mut Bits) -> Option<(u64, u64, u32, bool)> {
        inp.fill().ok()?;
        let pad = (8 - inp.bit) & 7;
        inp.add(pad);
        let flags = (inp.get() >> 8) as u8;
        inp.add(8);
        let count = ((flags >> 3) & 3) as u32 + 1;
        if count == 4 {
            return None;
        }
        let check = (inp.get() >> 8) as u8;
        inp.add(8);
        let mut size = 0u32;
        for i in 0..count {
            size += (inp.get() >> 8) << (i * 8);
            inp.add(8);
        }
        let sum = 0x5a ^ flags ^ size as u8 ^ (size >> 8) as u8 ^ (size >> 16) as u8;
        if sum != check {
            return None;
        }
        let start = inp.at();
        if flags & 0x80 != 0 {
            self.read_tables(inp)?;
        }
        Some((start, size as u64, (flags & 7) as u32 + 1, flags & 0x40 != 0))
    }

    fn read_tables(&mut self, inp: &mut Bits) -> Option<()> {
        let mut bl = [0u8; BC];
        let mut i = 0;
        while i < BC {
            let l = (inp.get() >> 12) as u8;
            inp.add(4);
            if l == 15 {
                let z = (inp.get() >> 12) as usize;
                inp.add(4);
                if z == 0 {
                    bl[i] = 15;
                    i += 1;
                } else {
                    let mut n = z + 2;
                    while n > 0 && i < BC {
                        bl[i] = 0;
                        i += 1;
                        n -= 1;
                    }
                }
            } else {
                bl[i] = l;
                i += 1;
            }
        }
        let bd = Table::new(&bl, false);
        let dcodes = if self.ver7 { DCX } else { DCB };
        let size = NC + dcodes + LDC + RC;
        let mut tab = vec![0u8; size];
        let mut i = 0;
        while i < size {
            inp.fill().ok()?;
            let n = inp.decode(&bd);
            if n < 16 {
                tab[i] = n as u8;
                i += 1;
            } else if n < 18 {
                let c = if n == 16 {
                    let c = (inp.get() >> 13) + 3;
                    inp.add(3);
                    c
                } else {
                    let c = (inp.get() >> 9) + 11;
                    inp.add(7);
                    c
                };
                if i == 0 {
                    return None;
                }
                for _ in 0..c {
                    if i >= size {
                        break;
                    }
                    tab[i] = tab[i - 1];
                    i += 1;
                }
            } else {
                let c = if n == 18 {
                    let c = (inp.get() >> 13) + 3;
                    inp.add(3);
                    c
                } else {
                    let c = (inp.get() >> 9) + 11;
                    inp.add(7);
                    c
                };
                for _ in 0..c {
                    if i >= size {
                        break;
                    }
                    tab[i] = 0;
                    i += 1;
                }
            }
        }
        self.tables = Some(build(tab, dcodes));
        Some(())
    }
}

const UNPACK_WRITE: u64 = 0x40_0000;

fn build(raw: Vec<u8>, dcodes: usize) -> Tables {
    let ld = Table::new(&raw[..NC], true);
    let dd = Table::new(&raw[NC..NC + dcodes], false);
    let ldd = Table::new(&raw[NC + dcodes..NC + dcodes + LDC], false);
    let rd = Table::new(&raw[NC + dcodes + LDC..NC + dcodes + LDC + RC], false);
    Tables { raw, ld, dd, ldd, rd }
}

fn slot_len(inp: &mut Bits, slot: u32) -> u32 {
    if slot < 8 {
        return 2 + slot;
    }
    let lbits = slot / 4 - 1;
    let mut len = 2 + ((4 | (slot & 3)) << lbits);
    len += inp.get() >> (16 - lbits);
    inp.add(lbits);
    len
}

fn filter_data(inp: &mut Bits) -> u32 {
    let n = (inp.get() >> 14) + 1;
    inp.add(2);
    let mut d = 0u32;
    for i in 0..n {
        d = d.wrapping_add((inp.get() >> 8) << (i * 8));
        inp.add(8);
    }
    d
}

fn apply(data: &mut [u8], kind: Kind, file_pos: u32) -> Vec<u8> {
    match kind {
        Kind::E8 | Kind::E8E9 => {
            let size: u32 = 0x100_0000;
            let n = data.len();
            let mut cur = 0usize;
            while cur + 4 < n {
                let b = data[cur];
                cur += 1;
                if b == 0xe8 || (kind == Kind::E8E9 && b == 0xe9) {
                    let off = (cur as u32).wrapping_add(file_pos) % size;
                    let addr = u32::from_le_bytes(data[cur..cur + 4].try_into().unwrap());
                    if addr & 0x8000_0000 != 0 {
                        if addr.wrapping_add(off) & 0x8000_0000 == 0 {
                            data[cur..cur + 4].copy_from_slice(&addr.wrapping_add(size).to_le_bytes());
                        }
                    } else if addr.wrapping_sub(size) & 0x8000_0000 != 0 {
                        data[cur..cur + 4].copy_from_slice(&addr.wrapping_sub(off).to_le_bytes());
                    }
                    cur += 4;
                }
            }
            data.to_vec()
        }
        Kind::Arm => {
            let mut cur = 0usize;
            while cur + 3 < data.len() {
                if data[cur + 3] == 0xeb {
                    let mut off = data[cur] as u32 | (data[cur + 1] as u32) << 8 | (data[cur + 2] as u32) << 16;
                    off = off.wrapping_sub(file_pos.wrapping_add(cur as u32) / 4);
                    data[cur] = off as u8;
                    data[cur + 1] = (off >> 8) as u8;
                    data[cur + 2] = (off >> 16) as u8;
                }
                cur += 4;
            }
            data.to_vec()
        }
        Kind::Delta(ch) => {
            let n = data.len();
            let mut dst = vec![0u8; n];
            let mut src = 0usize;
            for c in 0..ch as usize {
                let mut prev = 0u8;
                let mut d = c;
                while d < n {
                    prev = prev.wrapping_sub(data[src]);
                    dst[d] = prev;
                    src += 1;
                    d += ch as usize;
                }
            }
            dst
        }
    }
}

pub fn store(f: &File, e: &Entry, sink: &mut dyn Sink) -> Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < e.packed {
        let n = (buf.len() as u64).min(e.packed - at) as usize;
        if read_at(f, &mut buf[..n], e.data_start + at)? < n {
            return Err(err(format!("\"{}\" is cut short", e.name)));
        }
        sink.put(&buf[..n])?;
        at += n as u64;
    }
    Ok(())
}

struct FileSink {
    f: File,
    crc: crc32fast::Hasher,
    n: u64,
}

impl Sink for FileSink {
    fn put(&mut self, data: &[u8]) -> Result<()> {
        use std::io::Write;
        self.f.write_all(data)?;
        self.crc.update(data);
        self.n += data.len() as u64;
        Ok(())
    }
}

pub fn extract_all(path: &Path, out: &Path) -> Result<u64> {
    let pause: Option<usize> = std::env::var("SHEDZIP_TEST_RAR5_PAUSE").ok().and_then(|v| v.parse().ok());
    let every: u64 = std::env::var("SHEDZIP_TEST_RAR5_EVERY").ok().and_then(|v| v.parse().ok()).unwrap_or(u64::MAX);
    let a = read(path)?;
    let f = File::open(path)?;
    let mut dec = Decoder::new();
    let (mut n, mut seen) = (0, 0usize);
    let mut k = 0;
    let mut from: Option<Inside> = None;
    while k < a.entries.len() {
        let e = &a.entries[k];
        let t = out.join(&e.name);
        if e.is_dir {
            std::fs::create_dir_all(&t)?;
            k += 1;
            continue;
        }
        if e.encrypted || e.split || e.link {
            return Err(err(format!("\"{}\" is encrypted, split or a link", e.name)));
        }
        if let Some(p) = t.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut s = match from {
            Some(i) => {
                let file = std::fs::OpenOptions::new().read(true).write(true).open(&t)?;
                file.set_len(i.done)?;
                let mut crc = crc32fast::Hasher::new();
                crc.update(&std::fs::read(&t)?);
                let mut file = file;
                use std::io::Seek;
                file.seek(std::io::SeekFrom::End(0))?;
                FileSink { f: file, crc, n: i.done }
            }
            None => FileSink { f: File::create(&t)?, crc: crc32fast::Hasher::new(), n: 0 },
        };
        let mut saved: Option<(Vec<u8>, Inside)> = None;
        let r = if e.method == 0 {
            store(&f, e, &mut s)
        } else {
            dec.unpack_at(&f, e, &mut s, from.take(), every, &mut |d, i| {
                seen += 1;
                if Some(seen) == pause {
                    let mut b = Vec::new();
                    d.save(&mut b)?;
                    saved = Some((b, i));
                    return Err(err("paused"));
                }
                Ok(())
            })
        };
        if let Some((b, i)) = saved {
            drop(s);
            dec = Decoder::load(&mut &b[..])?;
            from = Some(i);
            continue;
        }
        r?;
        if s.n != e.size || e.crc.is_some_and(|c| c != s.crc.clone().finalize()) {
            return Err(err(format!("\"{}\" failed its check ({} of {} bytes)", e.name, s.n, e.size)));
        }
        n += 1;
        k += 1;
    }
    if pause.is_some_and(|p| p > seen) {
        return Err(err(format!("only {seen} safe points")));
    }
    Ok(n)
}