use crate::{err, Result};
use std::ffi::{c_char, c_void, CStr};
use std::sync::OnceLock;

extern "C" {
    fn szip_zstd_layout_ok() -> i32;
    fn szip_zstd_state_size() -> usize;
    fn szip_zstd_save(d: *const c_void, out: *mut u8);
    fn szip_zstd_load(d: *mut c_void, inp: *const u8);
    fn szip_zstd_create() -> *mut c_void;
    fn szip_zstd_free(d: *mut c_void);
    fn szip_zstd_begin(d: *mut c_void) -> usize;
    fn szip_zstd_block(d: *mut c_void, dst: *mut u8, cap: usize, src: *const u8, n: usize) -> usize;
    fn szip_zstd_insert(d: *mut c_void, p: *const u8, n: usize) -> usize;
    fn szip_zstd_is_error(r: usize) -> u32;
    fn szip_zstd_error(r: usize) -> *const c_char;
}

pub const MAGIC: u32 = 0xFD2F_B528;
pub const MAX_WINDOW: u64 = 512 << 20;
const BLOCK_MAX: usize = 128 << 10;
const ROOM: usize = 2 * BLOCK_MAX + 128;

pub fn available() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| unsafe { szip_zstd_layout_ok() } == 1)
}

pub fn state_size() -> usize {
    unsafe { szip_zstd_state_size() }
}

pub fn is_skippable(magic: u32) -> bool {
    magic & 0xFFFF_FFF0 == 0x184D_2A50
}

pub struct FrameHeader {
    pub len: usize,
    pub window: u64,
    pub checksum: bool,
    pub dict: bool,
}

pub fn frame_header(b: &[u8]) -> Option<FrameHeader> {
    if b.len() < 6 || u32::from_le_bytes(b[0..4].try_into().ok()?) != MAGIC {
        return None;
    }
    let fhd = b[4];
    let single = (fhd >> 5) & 1 == 1;
    let dict_len = [0usize, 1, 2, 4][(fhd & 3) as usize];
    let fcs_len = [if single { 1 } else { 0 }, 2, 4, 8][(fhd >> 6) as usize];
    let len = 5 + if single { 0 } else { 1 } + dict_len + fcs_len;
    if b.len() < len {
        return None;
    }
    let mut window = 0u64;
    if !single {
        let wd = b[5];
        let log = 10 + (wd >> 3) as u32;
        let base = 1u64 << log;
        window = base + (base / 8) * (wd & 7) as u64;
    }
    let dict_at = 5 + if single { 0 } else { 1 };
    let dict = b[dict_at..dict_at + dict_len].iter().any(|&x| x != 0);
    if single {
        let at = dict_at + dict_len;
        let f = &b[at..at + fcs_len];
        window = match fcs_len {
            1 => f[0] as u64,
            2 => u16::from_le_bytes([f[0], f[1]]) as u64 + 256,
            4 => u32::from_le_bytes(f.try_into().ok()?) as u64,
            _ => u64::from_le_bytes(f.try_into().ok()?),
        };
    }
    Some(FrameHeader { len, window, checksum: (fhd >> 2) & 1 == 1, dict })
}

pub struct BlockHeader {
    pub last: bool,
    pub kind: u8,
    pub size: usize,
}

impl BlockHeader {
    pub fn read(b: &[u8]) -> BlockHeader {
        let v = b[0] as u32 | (b[1] as u32) << 8 | (b[2] as u32) << 16;
        BlockHeader { last: v & 1 == 1, kind: ((v >> 1) & 3) as u8, size: (v >> 3) as usize }
    }

    pub fn packed(&self) -> usize {
        if self.kind == 1 { 1 } else { self.size }
    }
}

fn check(r: usize) -> Result<usize> {
    if unsafe { szip_zstd_is_error(r) } != 0 {
        let name = unsafe { CStr::from_ptr(szip_zstd_error(r)) }.to_string_lossy().into_owned();
        return Err(err(name));
    }
    Ok(r)
}

pub struct Blocks {
    d: *mut c_void,
    bufs: [Vec<u8>; 2],
    cur: usize,
    pos: usize,
    taken: usize,
    window: usize,
}

impl Drop for Blocks {
    fn drop(&mut self) {
        unsafe { szip_zstd_free(self.d) }
    }
}

impl Blocks {
    pub fn new() -> Result<Blocks> {
        if !available() {
            return Err(err("this build cannot pause zstd mid-frame"));
        }
        let d = unsafe { szip_zstd_create() };
        if d.is_null() {
            return Err(err("out of memory for the zstd decoder"));
        }
        Ok(Blocks { d, bufs: [Vec::new(), Vec::new()], cur: 0, pos: 0, taken: 0, window: 0 })
    }

    fn size_for(&mut self, window: u64) -> Result<()> {
        if window > MAX_WINDOW {
            return Err(err(format!("a zstd window of {} bytes is too large to pause mid-frame", window)));
        }
        self.window = window as usize;
        let cap = self.window.max(4 << 20) + 2 * ROOM;
        for b in self.bufs.iter_mut() {
            if b.len() < cap {
                b.resize(cap, 0);
            }
        }
        Ok(())
    }

    pub fn begin_frame(&mut self, h: &FrameHeader) -> Result<()> {
        if h.dict {
            return Err(err("the zstd data needs a dictionary"));
        }
        self.size_for(h.window)?;
        check(unsafe { szip_zstd_begin(self.d) })?;
        Ok(())
    }

    pub fn restore(window: u64, state: &[u8], history: &[u8]) -> Result<Blocks> {
        if state.len() != state_size() {
            return Err(err("the saved zstd state has the wrong size"));
        }
        let mut b = Blocks::new()?;
        b.size_for(window)?;
        check(unsafe { szip_zstd_begin(b.d) })?;
        let h = history.len().min(b.window);
        let tail = &history[history.len() - h..];
        b.bufs[0][..h].copy_from_slice(tail);
        if h > 0 {
            check(unsafe { szip_zstd_insert(b.d, b.bufs[0].as_ptr(), h) })?;
        }
        unsafe { szip_zstd_load(b.d, state.as_ptr()) };
        b.cur = 0;
        b.pos = h;
        b.taken = h;
        Ok(b)
    }

    pub fn save(&self) -> Vec<u8> {
        let mut s = vec![0u8; state_size()];
        unsafe { szip_zstd_save(self.d, s.as_mut_ptr()) };
        s
    }

    pub fn window(&self) -> usize {
        self.window
    }

    fn room(&mut self) {
        if self.pos + ROOM > self.bufs[self.cur].len() {
            self.cur ^= 1;
            self.pos = 0;
            self.taken = 0;
        }
    }

    pub fn block(&mut self, h: &BlockHeader, content: &[u8]) -> Result<()> {
        if h.size > BLOCK_MAX {
            return Err(err("a zstd block is larger than the format allows"));
        }
        self.room();
        let buf = &mut self.bufs[self.cur];
        let at = self.pos;
        let n = match h.kind {
            0 => {
                buf[at..at + content.len()].copy_from_slice(content);
                check(unsafe { szip_zstd_insert(self.d, buf.as_ptr().add(at), content.len()) })?
            }
            1 => {
                buf[at..at + h.size].fill(content[0]);
                check(unsafe { szip_zstd_insert(self.d, buf.as_ptr().add(at), h.size) })?
            }
            2 => check(unsafe { szip_zstd_block(self.d, buf.as_mut_ptr().add(at), buf.len() - at, content.as_ptr(), content.len()) })?,
            _ => return Err(err("a zstd block has a reserved type")),
        };
        self.pos += n;
        Ok(())
    }

    pub fn take(&mut self) -> &[u8] {
        let s = &self.bufs[self.cur][self.taken..self.pos];
        self.taken = self.pos;
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(n: usize, seed: u64) -> Vec<u8> {
        let vocab: Vec<&[u8]> = vec![b"track ", b"chunk ", b"geo ", b"mesh ", b"texture ", b"car ", b"road ", b"0x1F ", b"lod2 ", b"\n", b"shader ", b"normal ", b"alpha "];
        let mut x = seed | 1;
        let mut out = Vec::with_capacity(n + 16);
        while out.len() < n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let w = vocab[(x % vocab.len() as u64) as usize];
            out.extend_from_slice(w);
            if x % 97 == 0 {
                let back = (x as usize >> 8) % out.len().max(1);
                let take = ((x >> 20) % 200) as usize;
                let from = out.len() - back.min(out.len());
                let piece: Vec<u8> = out[from..(from + take).min(out.len())].to_vec();
                out.extend_from_slice(&piece);
            }
            if x % 501 == 0 {
                let r = (x >> 3) as u8;
                out.extend(std::iter::repeat_n(r, 3000));
            }
        }
        out.truncate(n);
        out
    }

    fn frames(data: &[u8], level: i32, window_log: u32, ldm: bool) -> Vec<u8> {
        use zstd::stream::raw::{CParameter, Encoder, Operation, OutBuffer, InBuffer};
        let mut e = Encoder::new(level).unwrap();
        e.set_parameter(CParameter::WindowLog(window_log)).unwrap();
        e.set_parameter(CParameter::EnableLongDistanceMatching(ldm)).unwrap();
        e.set_parameter(CParameter::ChecksumFlag(true)).unwrap();
        let mut out = vec![0u8; data.len() + (1 << 20)];
        let mut ob = OutBuffer::around(&mut out[..]);
        let mut ib = InBuffer::around(data);
        while ib.pos() < data.len() {
            e.run(&mut ib, &mut ob).unwrap();
        }
        while e.finish(&mut ob, true).unwrap() != 0 {}
        let n = ob.pos();
        out.truncate(n);
        out
    }

    fn decode_pausing(src: &[u8], every: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut pos = 0usize;
        let mut dec: Option<Blocks> = None;
        let mut window = 0u64;
        let mut seen = 0usize;
        while pos < src.len() {
            let magic = u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap());
            if is_skippable(magic) {
                pos += 8 + u32::from_le_bytes(src[pos + 4..pos + 8].try_into().unwrap()) as usize;
                continue;
            }
            let fh = frame_header(&src[pos..]).unwrap();
            window = fh.window;
            let mut d = Blocks::new().unwrap();
            d.begin_frame(&fh).unwrap();
            dec = Some(d);
            pos += fh.len;
            loop {
                let bh = BlockHeader::read(&src[pos..pos + 3]);
                pos += 3;
                let content = &src[pos..pos + bh.packed()];
                pos += bh.packed();
                let d = dec.as_mut().unwrap();
                d.block(&bh, content).unwrap();
                out.extend_from_slice(d.take());
                seen += 1;
                if bh.last {
                    break;
                }
                if seen % every == 0 {
                    let state = dec.as_ref().unwrap().save();
                    dec = None;
                    dec = Some(Blocks::restore(window, &state, &out).unwrap());
                }
            }
            if fh.checksum {
                pos += 4;
            }
        }
        let _ = window;
        out
    }

    #[test]
    fn pausing_at_every_block_gives_the_same_bytes() {
        assert!(available(), "the C side and the zstd library disagree on the decoder layout");
        let data = words(6 << 20, 7);
        for (level, wlog, ldm) in [(1, 10, false), (3, 17, false), (9, 20, false), (19, 23, false), (3, 27, true), (-5, 16, false)] {
            let packed = frames(&data, level, wlog, ldm);
            for every in [1, 3, 17] {
                let back = decode_pausing(&packed, every);
                assert!(back == data, "level {level} window 2^{wlog} ldm {ldm} pausing every {every} blocks: output differs");
            }
        }
    }

    #[test]
    fn many_frames_raw_and_rle_blocks() {
        let mut data = words(1 << 20, 3);
        data.extend(std::iter::repeat_n(0u8, 700_000));
        let mut noise = vec![0u8; 900_000];
        let mut x = 99u64;
        for b in noise.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        data.extend_from_slice(&noise);
        let mut packed = Vec::new();
        for piece in data.chunks(300_000) {
            packed.extend(frames(piece, 5, 18, false));
            packed.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 1, 2, 3]);
        }
        assert!(decode_pausing(&packed, 1) == data);
    }

    #[test]
    fn a_damaged_block_is_an_error_not_a_crash() {
        let data = words(2 << 20, 5);
        let mut packed = frames(&data, 3, 20, false);
        let mid = packed.len() / 2;
        for b in &mut packed[mid..mid + 64] {
            *b ^= 0xA5;
        }
        let r = std::panic::catch_unwind(|| decode_pausing(&packed, 2));
        assert!(r.is_err() || r.unwrap() != data);
    }
}
