use crate::index::{Entry, SIG_EOCD, SIG_Z64_EOCD, SIG_Z64_LOC};

pub fn force_zip64() -> bool {
    std::env::var("SHEDZIP_TEST_FORCE_ZIP64").as_deref() == Ok("1")
}

fn needs_zip64(count: u64, cd_len: u64, cd_offset: u64, force: bool) -> bool {
    if count == 0 {
        return cd_offset >= 0xffff_ffff;
    }
    force || count >= 0xffff || cd_len >= 0xffff_ffff || cd_offset >= 0xffff_ffff
}

pub fn tail_length(raw_len: u64, count: u64, cd_offset: u64, comment_len: u64) -> u64 {
    raw_len + if needs_zip64(count, raw_len, cd_offset, force_zip64()) { 56 + 20 } else { 0 } + 22 + comment_len
}

pub fn build_tail<'a>(raws: impl Iterator<Item = &'a [u8]>, cd_offset: u64, comment: &[u8]) -> Vec<u8> {
    let force = force_zip64();
    let mut out: Vec<u8> = Vec::new();
    let mut count = 0u64;
    for r in raws {
        out.extend_from_slice(r);
        count += 1;
    }
    let cd_len = out.len() as u64;
    let z64 = needs_zip64(count, cd_len, cd_offset, force);
    if z64 {
        out.extend_from_slice(&SIG_Z64_EOCD.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&SIG_Z64_LOC.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(cd_offset + cd_len).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    let shown_count = if z64 && (force || count >= 0xffff) { 0xffff } else { count as u16 };
    out.extend_from_slice(&SIG_EOCD.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&shown_count.to_le_bytes());
    out.extend_from_slice(&shown_count.to_le_bytes());
    out.extend_from_slice(&(if z64 && (force || cd_len >= 0xffff_ffff) { 0xffff_ffff } else { cd_len as u32 }).to_le_bytes());
    out.extend_from_slice(&(if z64 && (force || cd_offset >= 0xffff_ffff) { 0xffff_ffff } else { cd_offset as u32 }).to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

pub fn with_offset(e: &Entry, new_lho: u64) -> Vec<u8> {
    let raw = &e.raw;
    let nlen = u16::from_le_bytes([raw[28], raw[29]]) as usize;
    let xlen = u16::from_le_bytes([raw[30], raw[31]]) as usize;
    let clen = u16::from_le_bytes([raw[32], raw[33]]) as usize;
    let mut head = raw[..46].to_vec();
    let name = &raw[46..46 + nlen];
    let extra = &raw[46 + nlen..46 + nlen + xlen];
    let comment = &raw[46 + nlen + xlen..46 + nlen + xlen + clen];
    let mut others: Vec<u8> = Vec::new();
    let mut x = 0;
    while x + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[x], extra[x + 1]]);
        let size = u16::from_le_bytes([extra[x + 2], extra[x + 3]]) as usize;
        if x + 4 + size > extra.len() {
            break;
        }
        if id != 0x0001 {
            others.extend_from_slice(&extra[x..x + 4 + size]);
        }
        x += 4 + size;
    }
    let mut z: Vec<u64> = Vec::new();
    if u32::from_le_bytes([head[24], head[25], head[26], head[27]]) == 0xffff_ffff {
        z.push(e.size);
    }
    if u32::from_le_bytes([head[20], head[21], head[22], head[23]]) == 0xffff_ffff {
        z.push(e.packed);
    }
    if new_lho >= 0xffff_ffff {
        z.push(new_lho);
        head[42..46].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    } else {
        head[42..46].copy_from_slice(&(new_lho as u32).to_le_bytes());
    }
    head[34..36].copy_from_slice(&0u16.to_le_bytes());
    let mut extras: Vec<u8> = Vec::new();
    if !z.is_empty() {
        extras.extend_from_slice(&1u16.to_le_bytes());
        extras.extend_from_slice(&((8 * z.len()) as u16).to_le_bytes());
        for v in &z {
            extras.extend_from_slice(&v.to_le_bytes());
        }
    }
    extras.extend_from_slice(&others);
    head[30..32].copy_from_slice(&(extras.len() as u16).to_le_bytes());
    let mut out = head;
    out.extend_from_slice(name);
    out.extend_from_slice(&extras);
    out.extend_from_slice(comment);
    out
}
