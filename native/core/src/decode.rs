use crate::index::{Entry, RangeReader};
use crate::{err, Result};
use flate2::{Decompress, FlushDecompress, Status};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::os::windows::fs::FileExt;

pub const STORED: u16 = 0;
pub const DEFLATE: u16 = 8;
pub const ZSTD: u16 = 93;

pub fn supported(method: u16) -> bool {
    matches!(method, STORED | DEFLATE | ZSTD)
}

pub fn method_name(method: u16) -> String {
    match method {
        0 => "stored".into(),
        1 => "shrink".into(),
        6 => "implode".into(),
        8 => "deflate".into(),
        9 => "deflate64".into(),
        12 => "bzip2".into(),
        14 => "lzma".into(),
        93 => "zstd".into(),
        95 => "xz".into(),
        96 => "jpeg".into(),
        97 => "wavpack".into(),
        98 => "ppmd".into(),
        99 => "aes".into(),
        m => format!("method {m}"),
    }
}

const STREAM_BUF: usize = 1 << 20;
const SMALL_PACKED: u64 = 4 << 20;
const SMALL_SIZE: u64 = 16 << 20;

pub struct Scratch {
    stream: Vec<u8>,
    input: Vec<u8>,
    output: Vec<u8>,
    inflate: Decompress,
    zstd: Option<zstd::bulk::Decompressor<'static>>,
}

impl Default for Scratch {
    fn default() -> Self {
        Scratch {
            stream: vec![0u8; STREAM_BUF],
            input: Vec::new(),
            output: Vec::new(),
            inflate: Decompress::new(false),
            zstd: None,
        }
    }
}

fn damaged(e: &Entry, why: impl std::fmt::Display) -> crate::Error {
    err(format!("\"{}\" is damaged ({why})", e.name))
}

fn too_big(e: &Entry) -> crate::Error {
    err(format!("\"{}\" comes out larger than the archive says (damaged archive)", e.name))
}

fn check(e: &Entry, total: u64, crc: u32) -> Result<()> {
    if total != e.size {
        return Err(err(format!("\"{}\" came out {} bytes, the archive says {} (damaged archive)", e.name, total, e.size)));
    }
    if crc != e.crc {
        return Err(err(format!("\"{}\" failed its CRC check (damaged archive)", e.name)));
    }
    Ok(())
}

fn room(v: &mut Vec<u8>, len: usize) -> &mut [u8] {
    if v.len() < len {
        v.resize(len, 0);
    }
    &mut v[..len]
}

fn read_exact_at(file: &File, buf: &mut [u8], mut pos: u64) -> std::io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = file.seek_read(&mut buf[off..], pos)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "the archive ended in the middle of an entry"));
        }
        off += n;
        pos += n as u64;
    }
    Ok(())
}

fn decode_small(file: &File, e: &Entry, out: &mut dyn Write, s: &mut Scratch) -> Result<()> {
    let packed = e.packed as usize;
    let size = e.size as usize;
    read_exact_at(file, room(&mut s.input, packed), e.data_start)?;
    let input = &s.input[..packed];
    let data: &[u8] = match e.method {
        STORED => input,
        DEFLATE => {
            let dest = room(&mut s.output, size + 1);
            s.inflate.reset(false);
            let status = s.inflate.decompress(input, dest, FlushDecompress::Finish).map_err(|x| damaged(e, x))?;
            let n = s.inflate.total_out() as usize;
            if n > size {
                return Err(too_big(e));
            }
            if status != Status::StreamEnd {
                return Err(damaged(e, "the compressed data ends early"));
            }
            &s.output[..n]
        }
        ZSTD => {
            if s.zstd.is_none() {
                let mut d = zstd::bulk::Decompressor::new()?;
                d.window_log_max(31)?;
                s.zstd = Some(d);
            }
            let d = s.zstd.as_mut().unwrap();
            let dest = room(&mut s.output, size + 1);
            let n = d.decompress_to_buffer(input, dest).map_err(|x| damaged(e, x))?;
            if n > size {
                return Err(too_big(e));
            }
            &s.output[..n]
        }
        m => return Err(err(format!("\"{}\" is compressed with {}, which this version cannot read", e.name, method_name(m)))),
    };
    check(e, data.len() as u64, crc32fast::hash(data))?;
    out.write_all(data)?;
    Ok(())
}

fn pump(e: &Entry, src: &mut dyn Read, out: &mut dyn Write, buf: &mut [u8]) -> Result<()> {
    let mut crc = crc32fast::Hasher::new();
    let mut total = 0u64;
    loop {
        let n = match src.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(x) if x.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(x) => return Err(damaged(e, x)),
        };
        total += n as u64;
        if total > e.size {
            return Err(too_big(e));
        }
        crc.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    check(e, total, crc.finalize())
}

pub fn decode_to(file: &File, e: &Entry, out: &mut dyn Write, s: &mut Scratch) -> Result<()> {
    if e.packed == 0 {
        return check(e, 0, 0);
    }
    if e.packed <= SMALL_PACKED && e.size <= SMALL_SIZE {
        return decode_small(file, e, out, s);
    }
    let range = BufReader::with_capacity(STREAM_BUF, RangeReader::new(file, e.data_start, e.packed));
    match e.method {
        STORED => pump(e, &mut { range }, out, &mut s.stream),
        DEFLATE => pump(e, &mut flate2::bufread::DeflateDecoder::new(range), out, &mut s.stream),
        ZSTD => {
            let mut d = zstd::stream::read::Decoder::with_buffer(range)?;
            d.window_log_max(31)?;
            pump(e, &mut d, out, &mut s.stream)
        }
        m => Err(err(format!("\"{}\" is compressed with {}, which this version cannot read", e.name, method_name(m)))),
    }
}
