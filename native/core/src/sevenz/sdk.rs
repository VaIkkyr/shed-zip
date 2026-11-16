use lzma_sdk_sys as sdk;
use std::io::{self, Read};

enum Dec {
    One(Box<sdk::CLzmaDec>),
    Two(Box<sdk::CLzma2Dec>),
}

pub struct SdkReader<R> {
    inner: R,
    dec: Dec,
    alloc: sdk::Allocator,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    eof: bool,
    left: u64,
    end: bool,
}

fn refused(r: i32) -> io::Error {
    io::Error::other(if r == 2 { "not enough memory for the LZMA dictionary".to_string() } else { format!("the LZMA settings cannot be read ({r})") })
}

impl<R: Read> SdkReader<R> {
    pub fn lzma(inner: R, props: &[u8], size: u64) -> io::Result<Self> {
        let alloc = sdk::Allocator::default();
        let mut d: Box<sdk::CLzmaDec> = Box::new(unsafe { std::mem::zeroed() });
        let r = unsafe { sdk::LzmaDec_Allocate(&mut *d, props.as_ptr(), props.len() as u32, alloc.as_ref()) };
        if r != 0 {
            return Err(refused(r));
        }
        unsafe { sdk::LzmaDec_Init(&mut *d) };
        Ok(Self::with(inner, Dec::One(d), alloc, size))
    }

    pub fn lzma2(inner: R, prop: u8, size: u64) -> io::Result<Self> {
        let alloc = sdk::Allocator::default();
        let mut d: Box<sdk::CLzma2Dec> = Box::new(unsafe { std::mem::zeroed() });
        let r = unsafe { sdk::Lzma2Dec_Allocate(&mut *d, prop, alloc.as_ref()) };
        if r != 0 {
            return Err(refused(r));
        }
        unsafe { sdk::Lzma2Dec_Init(&mut *d) };
        Ok(Self::with(inner, Dec::Two(d), alloc, size))
    }

    fn with(inner: R, dec: Dec, alloc: sdk::Allocator, size: u64) -> Self {
        SdkReader { inner, dec, alloc, buf: vec![0u8; 1 << 20], pos: 0, len: 0, eof: false, left: size, end: false }
    }
}

impl<R: Read> Read for SdkReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.left == 0 || self.end {
            return Ok(0);
        }
        let want = (out.len() as u64).min(self.left) as usize;
        loop {
            if self.pos == self.len && !self.eof {
                self.len = self.inner.read(&mut self.buf)?;
                self.pos = 0;
                self.eof = self.len == 0;
            }
            let mut dl = want;
            let mut sl = self.len - self.pos;
            let mut st = sdk::ELzmaStatus::LZMA_STATUS_NOT_SPECIFIED;
            let src = unsafe { self.buf.as_ptr().add(self.pos) };
            let fin = sdk::ELzmaFinishMode::LZMA_FINISH_ANY;
            let r = unsafe {
                match &mut self.dec {
                    Dec::One(d) => sdk::LzmaDec_DecodeToBuf(&mut **d, out.as_mut_ptr(), &mut dl, src, &mut sl, fin, &mut st),
                    Dec::Two(d) => sdk::Lzma2Dec_DecodeToBuf(&mut **d, out.as_mut_ptr(), &mut dl, src, &mut sl, fin, &mut st),
                }
            };
            self.pos += sl;
            if r != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the compressed data is damaged (LZMA error {r})")));
            }
            self.left -= dl as u64;
            if st == sdk::ELzmaStatus::LZMA_STATUS_FINISHED_WITH_MARK {
                self.end = true;
            }
            if dl > 0 {
                return Ok(dl);
            }
            if self.end {
                return Ok(0);
            }
            if sl == 0 && (self.eof || self.pos < self.len) {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the compressed data ends early"));
            }
        }
    }
}

impl<R> Drop for SdkReader<R> {
    fn drop(&mut self) {
        unsafe {
            match &mut self.dec {
                Dec::One(d) => sdk::LzmaDec_Free(&mut **d, self.alloc.as_ref()),
                Dec::Two(d) => sdk::LzmaDec_Free(&mut d.decoder, self.alloc.as_ref()),
            }
        }
    }
}
