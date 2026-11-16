pub mod any;
pub mod crash;
pub mod decode;
pub mod extract;
pub mod fast;
pub mod fsx;
pub mod index;
pub mod inplace;
pub mod journal;
pub mod names;
pub mod ondemand;
pub mod pack;
pub mod packmove;
pub mod plan;
pub mod prof;
pub mod rar;
pub mod rar5;
pub mod rar5run;
pub mod rar5x;
pub mod sets;
pub mod sevenz;
pub mod update;
pub mod stream;
pub mod wintime;
pub mod zblock;
pub mod zipcrypt;
pub mod zipwrite;

use std::fmt;

#[derive(Debug, Clone)]
pub struct Error(pub String);

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(e.to_string())
    }
}

pub fn err(msg: impl Into<String>) -> Error {
    Error(msg.into())
}

pub fn human_bytes(n: u64) -> String {
    const KB: f64 = 1024.0;
    let n = n as f64;
    if n >= KB * KB * KB {
        format!("{:.2} GB", n / (KB * KB * KB))
    } else if n >= KB * KB {
        format!("{:.1} MB", n / (KB * KB))
    } else if n >= KB {
        format!("{:.0} KB", n / KB)
    } else {
        format!("{} B", n)
    }
}
