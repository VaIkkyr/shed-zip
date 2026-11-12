use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

pub const BATCH: usize = 0;
pub const CREATE: usize = 1;
pub const DECODE: usize = 2;
pub const FLUSH: usize = 3;
pub const RENAME: usize = 4;
pub const RECORD: usize = 5;
pub const SEAL: usize = 6;
pub const REOPEN: usize = 7;
pub const BIG_READ: usize = 8;
pub const BIG_DECODE: usize = 9;
pub const BIG_WRITE: usize = 10;
pub const BIG_CHECKPOINT: usize = 11;
pub const FREE: usize = 12;
pub const SLOWEST: usize = 13;
const N: usize = 14;
const NAMES: [&str; N] = [
    "extract batches (wall)",
    "  create files (threads)",
    "  decode + write (threads)",
    "  flush each file (threads)",
    "  rename + flush name (threads)",
    "cut: run record",
    "cut: new end, flush, truncate",
    "cut: reopen archive",
    "big file: read",
    "big file: decode",
    "big file: write",
    "big file: checkpoint",
    "free space checks",
    "slowest file in each batch (wall)",
];

pub static ON: AtomicBool = AtomicBool::new(false);
static NS: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
static COUNT: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];

pub fn on() -> bool {
    ON.load(Relaxed)
}

pub fn time<T>(slot: usize, f: impl FnOnce() -> T) -> T {
    if !on() {
        return f();
    }
    let t = Instant::now();
    let r = f();
    NS[slot].fetch_add(t.elapsed().as_nanos() as u64, Relaxed);
    COUNT[slot].fetch_add(1, Relaxed);
    r
}

pub fn report(wall: Duration) -> String {
    let mut s = format!("{:<34} {:>9.1} s\n", "total (wall)", wall.as_secs_f64());
    for i in 0..N {
        let c = COUNT[i].load(Relaxed);
        if c == 0 {
            continue;
        }
        let secs = NS[i].load(Relaxed) as f64 / 1e9;
        s.push_str(&format!("{:<34} {:>9.1} s  {:>8} times  {:>8.2} ms each\n", NAMES[i], secs, c, secs * 1000.0 / c as f64));
    }
    s
}

pub fn add(slot: usize, d: Duration) {
    if on() {
        NS[slot].fetch_add(d.as_nanos() as u64, Relaxed);
        COUNT[slot].fetch_add(1, Relaxed);
    }
}