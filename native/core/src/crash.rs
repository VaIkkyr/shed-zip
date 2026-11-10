use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::OnceLock;

static POINTS: AtomicU64 = AtomicU64::new(0);
static SNAPSHOTS: AtomicU64 = AtomicU64::new(0);

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn crash_at() -> u64 {
    static AT: OnceLock<u64> = OnceLock::new();
    *AT.get_or_init(|| std::env::var("SHEDZIP_TEST_CRASH_AT").ok().and_then(|v| v.parse().ok()).unwrap_or(0))
}

pub fn crash_point(name: &str, archive: Option<&Path>) {
    if name == "sealed-recorded" {
        static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
        if let (Some(dir), Some(a)) = (DIR.get_or_init(|| env_path("SHEDZIP_TEST_SNAPSHOT_DIR")), archive) {
            let k = SNAPSHOTS.fetch_add(1, SeqCst) + 1;
            let ext = a.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_else(|| "zip".into());
            let _ = fs::copy(a, dir.join(format!("{k:04}.{ext}")));
        }
    }
    let at = crash_at();
    if at == 0 {
        return;
    }
    if POINTS.fetch_add(1, SeqCst) + 1 == at {
        eprintln!("CRASH {name}");
        std::process::exit(99);
    }
}

pub fn observe_archive(archive: &Path) {
    static LOG: OnceLock<Option<PathBuf>> = OnceLock::new();
    let Some(log) = LOG.get_or_init(|| env_path("SHEDZIP_TEST_ALLOC_LOG")) else { return };
    let size = fs::metadata(archive).map(|m| m.len()).unwrap_or(0);
    let allocated = crate::fsx::allocated(archive).unwrap_or(0);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(log) {
        let _ = writeln!(f, "{{\"size\":{size},\"allocated\":{allocated}}}");
    }
}
