use std::path::{Path, PathBuf};

pub struct Set {
    pub first: PathBuf,
    pub base: String,
    pub kind: &'static str,
    pub parts: bool,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn set_of(p: &Path) -> Option<Set> {
    let name = p.file_name()?.to_string_lossy().into_owned();
    let low = name.to_ascii_lowercase();
    let dir = p.parent()?;
    if let Some(stem) = low.strip_suffix(".rar") {
        if let Some(i) = stem.rfind(".part") {
            let d = &stem[i + 5..];
            if digits(d) {
                let first = dir.join(format!("{}.part{:0w$}.rar", &name[..i], 1, w = d.len()));
                return Some(Set { first, base: name[..i].to_string(), kind: "rar", parts: true });
            }
        }
        let base = name[..stem.len()].to_string();
        let parts = p.with_extension("r00").exists();
        return Some(Set { first: p.to_path_buf(), base, kind: "rar", parts });
    }
    let (stem, ext) = low.rsplit_once('.')?;
    if ext.len() == 3 && digits(ext) {
        for (inner, kind) in [(".7z", "7z"), (".zip", "zip"), (".szip", "szip")] {
            if let Some(b) = stem.strip_suffix(inner) {
                let first = dir.join(format!("{}.{:03}", &name[..stem.len()], 1));
                return Some(Set { first, base: name[..b.len()].to_string(), kind, parts: true });
            }
        }
        return None;
    }
    if ext.len() == 3 && ext.starts_with('r') && digits(&ext[1..]) {
        let first = dir.join(format!("{}.rar", &name[..stem.len()]));
        return Some(Set { first, base: name[..stem.len()].to_string(), kind: "rar", parts: true });
    }
    let kind = match ext {
        "zip" => "zip",
        "szip" => "szip",
        "7z" => "7z",
        _ => return None,
    };
    Some(Set { first: p.to_path_buf(), base: name[..stem.len()].to_string(), kind, parts: false })
}
