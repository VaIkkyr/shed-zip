use crate::index::{extra_field, Entry, Problem};
use crate::decode::{method_name, supported};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const CP437_HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

pub const PART_SUFFIX: &str = ".shedzip-part";
pub const JOURNAL_DIR: &str = ".shedzip";

fn cp437_high() -> &'static [char] {
    static TABLE: OnceLock<Vec<char>> = OnceLock::new();
    TABLE.get_or_init(|| CP437_HIGH.chars().collect())
}

pub fn decode_cp437(raw: &[u8]) -> String {
    let high = cp437_high();
    raw.iter().map(|&b| if b < 0x80 { b as char } else { high[(b - 0x80) as usize] }).collect()
}

pub fn decode_name(raw: &[u8], flags: u16, extras: &[u8]) -> String {
    if flags & 0x800 != 0 {
        return String::from_utf8_lossy(raw).into_owned();
    }
    if let Some(up) = extra_field(extras, 0x7075) {
        if up.len() >= 5 && up[0] == 1 && u32::from_le_bytes([up[1], up[2], up[3], up[4]]) == crc32fast::hash(raw) {
            return String::from_utf8_lossy(&up[5..]).into_owned();
        }
    }
    decode_cp437(raw)
}

fn reserved(part: &str) -> bool {
    let base = part.split('.').next().unwrap_or("").to_lowercase();
    if matches!(base.as_str(), "con" | "prn" | "aux" | "nul" | "conin$" | "conout$") {
        return true;
    }
    let c: Vec<char> = base.chars().collect();
    c.len() == 4 && (base.starts_with("com") || base.starts_with("lpt")) && (c[3].is_ascii_digit() || "¹²³".contains(c[3]))
}

pub fn windows_parts(name: &str) -> std::result::Result<Vec<String>, &'static str> {
    let n = name.replace('\\', "/");
    if n.starts_with('/') {
        return Err("starts at the root of a drive");
    }
    let b = n.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err("names a drive");
    }
    let parts: Vec<String> = n.split('/').filter(|p| !p.is_empty() && *p != ".").map(String::from).collect();
    if parts.is_empty() {
        return Err("has an empty name");
    }
    for p in &parts {
        if p == ".." {
            return Err("climbs out of the output folder (..)");
        }
        if p.chars().any(|c| "<>:\"|?*".contains(c) || (c as u32) < 0x20) {
            return Err("has a character Windows does not allow");
        }
        if p.ends_with('.') || p.ends_with(' ') {
            return Err("has a part ending in a dot or space");
        }
        if reserved(p) {
            return Err("uses a name Windows reserves");
        }
        if p.encode_utf16().count() > 255 {
            return Err("has a part longer than 255 characters");
        }
    }
    Ok(parts)
}

pub fn collisions<'a>(items: impl Iterator<Item = (&'a str, &'a [String], bool)>) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut files: HashMap<String, &str> = HashMap::new();
    let mut dirs: HashSet<String> = HashSet::new();
    for (name, parts, is_dir) in items.filter(|x| !x.1.is_empty()) {
        let key = parts.join("/").to_lowercase();
        for i in 1..parts.len() {
            dirs.insert(parts[..i].join("/").to_lowercase());
        }
        if is_dir {
            dirs.insert(key);
            continue;
        }
        if let Some(other) = files.get(&key) {
            problems.push(Problem::new("collision", name, &format!("lands on the same file as \"{other}\"")));
        } else {
            files.insert(key, name);
        }
    }
    for (key, name) in &files {
        if dirs.contains(key) {
            problems.push(Problem::new("collision", name, "is a file in one entry and a folder in another"));
        }
    }
    problems
}

pub fn find_collisions(entries: &[Entry]) -> Vec<Problem> {
    collisions(entries.iter().map(|e| (e.name.as_str(), e.parts.as_slice(), e.is_dir)))
}

pub fn safe_parts(name: &str) -> std::result::Result<Vec<String>, &'static str> {
    let parts = windows_parts(name)?;
    if parts[0].eq_ignore_ascii_case(JOURNAL_DIR) {
        return Err("uses the folder name S-Zip keeps its journal in");
    }
    if parts[parts.len() - 1].to_lowercase().ends_with(PART_SUFFIX) {
        return Err("ends in .shedzip-part, the name S-Zip gives files it is writing");
    }
    Ok(parts)
}

pub fn check_entries(entries: &mut [Entry]) -> Vec<Problem> {
    let mut problems = Vec::new();
    for e in entries.iter_mut() {
        match safe_parts(&e.name) {
            Err(why) => problems.push(Problem::new("name", &e.name, why)),
            Ok(parts) => e.parts = parts,
        }
        if crate::zipcrypt::encrypted(e) {
            if !problems.iter().any(|p: &Problem| p.kind == "encrypted") {
                problems.push(Problem::new("encrypted", &e.name, crate::rar::NEEDS_PASSWORD));
            }
            let m = crate::zipcrypt::inner_method(e);
            if !supported(m) {
                problems.push(Problem::new("method", &e.name, &format!("is compressed with {}, which this version cannot read", method_name(m))));
            }
        } else if !supported(e.method) {
            problems.push(Problem::new("method", &e.name, &format!("is compressed with {}, which this version cannot read", method_name(e.method))));
        } else if e.method == 0 && e.packed != e.size {
            problems.push(Problem::new("layout", &e.name, "is stored uncompressed but its two sizes differ"));
        }
        if e.is_dir && e.size > 0 {
            problems.push(Problem::new("layout", &e.name, "is a folder entry that carries data"));
        }
    }
    problems.extend(find_collisions(entries));
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cp437_table_is_complete() {
        assert_eq!(cp437_high().len(), 128);
        assert_eq!(decode_cp437(&[0x81, b'b', b'e', b'r']), "über");
    }

    #[test]
    fn unsafe_names_are_refused() {
        for bad in ["/etc/passwd", "\\x", "C:/x", "c:x", "a/../../b", "..", "a/con", "AUX.txt", "a/b ", "a/b.", "x<y", "a\u{1}b", "lpt1", "com\u{b9}.txt", ""] {
            assert!(windows_parts(bad).is_err(), "should refuse {bad:?}");
        }
        assert_eq!(windows_parts("a\\b/./c.txt").unwrap(), vec!["a", "b", "c.txt"]);
        assert_eq!(windows_parts("photos/").unwrap(), vec!["photos"]);
        assert_eq!(windows_parts("console.txt").unwrap(), vec!["console.txt"]);
        assert_eq!(windows_parts(".hidden/x..y").unwrap(), vec![".hidden", "x..y"]);
    }
}
