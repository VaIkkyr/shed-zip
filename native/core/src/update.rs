use crate::{err, Result};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const HOST: &str = "api.github.com";
const LATEST: &str = "/repos/VaIkkyr/shed-zip/releases/latest";
pub const PAGE: &str = "https://github.com/VaIkkyr/shed-zip/releases/latest";
const EVERY_SECS: u64 = 24 * 60 * 60;
const STATE: &str = "update.json";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Handle(*mut core::ffi::c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0) };
        }
    }
}

fn get(host: &str, path: &str) -> Result<(u32, Vec<u8>)> {
    use windows_sys::Win32::Networking::WinHttp::*;
    let fail = |what: &str| err(format!("could not reach GitHub ({what}, error {})", std::io::Error::last_os_error()));
    let agent = wide("S-Zip");
    let s = Handle(unsafe { WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, std::ptr::null(), std::ptr::null(), 0) });
    if s.0.is_null() {
        return Err(fail("open"));
    }
    unsafe { WinHttpSetTimeouts(s.0, 5000, 5000, 5000, 5000) };
    let h = wide(host);
    let c = Handle(unsafe { WinHttpConnect(s.0, h.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0) });
    if c.0.is_null() {
        return Err(fail("connect"));
    }
    let (verb, obj) = (wide("GET"), wide(path));
    let r = Handle(unsafe { WinHttpOpenRequest(c.0, verb.as_ptr(), obj.as_ptr(), std::ptr::null(), std::ptr::null(), std::ptr::null(), WINHTTP_FLAG_SECURE) });
    if r.0.is_null() {
        return Err(fail("request"));
    }
    let headers: Vec<u16> = "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n".encode_utf16().collect();
    if unsafe { WinHttpSendRequest(r.0, headers.as_ptr(), headers.len() as u32, std::ptr::null(), 0, 0, 0) } == 0 {
        return Err(fail("send"));
    }
    if unsafe { WinHttpReceiveResponse(r.0, std::ptr::null_mut()) } == 0 {
        return Err(fail("answer"));
    }
    let mut code = 0u32;
    let mut size = 4u32;
    if unsafe { WinHttpQueryHeaders(r.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, std::ptr::null(), &mut code as *mut u32 as *mut _, &mut size, std::ptr::null_mut()) } == 0 {
        return Err(fail("status"));
    }
    let mut body = Vec::new();
    loop {
        let mut n = 0u32;
        if unsafe { WinHttpQueryDataAvailable(r.0, &mut n) } == 0 {
            return Err(fail("read"));
        }
        if n == 0 {
            break;
        }
        let at = body.len();
        body.resize(at + n as usize, 0);
        let mut got = 0u32;
        if unsafe { WinHttpReadData(r.0, body[at..].as_mut_ptr() as *mut _, n, &mut got) } == 0 {
            return Err(fail("read"));
        }
        body.truncate(at + got as usize);
        if body.len() > 4 << 20 {
            return Err(err("GitHub's answer was too long"));
        }
    }
    Ok((code, body))
}

pub fn latest() -> Result<String> {
    latest_of(LATEST)
}

pub fn latest_from(repo: &str) -> Result<String> {
    latest_of(&format!("/repos/{repo}/releases/latest"))
}

fn latest_of(path: &str) -> Result<String> {
    let (code, body) = get(HOST, path)?;
    if code != 200 {
        return Err(err(format!("GitHub answered {code}")));
    }
    let v: serde_json::Value = serde_json::from_slice(&body).map_err(|e| err(format!("GitHub's answer was not readable ({e})")))?;
    let tag = v.get("tag_name").and_then(|t| t.as_str()).ok_or_else(|| err("GitHub's answer had no version"))?;
    Ok(tag.trim_start_matches(['v', 'V']).to_string())
}

fn parts(v: &str) -> Option<Vec<u64>> {
    v.trim().trim_start_matches(['v', 'V']).split('.').map(|p| p.parse().ok()).collect()
}

pub fn newer(current: &str, latest: &str) -> bool {
    match (parts(current), parts(latest)) {
        (Some(mut a), Some(mut b)) => {
            let n = a.len().max(b.len());
            a.resize(n, 0);
            b.resize(n, 0);
            b > a
        }
        _ => false,
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn check(current: &str, state_dir: &Path) -> Option<String> {
    let file = state_dir.join(STATE);
    let saved: Option<serde_json::Value> = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let checked = saved.as_ref().and_then(|s| s.get("checked")).and_then(|c| c.as_u64()).unwrap_or(0);
    let known = saved.as_ref().and_then(|s| s.get("latest")).and_then(|l| l.as_str()).map(str::to_string);
    let latest = if now().saturating_sub(checked) < EVERY_SECS {
        known
    } else {
        match latest() {
            Ok(v) => {
                let _ = std::fs::create_dir_all(state_dir);
                let _ = std::fs::write(&file, serde_json::json!({ "checked": now(), "latest": v }).to_string());
                Some(v)
            }
            Err(_) => known,
        }
    };
    latest.filter(|l| newer(current, l))
}
