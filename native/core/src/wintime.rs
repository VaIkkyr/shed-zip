use crate::index::Mtime;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::System::Time::{SystemTimeToFileTime, TzSpecificLocalTimeToSystemTime};

const EPOCH_DIFF: u64 = 116_444_736_000_000_000;

fn from_filetime(ft: u64) -> Option<SystemTime> {
    if ft < EPOCH_DIFF {
        return None;
    }
    Some(UNIX_EPOCH + Duration::from_nanos((ft - EPOCH_DIFF).saturating_mul(100)))
}

fn from_dos(time: u16, date: u16) -> Option<SystemTime> {
    let month = (date >> 5) & 0x0f;
    let day = date & 0x1f;
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let local = SYSTEMTIME {
        wYear: ((date >> 9) & 0x7f) + 1980,
        wMonth: month,
        wDayOfWeek: 0,
        wDay: day,
        wHour: time >> 11,
        wMinute: (time >> 5) & 0x3f,
        wSecond: ((time & 0x1f) * 2).min(59),
        wMilliseconds: 0,
    };
    let mut utc = SYSTEMTIME { wYear: 0, wMonth: 0, wDayOfWeek: 0, wDay: 0, wHour: 0, wMinute: 0, wSecond: 0, wMilliseconds: 0 };
    let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    unsafe {
        if TzSpecificLocalTimeToSystemTime(std::ptr::null(), &local, &mut utc) == 0 {
            return None;
        }
        if SystemTimeToFileTime(&utc, &mut ft) == 0 {
            return None;
        }
    }
    from_filetime(((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64)
}

pub fn dos_from_filetime(ft: u64) -> (u16, u16) {
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let f = FILETIME { dwLowDateTime: ft as u32, dwHighDateTime: (ft >> 32) as u32 };
    let zero = SYSTEMTIME { wYear: 0, wMonth: 0, wDayOfWeek: 0, wDay: 0, wHour: 0, wMinute: 0, wSecond: 0, wMilliseconds: 0 };
    let (mut utc, mut local) = (zero, zero);
    let ok = unsafe { FileTimeToSystemTime(&f, &mut utc) != 0 && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0 };
    if !ok || local.wYear < 1980 {
        return (0, (1 << 5) | 1);
    }
    if local.wYear > 2107 {
        return ((23 << 11) | (59 << 5) | 29, (127 << 9) | (12 << 5) | 31);
    }
    let time = (local.wHour << 11) | (local.wMinute << 5) | (local.wSecond / 2);
    let date = ((local.wYear - 1980) << 9) | (local.wMonth << 5) | local.wDay;
    (time, date)
}

pub fn system_time(m: Mtime) -> Option<SystemTime> {
    match m {
        Mtime::FileTime(ft) => from_filetime(ft),
        Mtime::Unix(s) if s >= 0 => Some(UNIX_EPOCH + Duration::from_secs(s as u64)),
        Mtime::Unix(s) => UNIX_EPOCH.checked_sub(Duration::from_secs(s.unsigned_abs())),
        Mtime::Dos { time, date } => from_dos(time, date),
    }
}
