#![allow(non_snake_case)]

use std::cell::RefCell;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::SeqCst};
use windows::core::{implement, IUnknown, Interface, Ref, BOOL, GUID, HRESULT, PCWSTR, PSTR, PWSTR};
use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_FAIL, E_INVALIDARG, E_NOTIMPL, E_POINTER, HINSTANCE, HMODULE, HWND, S_FALSE, S_OK};
use windows::Win32::System::Com::{IClassFactory, IClassFactory_Impl, IDataObject, DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL};
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::Ole::{ReleaseStgMedium, CF_HDROP};
use windows::Win32::System::Registry::HKEY;
use windows::Win32::UI::Shell::Common::ITEMIDLIST;
use windows::Win32::UI::Shell::{DragQueryFileW, IContextMenu, IContextMenu_Impl, IShellExtInit, IShellExtInit_Impl, ShellExecuteW, CMF_DEFAULTONLY, CMINVOKECOMMANDINFO, HDROP};
use windows::Win32::UI::WindowsAndMessaging::{CreatePopupMenu, InsertMenuItemW, HMENU, MENUITEMINFOW, MFT_SEPARATOR, MFT_STRING, MIIM_FTYPE, MIIM_ID, MIIM_STRING, MIIM_SUBMENU, SW_SHOWNORMAL};

pub const CLSID_MENU: GUID = GUID::from_u128(0x7e3b1c2a_5d4f_4a8e_9b61_2c0f7d3a9e51);

static MODULE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static LIVE: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Pick(PathBuf),
    Run { action: &'static str, archive: PathBuf, sources: Vec<PathBuf> },
    Open(PathBuf),
    AddDialog(Vec<PathBuf>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuItem {
    pub label: String,
    pub action: Option<Action>,
}

fn item(label: String, action: Action) -> MenuItem {
    MenuItem { label, action: Some(action) }
}

fn separator() -> MenuItem {
    MenuItem { label: String::new(), action: None }
}

#[path = "../../core/src/sets.rs"]
mod sets;

fn selection_sets(files: &[PathBuf]) -> Option<Vec<sets::Set>> {
    let mut found: Vec<sets::Set> = Vec::new();
    for f in files {
        let s = sets::set_of(f)?;
        if !found.iter().any(|prev| prev.first.as_os_str().eq_ignore_ascii_case(s.first.as_os_str())) {
            found.push(s);
        }
    }
    found.retain(|s| s.first.is_file());
    (!found.is_empty()).then_some(found)
}
fn short(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.len() > 40 {
        format!("{}...", chars[..37].iter().collect::<String>())
    } else {
        name.to_string()
    }
}

pub fn add_target(files: &[PathBuf], ext: &str) -> Option<PathBuf> {
    let first = files.first()?;
    let dir = first.parent()?.to_path_buf();
    let base = if files.len() == 1 {
        if first.is_dir() { first.file_name()?.to_string_lossy().into_owned() } else { first.file_stem()?.to_string_lossy().into_owned() }
    } else {
        dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "Archive".into())
    };
    let mut target = dir.join(format!("{base}.{ext}"));
    let mut n = 2;
    while target.exists() || dir.join(format!("{}.shedzip-pack", target.file_name()?.to_string_lossy())).exists() {
        target = dir.join(format!("{base} ({n}).{ext}"));
        n += 1;
        if n > 999 {
            return None;
        }
    }
    Some(target)
}

pub fn items_for(files: &[PathBuf]) -> Vec<MenuItem> {
    if files.is_empty() {
        return Vec::new();
    }
    let mut v = Vec::new();
    let sets = selection_sets(files).unwrap_or_default();
    if sets.len() > 1 {
        let n = sets.len();
        let firsts: Vec<PathBuf> = sets.iter().map(|s| s.first.clone()).collect();
        let run = |action: &'static str| Action::Run { action, archive: firsts[0].clone(), sources: firsts.clone() };
        if sets.iter().any(|s| s.kind != "rar" || s.parts) {
            v.push(item(format!("Extract {n} archives to their own folders, freeing space"), run("extract-each")));
        }
        v.push(item(format!("Extract {n} archives to their own folders"), run("x-each")));
        v.push(separator());
        v.push(item(format!("Test {n} archives"), run("test-each")));
        v.push(separator());
    }
    if let Some(set) = (sets.len() == 1).then(|| sets.into_iter().next()).flatten() {
        let kind = set.kind;
        let zip = set.first.clone();
        let name = short(&set.base);
        let run = |action: &'static str| Action::Run { action, archive: zip.clone(), sources: Vec::new() };
        v.push(item("Open in S-Zip".into(), Action::Open(zip.clone())));
        if kind != "rar" {
            v.push(item("Extract files...".into(), Action::Pick(zip.clone())));
        }
        if kind != "rar" || set.parts {
            v.push(item(format!("Extract to \"{name}\\\", freeing space"), run("extract")));
        }
        v.push(item(format!("Extract to \"{name}\\\""), run("x")));
        v.push(separator());
        if kind != "rar" {
            v.push(item("Check free space".into(), run("plan")));
        }
        v.push(item("Test archive".into(), run("test")));
        v.push(separator());
    }
    v.push(item("Add to archive...".into(), Action::AddDialog(files.to_vec())));
    if let Some(target) = add_target(files, "szip") {
        let name = short(&target.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
        v.push(item(format!("Add to \"{name}\""), Action::Run { action: "add", archive: target.clone(), sources: files.to_vec() }));
    }
    if let Some(target) = add_target(files, "zip") {
        let name = short(&target.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
        v.push(item(format!("Compress to \"{name}\", freeing space"), Action::Run { action: "move", archive: target.clone(), sources: files.to_vec() }));
    }
    while v.last().map(|i| i.action.is_none()).unwrap_or(false) {
        v.pop();
    }
    v
}

fn quote(s: &str) -> String {
    let t = if s.ends_with('\\') { format!("{s}\\") } else { s.to_string() };
    format!("\"{t}\"")
}

pub fn command_for(a: &Action, home: &Path, list: Option<&Path>) -> (String, String) {
    let exe = home.join("szip-app.exe").to_string_lossy().into_owned();
    let args = match a {
        Action::Pick(zip) => format!("--pick {}", quote(&zip.to_string_lossy())),
        Action::Run { action, archive, .. } => {
            let mut args = format!("--run {action} {}", quote(&archive.to_string_lossy()));
            if let Some(l) = list {
                args.push_str(&format!(" {}", quote(&l.to_string_lossy())));
            }
            args
        }
        Action::Open(zip) => quote(&zip.to_string_lossy()),
        Action::AddDialog(_) => format!("--add {}", list.map(|l| quote(&l.to_string_lossy())).unwrap_or_default()),
    };
    (exe, args)
}

fn home() -> PathBuf {
    let mut buf = vec![0u16; 1024];
    let module = HMODULE(MODULE.load(SeqCst));
    let n = unsafe { GetModuleFileNameW(Some(module), &mut buf) } as usize;
    PathBuf::from(String::from_utf16_lossy(&buf[..n])).parent().map(Path::to_path_buf).unwrap_or_default()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn launch(a: &Action) -> bool {
    let home = home();
    let mut list = None;
    let listed = match a {
        Action::Run { sources, .. } | Action::AddDialog(sources) => Some(sources),
        _ => None,
    };
    if let Some(sources) = listed {
        if !sources.is_empty() {
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!("szip-list-{}-{}.txt", std::process::id(), N.fetch_add(1, SeqCst)));
            let text: String = sources.iter().map(|s| format!("{}\r\n", s.display())).collect();
            if std::fs::write(&p, text).is_err() {
                return false;
            }
            list = Some(p);
        }
    }
    let (exe, args) = command_for(a, &home, list.as_deref());
    if let Some(log) = std::env::var_os("SHEDZIP_SHELL_DRYRUN") {
        use std::io::Write;
        return std::fs::OpenOptions::new().create(true).append(true).open(log).and_then(|mut f| writeln!(f, "{exe}\t{args}")).is_ok();
    }
    let (exe_w, args_w, dir_w) = (wide(&exe), wide(&args), wide(&home.to_string_lossy()));
    let r = unsafe { ShellExecuteW(Some(HWND::default()), PCWSTR(wide("open").as_ptr()), PCWSTR(exe_w.as_ptr()), PCWSTR(args_w.as_ptr()), PCWSTR(dir_w.as_ptr()), SW_SHOWNORMAL) };
    r.0 as usize > 32
}

#[implement(IShellExtInit, IContextMenu)]
pub struct Menu {
    files: RefCell<Vec<PathBuf>>,
    actions: RefCell<Vec<Action>>,
}

impl Menu {
    pub fn new(files: Vec<PathBuf>) -> Self {
        LIVE.fetch_add(1, SeqCst);
        Menu { files: RefCell::new(files), actions: RefCell::new(Vec::new()) }
    }
}

impl Drop for Menu {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, SeqCst);
    }
}

fn selected_files(obj: &IDataObject) -> windows::core::Result<Vec<PathBuf>> {
    let fmt = FORMATETC { cfFormat: CF_HDROP.0, ptd: std::ptr::null_mut(), dwAspect: DVASPECT_CONTENT.0, lindex: -1, tymed: TYMED_HGLOBAL.0 as u32 };
    unsafe {
        let mut medium = obj.GetData(&fmt)?;
        let drop = HDROP(medium.u.hGlobal.0);
        let n = DragQueryFileW(drop, u32::MAX, None);
        let mut files = Vec::with_capacity(n as usize);
        for i in 0..n {
            let len = DragQueryFileW(drop, i, None) as usize;
            let mut buf = vec![0u16; len + 1];
            DragQueryFileW(drop, i, Some(&mut buf));
            files.push(PathBuf::from(String::from_utf16_lossy(&buf[..len])));
        }
        ReleaseStgMedium(&mut medium);
        Ok(files)
    }
}

impl IShellExtInit_Impl for Menu_Impl {
    fn Initialize(&self, _folder: *const ITEMIDLIST, data: Ref<IDataObject>, _key: HKEY) -> windows::core::Result<()> {
        let result = catch_unwind(AssertUnwindSafe(|| -> windows::core::Result<()> {
            let obj = data.ok().map_err(|_| windows::core::Error::from(E_INVALIDARG))?;
            *self.files.borrow_mut() = selected_files(obj)?;
            Ok(())
        }));
        result.unwrap_or_else(|_| Err(E_FAIL.into()))
    }
}

fn insert(menu: HMENU, pos: u32, label: Option<&str>, id: u32, sub: Option<HMENU>) -> bool {
    let text = label.map(wide).unwrap_or_default();
    let mut info = MENUITEMINFOW { cbSize: std::mem::size_of::<MENUITEMINFOW>() as u32, ..Default::default() };
    if label.is_some() {
        info.fMask = MIIM_STRING | MIIM_ID | MIIM_FTYPE;
        info.fType = MFT_STRING;
        info.wID = id;
        info.dwTypeData = PWSTR(text.as_ptr() as *mut u16);
        if let Some(s) = sub {
            info.fMask |= MIIM_SUBMENU;
            info.hSubMenu = s;
        }
    } else {
        info.fMask = MIIM_FTYPE;
        info.fType = MFT_SEPARATOR;
    }
    unsafe { InsertMenuItemW(menu, pos, true, &info).is_ok() }
}

impl IContextMenu_Impl for Menu_Impl {
    fn QueryContextMenu(&self, hmenu: HMENU, index: u32, first: u32, last: u32, flags: u32) -> HRESULT {
        let result = catch_unwind(AssertUnwindSafe(|| -> u32 {
            if flags & CMF_DEFAULTONLY != 0 {
                return 0;
            }
            let items = items_for(&self.files.borrow());
            let commands = items.iter().filter(|i| i.action.is_some()).count() as u32;
            if items.is_empty() || first.saturating_add(commands) > last {
                return 0;
            }
            let Ok(sub) = (unsafe { CreatePopupMenu() }) else { return 0 };
            let mut actions = Vec::new();
            for (pos, it) in items.iter().enumerate() {
                match &it.action {
                    Some(a) => {
                        insert(sub, pos as u32, Some(&it.label), first + actions.len() as u32, None);
                        actions.push(a.clone());
                    }
                    None => {
                        insert(sub, pos as u32, None, 0, None);
                    }
                }
            }
            let top = first + actions.len() as u32;
            insert(hmenu, index, Some("S-Zip"), top, Some(sub));
            let used = actions.len() as u32 + 1;
            *self.actions.borrow_mut() = actions;
            used
        }));
        HRESULT(result.unwrap_or(0) as i32)
    }

    fn InvokeCommand(&self, pici: *const CMINVOKECOMMANDINFO) -> windows::core::Result<()> {
        if pici.is_null() {
            return Err(E_POINTER.into());
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            let verb = unsafe { (*pici).lpVerb.0 } as usize;
            if verb >> 16 != 0 {
                return false;
            }
            let action = self.actions.borrow().get(verb & 0xffff).cloned();
            action.map(|a| launch(&a)).unwrap_or(false)
        }));
        if result.unwrap_or(false) { Ok(()) } else { Err(E_FAIL.into()) }
    }

    fn GetCommandString(&self, _id: usize, _kind: u32, _reserved: *const u32, _name: PSTR, _max: u32) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }
}

#[implement(IClassFactory)]
struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(&self, outer: Ref<IUnknown>, riid: *const GUID, ppv: *mut *mut c_void) -> windows::core::Result<()> {
        if !outer.is_null() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let menu: IUnknown = Menu::new(Vec::new()).into();
        unsafe { menu.query(riid, ppv).ok() }
    }

    fn LockServer(&self, _lock: BOOL) -> windows::core::Result<()> {
        Ok(())
    }
}

#[no_mangle]
extern "system" fn DllMain(instance: HINSTANCE, reason: u32, _reserved: *mut c_void) -> BOOL {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if reason == DLL_PROCESS_ATTACH {
        MODULE.store(instance.0, SeqCst);
    }
    BOOL(1)
}

#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(clsid: *const GUID, iid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
    if ppv.is_null() || clsid.is_null() {
        return E_POINTER;
    }
    *ppv = std::ptr::null_mut();
    if *clsid != CLSID_MENU {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    let factory: IClassFactory = Factory.into();
    factory.query(iid, ppv)
}

#[no_mangle]
extern "system" fn DllCanUnloadNow() -> HRESULT {
    if LIVE.load(SeqCst) == 0 { S_OK } else { S_FALSE }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{DestroyMenu, GetMenuItemCount, GetMenuItemInfoW, GetMenuStringW, GetSubMenu, MF_BYPOSITION};

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("szip-shell-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn labels(items: &[MenuItem]) -> Vec<String> {
        items.iter().map(|i| if i.action.is_some() { i.label.clone() } else { "---".into() }).collect()
    }

    #[test]
    fn a_zip_gets_the_extract_menu_and_add() {
        let d = tmp("zip");
        let zip = d.join("Game Files.zip");
        std::fs::write(&zip, b"PK").unwrap();
        assert_eq!(
            labels(&items_for(&[zip.clone()])),
            vec![
                "Open in S-Zip",
                "Extract files...",
                "Extract to \"Game Files\\\", freeing space",
                "Extract to \"Game Files\\\"",
                "---",
                "Check free space",
                "Test archive",
                "---",
                "Add to archive...",
                "Add to \"Game Files.szip\"",
                "Compress to \"Game Files (2).zip\", freeing space",
            ]
        );
        for ext in ["szip", "7z"] {
            let a = d.join(format!("Game Files.{ext}"));
            std::fs::write(&a, b"7z").unwrap();
            assert_eq!(labels(&items_for(&[a]))[..3], ["Open in S-Zip", "Extract files...", "Extract to \"Game Files\\\", freeing space"]);
        }
        let rar = d.join("Old Game.rar");
        std::fs::write(&rar, b"Rar!").unwrap();
        let got = labels(&items_for(&[rar]));
        assert_eq!(got[..5], ["Open in S-Zip", "Extract to \"Old Game\\\"", "---", "Test archive", "---"]);
        assert!(!got.iter().any(|l| l.contains("freeing space") && l.contains("Old Game\\")), "no in-place extraction for RAR");
    }

    #[test]
    fn files_and_folders_get_add_to_with_a_free_name() {
        let d = tmp("add");
        let folder = d.join("Photos 2024");
        std::fs::create_dir_all(&folder).unwrap();
        let a = d.join("notes.txt");
        std::fs::write(&a, b"x").unwrap();
        assert_eq!(labels(&items_for(&[folder.clone()])), vec!["Add to archive...", "Add to \"Photos 2024.szip\"", "Compress to \"Photos 2024.zip\", freeing space"]);
        std::fs::write(d.join("notes.zip"), b"PK").unwrap();
        assert_eq!(add_target(&[a.clone()], "zip").unwrap(), d.join("notes (2).zip"));
        assert_eq!(add_target(&[a.clone()], "szip").unwrap(), d.join("notes.szip"));
        let both = add_target(&[folder, a], "szip").unwrap();
        assert_eq!(both.parent().unwrap(), d.as_path());
        assert!(both.file_name().unwrap().to_string_lossy().ends_with(".szip"));
    }

    #[test]
    fn a_selected_set_is_one_archive() {
        let d = tmp("set");
        let parts: Vec<PathBuf> = (1..=11).map(|n| d.join(format!("SnowRunner.v1.0-OFME.part{n:02}.rar"))).collect();
        for p in &parts {
            std::fs::write(p, b"Rar!").unwrap();
        }
        let want = vec![
            "Open in S-Zip",
            "Extract to \"SnowRunner.v1.0-OFME\\\", freeing space",
            "Extract to \"SnowRunner.v1.0-OFME\\\"",
            "---",
            "Test archive",
            "---",
        ];
        for pick in [parts.clone(), vec![parts[6].clone()], vec![parts[10].clone(), parts[0].clone(), parts[3].clone()]] {
            let items = items_for(&pick);
            assert_eq!(labels(&items)[..6], want[..]);
            for it in items.iter().take(3) {
                match &it.action {
                    Some(Action::Open(a)) | Some(Action::Run { archive: a, .. }) => assert_eq!(a, &parts[0]),
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
        let other = d.join("Other.part01.rar");
        std::fs::write(&other, b"Rar!").unwrap();
        let two = items_for(&[parts[3].clone(), other.clone(), parts[0].clone()]);
        assert_eq!(labels(&two)[..2], ["Extract 2 archives to their own folders, freeing space", "Extract 2 archives to their own folders"], "two different sets are two archives");
        match &two[0].action {
            Some(Action::Run { action: "extract-each", sources, .. }) => assert_eq!(sources, &vec![parts[0].clone(), other]),
            got => panic!("unexpected {got:?}"),
        }
        for ext in ["7z.001", "7z.002"] {
            std::fs::write(d.join(format!("Game.{ext}")), b"7z").unwrap();
        }
        let items = items_for(&[d.join("Game.7z.002")]);
        assert_eq!(labels(&items)[2], "Extract to \"Game\\\", freeing space");
    }

    #[test]
    fn different_archives_get_extract_each() {
        let d = tmp("each");
        let rar = d.join("PNG_StreetLamps_[FreeAddon].rar");
        let sz = d.join("PNG_RealAirTraffic_[FreeAddon]_ETS2.7z");
        let zip = d.join("maps.zip");
        let note = d.join("notes.txt");
        for (p, b) in [(&rar, &b"Rar!"[..]), (&sz, b"7z"), (&zip, b"PK"), (&note, b"x")] {
            std::fs::write(p, b).unwrap();
        }
        let items = items_for(&[rar.clone(), sz.clone()]);
        assert_eq!(
            labels(&items),
            vec![
                "Extract 2 archives to their own folders, freeing space",
                "Extract 2 archives to their own folders",
                "---",
                "Test 2 archives",
                "---",
                "Add to archive...",
                &format!("Add to \"{}.szip\"", d.file_name().unwrap().to_string_lossy()),
                &format!("Compress to \"{}.zip\", freeing space", d.file_name().unwrap().to_string_lossy()),
            ]
        );
        let want = vec![rar.clone(), sz.clone()];
        for (it, verb) in items.iter().zip(["extract-each", "x-each", "", "test-each"]) {
            if verb.is_empty() {
                continue;
            }
            assert_eq!(it.action, Some(Action::Run { action: verb, archive: rar.clone(), sources: want.clone() }));
        }
        let three = items_for(&[zip.clone(), rar.clone(), sz.clone(), zip.clone()]);
        assert_eq!(labels(&three)[0], "Extract 3 archives to their own folders, freeing space");
        let rars = d.join("Other.rar");
        std::fs::write(&rars, b"Rar!").unwrap();
        assert_eq!(labels(&items_for(&[rar.clone(), rars]))[..2], ["Extract 2 archives to their own folders", "---"], "single RARs cannot free space, so that line is left out");
        assert_eq!(labels(&items_for(&[rar, note]))[0], "Add to archive...", "an archive with a plain file is something to pack, not to extract");
    }

    #[test]
    fn long_names_are_cut() {
        assert_eq!(short(&"x".repeat(60)), format!("{}...", "x".repeat(37)));
        assert_eq!(short("short"), "short");
    }

    #[test]
    fn every_action_starts_the_window_with_quoted_paths() {
        let home = Path::new(r"C:\Users\me\AppData\Local\Programs\S-Zip");
        let app = r"C:\Users\me\AppData\Local\Programs\S-Zip\szip-app.exe";
        let zip = PathBuf::from(r"D:\Games\it's a test.zip");
        let run = Action::Run { action: "move", archive: PathBuf::from(r"D:\x\y.zip"), sources: vec![PathBuf::from(r"D:\x\a")] };
        let cases: Vec<(Action, Option<&Path>, &str)> = vec![
            (Action::Pick(zip.clone()), None, r#"--pick "D:\Games\it's a test.zip""#),
            (run, Some(Path::new(r"C:\Temp\list.txt")), r#"--run move "D:\x\y.zip" "C:\Temp\list.txt""#),
            (Action::Open(zip.clone()), None, r#""D:\Games\it's a test.zip""#),
            (Action::AddDialog(vec![zip]), Some(Path::new(r"C:\Temp\l.txt")), r#"--add "C:\Temp\l.txt""#),
        ];
        for (action, list, want) in cases {
            let (exe, args) = command_for(&action, home, list);
            assert_eq!(exe, app);
            assert_eq!(args, want);
            assert!(!args.contains(".ps1") && !exe.contains("pwsh"), "no script fallback: {exe} {args}");
        }
        assert_eq!(quote(r"D:\"), r#""D:\\""#);
    }

    #[test]
    fn query_context_menu_builds_the_submenu() {
        let d = tmp("com");
        let zip = d.join("a.zip");
        std::fs::write(&zip, b"PK").unwrap();
        let menu: IContextMenu = Menu::new(vec![zip]).into();
        unsafe {
            let root = CreatePopupMenu().unwrap();
            let hr = menu.QueryContextMenu(root, 0, 100, 0x7fff, 0);
            assert_eq!(hr.0, 10, "9 commands plus the submenu itself");
            assert_eq!(GetMenuItemCount(Some(root)), 1);
            let mut buf = [0u16; 64];
            let n = GetMenuStringW(root, 0, Some(&mut buf), MF_BYPOSITION);
            assert_eq!(String::from_utf16_lossy(&buf[..n as usize]), "S-Zip");
            let sub = GetSubMenu(root, 0);
            assert_eq!(GetMenuItemCount(Some(sub)), 11, "9 commands and 2 separators");
            let mut info = MENUITEMINFOW { cbSize: std::mem::size_of::<MENUITEMINFOW>() as u32, fMask: MIIM_ID, ..Default::default() };
            GetMenuItemInfoW(sub, 0, true, &mut info).unwrap();
            assert_eq!(info.wID, 100);
            let n = GetMenuStringW(sub, 0, Some(&mut buf), MF_BYPOSITION);
            assert_eq!(String::from_utf16_lossy(&buf[..n as usize]), "Open in S-Zip");
            let n = GetMenuStringW(sub, 2, Some(&mut buf), MF_BYPOSITION);
            assert_eq!(String::from_utf16_lossy(&buf[..n as usize]), "Extract to \"a\\\", freeing space");
            assert_eq!(menu.QueryContextMenu(root, 0, 100, 0x7fff, CMF_DEFAULTONLY).0, 0);
            let _ = DestroyMenu(root);
        }
    }
}
