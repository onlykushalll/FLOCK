use crate::shield::domain_hash::DomainRuleSet;
use std::ffi::c_void;
use std::ptr;
use std::path::{Path, PathBuf};
use windows_sys::core::{BOOL, GUID};
use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM, SysFreeString, SysStringLen};
use windows_sys::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::Variant::{VARIANT, VT_I4};
use windows_sys::Win32::UI::Accessibility::{
    CUIAutomation, UIA_ControlTypePropertyId, UIA_EditControlTypeId, UIA_TabItemControlTypeId,
    UIA_ValuePatternId,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
    PostMessageW, WM_CLOSE,
};

const CLSCTX_INPROC_SERVER: u32 = 1;
const COINIT_APARTMENTTHREADED: u32 = 2;
const TREE_SCOPE_DESCENDANTS: i32 = 4;

const UIA_INITIAL_TIMEOUT_MS: u32 = 700;
const UIA_WATCHDOG_TIMEOUT_MS: u32 = 250;
const MAX_SCANNED_TABS: i32 = 128;

// Verified in Windows SDK 10.0.26100.0 UIAutomationClient.h
const IID_IUIAUTOMATION: GUID = GUID::from_u128(0x30cbe57d_d9d0_452a_ab13_7ac5ac4825ee);
const IID_IUIAUTOMATION2: GUID = GUID::from_u128(0x34723aff_0c9d_49d0_9896_7ab52df8cd8a);
const IID_IUIAUTOMATION_VALUE_PATTERN: GUID =
    GUID::from_u128(0xa94cd8b1_0844_4cd6_9d2d_640537ab39e9);

#[derive(Clone, Debug)]
pub struct BrowserWindowScan {
    pub hwnd_val: isize,
    pub pid: u32,
    pub process_name: String,
    pub full_path: String,
    pub class_name: String,
    pub window_title: String,
    pub active_url: Option<String>,
    pub tab_titles: Vec<String>,
    pub matched_rules: Vec<String>,
}

/// Scans open Chromium / Firefox / generic sandbox windows using Win32 enumeration + COM
/// `IUIAutomation` (verifying address bar `Edit` controls and open `TabItem` strips without admin).
/// Uses a 700ms UIA2 timeout for initial-lock scans so cold Chromium AX trees are not missed.
pub fn scan_open_browser_windows(rules: &DomainRuleSet) -> Vec<BrowserWindowScan> {
    scan_open_browser_windows_with_timeout(rules, UIA_INITIAL_TIMEOUT_MS)
}

/// Fast UIA2 scan (250ms timeout) intended for background watchdog polling.
pub fn scan_open_browser_windows_fast(rules: &DomainRuleSet) -> Vec<BrowserWindowScan> {
    scan_open_browser_windows_with_timeout(rules, UIA_WATCHDOG_TIMEOUT_MS)
}

pub fn is_excluded_non_browser_exe(bn_lc: &str) -> bool {
    matches!(
        bn_lc,
        "antigravity.exe"
            | "code.exe"
            | "cursor.exe"
            | "windsurf.exe"
            | "msedgewebview2.exe"
            | "discord.exe"
            | "slack.exe"
            | "spotify.exe"
            | "teams.exe"
            | "ms-teams.exe"
            | "notion.exe"
            | "obsidian.exe"
            | "figma.exe"
            | "postman.exe"
            | "steamwebhelper.exe"
            | "whatsapp.exe"
            | "whatsapp.root.exe"
            | "telegram.exe"
            | "flock.exe"
            | "flock-shield-proto.exe"
            | "flock-shield-test.exe"
    )
}

pub fn is_known_browser_exe(bn_lc: &str) -> bool {
    matches!(
        bn_lc,
        "chrome.exe"
            | "msedge.exe"
            | "brave.exe"
            | "firefox.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "chrome_proxy.exe"
            | "msedge_proxy.exe"
            | "tor.exe"
            | "librewolf.exe"
            | "waterfox.exe"
            | "floorp.exe"
            | "zen.exe"
            | "arc.exe"
            | "chromium.exe"
    )
}

/// Ensures Electron/IDE/Store hosts (all sharing `Chrome_WidgetWin_1`) are never closed as browser tabs.
pub fn is_confirmed_browser_window(s: &BrowserWindowScan) -> bool {
    if s.class_name == "ApplicationFrameWindow" {
        return false;
    }
    let bn_lc = s.process_name.to_ascii_lowercase();
    if is_excluded_non_browser_exe(&bn_lc) {
        return false;
    }
    if s.class_name.starts_with("FlockProtoBrowser") || s.class_name == "MozillaWindowClass" {
        return true;
    }
    if is_known_browser_exe(&bn_lc) {
        return true;
    }
    s.active_url.is_some() || !s.tab_titles.is_empty()
}

fn should_check_tab_titles(url_checked_host: bool, tab_count: usize) -> bool {
    !(url_checked_host && tab_count <= 1)
}

fn scan_open_browser_windows_with_timeout(
    rules: &DomainRuleSet,
    uia_timeout_ms: u32,
) -> Vec<BrowserWindowScan> {
    struct EnumAcc {
        windows: Vec<(HWND, u32, String, String, String, String)>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lp: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let acc = &mut *(lp as *mut EnumAcc);
        let mut cls = [0u16; 128];
        let cl = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32) as usize;
        if cl == 0 {
            return 1;
        }
        let class_name = String::from_utf16_lossy(&cls[..cl]);
        let is_browser_cls = class_name == "Chrome_WidgetWin_1"
            || class_name == "MozillaWindowClass"
            || class_name == "ApplicationFrameWindow"
            || class_name.starts_with("FlockProtoBrowser");
        if !is_browser_cls {
            return 1;
        }
        let mut title_buf = [0u16; 512];
        let tl = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) as usize;
        let window_title = if tl > 0 {
            String::from_utf16_lossy(&title_buf[..tl])
        } else {
            String::new()
        };
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let (proc_name, full_path) = process_name_and_path(pid);
        acc.windows
            .push((hwnd, pid, proc_name, full_path, class_name, window_title));
        1
    }

    let self_pid = std::process::id();
    let mut acc = EnumAcc {
        windows: Vec::new(),
    };
    unsafe {
        EnumWindows(Some(enum_proc), &mut acc as *mut _ as LPARAM);
    }
    acc.windows.retain(|w| w.1 != self_pid);

    let mut out = Vec::new();
    unsafe {
        let co_hr = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED);
        let uia = create_uia(uia_timeout_ms);
        for (hwnd, pid, process_name, full_path, class_name, window_title) in acc.windows {
            let bn_lc = process_name.to_ascii_lowercase();
            if class_name == "ApplicationFrameWindow" || is_excluded_non_browser_exe(&bn_lc) {
                continue;
            }
            let (active_url, tab_titles) = if let Some(u) = uia {
                inspect_window_uia(u, hwnd)
            } else {
                (None, Vec::new())
            };

            let mut matched = Vec::new();
            let mut url_checked_host = false;
            if let Some(ref url) = active_url {
                if crate::shield::domain_hash::normalize_host(url).is_some() {
                    url_checked_host = true;
                }
                if rules.matches_url_only(url) {
                    matched.push(format!("URL:{url}"));
                }
            }
            // Only fall back to window_title / single-tab title when we do NOT have a parseable
            // active URL host, so e.g. an article titled "... - Reddit" on another site is never killed.
            if !url_checked_host && rules.matches_title_anchored(&window_title) {
                matched.push(format!("Title:{window_title}"));
            }
            if should_check_tab_titles(url_checked_host, tab_titles.len()) {
                for t in &tab_titles {
                    if rules.matches_title_anchored(t) {
                        matched.push(format!("Tab:{t}"));
                    }
                }
            }

            out.push(BrowserWindowScan {
                hwnd_val: hwnd as isize,
                pid,
                process_name,
                full_path,
                class_name,
                window_title,
                active_url,
                tab_titles,
                matched_rules: matched,
            });
        }
        if let Some(u) = uia {
            com_release(u);
        }
        if co_hr == 0 || co_hr == 1 {
            CoUninitialize();
        }
    }
    out
}

/// Closes ONLY windows belonging to `allowed_pid` when their rule hits matched (strictly bounded
/// so automated prototype tests never close real user browser windows).
pub fn close_matching_sandbox_windows(
    scans: &[BrowserWindowScan],
    allowed_pid: u32,
) -> usize {
    let mut closed = 0usize;
    for s in scans {
        if s.pid == allowed_pid && !s.matched_rules.is_empty() {
            unsafe {
                if PostMessageW(s.hwnd_val as HWND, WM_CLOSE, 0, 0) != 0 {
                    closed += 1;
                }
            }
        }
    }
    closed
}

/// Live OS enforcement: closes browser windows whose ACTIVE URL/title matches a blocked site,
/// or single-tab/PWA windows matching any rule (avoiding collateral loss of unrelated work tabs
/// when a blocked site sits idle in a background tab whose network is already cut by WFP/proxy).
pub fn close_matching_browser_windows(scans: &[BrowserWindowScan]) -> usize {
    let self_pid = std::process::id();
    let mut closed = 0usize;
    for s in scans {
        if s.pid == self_pid || s.matched_rules.is_empty() || !is_confirmed_browser_window(s) {
            continue;
        }
        let active_hit = s
            .matched_rules
            .iter()
            .any(|r| r.starts_with("URL:") || r.starts_with("Title:"));
        let single_tab_hit = s.tab_titles.len() <= 1;
        if active_hit || single_tab_hit {
            const WM_SYSCOMMAND: u32 = 0x0112;
            const SC_CLOSE: usize = 0xF060;
            unsafe {
                let h = s.hwnd_val as HWND;
                let _ = PostMessageW(h, WM_SYSCOMMAND, SC_CLOSE, 0);
                if PostMessageW(h, WM_CLOSE, 0, 0) != 0 {
                    closed += 1;
                }
            }
        }
    }
    closed
}

/// Identifies any non-standard or portable Chromium/Firefox executable showing actual browser
/// tabs or an address bar so dynamic WFP force-proxy binds even renamed browsers, while
/// skipping developer IDEs / WebView2 hosts (`Antigravity.exe`, `Code.exe`, `msedgewebview2.exe`).
pub fn detect_extra_browser_paths(self_exe: &Path, scans: &[BrowserWindowScan]) -> Vec<PathBuf> {
    let self_lc = self_exe.to_string_lossy().to_ascii_lowercase();
    let mut out = Vec::new();
    for s in scans {
        if s.full_path.is_empty() || s.class_name == "ApplicationFrameWindow" {
            continue;
        }
        let bn_lc = s.process_name.to_ascii_lowercase();
        if is_excluded_non_browser_exe(&bn_lc) {
            continue;
        }
        if s.full_path.to_ascii_lowercase() == self_lc {
            continue;
        }
        let looks_like_browser = s.class_name == "MozillaWindowClass"
            || s.active_url.is_some()
            || !s.tab_titles.is_empty()
            || is_known_browser_exe(&bn_lc);
        if looks_like_browser {
            let pb = PathBuf::from(&s.full_path);
            if pb.is_file() && !out.iter().any(|x: &PathBuf| x == &pb) {
                out.push(pb);
            }
        }
    }
    out
}

unsafe fn process_name_and_path(pid: u32) -> (String, String) {
    let hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    if hp.is_null() {
        return (String::new(), String::new());
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let (name, full) = if QueryFullProcessImageNameW(hp, 0, buf.as_mut_ptr(), &mut len) != 0 {
        let f = String::from_utf16_lossy(&buf[..len as usize]);
        let n = std::path::Path::new(&f)
            .file_name()
            .map(|x| x.to_string_lossy().to_string())
            .unwrap_or_else(|| f.clone());
        (n, f)
    } else {
        (String::new(), String::new())
    };
    CloseHandle(hp);
    (name, full)
}

unsafe fn create_uia(timeout_ms: u32) -> Option<*mut c_void> {
    let mut uia: *mut c_void = ptr::null_mut();
    let hr = CoCreateInstance(
        &CUIAutomation,
        ptr::null_mut(),
        CLSCTX_INPROC_SERVER,
        &IID_IUIAUTOMATION,
        &mut uia,
    );
    if hr >= 0 && !uia.is_null() {
        // Bound UIA COM waits via IUIAutomation2 (SDK vtable [61] ConnectionTimeout, [63] TransactionTimeout)
        // so heavy/hung Chromium DOMs under low RAM cannot stall locking or the watchdog for seconds.
        let vt = *(uia as *const *const usize);
        let qi: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vt.add(0));
        let mut uia2: *mut c_void = ptr::null_mut();
        if qi(uia, &IID_IUIAUTOMATION2, &mut uia2) >= 0 && !uia2.is_null() {
            let vt2 = *(uia2 as *const *const usize);
            let put_conn: extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(*vt2.add(61));
            let put_tx: extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(*vt2.add(63));
            let _ = put_conn(uia2, timeout_ms);
            let _ = put_tx(uia2, timeout_ms);
            com_release(uia2);
        }
        Some(uia)
    } else {
        None
    }
}

unsafe fn com_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    let vt = *(obj as *const *const usize);
    let release_fn: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vt.add(2));
    release_fn(obj);
}

unsafe fn vt_i4(val: i32) -> VARIANT {
    let mut v: VARIANT = std::mem::zeroed();
    v.Anonymous.Anonymous.vt = VT_I4;
    v.Anonymous.Anonymous.Anonymous.lVal = val;
    v
}

unsafe fn bstr_to_string_and_free(bstr: *mut u16) -> Option<String> {
    if bstr.is_null() {
        return None;
    }
    let len = SysStringLen(bstr) as usize;
    let s = if len > 0 {
        String::from_utf16_lossy(std::slice::from_raw_parts(bstr, len))
    } else {
        String::new()
    };
    SysFreeString(bstr);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

unsafe fn inspect_window_uia(uia: *mut c_void, hwnd: HWND) -> (Option<String>, Vec<String>) {
    let uvt = *(uia as *const *const usize);
    // [6] ElementFromHandle(This, hwnd, &elem)
    let elem_from_hwnd: extern "system" fn(*mut c_void, HWND, *mut *mut c_void) -> i32 =
        std::mem::transmute(*uvt.add(6));
    // [23] CreatePropertyCondition(This, propId, VARIANT value, &cond)
    let create_prop_cond: extern "system" fn(*mut c_void, i32, VARIANT, *mut *mut c_void) -> i32 =
        std::mem::transmute(*uvt.add(23));

    let mut root: *mut c_void = ptr::null_mut();
    if elem_from_hwnd(uia, hwnd, &mut root) < 0 || root.is_null() {
        return (None, Vec::new());
    }

    let rvt = *(root as *const *const usize);
    // [5] FindFirst(This, scope, cond, &found)
    let find_first: extern "system" fn(*mut c_void, i32, *mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*rvt.add(5));
    // [6] FindAll(This, scope, cond, &foundArray)
    let find_all: extern "system" fn(*mut c_void, i32, *mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*rvt.add(6));

    // 1. Query first Edit element (Chromium / Firefox address bar ValuePattern)
    let mut url_out = None;
    let mut edit_cond: *mut c_void = ptr::null_mut();
    if create_prop_cond(
        uia,
        UIA_ControlTypePropertyId,
        vt_i4(UIA_EditControlTypeId),
        &mut edit_cond,
    ) >= 0
        && !edit_cond.is_null()
    {
        let mut edit_elem: *mut c_void = ptr::null_mut();
        if find_first(root, TREE_SCOPE_DESCENDANTS, edit_cond, &mut edit_elem) >= 0
            && !edit_elem.is_null()
        {
            let evt = *(edit_elem as *const *const usize);
            // [14] GetCurrentPatternAs(This, patternId, riid, &patternObject)
            let get_pat: extern "system" fn(
                *mut c_void,
                i32,
                *const GUID,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(*evt.add(14));
            let mut vpat: *mut c_void = ptr::null_mut();
            if get_pat(
                edit_elem,
                UIA_ValuePatternId,
                &IID_IUIAUTOMATION_VALUE_PATTERN,
                &mut vpat,
            ) >= 0
                && !vpat.is_null()
            {
                let pvt = *(vpat as *const *const usize);
                // [4] get_CurrentValue(This, &BSTR)
                let get_val: extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                    std::mem::transmute(*pvt.add(4));
                let mut bstr: *mut u16 = ptr::null_mut();
                if get_val(vpat, &mut bstr) >= 0 {
                    url_out = bstr_to_string_and_free(bstr);
                }
                com_release(vpat);
            }
            com_release(edit_elem);
        }
        com_release(edit_cond);
    }

    // 2. Query open TabItem titles (covers background tabs when title matches keyword/domain)
    let mut tab_titles = Vec::new();
    let mut tab_cond: *mut c_void = ptr::null_mut();
    if create_prop_cond(
        uia,
        UIA_ControlTypePropertyId,
        vt_i4(UIA_TabItemControlTypeId),
        &mut tab_cond,
    ) >= 0
        && !tab_cond.is_null()
    {
        let mut arr: *mut c_void = ptr::null_mut();
        if find_all(root, TREE_SCOPE_DESCENDANTS, tab_cond, &mut arr) >= 0 && !arr.is_null() {
            let avt = *(arr as *const *const usize);
            // [3] get_Length, [4] GetElement
            let get_len: extern "system" fn(*mut c_void, *mut i32) -> i32 =
                std::mem::transmute(*avt.add(3));
            let get_el: extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 =
                std::mem::transmute(*avt.add(4));
            let mut len = 0i32;
            if get_len(arr, &mut len) >= 0 {
                for i in 0..len.min(MAX_SCANNED_TABS) {
                    let mut tel: *mut c_void = ptr::null_mut();
                    if get_el(arr, i, &mut tel) >= 0 && !tel.is_null() {
                        let tvt = *(tel as *const *const usize);
                        // [23] get_CurrentName(This, &BSTR)
                        let get_name: extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                            std::mem::transmute(*tvt.add(23));
                        let mut bstr: *mut u16 = ptr::null_mut();
                        if get_name(tel, &mut bstr) >= 0 {
                            if let Some(name) = bstr_to_string_and_free(bstr) {
                                tab_titles.push(name);
                            }
                        }
                        com_release(tel);
                    }
                }
            }
            com_release(arr);
        }
        com_release(tab_cond);
    }

    com_release(root);
    (url_out, tab_titles)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_scan(proc_name: &str, class_name: &str, url: Option<&str>, tabs: &[&str]) -> BrowserWindowScan {
        BrowserWindowScan {
            hwnd_val: 0,
            pid: 99999,
            process_name: proc_name.into(),
            full_path: String::new(),
            class_name: class_name.into(),
            window_title: "Instagram".into(),
            active_url: url.map(str::to_string),
            tab_titles: tabs.iter().map(|t| (*t).to_string()).collect(),
            matched_rules: vec!["Title:Instagram".into()],
        }
    }

    #[test]
    fn electron_and_ide_windows_are_never_treated_as_browsers() {
        assert!(!is_confirmed_browser_window(&mk_scan("Code.exe", "Chrome_WidgetWin_1", None, &[])));
        assert!(!is_confirmed_browser_window(&mk_scan("Antigravity.exe", "Chrome_WidgetWin_1", None, &[])));
        assert!(!is_confirmed_browser_window(&mk_scan("Discord.exe", "Chrome_WidgetWin_1", None, &[])));
        assert!(!is_confirmed_browser_window(&mk_scan("Spotify.exe", "Chrome_WidgetWin_1", None, &[])));
        assert!(!is_confirmed_browser_window(&mk_scan("random_electron.exe", "Chrome_WidgetWin_1", None, &[])));
        assert!(!is_confirmed_browser_window(&mk_scan("ApplicationFrameHost.exe", "ApplicationFrameWindow", None, &[])));
        assert!(is_confirmed_browser_window(&mk_scan("chrome.exe", "Chrome_WidgetWin_1", None, &[])));
        assert!(is_confirmed_browser_window(&mk_scan("msedge.exe", "Chrome_WidgetWin_1", Some("https://instagram.com"), &[])));
        assert!(is_confirmed_browser_window(&mk_scan("custombrowser.exe", "Chrome_WidgetWin_1", None, &["Tab 1"])));
        assert!(is_confirmed_browser_window(&mk_scan("firefox.exe", "MozillaWindowClass", None, &[])));
    }

    #[test]
    fn single_tab_verified_url_gates_title_match() {
        let rules = crate::shield::domain_hash::DomainRuleSet::from_rules(
            [9u8; 32],
            &[crate::shield::domain_hash::SiteRuleDisplay {
                label: "Reddit".into(),
                domain: "reddit.com".into(),
                title_hints: vec![],
                enabled: true,
            }],
        );
        // Active URL is a benign host while single tab title ends with " - Reddit" -> NOT matched
        let url = "https://example.com/blog/why-reddit-matters";
        let url_checked_host = crate::shield::domain_hash::normalize_host(url).is_some();
        let tab_titles = vec!["Discussion - Reddit".to_string()];
        let mut matched = Vec::new();
        if rules.matches_url_only(url) {
            matched.push("URL");
        }
        if should_check_tab_titles(url_checked_host, tab_titles.len()) {
            for t in &tab_titles {
                if rules.matches_title_anchored(t) {
                    matched.push("Tab");
                }
            }
        }
        assert!(matched.is_empty());
    }
}
