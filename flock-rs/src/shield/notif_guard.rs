use crate::shield::app_guard::{run_cmd_timeout, system_exe_path, wide, AppRuleDisplay};
use crate::shield::domain_hash::{
    expand_hosts_sinkhole_domains, is_valid_hosts_sinkhole_domain, to_hex, SiteRuleDisplay,
    GENERIC_SUBDOMAIN_LABELS,
};
use crate::shield::live_guard::decode_hex;
use crate::shield::net_filter::{query_reg_dword, query_reg_sz, set_reg_dword, set_reg_sz};
use std::collections::BTreeSet;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use std::ptr;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, CREATE_NO_WINDOW, THREAD_PRIORITY_BELOW_NORMAL,
};

pub const NOTIF_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings";

pub const CHROMIUM_POLICY_SUBKEYS: [&str; 5] = [
    r"SOFTWARE\Policies\Google\Chrome",
    r"SOFTWARE\Policies\Microsoft\Edge",
    r"SOFTWARE\Policies\BraveSoftware\Brave",
    r"SOFTWARE\Policies\Vivaldi",
    r"SOFTWARE\Policies\Opera Software",
];

const GENERIC_BROWSER_NAMES: [&str; 7] = [
    "chrome", "msedge", "edge", "brave", "firefox", "vivaldi", "opera",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifSettingSnapshot {
    pub aumid: String,
    pub key_existed: bool,
    pub orig_enabled: Option<u32>,
    pub orig_banner: Option<u32>,
    pub orig_action_center: Option<u32>,
}

impl NotifSettingSnapshot {
    pub fn serialize_line(&self) -> String {
        let opt = |v: Option<u32>| v.map(|n| n.to_string()).unwrap_or_else(|| "NONE".into());
        format!(
            "NOTIF={}|{}|{}|{}|{}",
            to_hex(self.aumid.as_bytes()),
            if self.key_existed { 1 } else { 0 },
            opt(self.orig_enabled),
            opt(self.orig_banner),
            opt(self.orig_action_center),
        )
    }

    pub fn parse_line(rest: &str) -> Option<Self> {
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 5 {
            return None;
        }
        let aumid_bytes = decode_hex(parts[0])?;
        let aumid = String::from_utf8(aumid_bytes).ok()?;
        let parse_opt = |s: &str| {
            if s.eq_ignore_ascii_case("NONE") || s.is_empty() {
                None
            } else {
                s.parse::<u32>().ok()
            }
        };
        Some(Self {
            aumid,
            key_existed: parts[1].trim() == "1",
            orig_enabled: parse_opt(parts[2].trim()),
            orig_banner: parse_opt(parts[3].trim()),
            orig_action_center: parse_opt(parts[4].trim()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifPolicySnapshot {
    pub policy_subkey: String,
    pub key_existed: bool,
    pub prior_values: Vec<(String, String)>,
}

impl NotifPolicySnapshot {
    pub fn serialize_lines(&self) -> Vec<String> {
        let sub_hex = to_hex(self.policy_subkey.as_bytes());
        let mut lines = vec![format!(
            "NOTIF_POL={}|{}",
            sub_hex,
            if self.key_existed { 1 } else { 0 }
        )];
        for (name, val) in &self.prior_values {
            lines.push(format!(
                "NOTIF_POL_VAL={}|{}|{}",
                sub_hex,
                to_hex(name.as_bytes()),
                to_hex(val.as_bytes())
            ));
        }
        lines
    }
}

#[derive(Clone, Debug, Default)]
pub struct NotifMatchCriteria {
    pub pfn_prefixes: Vec<String>,
    pub app_tokens: Vec<String>,
    pub display_names: Vec<String>,
    pub domain_hosts: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct NotifClearReport {
    pub cleared: usize,
    pub listener_status: String,
    pub warnings: Vec<String>,
}

fn push_unique_lower(list: &mut Vec<String>, s: &str) {
    let v = s.trim().to_ascii_lowercase();
    if !v.is_empty() && !list.iter().any(|x| x == &v) {
        list.push(v);
    }
}

fn is_generic_browser_token(tok: &str) -> bool {
    GENERIC_BROWSER_NAMES.iter().any(|b| tok == *b)
}

pub fn build_match_criteria(apps: &[AppRuleDisplay], sites: &[SiteRuleDisplay]) -> NotifMatchCriteria {
    let mut c = NotifMatchCriteria::default();

    for app in apps.iter().filter(|a| a.enabled) {
        if let Some(ref pfn) = app.uwp_pfn {
            let p_low = pfn.trim().to_ascii_lowercase();
            if p_low.len() >= 5 {
                push_unique_lower(&mut c.pfn_prefixes, &p_low);
                if let Some((base, _)) = p_low.split_once('_') {
                    if base.len() >= 5 {
                        push_unique_lower(&mut c.pfn_prefixes, &format!("{base}_"));
                    }
                }
            }
        }
        let clean_label = app
            .label
            .split('(')
            .next()
            .unwrap_or(&app.label)
            .split('/')
            .next()
            .unwrap_or(&app.label)
            .trim()
            .to_ascii_lowercase();
        if clean_label.len() >= 4 {
            push_unique_lower(&mut c.display_names, &clean_label);
            push_unique_lower(&mut c.app_tokens, &clean_label);
            for tok in clean_label.split(|ch: char| !ch.is_ascii_alphanumeric()) {
                if tok.len() >= 4 && tok != "desktop" && tok != "store" && tok != "browser" && tok != "full" && tok != "block" && tok != "google" && tok != "mozilla" && tok != "microsoft" {
                    push_unique_lower(&mut c.app_tokens, tok);
                }
            }
        }
        if app.exe_path.contains('\\') || app.exe_path.to_ascii_lowercase().ends_with(".exe") {
            if let Some(stem) = Path::new(&app.exe_path).file_stem().and_then(|s| s.to_str()) {
                let s_low = stem.trim().to_ascii_lowercase();
                if s_low.len() >= 4 && s_low != "update" && s_low != "launcher" && s_low != "app" {
                    push_unique_lower(&mut c.app_tokens, &s_low);
                }
            }
        }
    }

    let enabled_sites: Vec<SiteRuleDisplay> = sites.iter().filter(|s| s.enabled).cloned().collect();
    for host in expand_hosts_sinkhole_domains(&enabled_sites) {
        let h_low = host.trim().to_ascii_lowercase();
        if h_low.contains('.') {
            push_unique_lower(&mut c.domain_hosts, &h_low);
        }
    }
    for site in &enabled_sites {
        let d_low = site.domain.trim().trim_start_matches("www.").to_ascii_lowercase();
        if d_low.contains('.') {
            push_unique_lower(&mut c.domain_hosts, &d_low);
        }
        let clean_site_label = site
            .label
            .split('/')
            .next()
            .unwrap_or(&site.label)
            .trim()
            .to_ascii_lowercase();
        if clean_site_label.len() >= 4
            && !GENERIC_SUBDOMAIN_LABELS.iter().any(|g| *g == clean_site_label)
        {
            push_unique_lower(&mut c.display_names, &clean_site_label);
            push_unique_lower(&mut c.app_tokens, &clean_site_label);
        }
        if let Some(first_lbl) = d_low.split('.').next() {
            if first_lbl.len() >= 4 && !GENERIC_SUBDOMAIN_LABELS.iter().any(|g| *g == first_lbl) {
                push_unique_lower(&mut c.display_names, first_lbl);
                push_unique_lower(&mut c.app_tokens, first_lbl);
            }
        }
    }

    c
}

fn extract_url_host(url_like: &str) -> Option<String> {
    let low = url_like.trim().to_ascii_lowercase();
    let rest = low
        .strip_prefix("https://")
        .or_else(|| low.strip_prefix("http://"))?;
    let host_port = rest.split(&['/', '?', '#'][..]).next()?;
    let host = host_port.split(':').next()?.trim();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some(host.to_string())
}

fn host_matches_blocked(host: &str, blocked_hosts: &[String]) -> bool {
    let h = host.trim().to_ascii_lowercase();
    blocked_hosts.iter().any(|b| {
        h == *b || h.ends_with(&format!(".{b}"))
    })
}

fn is_browser_host_aumid(aumid_low: &str) -> bool {
    matches!(
        aumid_low,
        "chrome" | "msedge" | "microsoft.microsoftedge" | "brave" | "firefox" | "opera" | "vivaldi"
    ) || aumid_low.starts_with("chrome._crx_")
        || aumid_low.starts_with("msedge._crx_")
        || aumid_low.starts_with("brave._crx_")
        || aumid_low.starts_with("microsoft.microsoftedge.stable_")
        || aumid_low.starts_with("308046b0af4a39cb")
}

/// Strictly evaluates whether a Windows AUMID (plus optional StartApps display name) matches
/// an enabled app or site without ever matching generic browser IDs or unrelated apps.
pub fn aumid_matches_criteria(
    aumid: &str,
    display_name: Option<&str>,
    criteria: &NotifMatchCriteria,
) -> bool {
    let a_low = aumid.trim().to_ascii_lowercase();
    if a_low.is_empty() {
        return false;
    }

    // 1. Exact UWP PFN prefix match
    if criteria
        .pfn_prefixes
        .iter()
        .any(|p| a_low == *p || a_low.starts_with(p))
    {
        return true;
    }

    // 2. Edge/Browser URL-based PWA AUMIDs (`Microsoft.MicrosoftEdge.Stable_...!https://www.instagram.com/...`)
    if let Some((_, tail)) = a_low.split_once('!') {
        if let Some(host) = extract_url_host(tail) {
            return host_matches_blocked(&host, &criteria.domain_hosts);
        }
    }

    // 3. Opaque Chromium PWA AUMIDs (`Chrome._crx_*`, etc.) -> ONLY match via StartApps display name!
    if a_low.starts_with("chrome._crx_")
        || a_low.starts_with("msedge._crx_")
        || a_low.starts_with("brave._crx_")
    {
        if let Some(name) = display_name {
            return display_name_matches_criteria(name, criteria);
        }
        return false;
    }

    // 4. Bare browser AUMIDs are protected unless explicitly enabled as a Full Browser Block app.
    if is_browser_host_aumid(&a_low) {
        if let Some(name) = display_name {
            if is_generic_browser_token(&name.trim().to_ascii_lowercase()) {
                return false;
            }
        }
        return criteria.app_tokens.iter().any(|t| {
            t == &a_low || (is_generic_browser_token(t) && a_low == *t)
        });
    }

    // 5. System toast keys are never muted blindly.
    if a_low.starts_with("windows.") || a_low.starts_with("microsoftwindows.") {
        return false;
    }

    // 6. Win32 AUMID token matching (e.g. `com.squirrel.Discord.Discord`, `Telegram.TelegramDesktop`).
    if let Some(name) = display_name {
        if display_name_matches_criteria(name, criteria) {
            return true;
        }
    }
    let tokens: Vec<&str> = a_low
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 4)
        .collect();
    criteria.app_tokens.iter().any(|want| {
        if is_generic_browser_token(want) {
            return false;
        }
        tokens.iter().any(|tok| *tok == want.as_str())
    })
}

pub fn display_name_matches_criteria(name: &str, criteria: &NotifMatchCriteria) -> bool {
    let n_low = name.trim().to_ascii_lowercase();
    if n_low.is_empty() || is_generic_browser_token(&n_low) {
        return false;
    }
    criteria.display_names.iter().any(|want| {
        n_low == *want
            || n_low.starts_with(&format!("{want} "))
            || n_low.starts_with(&format!("{want}("))
            || n_low.starts_with(&format!("{want}-"))
            || n_low.starts_with(&format!("{want}:"))
    })
}

/// Enumerates immediate child subkey names under `HKCU\<base_subkey>`.
pub fn enumerate_hkcu_subkeys(base_subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    let sub_w = wide(base_subkey);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return out;
        }
        let mut idx = 0u32;
        let mut name_buf = vec![0u16; 1024];
        loop {
            let mut name_len = name_buf.len() as u32;
            let rc = RegEnumKeyExW(
                hk,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if rc == ERROR_NO_MORE_ITEMS || rc != 0 {
                break;
            }
            if name_len > 0 {
                out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
            }
            idx += 1;
        }
        RegCloseKey(hk);
    }
    out
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

#[repr(C)]
struct HStringHeader {
    reserved: [u64; 3],
}

type HString = *mut core::ffi::c_void;
type HResult = i32;

const S_OK: HResult = 0;
const S_FALSE: HResult = 1;
const RPC_E_CHANGED_MODE: HResult = 0x8001_0106u32 as i32;
const RO_INIT_MULTITHREADED: u32 = 1;
const SIGDN_NORMALDISPLAY: u32 = 0;
const KF_FLAG_DEFAULT: u32 = 0;

// Exact IIDs verified against Windows SDK 10.0.26100.0 headers.
const IID_ITOAST_NOTIF_MGR_STATICS2: Guid = Guid {
    data1: 0x7ab9_3c52,
    data2: 0x0e48,
    data3: 0x4750,
    data4: [0xba, 0x9d, 0x1a, 0x41, 0x13, 0x98, 0x18, 0x47],
};
const IID_IUSER_NOTIF_LISTENER_STATICS: Guid = Guid {
    data1: 0xff61_23cf,
    data2: 0x4386,
    data3: 0x4aa3,
    data4: [0xb7, 0x3d, 0xb8, 0x04, 0xe5, 0xb6, 0x3b, 0x23],
};
const FOLDERID_APPS_FOLDER: Guid = Guid {
    data1: 0x1e87_508d,
    data2: 0x89c2,
    data3: 0x42f0,
    data4: [0x8a, 0x7e, 0x64, 0x5a, 0x0f, 0x50, 0xca, 0x58],
};
const BHID_ENUM_ITEMS: Guid = Guid {
    data1: 0x94f6_0519,
    data2: 0x2850,
    data3: 0x4924,
    data4: [0xaa, 0x5a, 0xd1, 0x5e, 0x84, 0x86, 0x80, 0x39],
};
const IID_ISHELL_ITEM: Guid = Guid {
    data1: 0x4382_6d1e,
    data2: 0xe718,
    data3: 0x42ee,
    data4: [0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe],
};
const IID_ISHELL_ITEM2: Guid = Guid {
    data1: 0x7e9f_b0d3,
    data2: 0x919f,
    data3: 0x4307,
    data4: [0xab, 0x2e, 0x9b, 0x18, 0x60, 0x31, 0x0c, 0x93],
};
const IID_IENUM_SHELL_ITEMS: Guid = Guid {
    data1: 0x7062_9033,
    data2: 0xe363,
    data3: 0x4a28,
    data4: [0xa5, 0x67, 0x0d, 0xb7, 0x80, 0x06, 0xe6, 0xd7],
};
const PKEY_APP_USER_MODEL_ID: PropertyKey = PropertyKey {
    fmtid: Guid {
        data1: 0x9f4c_2855,
        data2: 0x9f79,
        data3: 0x4b39,
        data4: [0xa8, 0xd0, 0xe1, 0xd4, 0x2d, 0xe1, 0xd5, 0xf3],
    },
    pid: 5,
};

#[link(name = "shell32")]
extern "system" {
    fn SHGetKnownFolderItem(
        rfid: *const Guid,
        flags: u32,
        h_token: *mut core::ffi::c_void,
        riid: *const Guid,
        ppv: *mut *mut core::ffi::c_void,
    ) -> HResult;
}

struct ComObj(*mut core::ffi::c_void);
impl ComObj {
    unsafe fn vtbl(&self) -> *const *const core::ffi::c_void {
        *(self.0 as *const *const *const core::ffi::c_void)
    }
}
impl Drop for ComObj {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                type ReleaseFn = extern "system" fn(*mut core::ffi::c_void) -> u32;
                let release: ReleaseFn = std::mem::transmute(*self.vtbl().add(2));
                release(self.0);
            }
        }
    }
}

struct ComTaskStr(*mut u16);
impl ComTaskStr {
    fn into_string(self) -> String {
        if self.0.is_null() {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while *self.0.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(self.0, len))
        }
    }
}
impl Drop for ComTaskStr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CoTaskMemFree(self.0.cast());
            }
        }
    }
}

#[derive(Clone, Copy)]
struct CombaseApi {
    ro_initialize: extern "system" fn(u32) -> HResult,
    ro_uninitialize: extern "system" fn(),
    ro_get_activation_factory:
        extern "system" fn(HString, *const Guid, *mut *mut core::ffi::c_void) -> HResult,
    win_create_string_ref:
        extern "system" fn(*const u16, u32, *mut HStringHeader, *mut HString) -> HResult,
}

fn load_combase() -> Option<CombaseApi> {
    static COMBASE: OnceLock<Option<CombaseApi>> = OnceLock::new();
    *COMBASE.get_or_init(|| unsafe {
        let p = system_exe_path("combase.dll");
        let h = LoadLibraryW(wide(&p.to_string_lossy()).as_ptr());
        if h.is_null() {
            return None;
        }
        let p_init = GetProcAddress(h, b"RoInitialize\0".as_ptr())?;
        let p_uninit = GetProcAddress(h, b"RoUninitialize\0".as_ptr())?;
        let p_fac = GetProcAddress(h, b"RoGetActivationFactory\0".as_ptr())?;
        let p_str = GetProcAddress(h, b"WindowsCreateStringReference\0".as_ptr())?;
        Some(CombaseApi {
            ro_initialize: std::mem::transmute(p_init),
            ro_uninitialize: std::mem::transmute(p_uninit),
            ro_get_activation_factory: std::mem::transmute(p_fac),
            win_create_string_ref: std::mem::transmute(p_str),
        })
    })
}

struct RoGuard<'a> {
    api: &'a CombaseApi,
    need_uninit: bool,
}
impl<'a> RoGuard<'a> {
    fn init(api: &'a CombaseApi) -> Option<Self> {
        let hr = (api.ro_initialize)(RO_INIT_MULTITHREADED);
        if hr == S_OK || hr == S_FALSE {
            Some(Self { api, need_uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            Some(Self { api, need_uninit: false })
        } else {
            None
        }
    }
}
impl Drop for RoGuard<'_> {
    fn drop(&mut self) {
        if self.need_uninit {
            (self.api.ro_uninitialize)();
        }
    }
}

struct StaGuard(bool);
impl StaGuard {
    fn init() -> Option<Self> {
        let hr = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) };
        if hr == S_OK || hr == S_FALSE {
            Some(Self(true))
        } else if hr == RPC_E_CHANGED_MODE {
            Some(Self(false))
        } else {
            None
        }
    }
}
impl Drop for StaGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Pure-Rust Shell COM discovery of `(AppID, DisplayName)` across `shell:AppsFolder`
/// (Store apps, Chrome/Edge PWAs, Win32 apps) — zero PowerShell overhead (<5 ms).
pub fn discover_start_app_aumids_native() -> Result<Vec<(String, String)>, String> {
    let _sta = StaGuard::init().ok_or_else(|| "CoInitializeEx failed".to_string())?;
    unsafe {
        let mut folder_raw: *mut core::ffi::c_void = ptr::null_mut();
        let hr = SHGetKnownFolderItem(
            &FOLDERID_APPS_FOLDER,
            KF_FLAG_DEFAULT,
            ptr::null_mut(),
            &IID_ISHELL_ITEM,
            &mut folder_raw,
        );
        if hr < 0 || folder_raw.is_null() {
            return Err(format!("SHGetKnownFolderItem(AppsFolder) hr=0x{:08X}", hr as u32));
        }
        let folder = ComObj(folder_raw);
        type BindToHandlerFn = extern "system" fn(
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
            *const Guid,
            *const Guid,
            *mut *mut core::ffi::c_void,
        ) -> HResult;
        let bind: BindToHandlerFn = std::mem::transmute(*folder.vtbl().add(3));
        let mut enum_raw: *mut core::ffi::c_void = ptr::null_mut();
        let hr_b = bind(
            folder.0,
            ptr::null_mut(),
            &BHID_ENUM_ITEMS,
            &IID_IENUM_SHELL_ITEMS,
            &mut enum_raw,
        );
        if hr_b < 0 || enum_raw.is_null() {
            return Err(format!("BindToHandler(EnumItems) hr=0x{:08X}", hr_b as u32));
        }
        let enumerator = ComObj(enum_raw);
        type NextFn = extern "system" fn(
            *mut core::ffi::c_void,
            u32,
            *mut *mut core::ffi::c_void,
            *mut u32,
        ) -> HResult;
        type QiFn = extern "system" fn(
            *mut core::ffi::c_void,
            *const Guid,
            *mut *mut core::ffi::c_void,
        ) -> HResult;
        type GetDisplayNameFn =
            extern "system" fn(*mut core::ffi::c_void, u32, *mut *mut u16) -> HResult;
        type GetStringFn = extern "system" fn(
            *mut core::ffi::c_void,
            *const PropertyKey,
            *mut *mut u16,
        ) -> HResult;

        let next: NextFn = std::mem::transmute(*enumerator.vtbl().add(3));
        let mut out = Vec::new();
        for _ in 0..4096 {
            let mut item_raw: *mut core::ffi::c_void = ptr::null_mut();
            let mut fetched = 0u32;
            let hr_n = next(enumerator.0, 1, &mut item_raw, &mut fetched);
            if hr_n != S_OK || fetched == 0 || item_raw.is_null() {
                break;
            }
            let item = ComObj(item_raw);
            let qi: QiFn = std::mem::transmute(*item.vtbl().add(0));
            let mut item2_raw: *mut core::ffi::c_void = ptr::null_mut();
            if qi(item.0, &IID_ISHELL_ITEM2, &mut item2_raw) < 0 || item2_raw.is_null() {
                continue;
            }
            let item2 = ComObj(item2_raw);
            let get_str: GetStringFn = std::mem::transmute(*item2.vtbl().add(17));
            let mut aumid_ptr: *mut u16 = ptr::null_mut();
            if get_str(item2.0, &PKEY_APP_USER_MODEL_ID, &mut aumid_ptr) < 0 || aumid_ptr.is_null() {
                continue;
            }
            let aumid = ComTaskStr(aumid_ptr).into_string();
            let get_name: GetDisplayNameFn = std::mem::transmute(*item2.vtbl().add(5));
            let mut name_ptr: *mut u16 = ptr::null_mut();
            let name = if get_name(item2.0, SIGDN_NORMALDISPLAY, &mut name_ptr) >= 0
                && !name_ptr.is_null()
            {
                ComTaskStr(name_ptr).into_string()
            } else {
                String::new()
            };
            let id_t = aumid.trim();
            let name_t = name.trim();
            if !id_t.is_empty() && !name_t.is_empty() {
                out.push((id_t.to_string(), name_t.to_string()));
            }
        }
        Ok(out)
    }
}

/// Discovers `(AppID, DisplayName)` pairs registered with Windows Start Menu / PWAs.
/// Uses native `shell:AppsFolder` COM first (<5 ms, zero PowerShell); falls back to `Get-StartApps`
/// only if COM enumeration fails or returns empty.
pub fn discover_start_app_aumids() -> Vec<(String, String)> {
    if let Ok(list) = discover_start_app_aumids_native() {
        if !list.is_empty() {
            return list;
        }
    }
    let script = "Get-StartApps | ForEach-Object { if ($_.AppID -and $_.Name) { $_.AppID + [char]9 + $_.Name } }";
    let mut cmd = Command::new(system_exe_path(r"WindowsPowerShell\v1.0\powershell.exe"));
    cmd.creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script]);
    let out = run_cmd_timeout(cmd, 6000);
    let Ok(o) = out else {
        return Vec::new();
    };
    if !o.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&o.stdout);
    text.lines()
        .filter_map(|line| {
            let (id, name) = line.split_once('\t')?;
            let id_t = id.trim();
            let name_t = name.trim();
            if id_t.is_empty() || name_t.is_empty() {
                None
            } else {
                Some((id_t.to_string(), name_t.to_string()))
            }
        })
        .collect()
}

static START_APPS_CACHE: OnceLock<Mutex<Option<(Instant, Arc<Vec<(String, String)>>)>>> =
    OnceLock::new();
static START_APPS_WARMING: AtomicBool = AtomicBool::new(false);
const START_APPS_CACHE_TTL: Duration = Duration::from_secs(600);

struct WarmingGuard;
impl Drop for WarmingGuard {
    fn drop(&mut self) {
        START_APPS_WARMING.store(false, Ordering::Release);
    }
}

/// Warms the `Get-StartApps` AUMID cache off the lock critical path (single-flight, non-blocking).
pub fn warm_start_apps_cache_async() {
    if START_APPS_WARMING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("flock-startapps".into())
        .spawn(|| {
            let _guard = WarmingGuard;
            let list = discover_start_app_aumids();
            if list.is_empty() {
                return;
            }
            let cache = START_APPS_CACHE.get_or_init(|| Mutex::new(None));
            if let Ok(mut g) = cache.lock() {
                *g = Some((Instant::now(), Arc::new(list)));
            }
        });
    if spawned.is_err() {
        START_APPS_WARMING.store(false, Ordering::Release);
    }
}

/// Fast non-blocking AUMID lookup: live HKCU registry scan (<1 ms) + cached `Get-StartApps`.
/// Never stalls `engage_live_lock()` on a 6-second PowerShell timeout during low RAM.
pub fn strip_chromium_profile_suffix(aumid: &str) -> Option<&str> {
    let t = aumid.trim();
    let low = t.to_ascii_lowercase();
    if !(low.starts_with("chrome._crx_")
        || low.starts_with("msedge._crx_")
        || low.starts_with("brave._crx_"))
    {
        return None;
    }
    let idx = low.find(".userdata.")?;
    let base = &t[..idx];
    if base.len() <= "chrome._crx_".len() {
        return None;
    }
    Some(base)
}

fn insert_matched_aumid(matched: &mut BTreeSet<String>, id: &str) {
    matched.insert(id.to_string());
    // Chromium StartApps reports `Chrome._crx_<id>.UserData.Profile1` while Windows stores
    // notification state under bare `Chrome._crx_<id>`. Track both so snapshot & restore match.
    if let Some(base) = strip_chromium_profile_suffix(id) {
        matched.insert(base.to_string());
    }
}

pub fn discover_matching_aumids_cached(
    apps: &[AppRuleDisplay],
    sites: &[SiteRuleDisplay],
) -> (NotifMatchCriteria, Vec<String>) {
    let criteria = build_match_criteria(apps, sites);
    let mut matched = BTreeSet::new();

    for key in enumerate_hkcu_subkeys(NOTIF_SETTINGS_SUBKEY) {
        if aumid_matches_criteria(&key, None, &criteria) {
            insert_matched_aumid(&mut matched, &key);
        }
    }
    let mut need_refresh = true;
    let mut cached_list = START_APPS_CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|(ts, arc)| {
                need_refresh = ts.elapsed() >= START_APPS_CACHE_TTL;
                Arc::clone(arc)
            })
        });
    if cached_list.is_none() {
        // Cold-start path (e.g. `--tray --shield-autolock`): run pure-Rust shell:AppsFolder COM
        // synchronously (<5 ms, zero PowerShell) so opaque Chrome._crx_* PWAs are muted on the
        // very first lock instead of waiting for the background warmer.
        if let Ok(list) = discover_start_app_aumids_native() {
            if !list.is_empty() {
                let arc = Arc::new(list);
                if let Ok(mut g) = START_APPS_CACHE.get_or_init(|| Mutex::new(None)).lock() {
                    *g = Some((Instant::now(), Arc::clone(&arc)));
                }
                cached_list = Some(arc);
                need_refresh = false;
            }
        }
    }
    if need_refresh {
        warm_start_apps_cache_async();
    }
    if let Some(list) = cached_list {
        for (id, name) in list.iter() {
            if aumid_matches_criteria(id, Some(name), &criteria) {
                insert_matched_aumid(&mut matched, id);
            }
        }
    }
    (criteria, matched.into_iter().collect())
}

pub fn discover_matching_aumids(
    apps: &[AppRuleDisplay],
    sites: &[SiteRuleDisplay],
) -> (NotifMatchCriteria, Vec<String>) {
    let criteria = build_match_criteria(apps, sites);
    let mut matched = BTreeSet::new();

    for key in enumerate_hkcu_subkeys(NOTIF_SETTINGS_SUBKEY) {
        if aumid_matches_criteria(&key, None, &criteria) {
            insert_matched_aumid(&mut matched, &key);
        }
    }
    for (id, name) in discover_start_app_aumids() {
        if aumid_matches_criteria(&id, Some(&name), &criteria) {
            insert_matched_aumid(&mut matched, &id);
        }
    }
    (criteria, matched.into_iter().collect())
}

pub fn is_safe_aumid(aumid: &str) -> bool {
    let t = aumid.trim();
    !t.is_empty()
        && t.len() <= 512
        && !t.contains('\\')
        && !t.contains("..")
        && !t.chars().any(|c| c.is_control())
}

const FLOCK_MUTED_VAL: &str = "FlockMuted";
const FLOCK_PRIOR_VAL: &str = "FlockPrior";

fn encode_notif_prior(snap: &NotifSettingSnapshot) -> String {
    let opt = |v: Option<u32>| v.map(|n| n.to_string()).unwrap_or_else(|| "NONE".into());
    format!(
        "{}|{}|{}|{}",
        if snap.key_existed { 1 } else { 0 },
        opt(snap.orig_enabled),
        opt(snap.orig_banner),
        opt(snap.orig_action_center),
    )
}

fn decode_notif_prior(aumid: &str, raw: &str) -> Option<NotifSettingSnapshot> {
    let parts: Vec<&str> = raw.split('|').collect();
    if parts.len() != 4 {
        return None;
    }
    let parse_opt = |s: &str| {
        let t = s.trim();
        if t.eq_ignore_ascii_case("NONE") || t.is_empty() {
            Some(None)
        } else {
            t.parse::<u32>().ok().map(Some)
        }
    };
    Some(NotifSettingSnapshot {
        aumid: aumid.to_string(),
        key_existed: parts[0].trim() == "1",
        orig_enabled: parse_opt(parts[1])?,
        orig_banner: parse_opt(parts[2])?,
        orig_action_center: parse_opt(parts[3])?,
    })
}

/// Returns `true` when a key carries FLOCK's exact triple-zero mute values
/// (`Enabled=0 && ShowBanner=0 && ShowInActionCenter=0`).
pub fn is_triple_zero_notif_state(
    enabled: Option<u32>,
    banner: Option<u32>,
    action_center: Option<u32>,
) -> bool {
    enabled == Some(0) && banner == Some(0) && action_center == Some(0)
}

/// Checks whether a key currently has FLOCK's ownership marker (`FlockMuted==1`).
pub fn is_notif_key_flock_marked(base_subkey: &str, aumid: &str) -> bool {
    if !is_safe_aumid(aumid) {
        return false;
    }
    let full = format!(r"{base_subkey}\{aumid}");
    let full_w = wide(&full);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, full_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return false;
        }
        let fm = query_reg_dword(hk, FLOCK_MUTED_VAL);
        RegCloseKey(hk);
        fm == Some(1)
    }
}

/// Checks live registry ownership and active mute state for `NotifSettingResource::observe()`.
pub fn is_notif_key_flock_muted(base_subkey: &str, aumid: &str) -> bool {
    if !is_safe_aumid(aumid) {
        return false;
    }
    let full = format!(r"{base_subkey}\{aumid}");
    let full_w = wide(&full);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, full_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return false;
        }
        let en = query_reg_dword(hk, "Enabled");
        let sb = query_reg_dword(hk, "ShowBanner");
        let ac = query_reg_dword(hk, "ShowInActionCenter");
        let fm = query_reg_dword(hk, FLOCK_MUTED_VAL);
        RegCloseKey(hk);
        fm == Some(1) && is_triple_zero_notif_state(en, sb, ac)
    }
}

/// Lists AUMIDs under `base_subkey` that carry FLOCK's explicit `FlockMuted==1` marker.
/// Never flags or modifies arbitrary user-configured `0/0/0` keys.
pub fn find_stuck_flock_notif_mutes(base_subkey: &str) -> Vec<String> {
    let mut stuck = Vec::new();
    for aumid in enumerate_hkcu_subkeys(base_subkey) {
        if is_notif_key_flock_marked(base_subkey, &aumid) {
            stuck.push(aumid);
        }
    }
    stuck
}

/// Read-only diagnostic: lists legacy unmarked `0/0/0` keys ONLY among AUMIDs matching FLOCK's
/// current app/site rules (for `--doctor` reporting without mutating unrelated user apps).
pub fn find_legacy_unmarked_triple_zero_matched(
    base_subkey: &str,
    apps: &[AppRuleDisplay],
    sites: &[SiteRuleDisplay],
) -> Vec<String> {
    let (_, matched) = discover_matching_aumids_cached(apps, sites);
    let mut hits = Vec::new();
    for aumid in matched {
        if !is_safe_aumid(&aumid) {
            continue;
        }
        let full = format!(r"{base_subkey}\{aumid}");
        let full_w = wide(&full);
        unsafe {
            let mut hk: HKEY = ptr::null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, full_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
                continue;
            }
            let en = query_reg_dword(hk, "Enabled");
            let sb = query_reg_dword(hk, "ShowBanner");
            let ac = query_reg_dword(hk, "ShowInActionCenter");
            let fm = query_reg_dword(hk, FLOCK_MUTED_VAL);
            RegCloseKey(hk);
            if fm != Some(1) && is_triple_zero_notif_state(en, sb, ac) {
                hits.push(aumid);
            }
        }
    }
    hits
}

/// Heals keys explicitly owned by FLOCK (`FlockMuted==1`) by restoring their exact stored
/// `FlockPrior` snapshot (preserving any pre-lock user `Enabled=0`). Never guesses or touches
/// unmarked keys or keys missing `FlockPrior`.
pub fn heal_stuck_flock_notif_mutes(base_subkey: &str) -> usize {
    let stuck = find_stuck_flock_notif_mutes(base_subkey);
    let mut healed = 0usize;
    for aumid in stuck {
        let full = format!(r"{base_subkey}\{aumid}");
        let full_w = wide(&full);
        let prior_opt = unsafe {
            let mut hk: HKEY = ptr::null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, full_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
                continue;
            }
            let p = query_reg_sz(hk, FLOCK_PRIOR_VAL).and_then(|raw| decode_notif_prior(&aumid, &raw));
            RegCloseKey(hk);
            p
        };
        let Some(prior) = prior_opt else {
            continue;
        };
        if restore_notif_setting(base_subkey, &prior).is_ok() {
            healed += 1;
        }
    }
    healed
}

pub fn read_notif_setting_snapshot(base_subkey: &str, aumid: &str) -> NotifSettingSnapshot {
    if !is_safe_aumid(aumid) {
        return NotifSettingSnapshot {
            aumid: String::new(),
            key_existed: false,
            orig_enabled: None,
            orig_banner: None,
            orig_action_center: None,
        };
    }
    let full = format!(r"{base_subkey}\{aumid}");
    let full_w = wide(&full);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, full_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return NotifSettingSnapshot {
                aumid: aumid.to_string(),
                key_existed: false,
                orig_enabled: None,
                orig_banner: None,
                orig_action_center: None,
            };
        }
        let flock_muted = query_reg_dword(hk, FLOCK_MUTED_VAL) == Some(1);
        let flock_prior = query_reg_sz(hk, FLOCK_PRIOR_VAL).and_then(|r| decode_notif_prior(aumid, &r));
        let orig_enabled = query_reg_dword(hk, "Enabled");
        let orig_banner = query_reg_dword(hk, "ShowBanner");
        let orig_action_center = query_reg_dword(hk, "ShowInActionCenter");
        RegCloseKey(hk);
        // First writer wins: if FLOCK already marked this key, return the exact saved FlockPrior
        // rather than re-snapshotting FLOCK's own 0/0/0 mute (preserves user's pre-lock Enabled=0).
        if flock_muted {
            if let Some(p) = flock_prior {
                return p;
            }
        }
        NotifSettingSnapshot {
            aumid: aumid.to_string(),
            key_existed: true,
            orig_enabled,
            orig_banner,
            orig_action_center,
        }
    }
}

pub fn apply_notif_mute(base_subkey: &str, aumid: &str) -> Result<(), String> {
    if !is_safe_aumid(aumid) {
        return Err("Rejected unsafe AUMID key name".into());
    }
    // Capture prior BEFORE creating/mutating the key; if FlockMuted==1 is already present,
    // keep the existing FlockPrior intact (first writer wins across crashes & relocks).
    let already_marked = is_notif_key_flock_marked(base_subkey, aumid);
    let prior = if already_marked {
        None
    } else {
        Some(read_notif_setting_snapshot(base_subkey, aumid))
    };
    let full = format!(r"{base_subkey}\{aumid}");
    let full_w = wide(&full);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        let rc = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            full_w.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_READ | KEY_WRITE,
            ptr::null(),
            &mut hk,
            ptr::null_mut(),
        );
        if rc != 0 {
            return Err(format!("open notif key {aumid} err {rc}"));
        }
        if let Some(ref p) = prior {
            if query_reg_sz(hk, FLOCK_PRIOR_VAL).is_none() {
                let encoded = encode_notif_prior(p);
                if let Err(e) = set_reg_sz(hk, FLOCK_PRIOR_VAL, &encoded) {
                    RegCloseKey(hk);
                    return Err(format!("save FlockPrior {aumid} err {e}"));
                }
            }
        }
        let r0 = set_reg_dword(hk, FLOCK_MUTED_VAL, 1);
        let r1 = set_reg_dword(hk, "Enabled", 0);
        let r2 = set_reg_dword(hk, "ShowBanner", 0);
        let r3 = set_reg_dword(hk, "ShowInActionCenter", 0);
        RegCloseKey(hk);
        if let Err(e) = r0.and(r1).and(r2).and(r3) {
            return Err(format!("mute notif {aumid} err {e}"));
        }
    }
    Ok(())
}

pub fn restore_notif_setting(base_subkey: &str, snap: &NotifSettingSnapshot) -> Result<(), String> {
    if !is_safe_aumid(&snap.aumid) {
        return Err("Rejected unsafe AUMID in recovery state".into());
    }
    let full = format!(r"{base_subkey}\{}", snap.aumid);
    let full_w = wide(&full);
    unsafe {
        // Prefer exact in-key FlockPrior whenever present (immune to stale/lost recovery files).
        let effective = {
            let mut hk_r: HKEY = ptr::null_mut();
            let p = if RegOpenKeyExW(HKEY_CURRENT_USER, full_w.as_ptr(), 0, KEY_READ, &mut hk_r) == 0 {
                let fm = query_reg_dword(hk_r, FLOCK_MUTED_VAL) == Some(1);
                let fp = if fm {
                    query_reg_sz(hk_r, FLOCK_PRIOR_VAL)
                        .and_then(|raw| decode_notif_prior(&snap.aumid, &raw))
                } else {
                    None
                };
                RegCloseKey(hk_r);
                fp
            } else {
                None
            };
            p.unwrap_or_else(|| snap.clone())
        };

        if !effective.key_existed {
            let rc = RegDeleteKeyW(HKEY_CURRENT_USER, full_w.as_ptr());
            if rc == 0 || rc == 2 {
                return Ok(());
            }
            return Err(format!("delete notif key {} err {rc}", effective.aumid));
        }
        let mut hk: HKEY = ptr::null_mut();
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, full_w.as_ptr(), 0, KEY_WRITE, &mut hk);
        if rc == 2 {
            return Ok(());
        }
        if rc != 0 {
            return Err(format!("reopen notif key {} err {rc}", effective.aumid));
        }
        let mut errs = Vec::new();
        for (name, orig) in [
            ("Enabled", effective.orig_enabled),
            ("ShowBanner", effective.orig_banner),
            ("ShowInActionCenter", effective.orig_action_center),
        ] {
            match orig {
                Some(v) => {
                    if let Err(e) = set_reg_dword(hk, name, v) {
                        errs.push(format!("set {name} err {e}"));
                    }
                }
                None => {
                    let nw = wide(name);
                    let drc = RegDeleteValueW(hk, nw.as_ptr());
                    if drc != 0 && drc != 2 {
                        errs.push(format!("del {name} err {drc}"));
                    }
                }
            }
        }
        // Only clear ownership markers AFTER every value restore succeeded so a partial failure
        // leaves FlockMuted + FlockPrior intact for retry.
        if errs.is_empty() {
            for marker in [FLOCK_MUTED_VAL, FLOCK_PRIOR_VAL] {
                let mw = wide(marker);
                let drc = RegDeleteValueW(hk, mw.as_ptr());
                if drc != 0 && drc != 2 {
                    errs.push(format!("del {marker} err {drc}"));
                }
            }
        }
        RegCloseKey(hk);
        if !errs.is_empty() {
            return Err(format!("restore notif {}: {}", effective.aumid, errs.join(", ")));
        }
    }
    Ok(())
}

/// Builds Chromium `NotificationsBlockedForUrls` patterns (e.g. `https://[*.]instagram.com`),
/// inserting primary enabled site domains before expanded companion domains so core sites are never truncated.
pub fn build_chromium_notif_block_patterns(sites: &[SiteRuleDisplay]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut push_root = |raw: &str| {
        let d = raw
            .trim()
            .trim_end_matches('.')
            .trim_start_matches("www.")
            .to_ascii_lowercase();
        if is_valid_hosts_sinkhole_domain(&d) && seen.insert(d.clone()) {
            ordered.push(d);
        }
    };
    for s in sites.iter().filter(|x| x.enabled) {
        push_root(&s.domain);
    }
    let enabled_sites: Vec<SiteRuleDisplay> = sites.iter().filter(|x| x.enabled).cloned().collect();
    for host in expand_hosts_sinkhole_domains(&enabled_sites) {
        let h = host.trim().to_ascii_lowercase();
        if !h.contains('.')
            || h.starts_with("www.")
            || h.starts_with("m.")
            || h.starts_with("i.")
            || h.starts_with("api.")
            || h.starts_with("static.")
        {
            continue;
        }
        push_root(&h);
    }
    let mut out = Vec::new();
    for d in ordered {
        if out.len() >= 256 {
            break;
        }
        out.push(format!("https://[*.]{d}"));
        out.push(format!("http://[*.]{d}"));
    }
    out
}

/// Builds Chromium `URLBlocklist` patterns (up to 1,000 entries covering `https://`, `http://`,
/// `ws://`, and `wss://` for active enabled sites).
pub fn build_chromium_url_blocklist_patterns(sites: &[SiteRuleDisplay]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut push_root = |raw: &str| {
        let d = raw
            .trim()
            .trim_end_matches('.')
            .trim_start_matches("www.")
            .to_ascii_lowercase();
        if is_valid_hosts_sinkhole_domain(&d) && seen.insert(d.clone()) {
            ordered.push(d);
        }
    };
    let enabled_sites: Vec<SiteRuleDisplay> = sites.iter().filter(|x| x.enabled).cloned().collect();
    for s in &enabled_sites {
        push_root(&s.domain);
    }
    for host in expand_hosts_sinkhole_domains(&enabled_sites) {
        let h = host.trim().to_ascii_lowercase();
        if !h.contains('.') || h.starts_with("www.") {
            continue;
        }
        push_root(&h);
    }
    let mut out = Vec::new();
    'outer: for d in ordered {
        for scheme in ["https", "http", "wss", "ws"] {
            if out.len() >= 1000 {
                break 'outer;
            }
            out.push(format!("{scheme}://{d}"));
        }
    }
    out
}

/// Strips exact FLOCK-generated URL/notification policy patterns from a fresh snapshot so a
/// leftover key from an interrupted lock can never be re-saved as the user's "original" policy
/// and restored forever while unlocked. Unrelated enterprise entries stay intact.
pub fn strip_flock_patterns_from_snapshot(
    mut snap: NotifPolicySnapshot,
    flock_patterns: &[String],
) -> NotifPolicySnapshot {
    if !snap.key_existed || flock_patterns.is_empty() {
        return snap;
    }
    snap.prior_values.retain(|(_, val)| {
        !flock_patterns.iter().any(|p| p.eq_ignore_ascii_case(val))
    });
    if snap.prior_values.is_empty() {
        snap.key_existed = false;
    }
    snap
}

/// Removes ONLY exact FLOCK-generated patterns from `leaf` across allowlisted Chromium roots,
/// deleting the subkey only when empty (safe for partial-crash recovery without wiping corp rules).
pub fn remove_flock_patterns_from_chromium_leaf(
    leaf: &str,
    flock_patterns: &[String],
) -> Result<(), String> {
    if flock_patterns.is_empty() {
        return Ok(());
    }
    let mut errs = Vec::new();
    for root in CHROMIUM_POLICY_SUBKEYS {
        let sub = format!(r"{root}\{leaf}");
        if !is_allowed_notif_policy_subkey(&sub) {
            continue;
        }
        let sub_w = wide(&sub);
        unsafe {
            let mut hk: HKEY = ptr::null_mut();
            let rc = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                sub_w.as_ptr(),
                0,
                KEY_READ | KEY_WRITE,
                &mut hk,
            );
            if rc == 2 {
                continue;
            }
            if rc != 0 {
                errs.push(format!("open {sub} err {rc}"));
                continue;
            }
            let mut to_delete = Vec::new();
            let mut remaining = 0usize;
            let mut idx = 0u32;
            let mut nbuf = vec![0u16; 256];
            loop {
                let mut nlen = nbuf.len() as u32;
                let er = RegEnumValueW(
                    hk,
                    idx,
                    nbuf.as_mut_ptr(),
                    &mut nlen,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
                if er == ERROR_NO_MORE_ITEMS || er != 0 {
                    break;
                }
                let name = String::from_utf16_lossy(&nbuf[..nlen as usize]);
                let is_flock = query_reg_sz(hk, &name)
                    .is_some_and(|v| flock_patterns.iter().any(|p| p.eq_ignore_ascii_case(&v)));
                if is_flock {
                    to_delete.push(name);
                } else {
                    remaining += 1;
                }
                idx += 1;
            }
            for name in to_delete {
                let nw = wide(&name);
                let drc = RegDeleteValueW(hk, nw.as_ptr());
                if drc != 0 && drc != 2 {
                    errs.push(format!("delete {sub}\\{name} err {drc}"));
                }
            }
            RegCloseKey(hk);
            if remaining == 0 {
                let drc = RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub_w.as_ptr());
                if drc != 0 && drc != 2 {
                    errs.push(format!("delete {sub} err {drc}"));
                }
            }
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" | "))
    }
}

/// Snapshots any pre-existing `NotificationsBlockedForUrls` or `URLBlocklist` subkey under a
/// Chromium HKLM policy root.
pub fn snapshot_chromium_list_policy(policy_root: &str, leaf: &str) -> NotifPolicySnapshot {
    let sub = format!(r"{policy_root}\{leaf}");
    let sub_w = wide(&sub);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return NotifPolicySnapshot {
                policy_subkey: sub,
                key_existed: false,
                prior_values: Vec::new(),
            };
        }
        let mut vals = Vec::new();
        let mut idx = 0u32;
        let mut nbuf = vec![0u16; 256];
        loop {
            let mut nlen = nbuf.len() as u32;
            let rc = RegEnumValueW(
                hk,
                idx,
                nbuf.as_mut_ptr(),
                &mut nlen,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if rc == ERROR_NO_MORE_ITEMS || rc != 0 {
                break;
            }
            let name = String::from_utf16_lossy(&nbuf[..nlen as usize]);
            if let Some(v) = query_reg_sz(hk, &name) {
                vals.push((name, v));
            }
            idx += 1;
        }
        RegCloseKey(hk);
        NotifPolicySnapshot {
            policy_subkey: sub,
            key_existed: true,
            prior_values: vals,
        }
    }
}

/// Snapshots any pre-existing `NotificationsBlockedForUrls` subkey under a Chromium HKLM policy root.
pub fn snapshot_chromium_notif_policy(policy_root: &str) -> NotifPolicySnapshot {
    snapshot_chromium_list_policy(policy_root, "NotificationsBlockedForUrls")
}

pub fn apply_chromium_list_policies(
    patterns: &[String],
    snapshots: &[NotifPolicySnapshot],
) -> Result<(), String> {
    if patterns.is_empty() {
        return Ok(());
    }
    for snap in snapshots {
        if !is_allowed_notif_policy_subkey(&snap.policy_subkey) {
            return Err(format!("rejected non-allowlisted policy key {}", snap.policy_subkey));
        }
        let sub_w = wide(&snap.policy_subkey);
        unsafe {
            let mut hk: HKEY = ptr::null_mut();
            let rc = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                sub_w.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_WRITE,
                ptr::null(),
                &mut hk,
                ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("open {} err {rc}", snap.policy_subkey));
            }
            let mut next_idx = 1usize;
            for (k, _) in &snap.prior_values {
                if let Ok(n) = k.trim().parse::<usize>() {
                    if n >= next_idx {
                        next_idx = n + 1;
                    }
                }
            }
            for pat in patterns {
                if snap.prior_values.iter().any(|(_, v)| v.eq_ignore_ascii_case(pat)) {
                    continue;
                }
                let _ = set_reg_sz(hk, &next_idx.to_string(), pat);
                next_idx += 1;
            }
            RegCloseKey(hk);
        }
    }
    Ok(())
}

pub fn apply_chromium_notif_block_policies(
    sites: &[SiteRuleDisplay],
    snapshots: &[NotifPolicySnapshot],
) -> Result<(), String> {
    let patterns = build_chromium_notif_block_patterns(sites);
    apply_chromium_list_policies(&patterns, snapshots)
}

pub fn is_allowed_notif_policy_subkey(subkey: &str) -> bool {
    CHROMIUM_POLICY_SUBKEYS.iter().any(|root| {
        subkey.eq_ignore_ascii_case(&format!(r"{root}\NotificationsBlockedForUrls"))
            || subkey.eq_ignore_ascii_case(&format!(r"{root}\URLBlocklist"))
    })
}

pub fn restore_chromium_notif_block_policies(snapshots: &[NotifPolicySnapshot]) -> Result<(), String> {
    let mut errs = Vec::new();
    for snap in snapshots {
        if !is_allowed_notif_policy_subkey(&snap.policy_subkey) {
            errs.push(format!("rejected non-allowlisted policy key {}", snap.policy_subkey));
            continue;
        }
        let sub_w = wide(&snap.policy_subkey);
        unsafe {
            if !snap.key_existed {
                let rc = RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub_w.as_ptr());
                if rc != 0 && rc != 2 {
                    errs.push(format!("delete {} err {rc}", snap.policy_subkey));
                }
                continue;
            }
            let mut hk: HKEY = ptr::null_mut();
            let rc = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                sub_w.as_ptr(),
                0,
                KEY_READ | KEY_WRITE,
                &mut hk,
            );
            if rc == 2 {
                continue;
            }
            if rc != 0 {
                errs.push(format!("reopen {} err {rc}", snap.policy_subkey));
                continue;
            }
            let mut existing_names = Vec::new();
            let mut idx = 0u32;
            let mut nbuf = vec![0u16; 256];
            loop {
                let mut nlen = nbuf.len() as u32;
                let er = RegEnumValueW(
                    hk,
                    idx,
                    nbuf.as_mut_ptr(),
                    &mut nlen,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
                if er == ERROR_NO_MORE_ITEMS || er != 0 {
                    break;
                }
                existing_names.push(String::from_utf16_lossy(&nbuf[..nlen as usize]));
                idx += 1;
            }
            for name in existing_names {
                let nw = wide(&name);
                let drc = RegDeleteValueW(hk, nw.as_ptr());
                if drc != 0 && drc != 2 {
                    errs.push(format!("delete {}\\{} err {drc}", snap.policy_subkey, name));
                }
            }
            for (name, val) in &snap.prior_values {
                if let Err(rc) = set_reg_sz(hk, name, val) {
                    errs.push(format!("restore {}\\{} err {rc}", snap.policy_subkey, name));
                }
            }
            RegCloseKey(hk);
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" | "))
    }
}

/// Best-effort fallback used ONLY when `shield-recovery.txt` is missing during `--cleanup`:
/// removes `URLBlocklist` and `NotificationsBlockedForUrls` subkeys across allowlisted Chromium roots.
pub fn clear_all_chromium_url_and_notif_policies() -> Result<(), String> {
    let mut errs = Vec::new();
    for root in CHROMIUM_POLICY_SUBKEYS {
        for leaf in ["URLBlocklist", "NotificationsBlockedForUrls"] {
            let sub = format!(r"{root}\{leaf}");
            if !is_allowed_notif_policy_subkey(&sub) {
                continue;
            }
            let sub_w = wide(&sub);
            unsafe {
                let mut hk: HKEY = ptr::null_mut();
                let rc = RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    sub_w.as_ptr(),
                    0,
                    KEY_READ | KEY_WRITE,
                    &mut hk,
                );
                if rc == 2 {
                    continue;
                }
                if rc != 0 {
                    errs.push(format!("open {sub} err {rc}"));
                    continue;
                }
                RegCloseKey(hk);
                let drc = RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub_w.as_ptr());
                if drc != 0 && drc != 2 {
                    errs.push(format!("delete {sub} err {drc}"));
                }
            }
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" | "))
    }
}

static NOTIF_LOCK_EPOCH: AtomicU64 = AtomicU64::new(0);
static NOTIF_CLEAR_INFLIGHT: AtomicBool = AtomicBool::new(false);
static ACTIVE_SWEEP_JOB: OnceLock<Mutex<Option<(u64, Arc<crate::shield::app_guard::JobObjectGuard>)>>> =
    OnceLock::new();

struct ClearInflightGuard(u64);
impl Drop for ClearInflightGuard {
    fn drop(&mut self) {
        if let Some(m) = ACTIVE_SWEEP_JOB.get() {
            if let Ok(mut g) = m.lock() {
                if g.as_ref().is_some_and(|(ep, _)| *ep == self.0) {
                    *g = None;
                }
            }
        }
        NOTIF_CLEAR_INFLIGHT.store(false, Ordering::Release);
    }
}

/// Invalidates and immediately terminates any detached background browser-toast sweep
/// (called on unlock / relock so a stale PowerShell sweep can never clear toasts post-unlock
/// or starve the next lock's sweep).
pub fn bump_notif_lock_epoch() -> u64 {
    let next = NOTIF_LOCK_EPOCH.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    if let Some(m) = ACTIVE_SWEEP_JOB.get() {
        if let Ok(mut g) = m.lock() {
            if let Some((_, job)) = g.take() {
                job.terminate();
            }
        }
    }
    next
}

fn is_generic_browser_aumid(aid: &str) -> bool {
    matches!(
        aid.trim().to_ascii_lowercase().as_str(),
        "chrome" | "msedge" | "microsoft.microsoftedge" | "brave" | "firefox" | "opera" | "vivaldi"
    )
}

/// Pure-Rust WinRT COM `UserNotificationListener::Current.GetAccessStatus()` (<1 ms, zero PS).
fn query_notification_listener_status_native() -> Option<String> {
    let api = load_combase()?;
    let _ro = RoGuard::init(&api)?;
    let cls_w = wide("Windows.UI.Notifications.Management.UserNotificationListener");
    let cls_len = (cls_w.len() - 1) as u32;
    let mut hdr = HStringHeader { reserved: [0; 3] };
    let mut hcls: HString = ptr::null_mut();
    unsafe {
        if (api.win_create_string_ref)(cls_w.as_ptr(), cls_len, &mut hdr, &mut hcls) < 0 {
            return None;
        }
        let mut stat_raw: *mut core::ffi::c_void = ptr::null_mut();
        if (api.ro_get_activation_factory)(hcls, &IID_IUSER_NOTIF_LISTENER_STATICS, &mut stat_raw) < 0
            || stat_raw.is_null()
        {
            return None;
        }
        let stat = ComObj(stat_raw);
        type GetCurrentFn =
            extern "system" fn(*mut core::ffi::c_void, *mut *mut core::ffi::c_void) -> HResult;
        // IUserNotificationListenerStatics slot 6 = get_Current
        let get_current: GetCurrentFn = std::mem::transmute(*stat.vtbl().add(6));
        let mut listener_raw: *mut core::ffi::c_void = ptr::null_mut();
        if get_current(stat.0, &mut listener_raw) < 0 || listener_raw.is_null() {
            return None;
        }
        let listener = ComObj(listener_raw);
        type GetAccessStatusFn = extern "system" fn(*mut core::ffi::c_void, *mut i32) -> HResult;
        // IUserNotificationListener slot 7 = GetAccessStatus
        let get_status: GetAccessStatusFn = std::mem::transmute(*listener.vtbl().add(7));
        let mut status = 0i32;
        if get_status(listener.0, &mut status) < 0 {
            return None;
        }
        Some(match status {
            0 => "Unspecified".into(),
            1 => "Allowed".into(),
            2 => "Denied".into(),
            _ => "Unavailable".into(),
        })
    }
}

/// Checks Windows `UserNotificationListener` access status read-only (never removes notifications).
/// Pure-Rust WinRT COM (<1 ms, zero PowerShell); falls back gracefully only if COM activation fails.
pub fn query_notification_listener_status() -> String {
    query_notification_listener_status_native().unwrap_or_else(|| "Unavailable".into())
}

/// Pure-Rust WinRT COM `ToastNotificationManager::History.Clear(aumid)` for non-browser AUMIDs.
/// Executes in-process in ~1-3 ms with zero subprocesses or PowerShell memory spikes.
fn clear_toast_history_native(aumids: &[String]) -> (usize, usize) {
    let targets: Vec<&str> = aumids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !is_generic_browser_aumid(s))
        .collect();
    if targets.is_empty() {
        return (0, 0);
    }
    let Some(api) = load_combase() else {
        return (0, targets.len());
    };
    let Some(_ro) = RoGuard::init(&api) else {
        return (0, targets.len());
    };
    let cls_w = wide("Windows.UI.Notifications.ToastNotificationManager");
    let cls_len = (cls_w.len() - 1) as u32;
    let mut cls_hdr = HStringHeader { reserved: [0; 3] };
    let mut hcls: HString = ptr::null_mut();
    unsafe {
        if (api.win_create_string_ref)(cls_w.as_ptr(), cls_len, &mut cls_hdr, &mut hcls) < 0 {
            return (0, targets.len());
        }
        let mut mgr_raw: *mut core::ffi::c_void = ptr::null_mut();
        if (api.ro_get_activation_factory)(hcls, &IID_ITOAST_NOTIF_MGR_STATICS2, &mut mgr_raw) < 0
            || mgr_raw.is_null()
        {
            return (0, targets.len());
        }
        let mgr = ComObj(mgr_raw);
        type GetHistoryFn =
            extern "system" fn(*mut core::ffi::c_void, *mut *mut core::ffi::c_void) -> HResult;
        // IToastNotificationManagerStatics2 slot 6 = get_History
        let get_history: GetHistoryFn = std::mem::transmute(*mgr.vtbl().add(6));
        let mut hist_raw: *mut core::ffi::c_void = ptr::null_mut();
        if get_history(mgr.0, &mut hist_raw) < 0 || hist_raw.is_null() {
            return (0, targets.len());
        }
        let hist = ComObj(hist_raw);
        type ClearWithIdFn = extern "system" fn(*mut core::ffi::c_void, HString) -> HResult;
        // IToastNotificationHistory slot 12 = ClearWithId
        let clear_with_id: ClearWithIdFn = std::mem::transmute(*hist.vtbl().add(12));
        let mut ok_count = 0usize;
        let mut fail_count = 0usize;
        for aid in targets {
            let aid_w = wide(aid);
            let aid_len = (aid_w.len() - 1) as u32;
            let mut hdr = HStringHeader { reserved: [0; 3] };
            let mut haid: HString = ptr::null_mut();
            if (api.win_create_string_ref)(aid_w.as_ptr(), aid_len, &mut hdr, &mut haid) >= 0 {
                if clear_with_id(hist.0, haid) >= 0 {
                    ok_count += 1;
                } else {
                    fail_count += 1;
                }
            } else {
                fail_count += 1;
            }
        }
        (ok_count, fail_count)
    }
}

fn should_run_browser_toast_sweep(
    criteria: &NotifMatchCriteria,
    matched_aumids: &[String],
    listener_status: &str,
) -> bool {
    if listener_status != "Allowed" {
        return false;
    }
    if matched_aumids.is_empty()
        && criteria.pfn_prefixes.is_empty()
        && criteria.display_names.is_empty()
        && criteria.domain_hosts.is_empty()
    {
        return false;
    }
    true
}

fn sanitize_env_lines(items: &[String]) -> String {
    items
        .iter()
        .map(|s| s.replace(['\r', '\n', '\0'], "").trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Clears matched non-browser AUMID toast history **synchronously in-process** via WinRT COM
/// (`<5 ms`, zero PowerShell), then schedules the optional generic-browser Action Center sweep
/// **detached at below-normal priority** only when `UserNotificationListener == Allowed`.
/// Never stalls `engage_live_lock()` or falsely marks Shield `Partial` on optional listener status.
pub fn clear_matching_notifications(
    criteria: &NotifMatchCriteria,
    matched_aumids: &[String],
) -> NotifClearReport {
    let mut rep = NotifClearReport::default();
    if matched_aumids.is_empty()
        && criteria.pfn_prefixes.is_empty()
        && criteria.display_names.is_empty()
        && criteria.domain_hosts.is_empty()
    {
        rep.listener_status = "Skipped".into();
        return rep;
    }

    let (native_ok, native_fail) = clear_toast_history_native(matched_aumids);
    // Microsoft documents ToastNotificationManager.History.ClearWithId as scoped to same-package
    // apps (it may return S_OK as a no-op for unrelated apps). Report `cleared = 0` honestly until
    // the listener sweep confirms actual removal; rely on HKCU Notifications\Settings mutes first.
    let status = query_notification_listener_status();
    rep.listener_status = status.clone();
    if native_ok > 0 || native_fail > 0 {
        crate::shield::live_guard::log_shield_event(
            "NOTIF_NATIVE_HISTORY",
            &format!("ok={native_ok} fail={native_fail} (best-effort; HKCU mutes active)"),
        );
    }

    if should_run_browser_toast_sweep(criteria, matched_aumids, &status) {
        let epoch = NOTIF_LOCK_EPOCH.load(Ordering::Acquire);
        if NOTIF_CLEAR_INFLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let crit_bg = criteria.clone();
            let aumids_bg = matched_aumids.to_vec();
            let spawned = std::thread::Builder::new()
                .name("flock-toast-clr".into())
                .spawn(move || {
                    let _guard = ClearInflightGuard(epoch);
                    unsafe {
                        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
                    }
                    if NOTIF_LOCK_EPOCH.load(Ordering::Acquire) != epoch {
                        return;
                    }
                    let (st, n) = run_listener_toast_sweep_ps(&crit_bg, &aumids_bg, epoch);
                    crate::shield::live_guard::log_shield_event(
                        "NOTIF_SWEEP_BG",
                        &format!("status={st} cleared={n}"),
                    );
                });
            if spawned.is_err() {
                NOTIF_CLEAR_INFLIGHT.store(false, Ordering::Release);
            }
        }
    } else if status != "Allowed" {
        crate::shield::live_guard::log_shield_event(
            "NOTIF_LISTENER_INFO",
            &format!("status={status} history_calls={native_ok} (registry/policy mutes active)"),
        );
    }
    rep
}

/// Optional detached PowerShell sweep for generic browser toasts (e.g. `Chrome` / `msedge`
/// carrying a blocked domain title) when `UserNotificationListener` permission is `Allowed`.
/// Inner `$t.Wait(4500)` strictly stays inside the outer `8000 ms` process-tree kill timeout.
fn run_listener_toast_sweep_ps(
    criteria: &NotifMatchCriteria,
    matched_aumids: &[String],
    expected_epoch: u64,
) -> (String, usize) {
    if NOTIF_LOCK_EPOCH.load(Ordering::Acquire) != expected_epoch {
        return ("Cancelled".into(), 0);
    }
    let ps = r#"
$ErrorActionPreference = 'Stop'
$null = [Windows.UI.Notifications.Management.UserNotificationListener, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.UI.Notifications.NotificationKinds, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.UI.Notifications.KnownNotificationBindings, Windows.UI.Notifications, ContentType = WindowsRuntime]
Add-Type -AssemblyName System.Runtime.WindowsRuntime

$splitLines = {
    param($s)
    if ([string]::IsNullOrWhiteSpace($s)) { return @() }
    return @($s -split "`r?`n" | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' })
}
$aumids = & $splitLines $env:FLOCK_NOTIF_AUMIDS
$pfns   = & $splitLines $env:FLOCK_NOTIF_PFNS
$names  = & $splitLines $env:FLOCK_NOTIF_NAMES
$hosts  = & $splitLines $env:FLOCK_NOTIF_HOSTS

$cleared = 0
$seenIds = New-Object 'System.Collections.Generic.HashSet[uint32]'
$listener = [Windows.UI.Notifications.Management.UserNotificationListener]::Current
$status = $listener.GetAccessStatus().ToString()
Write-Output ("STATUS=" + $status)

if ($status -eq 'Allowed') {
    $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    })[0]
    $m = $asTask.MakeGenericMethod([System.Collections.Generic.IReadOnlyList[Windows.UI.Notifications.UserNotification]])
    $t = $m.Invoke($null, @($listener.GetNotificationsAsync([Windows.UI.Notifications.NotificationKinds]::Toast)))
    if ($t.Wait(4500)) {
        $notifs = $t.Result
    } else {
        $notifs = $null
        Write-Output "STATUS=Timeout"
    }
    if ($null -ne $notifs) {
        foreach ($n in $notifs) {
            try {
                $id = [uint32]$n.Id
                $aumid = ''
                $appName = ''
                try { if ($n.AppInfo.AppUserModelId) { $aumid = $n.AppInfo.AppUserModelId.ToLowerInvariant() } } catch {}
                try { if ($n.AppInfo.DisplayInfo.DisplayName) { $appName = $n.AppInfo.DisplayInfo.DisplayName.ToLowerInvariant() } } catch {}

                $hit = $false
                if ($aumid -ne '' -and $aumids -contains $aumid) { $hit = $true }
                if (-not $hit -and $aumid -ne '') {
                    foreach ($p in $pfns) {
                        if ($aumid -eq $p -or $aumid.StartsWith($p)) { $hit = $true; break }
                    }
                }
                if (-not $hit -and $appName -ne '' -and $appName -notin @('chrome','msedge','edge','brave','firefox','opera','vivaldi')) {
                    foreach ($nm in $names) {
                        if ($appName -eq $nm -or $appName.StartsWith($nm + ' ') -or $appName.StartsWith($nm + '(') -or $appName.StartsWith($nm + '-') -or $appName.StartsWith($nm + ':')) {
                            $hit = $true; break
                        }
                    }
                }
                if (-not $hit -and ($aumid -in @('chrome','msedge','microsoft.microsoftedge','brave','firefox','opera','vivaldi') -or $aumid.StartsWith('microsoft.microsoftedge.stable_') -or $aumid.StartsWith('308046b0af4a39cb'))) {
                    $lines = @()
                    try {
                        $b = $n.Notification.Visual.GetBinding([Windows.UI.Notifications.KnownNotificationBindings]::ToastGeneric)
                        if ($null -ne $b) {
                            foreach ($te in $b.GetTextElements()) {
                                if ($te.Text) { $lines += $te.Text.ToLowerInvariant() }
                            }
                        }
                    } catch {}
                    $first = if ($lines.Count -gt 0) { $lines[0].Trim() } else { '' }
                    if ($first -ne '') {
                        foreach ($nm in $names) {
                            if ($first -eq $nm) { $hit = $true; break }
                        }
                    }
                    if (-not $hit) {
                        $joined = $lines -join "`n"
                        foreach ($h in $hosts) {
                            $esc = [regex]::Escape($h)
                            if ($joined -match ("(?<![a-z0-9-])" + $esc + "(?![a-z0-9-])")) {
                                $hit = $true; break
                            }
                        }
                    }
                }
                if ($hit -and $seenIds.Add($id)) {
                    $listener.RemoveNotification($id)
                    $cleared++
                }
            } catch {}
        }
    }
}
Write-Output ("CLEARED=" + $cleared)
"#;

    use std::io::Read;
    use std::os::windows::io::AsRawHandle;
    use std::process::Stdio;
    let mut cmd = Command::new(system_exe_path(r"WindowsPowerShell\v1.0\powershell.exe"));
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env("FLOCK_NOTIF_AUMIDS", sanitize_env_lines(matched_aumids))
        .env("FLOCK_NOTIF_PFNS", sanitize_env_lines(&criteria.pfn_prefixes))
        .env("FLOCK_NOTIF_NAMES", sanitize_env_lines(&criteria.display_names))
        .env("FLOCK_NOTIF_HOSTS", sanitize_env_lines(&criteria.domain_hosts))
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps]);
    let job_arc = crate::shield::app_guard::JobObjectGuard::new_kill_on_close().map(Arc::new);
    if let Some(ref j) = job_arc {
        let slot = ACTIVE_SWEEP_JOB.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = slot.lock() {
            *g = Some((expected_epoch, j.clone()));
        }
    }
    let Ok(mut child) = cmd.spawn() else {
        return ("SpawnError".into(), 0);
    };
    if let Some(ref j) = job_arc {
        let _ = j.assign(child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE);
    }
    if NOTIF_LOCK_EPOCH.load(Ordering::Acquire) != expected_epoch {
        if let Some(ref j) = job_arc {
            j.terminate();
        }
        let _ = child.kill();
        let _ = child.wait();
        return ("Cancelled".into(), 0);
    }
    let out_h = child.stdout.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = s.read_to_end(&mut v);
            v
        })
    });
    let deadline = Instant::now() + Duration::from_millis(8000);
    let exited_ok = loop {
        if NOTIF_LOCK_EPOCH.load(Ordering::Acquire) != expected_epoch {
            if let Some(ref j) = job_arc {
                j.terminate();
            }
            let _ = child.kill();
            let _ = child.wait();
            return ("Cancelled".into(), 0);
        }
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(40)),
            _ => {
                if let Some(ref j) = job_arc {
                    j.terminate();
                }
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    if !exited_ok {
        return ("Timeout".into(), 0);
    }
    let raw = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let txt = String::from_utf8_lossy(&raw);
    let mut st = String::new();
    let mut clr = 0usize;
    for line in txt.lines() {
        if let Some(s) = line.strip_prefix("STATUS=") {
            st = s.trim().to_string();
        } else if let Some(n) = line.strip_prefix("CLEARED=") {
            clr = n.trim().parse().unwrap_or(0);
        }
    }
    if st.is_empty() {
        st = "Error".into();
    }
    (st, clr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shield::app_guard::sample_preset_apps;
    use crate::shield::domain_hash::sample_preset_sites;

    #[test]
    fn aumid_matching_catches_pwas_and_blocks_false_positives() {
        let mut apps = sample_preset_apps();
        for a in &mut apps {
            if a.label.contains("Discord") {
                a.enabled = true;
            }
        }
        let sites = sample_preset_sites();
        let c = build_match_criteria(&apps, &sites);

        // Must match real target keys
        assert!(aumid_matches_criteria(
            "5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App",
            Some("WhatsApp"),
            &c
        ));
        assert!(aumid_matches_criteria(
            "Chrome._crx_akpamiohjfjfndmaldlcfphjmp",
            Some("Instagram"),
            &c
        ));
        assert!(aumid_matches_criteria(
            "Chrome._crx_gfgbgjphjkmbhogcpckgpapbag",
            Some("Snapchat"),
            &c
        ));
        assert!(aumid_matches_criteria(
            "Microsoft.MicrosoftEdge.Stable_8wekyb3d8bbwe!https://www.instagram.com/?utm_source=pwa_homescreen&__pwa=1",
            None,
            &c
        ));
        assert!(aumid_matches_criteria(
            "Microsoft.MicrosoftEdge.Stable_8wekyb3d8bbwe!https://www.snapchat.com/web",
            None,
            &c
        ));
        assert!(aumid_matches_criteria(
            "com.squirrel.Discord.Discord",
            Some("Discord"),
            &c
        ));

        // Must NOT match unrelated apps or bare browsers (especially short "x" token from x.com!)
        assert!(!aumid_matches_criteria("Chrome", Some("Google Chrome"), &c));
        assert!(!aumid_matches_criteria(
            "Chrome._crx_agimnkijcamfeangaknmldooml",
            Some("YouTube"),
            &c
        ));
        assert!(!aumid_matches_criteria(
            "Chrome._crx_fmgjjmmmlfcabfkddbjimcfncm",
            Some("Gmail"),
            &c
        ));
        assert!(!aumid_matches_criteria(
            "Microsoft.MicrosoftEdge.Stable_8wekyb3d8bbwe!https://www.youtube.com/",
            None,
            &c
        ));
        assert!(!aumid_matches_criteria("Spotify.desktop.client", Some("Spotify"), &c));
        assert!(!aumid_matches_criteria("OpenAI.Codex_2p2nqsd0c76g0!App", Some("Codex"), &c));
        assert!(!aumid_matches_criteria("Xbox.App", Some("Xbox"), &c));
        assert!(!aumid_matches_criteria("Windows.SystemToast.LowDisk", None, &c));

        // Legacy custom rule with generic label/hint "open" must never match OpenAI/unrelated apps
        let open_sites = vec![SiteRuleDisplay {
            label: "Open".into(),
            domain: "open.spotify.com".into(),
            title_hints: vec!["open".into()],
            enabled: true,
        }];
        let oc = build_match_criteria(&[], &open_sites);
        assert!(!oc.display_names.iter().any(|d| d == "open"));
        assert!(!oc.app_tokens.iter().any(|d| d == "open"));
        assert!(oc.domain_hosts.iter().any(|h| h == "open.spotify.com"));
        assert!(!aumid_matches_criteria("OpenAI.Codex_2p2nqsd0c76g0!App", Some("OpenAI"), &oc));
        assert!(build_chromium_notif_block_patterns(&open_sites)
            .iter()
            .any(|p| p == "https://[*.]open.spotify.com"));
    }

    #[test]
    fn notif_setting_registry_snapshot_mute_and_exact_restore() {
        let base = format!(r"Software\FLOCK_ShieldTest_Notif_{}", std::process::id());
        let existing_id = "ExistingTestApp!A";
        let fresh_id = "FreshTestApp!B";

        // Seed ExistingTestApp with Enabled=1, ShowInActionCenter=1, ShowBanner omitted
        let existing_full = format!(r"{base}\{existing_id}");
        unsafe {
            let mut hk: HKEY = ptr::null_mut();
            assert_eq!(
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    wide(&existing_full).as_ptr(),
                    0,
                    ptr::null(),
                    0,
                    KEY_WRITE,
                    ptr::null(),
                    &mut hk,
                    ptr::null_mut(),
                ),
                0
            );
            set_reg_dword(hk, "Enabled", 1).unwrap();
            set_reg_dword(hk, "ShowInActionCenter", 1).unwrap();
            RegCloseKey(hk);
        }

        let snap_existing = read_notif_setting_snapshot(&base, existing_id);
        let snap_fresh = read_notif_setting_snapshot(&base, fresh_id);
        assert!(snap_existing.key_existed);
        assert_eq!(snap_existing.orig_enabled, Some(1));
        assert_eq!(snap_existing.orig_banner, None);
        assert_eq!(snap_existing.orig_action_center, Some(1));
        assert!(!snap_fresh.key_existed);

        // Apply mutes (FlockMuted=1 + FlockPrior saves exact original state before mutating)
        apply_notif_mute(&base, existing_id).unwrap();
        apply_notif_mute(&base, fresh_id).unwrap();
        assert!(is_notif_key_flock_muted(&base, existing_id));
        assert!(is_notif_key_flock_muted(&base, fresh_id));
        let muted_existing = read_notif_setting_snapshot(&base, existing_id);
        let muted_fresh = read_notif_setting_snapshot(&base, fresh_id);
        assert_eq!(muted_existing.orig_enabled, Some(1), "FlockPrior must preserve pre-lock Enabled=1");
        assert_eq!(muted_existing.orig_banner, None);
        assert_eq!(muted_existing.orig_action_center, Some(1));
        assert!(!muted_fresh.key_existed, "FlockPrior must record fresh key as absent");

        // Restore cleanly
        restore_notif_setting(&base, &snap_existing).unwrap();
        restore_notif_setting(&base, &snap_fresh).unwrap();
        assert!(!is_notif_key_flock_muted(&base, existing_id));
        let rest_existing = read_notif_setting_snapshot(&base, existing_id);
        let rest_fresh = read_notif_setting_snapshot(&base, fresh_id);
        assert!(rest_existing.key_existed);
        assert_eq!(rest_existing.orig_enabled, Some(1));
        assert_eq!(rest_existing.orig_banner, None);
        assert_eq!(rest_existing.orig_action_center, Some(1));
        assert!(!rest_fresh.key_existed);

        // Cleanup throwaway test root
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&existing_full).as_ptr());
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&base).as_ptr());
        }
    }

    #[test]
    fn enabled_zero_user_app_lock_crash_relock_unlock_stays_muted() {
        let base = format!(r"Software\FLOCK_FlockPriorTest_{}", std::process::id());
        let user_zero_id = "UserMutedApp!Zero";
        let user_triple_id = "UserTripleZero!Exact";
        let full_z = format!(r"{base}\{user_zero_id}");
        let full_t = format!(r"{base}\{user_triple_id}");
        unsafe {
            for (full, triple) in [(&full_z, false), (&full_t, true)] {
                let mut hk: HKEY = ptr::null_mut();
                assert_eq!(
                    RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        wide(full).as_ptr(),
                        0,
                        ptr::null(),
                        0,
                        KEY_WRITE,
                        ptr::null(),
                        &mut hk,
                        ptr::null_mut(),
                    ),
                    0
                );
                set_reg_dword(hk, "Enabled", 0).unwrap();
                if triple {
                    set_reg_dword(hk, "ShowBanner", 0).unwrap();
                    set_reg_dword(hk, "ShowInActionCenter", 0).unwrap();
                }
                RegCloseKey(hk);
            }
        }

        // Unmarked user 0/0/0 must NEVER be touched by find_stuck_flock_notif_mutes/heal.
        assert!(find_stuck_flock_notif_mutes(&base).is_empty());
        assert_eq!(heal_stuck_flock_notif_mutes(&base), 0);

        // User-muted Enabled=0 app: lock -> simulate lost recovery file -> lock again -> heal/unlock.
        apply_notif_mute(&base, user_zero_id).unwrap();
        assert!(is_notif_key_flock_muted(&base, user_zero_id));
        // Second lock with no recovery file must NOT overwrite FlockPrior.
        apply_notif_mute(&base, user_zero_id).unwrap();
        assert_eq!(find_stuck_flock_notif_mutes(&base), vec![user_zero_id.to_string()]);
        assert_eq!(heal_stuck_flock_notif_mutes(&base), 1);
        assert!(find_stuck_flock_notif_mutes(&base).is_empty());
        let after_z = read_notif_setting_snapshot(&base, user_zero_id);
        assert!(after_z.key_existed);
        assert_eq!(
            (after_z.orig_enabled, after_z.orig_banner, after_z.orig_action_center),
            (Some(0), None, None),
            "user Enabled=0 must stay muted after lock -> crash -> relock -> unlock"
        );

        // Same guarantee for a user who genuinely set all three 0/0/0 before FLOCK touched it.
        apply_notif_mute(&base, user_triple_id).unwrap();
        apply_notif_mute(&base, user_triple_id).unwrap();
        assert_eq!(heal_stuck_flock_notif_mutes(&base), 1);
        let after_t = read_notif_setting_snapshot(&base, user_triple_id);
        assert_eq!(
            (after_t.orig_enabled, after_t.orig_banner, after_t.orig_action_center),
            (Some(0), Some(0), Some(0)),
            "user 0/0/0 must stay 0/0/0 when FlockPrior recorded it"
        );

        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&full_z).as_ptr());
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&full_t).as_ptr());
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&base).as_ptr());
        }
    }

    #[test]
    fn notif_snapshot_roundtrip_handles_special_edge_pwa_chars() {
        let orig = NotifSettingSnapshot {
            aumid: "Microsoft.MicrosoftEdge.Stable_8wekyb3d8bbwe!https://www.instagram.com/?utm_source=pwa_homescreen&__pwa=1|pipe".into(),
            key_existed: true,
            orig_enabled: None,
            orig_banner: Some(1),
            orig_action_center: Some(0),
        };
        let line = orig.serialize_line();
        let rest = line.strip_prefix("NOTIF=").unwrap();
        assert_eq!(NotifSettingSnapshot::parse_line(rest), Some(orig));
    }

    #[test]
    fn chromium_notif_block_patterns_cover_active_domains() {
        let pats = build_chromium_notif_block_patterns(&sample_preset_sites());
        assert!(pats.iter().any(|p| p == "https://[*.]instagram.com"));
        assert!(pats.iter().any(|p| p == "https://[*.]snapchat.com"));
        assert!(pats.iter().any(|p| p == "https://[*.]web.whatsapp.com"));
        assert!(pats.iter().any(|p| p == "https://[*.]x.com"));
        assert!(!pats.iter().any(|p| p.contains("reddit.com")));
    }

    #[test]
    fn strip_chromium_profile_suffix_matches_bare_notif_key() {
        assert_eq!(
            strip_chromium_profile_suffix("Chrome._crx_akpamiohjfjfndmaldlcfphjmp.UserData.Profile1"),
            Some("Chrome._crx_akpamiohjfjfndmaldlcfphjmp")
        );
        assert_eq!(
            strip_chromium_profile_suffix("Chrome._crx_akpamiohjfjfndmaldlcfphjmp"),
            None
        );
        assert_eq!(
            strip_chromium_profile_suffix("5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App"),
            None
        );
        let mut s = BTreeSet::new();
        insert_matched_aumid(&mut s, "Chrome._crx_akpamiohjfjfndmaldlcfphjmp.UserData.Profile1");
        assert!(s.contains("Chrome._crx_akpamiohjfjfndmaldlcfphjmp"));
        assert!(s.contains("Chrome._crx_akpamiohjfjfndmaldlcfphjmp.UserData.Profile1"));
    }

    #[test]
    fn aumid_and_policy_subkey_validators_block_traversal() {
        assert!(is_safe_aumid("Chrome._crx_akpamiohjfjfndmaldlcfphjmp"));
        assert!(is_safe_aumid("5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App"));
        assert!(!is_safe_aumid(""));
        assert!(!is_safe_aumid(r"..\Run"));
        assert!(!is_safe_aumid("foo\\bar"));
        assert!(!is_safe_aumid("foo\0bar"));
        assert!(!is_safe_aumid(&"a".repeat(513)));

        assert!(is_allowed_notif_policy_subkey(
            r"SOFTWARE\Policies\Google\Chrome\NotificationsBlockedForUrls"
        ));
        assert!(is_allowed_notif_policy_subkey(
            r"software\policies\microsoft\edge\notificationsblockedforurls"
        ));
        assert!(is_allowed_notif_policy_subkey(
            r"SOFTWARE\Policies\Google\Chrome\URLBlocklist"
        ));
        assert!(!is_allowed_notif_policy_subkey(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        ));
        assert!(!is_allowed_notif_policy_subkey(
            r"SOFTWARE\Policies\Google\Chrome"
        ));

        let url_pats = build_chromium_url_blocklist_patterns(&sample_preset_sites());
        assert!(url_pats.len() <= 1000);
        assert!(url_pats.iter().any(|p| p == "https://instagram.com"));
        assert!(url_pats.iter().any(|p| p == "http://instagram.com"));
        assert!(url_pats.iter().any(|p| p == "wss://instagram.com"));
        assert!(url_pats.iter().any(|p| p == "ws://instagram.com"));
        assert!(!url_pats.iter().any(|p| p.contains("reddit.com")));
    }

    #[test]
    fn chromium_list_snapshot_strips_poisoned_flock_entries_keeps_corp() {
        let flock_pats = build_chromium_notif_block_patterns(&sample_preset_sites());
        let poisoned_only = NotifPolicySnapshot {
            policy_subkey: r"SOFTWARE\Policies\Google\Chrome\NotificationsBlockedForUrls".into(),
            key_existed: true,
            prior_values: vec![
                ("1".into(), "https://[*.]instagram.com".into()),
                ("2".into(), "http://[*.]snapchat.com".into()),
            ],
        };
        let cleaned = strip_flock_patterns_from_snapshot(poisoned_only, &flock_pats);
        assert!(!cleaned.key_existed);
        assert!(cleaned.prior_values.is_empty());

        let mixed = NotifPolicySnapshot {
            policy_subkey: r"SOFTWARE\Policies\Google\Chrome\NotificationsBlockedForUrls".into(),
            key_existed: true,
            prior_values: vec![
                ("1".into(), "https://[*.]instagram.com".into()),
                ("2".into(), "https://corp.internal".into()),
            ],
        };
        let cleaned_mix = strip_flock_patterns_from_snapshot(mixed, &flock_pats);
        assert!(cleaned_mix.key_existed);
        assert_eq!(cleaned_mix.prior_values, vec![("2".into(), "https://corp.internal".into())]);
    }

    #[test]
    fn native_com_apps_folder_and_listener_status_work_without_ps() {
        let status = query_notification_listener_status();
        assert!(
            matches!(
                status.as_str(),
                "Allowed" | "Denied" | "Unspecified" | "Unavailable"
            ),
            "unexpected listener status: {status}"
        );
        let apps = discover_start_app_aumids_native().expect("AppsFolder COM enumeration");
        assert!(!apps.is_empty(), "expected at least one app in shell:AppsFolder");
        assert!(apps.iter().all(|(id, name)| !id.is_empty() && !name.is_empty()));
        // Verify cold-start cached lookup populates START_APPS_CACHE synchronously without PS.
        let _ = discover_matching_aumids_cached(&[], &sample_preset_sites());
        let cached_present = START_APPS_CACHE
            .get()
            .and_then(|m| m.lock().ok())
            .and_then(|g| g.as_ref().map(|(_, arc)| !arc.is_empty()))
            .unwrap_or(false);
        assert!(cached_present, "START_APPS_CACHE must be populated synchronously on cold lookup");
    }

    #[test]
    fn browser_toast_sweep_skips_when_denied_or_empty() {
        let mut crit = NotifMatchCriteria::default();
        assert!(!should_run_browser_toast_sweep(&crit, &[], "Allowed"));
        crit.domain_hosts.push("instagram.com".into());
        assert!(!should_run_browser_toast_sweep(&crit, &[], "Denied"));
        assert!(!should_run_browser_toast_sweep(&crit, &[], "Unspecified"));
        assert!(should_run_browser_toast_sweep(&crit, &[], "Allowed"));
        let e1 = bump_notif_lock_epoch();
        let e2 = bump_notif_lock_epoch();
        assert!(e2 > e1);
    }
}
