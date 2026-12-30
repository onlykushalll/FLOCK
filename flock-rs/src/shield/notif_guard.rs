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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use std::ptr;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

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

/// Discovers `(AppID, DisplayName)` pairs registered with Windows Start Menu / PWAs via `Get-StartApps`.
pub fn discover_start_app_aumids() -> Vec<(String, String)> {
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
    let cached_list = START_APPS_CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|(ts, arc)| {
                need_refresh = ts.elapsed() >= START_APPS_CACHE_TTL;
                Arc::clone(arc)
            })
        });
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
        let orig_enabled = query_reg_dword(hk, "Enabled");
        let orig_banner = query_reg_dword(hk, "ShowBanner");
        let orig_action_center = query_reg_dword(hk, "ShowInActionCenter");
        RegCloseKey(hk);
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
            KEY_WRITE,
            ptr::null(),
            &mut hk,
            ptr::null_mut(),
        );
        if rc != 0 {
            return Err(format!("open notif key {aumid} err {rc}"));
        }
        let r1 = set_reg_dword(hk, "Enabled", 0);
        let r2 = set_reg_dword(hk, "ShowBanner", 0);
        let r3 = set_reg_dword(hk, "ShowInActionCenter", 0);
        RegCloseKey(hk);
        if let Err(e) = r1.and(r2).and(r3) {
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
        if !snap.key_existed {
            let rc = RegDeleteKeyW(HKEY_CURRENT_USER, full_w.as_ptr());
            if rc == 0 || rc == 2 {
                return Ok(());
            }
            return Err(format!("delete notif key {} err {rc}", snap.aumid));
        }
        let mut hk: HKEY = ptr::null_mut();
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, full_w.as_ptr(), 0, KEY_WRITE, &mut hk);
        if rc == 2 {
            return Ok(());
        }
        if rc != 0 {
            return Err(format!("reopen notif key {} err {rc}", snap.aumid));
        }
        for (name, orig) in [
            ("Enabled", snap.orig_enabled),
            ("ShowBanner", snap.orig_banner),
            ("ShowInActionCenter", snap.orig_action_center),
        ] {
            match orig {
                Some(v) => {
                    let _ = set_reg_dword(hk, name, v);
                }
                None => {
                    let nw = wide(name);
                    let _ = RegDeleteValueW(hk, nw.as_ptr());
                }
            }
        }
        RegCloseKey(hk);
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

/// Checks Windows `UserNotificationListener` access status read-only (never removes notifications).
pub fn query_notification_listener_status() -> String {
    let script = "$null=[Windows.UI.Notifications.Management.UserNotificationListener,Windows.UI.Notifications,ContentType=WindowsRuntime];[Windows.UI.Notifications.Management.UserNotificationListener]::Current.GetAccessStatus().ToString()";
    let mut cmd = Command::new(system_exe_path(r"WindowsPowerShell\v1.0\powershell.exe"));
    cmd.creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script]);
    let out = run_cmd_timeout(cmd, 6000);
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => "Unavailable".into(),
    }
}

fn sanitize_env_lines(items: &[String]) -> String {
    items
        .iter()
        .map(|s| s.replace(['\r', '\n', '\0'], "").trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Selectively removes existing Windows Action Center toast notifications belonging ONLY to
/// matched blocked apps, PWAs, or blocked site domains. Unrelated notifications stay untouched.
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

    let ps = r#"
$ErrorActionPreference = 'Stop'
$null = [Windows.UI.Notifications.Management.UserNotificationListener, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.UI.Notifications.NotificationKinds, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.UI.Notifications.KnownNotificationBindings, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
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
    if ($t.Wait(8000)) {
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

foreach ($aid in $aumids) {
    if ($aid -in @('chrome','msedge','microsoft.microsoftedge','brave','firefox','opera','vivaldi')) { continue }
    try {
        [Windows.UI.Notifications.ToastNotificationManager]::History.Clear($aid)
    } catch {}
}
Write-Output ("CLEARED=" + $cleared)
"#;

    let mut cmd = Command::new(system_exe_path(r"WindowsPowerShell\v1.0\powershell.exe"));
    cmd.creation_flags(CREATE_NO_WINDOW)
        .env("FLOCK_NOTIF_AUMIDS", sanitize_env_lines(matched_aumids))
        .env("FLOCK_NOTIF_PFNS", sanitize_env_lines(&criteria.pfn_prefixes))
        .env("FLOCK_NOTIF_NAMES", sanitize_env_lines(&criteria.display_names))
        .env("FLOCK_NOTIF_HOSTS", sanitize_env_lines(&criteria.domain_hosts))
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps]);
    let out = run_cmd_timeout(cmd, 6000);

    match out {
        Ok(o) => {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                if let Some(st) = line.strip_prefix("STATUS=") {
                    rep.listener_status = st.trim().to_string();
                } else if let Some(n) = line.strip_prefix("CLEARED=") {
                    rep.cleared = n.trim().parse().unwrap_or(0);
                }
            }
            if rep.listener_status.is_empty() {
                rep.listener_status = "Error".into();
            }
            if rep.listener_status != "Allowed" {
                rep.warnings.push(format!(
                    "Notification listener status={} (registry/policy mutes still active)",
                    rep.listener_status
                ));
            }
            if !o.status.success() {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if !err.is_empty() {
                    rep.warnings.push(format!("notif clear stderr: {}", err.chars().take(120).collect::<String>()));
                }
            }
        }
        Err(e) => {
            rep.listener_status = "Unavailable".into();
            rep.warnings.push(format!("notif clear spawn failed: {e}"));
        }
    }
    rep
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

        // Apply mutes
        apply_notif_mute(&base, existing_id).unwrap();
        apply_notif_mute(&base, fresh_id).unwrap();
        let muted_existing = read_notif_setting_snapshot(&base, existing_id);
        let muted_fresh = read_notif_setting_snapshot(&base, fresh_id);
        assert_eq!(muted_existing.orig_enabled, Some(0));
        assert_eq!(muted_existing.orig_banner, Some(0));
        assert_eq!(muted_existing.orig_action_center, Some(0));
        assert!(muted_fresh.key_existed && muted_fresh.orig_enabled == Some(0));

        // Restore cleanly
        restore_notif_setting(&base, &snap_existing).unwrap();
        restore_notif_setting(&base, &snap_fresh).unwrap();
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
}
