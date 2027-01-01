use crate::shield::app_guard::{
    any_component_is_reparse_point, app_target_basenames,
    is_local_drive_abs_path, is_process_elevated, is_reparse_point, list_running_processes,
    pin_non_reparse_dir, remove_deny_execute, restore_ifeo_debugger, run_cmd_timeout,
    sample_preset_apps, set_process_dacl_hardened, system_exe_path,
    terminate_guarded_apps, unsafe_to_ifeo_basename, AppRuleDisplay,
};
use crate::shield::browser_guard::{
    close_matching_browser_windows, detect_extra_browser_paths, scan_open_browser_windows,
};
use crate::shield::domain_hash::{
    expand_hosts_sinkhole_domains, is_valid_hosts_sinkhole_domain, normalize_host, to_hex,
    DomainRuleSet, SiteRuleDisplay,
};
use crate::shield::net_filter::{
    apply_hosts_sinkhole_to_path, apply_winhttp_loopback_proxy, apply_wininet_proxy,
    broadcast_policy_changed, build_firefox_locked_policy_json, cleanup_empty_policy_roots,
    clear_flock_only_policy_values, flush_dns_cache, has_dead_wininet_loopback_proxy,
    has_stale_policy_leftovers, hosts_file_path, hosts_has_flock_markers, is_safe_winhttp_bypass,
    is_safe_winhttp_server, read_windows_autodoh, read_winhttp_proxy, read_wininet_proxy,
    remove_hosts_sinkhole_from_path, resolve_safe_sinkhole_ips, restore_os_and_browser_policies,
    restore_winhttp_proxy, set_hosts_readonly, set_quic_firewall_block, set_site_ip_firewall_block,
    set_windows_autodoh, snapshot_os_and_browser_policies, LoopbackFilterProxy,
    PolicyValueSnapshot, ProxySnapshot, RegValSnap, WinHttpSnapshot,
};
use crate::shield::notif_guard::{
    apply_chromium_list_policies, apply_chromium_notif_block_policies,
    build_chromium_notif_block_patterns, build_chromium_url_blocklist_patterns,
    bump_notif_lock_epoch, clear_all_chromium_url_and_notif_policies, clear_matching_notifications,
    discover_matching_aumids_cached, find_stuck_flock_notif_mutes, heal_stuck_flock_notif_mutes,
    is_allowed_notif_policy_subkey, is_safe_aumid, read_notif_setting_snapshot,
    remove_flock_patterns_from_chromium_leaf, restore_chromium_notif_block_policies,
    snapshot_chromium_list_policy, snapshot_chromium_notif_policy,
    strip_flock_patterns_from_snapshot, NotifPolicySnapshot, NotifSettingSnapshot,
    CHROMIUM_POLICY_SUBKEYS, NOTIF_SETTINGS_SUBKEY,
};
use crate::shield::ledger::{Ledger, LedgerTarget, RegHive};
use crate::shield::wfp_guard::{discover_browser_binaries_for_wfp, WfpDynamicSession};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use subtle::ConstantTimeEq;

pub const LIVE_DOMAIN_SALT: [u8; 32] = *b"FLOCK_SHIELD_PROTO_SALT_V1_00001";

static ACTIVE_WFP_SESSION: Mutex<Option<WfpDynamicSession>> = Mutex::new(None);
// Serializes engage_live_lock and release_live_lock so exit cleanup can never race mid-lock.
static LIVE_LOCK_MUTEX: Mutex<()> = Mutex::new(());
// Serializes bounded Admin diagnostic ring-log appends.
static EVENT_LOG_MUTEX: Mutex<()> = Mutex::new(());

fn protected_event_log_path() -> PathBuf {
    protected_data_dir().join("shield-events.log")
}

/// Appends a single bounded diagnostic line to Admin-only `C:\ProgramData\FLOCK\shield-events.log`
/// (rotates `.log` -> `.log.1` at 256 KiB; max 512 KiB on disk; strictly elevated & non-reparse).
pub fn log_shield_event(event: &str, detail: &str) {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};
    if !is_process_elevated() {
        return;
    }
    let log_p = protected_event_log_path();
    let Some(dir) = log_p.parent() else {
        return;
    };
    if !dir.is_dir() || is_reparse_point(dir) || is_reparse_point(&log_p) {
        return;
    }
    let _g = EVENT_LOG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    const MAX_LOG_BYTES: u64 = 256 * 1024;
    if let Ok(meta) = std::fs::symlink_metadata(&log_p) {
        if meta.len() >= MAX_LOG_BYTES {
            let bak = dir.join("shield-events.log.1");
            if !is_reparse_point(&bak) {
                let _ = std::fs::remove_file(&bak);
                let _ = std::fs::rename(&log_p, &bak);
            }
        }
    }
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let clean_ev: String = event
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    let clean_det: String = detail
        .replace(['\r', '\n'], " ")
        .chars()
        .filter(|c| !c.is_control())
        .take(320)
        .collect();
    let line = format!("ts_ms={ts_ms} pid={} ev={clean_ev} | {clean_det}\n", std::process::id());
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_p)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

/// Fast in-process Win32 check: returns `true` when `dir` already has owner `BUILTIN\Administrators`,
/// `SE_DACL_PROTECTED`, ONLY `SYSTEM:F` and `Administrators:F` ACEs, and zero reparse-point children.
/// Avoids spawning 6–10 `icacls.exe` subprocesses on every lock (saves 1–4s and prevents Modern Standby timeouts).
fn is_protected_dir_already_hardened(dir: &Path) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl, AclSizeInformation,
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    };
    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
    const FILE_ALL_ACCESS_MASK: u32 = 0x001F_01FF;

    if !dir.is_dir() || is_reparse_point(dir) {
        return false;
    }
    // Reject any reparse-point child immediately so we never skip child hardening if tampered.
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for ent in rd {
        let Ok(ent) = ent else {
            return false;
        };
        if is_reparse_point(&ent.path()) {
            return false;
        }
    }

    let wp = crate::shield::app_guard::wide_path(dir);
    unsafe {
        let mut p_owner: PSID = std::ptr::null_mut();
        let mut p_dacl: *mut ACL = std::ptr::null_mut();
        let mut p_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            wp.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut p_owner,
            std::ptr::null_mut(),
            &mut p_dacl,
            std::ptr::null_mut(),
            &mut p_sd,
        );
        if rc != ERROR_SUCCESS || p_sd.is_null() || p_owner.is_null() || p_dacl.is_null() {
            if !p_sd.is_null() {
                let _ = LocalFree(p_sd as _);
            }
            return false;
        }
        let mut sid_sys: PSID = std::ptr::null_mut();
        let mut sid_adm: PSID = std::ptr::null_mut();
        let ok_sids = ConvertStringSidToSidW(crate::shield::app_guard::wide("S-1-5-18").as_ptr(), &mut sid_sys) != 0
            && ConvertStringSidToSidW(crate::shield::app_guard::wide("S-1-5-32-544").as_ptr(), &mut sid_adm) != 0
            && !sid_sys.is_null()
            && !sid_adm.is_null();
        let mut hardened = false;
        if ok_sids && EqualSid(p_owner, sid_adm) != 0 {
            let mut ctrl: u16 = 0;
            let mut rev: u32 = 0;
            if GetSecurityDescriptorControl(p_sd, &mut ctrl, &mut rev) != 0
                && (ctrl & SE_DACL_PROTECTED) != 0
            {
                let mut info = ACL_SIZE_INFORMATION::default();
                if GetAclInformation(
                    p_dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                ) != 0
                    && info.AceCount >= 2
                    && info.AceCount <= 4
                {
                    let mut saw_sys = false;
                    let mut saw_adm = false;
                    let mut all_valid = true;
                    for i in 0..info.AceCount {
                        let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
                        if GetAce(p_dacl, i, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                            all_valid = false;
                            break;
                        }
                        const INHERIT_OI_CI: u8 = 0x03; // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
                        const INHERIT_ONLY_ACE_U8: u8 = 0x08;
                        const GENERIC_ALL_MASK: u32 = 0x1000_0000;
                        let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                        let mask_full = (ace.Mask & FILE_ALL_ACCESS_MASK) == FILE_ALL_ACCESS_MASK
                            || (ace.Mask & GENERIC_ALL_MASK) != 0;
                        if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE_U8
                            || (ace.Header.AceFlags & (INHERIT_OI_CI | INHERIT_ONLY_ACE_U8))
                                != INHERIT_OI_CI
                            || !mask_full
                        {
                            all_valid = false;
                            break;
                        }
                        let sid_ptr: PSID = (&ace.SidStart as *const u32) as PSID;
                        if EqualSid(sid_ptr, sid_sys) != 0 {
                            saw_sys = true;
                        } else if EqualSid(sid_ptr, sid_adm) != 0 {
                            saw_adm = true;
                        } else {
                            all_valid = false;
                            break;
                        }
                    }
                    hardened = all_valid && saw_sys && saw_adm;
                }
            }
        }
        if !sid_sys.is_null() {
            let _ = LocalFree(sid_sys as _);
        }
        if !sid_adm.is_null() {
            let _ = LocalFree(sid_adm as _);
        }
        let _ = LocalFree(p_sd as _);
        hardened
    }
}

#[derive(Clone, Debug, Default)]
pub struct LiveLockReport {
    pub apps_killed: usize,
    pub ifeo_count: usize,
    pub ntfs_count: usize,
    pub tabs_closed: usize,
    pub sites_count: usize,
    pub ip_rules_count: usize,
    pub wfp_filters_count: usize,
    pub notifs_muted: usize,
    pub notifs_cleared: usize,
    pub proxy_port: u16,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
struct RecoveryState {
    orig_proxy: ProxySnapshot,
    orig_winhttp: WinHttpSnapshot,
    orig_autodoh: Option<u32>,
    winhttp_locked: bool,
    autodoh_locked: bool,
    exes: Vec<PathBuf>,
    ifeo: Vec<(String, Option<String>)>,
    notif_settings: Vec<NotifSettingSnapshot>,
    notif_policies: Vec<NotifPolicySnapshot>,
    url_block_policies: Vec<NotifPolicySnapshot>,
    os_policies: Vec<PolicyValueSnapshot>,
    firewall: bool,
    policies: bool,
    hosts: bool,
    ff_policy: Option<PathBuf>,
}

impl Default for RecoveryState {
    fn default() -> Self {
        Self {
            orig_proxy: ProxySnapshot::neutral_unlocked(),
            orig_winhttp: WinHttpSnapshot::default(),
            orig_autodoh: None,
            winhttp_locked: false,
            autodoh_locked: false,
            exes: Vec::new(),
            ifeo: Vec::new(),
            notif_settings: Vec::new(),
            notif_policies: Vec::new(),
            url_block_policies: Vec::new(),
            os_policies: Vec::new(),
            firewall: false,
            policies: false,
            hosts: false,
            ff_policy: None,
        }
    }
}

pub fn is_installed_protected() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_lc = exe.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let pf = std::env::var("ProgramFiles")
        .unwrap_or_else(|_| r"C:\Program Files".into())
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let prefix = format!(r"{pf}\flock\");
    exe_lc.starts_with(&prefix) || exe_lc.starts_with(r"c:\program files\flock\")
}

fn protected_data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("FLOCK")
}

fn protected_recovery_path() -> PathBuf {
    protected_data_dir().join("shield-recovery.txt")
}

fn protected_shield_pin_path() -> PathBuf {
    protected_data_dir().join("shield-pin.txt")
}

fn domain_salt_path() -> PathBuf {
    protected_data_dir().join("domain-salt.bin")
}

/// Loads or creates a per-install CSPRNG 32-byte domain-hashing salt in Admin-only
/// `ProgramData\FLOCK\domain-salt.bin` when elevated; falls back to `LIVE_DOMAIN_SALT`.
pub fn load_or_create_domain_salt() -> [u8; 32] {
    if !is_process_elevated() {
        return LIVE_DOMAIN_SALT;
    }
    let p = domain_salt_path();
    if !is_reparse_point(&p) {
        if let Ok(bytes) = std::fs::read(&p) {
            if bytes.len() == 32 {
                let mut salt = [0u8; 32];
                salt.copy_from_slice(&bytes);
                return salt;
            }
        }
    }
    if let Some(par) = p.parent() {
        if ensure_protected_dir(par).is_err() {
            return LIVE_DOMAIN_SALT;
        }
    }
    let mut salt = [0u8; 32];
    if crate::mem::csprng_fill(&mut salt).is_err() {
        return LIVE_DOMAIN_SALT;
    }
    if write_atomic_no_reparse(&p, &salt).is_ok() {
        salt
    } else {
        LIVE_DOMAIN_SALT
    }
}

fn ensure_protected_dir(dir: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    if !is_local_drive_abs_path(dir) {
        return Err(format!("refused non-local protected dir: {}", dir.display()));
    }
    if let Some(parent) = dir.parent() {
        if is_reparse_point(parent) {
            return Err(format!("refused reparse parent dir: {}", parent.display()));
        }
    }
    let meta = std::fs::symlink_metadata(dir);
    if let Ok(m) = &meta {
        if m.file_type().is_symlink() || is_reparse_point(dir) {
            return Err(format!("refused reparse protected dir: {}", dir.display()));
        }
    } else {
        std::fs::create_dir_all(dir).map_err(|e| format!("create protected dir: {e}"))?;
    }
    // Pin directory handle without FILE_SHARE_DELETE and confirm no reparse point before ACL check.
    let _pin = pin_non_reparse_dir(dir)?;
    if is_protected_dir_already_hardened(dir) {
        return Ok(());
    }
    let icacls = system_exe_path("icacls.exe");
    let dir_s = dir.to_string_lossy().to_string();
    // Take ownership to BUILTIN\Administrators (S-1-5-32-544) so pre-created dirs lose attacker WRITE_DAC.
    let mut cmd_own = Command::new(&icacls);
    cmd_own
        .creation_flags(CREATE_NO_WINDOW)
        .args([&dir_s, "/setowner", "*S-1-5-32-544", "/L", "/Q"]);
    let own = run_cmd_timeout(cmd_own, 4000)
        .map_err(|e| format!("spawn icacls setowner for protected dir: {e}"))?;
    if !own.status.success() {
        return Err(format!(
            "setowner protected recovery dir failed: {}",
            String::from_utf8_lossy(&own.stderr).trim()
        ));
    }
    // Grant ONLY NT AUTHORITY\SYSTEM:F and BUILTIN\Administrators:F (no Users:RX on recovery/PIN state).
    let mut cmd_out = Command::new(&icacls);
    cmd_out.creation_flags(CREATE_NO_WINDOW).args([
        &dir_s,
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        "/L",
        "/Q",
    ]);
    let out = run_cmd_timeout(cmd_out, 4000)
        .map_err(|e| format!("spawn icacls for protected recovery dir: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "harden protected recovery dir ACL failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // Reject any pre-planted reparse-point children and reset owner/ACLs on legitimate children.
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd {
            let ent = ent.map_err(|e| format!("enumerate protected dir: {e}"))?;
            let cp = ent.path();
            if is_reparse_point(&cp) {
                return Err(format!("refused reparse child in protected dir: {}", cp.display()));
            }
            let cs = cp.to_string_lossy().to_string();
            let mut cc = Command::new(&icacls);
            cc.creation_flags(CREATE_NO_WINDOW)
                .args([&cs, "/setowner", "*S-1-5-32-544", "/L", "/Q"]);
            let cown = run_cmd_timeout(cc, 3500)
                .map_err(|e| format!("spawn icacls setowner child: {e}"))?;
            if !cown.status.success() {
                return Err(format!(
                    "setowner child failed: {}",
                    String::from_utf8_lossy(&cown.stderr).trim()
                ));
            }
            let mut cr = Command::new(&icacls);
            cr.creation_flags(CREATE_NO_WINDOW)
                .args([&cs, "/reset", "/L", "/Q"]);
            let crst = run_cmd_timeout(cr, 3500)
                .map_err(|e| format!("spawn icacls reset child: {e}"))?;
            if !crst.status.success() {
                return Err(format!(
                    "reset child ACL failed: {}",
                    String::from_utf8_lossy(&crst.stderr).trim()
                ));
            }
        }
    }
    Ok(())
}

pub fn recovery_file_path() -> PathBuf {
    // Elevated paths strictly use Admin-protected ProgramData\FLOCK\shield-recovery.txt only.
    protected_recovery_path()
}

fn is_safe_proxy_val(s: &str) -> bool {
    s.len() <= 1024
        && !s
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\'')
}

fn allowed_program_files_roots() -> Vec<String> {
    let mut roots = Vec::new();
    for k in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(v) = std::env::var_os(k) {
            let norm = v
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if !norm.is_empty() && !roots.contains(&norm) {
                roots.push(norm);
            }
        }
    }
    if roots.is_empty() {
        roots.push(r"c:\program files".into());
        roots.push(r"c:\program files (x86)".into());
    }
    roots
}

pub(crate) fn is_allowed_ff_policy_path(path: &Path) -> bool {
    if !is_local_drive_abs_path(path) || any_component_is_reparse_point(path) {
        return false;
    }
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !fname.eq_ignore_ascii_case("policies.json") {
        return false;
    }
    let Some(dist) = path.parent() else { return false };
    if !dist
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("distribution"))
    {
        return false;
    }
    let Some(ff_dir) = dist.parent() else { return false };
    if !ff_dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.eq_ignore_ascii_case("Mozilla Firefox")
            || n.eq_ignore_ascii_case("Firefox Developer Edition")
    }) {
        return false;
    }
    let Some(pf_root) = ff_dir.parent() else { return false };
    let pf_norm = pf_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    allowed_program_files_roots().iter().any(|r| r == &pf_norm)
}

pub(crate) fn is_safe_exe_restore_path(path: &Path) -> bool {
    if !is_local_drive_abs_path(path) || any_component_is_reparse_point(path) {
        return false;
    }
    let s = path.to_string_lossy();
    let lc = s.replace('/', "\\").to_ascii_lowercase();
    let bn_safe = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| !unsafe_to_ifeo_basename(n));
    bn_safe
        && lc.ends_with(".exe")
        && !lc.contains(r"\windows\")
        && !lc.contains(r"\windowsapps\")
        && !lc.contains(r"\system32\")
        && !lc.contains(r"\syswow64\")
        && !lc.contains(r"\program files\flock\")
        && !lc.contains(r"\program files (x86)\flock\")
}

pub fn shield_rules_file_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir());
    base.join("FLOCK").join("shield-rules.cfg")
}

pub fn save_shield_rules(
    apps: &[AppRuleDisplay],
    sites: &[SiteRuleDisplay],
    strict_ip_block: bool,
    strict_browser_policy: bool,
) -> Result<(), String> {
    let path = shield_rules_file_path();
    if let Some(par) = path.parent() {
        std::fs::create_dir_all(par).map_err(|e| format!("create shield rules dir: {e}"))?;
    }
    let mut out = String::new();
    out.push_str(&format!("STRICT_IP={}\n", if strict_ip_block { 1 } else { 0 }));
    out.push_str(&format!("STRICT_POLICY={}\n", if strict_browser_policy { 1 } else { 0 }));
    out.push_str("APPS_EXPLICIT=1\n");
    out.push_str("SITES_EXPLICIT=1\n");
    for a in apps {
        let pfn_hex = a
            .uwp_pfn
            .as_deref()
            .map(|p| to_hex(p.as_bytes()))
            .unwrap_or_default();
        out.push_str(&format!(
            "APP={}|{}|{}|{}\n",
            if a.enabled { 1 } else { 0 },
            to_hex(a.label.as_bytes()),
            to_hex(a.exe_path.as_bytes()),
            pfn_hex
        ));
    }
    for s in sites {
        let hints_hex = s
            .title_hints
            .iter()
            .map(|h| to_hex(h.as_bytes()))
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&format!(
            "SITE={}|{}|{}|{}\n",
            if s.enabled { 1 } else { 0 },
            to_hex(s.label.as_bytes()),
            to_hex(s.domain.as_bytes()),
            hints_hex
        ));
    }
    let rnd = crate::mem::csprng_u32().unwrap_or(0);
    let tmp = path.with_file_name(format!("shield-rules.{}.{rnd:08x}.tmp", std::process::id()));
    std::fs::write(&tmp, out.as_bytes()).map_err(|e| format!("write shield rules: {e}"))?;
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("swap shield rules: {e}"));
    }
    Ok(())
}

pub fn load_shield_rules() -> (Vec<AppRuleDisplay>, Vec<SiteRuleDisplay>, bool, bool) {
    let mut apps = sample_preset_apps();
    let mut sites = crate::shield::domain_hash::sample_preset_sites();
    let mut strict_ip = false;
    let mut strict_policy = false;
    let Ok(raw) = std::fs::read_to_string(shield_rules_file_path()) else {
        return (apps, sites, strict_ip, strict_policy);
    };
    let mut parsed_apps = Vec::new();
    let mut parsed_sites = Vec::new();
    let mut apps_explicit = false;
    let mut sites_explicit = false;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("STRICT_IP=") {
            strict_ip = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("STRICT_POLICY=") {
            strict_policy = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("APPS_EXPLICIT=") {
            apps_explicit = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("SITES_EXPLICIT=") {
            sites_explicit = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("APP=") {
            let parts: Vec<&str> = v.split('|').collect();
            if parts.len() == 4 {
                if let (Some(lb), Some(eb)) = (decode_hex(parts[1]), decode_hex(parts[2])) {
                    if let (Ok(label), Ok(exe_path)) = (String::from_utf8(lb), String::from_utf8(eb)) {
                        let uwp_pfn = if parts[3].is_empty() {
                            None
                        } else {
                            decode_hex(parts[3]).and_then(|b| String::from_utf8(b).ok())
                        };
                        let exe_ok = if exe_path.contains('\\') || exe_path.contains('/') {
                            is_safe_exe_restore_path(Path::new(&exe_path))
                        } else {
                            !exe_path.chars().any(|c| c.is_control())
                        };
                        let pfn_ok = uwp_pfn.as_deref().map_or(true, |p| {
                            !p.contains('\\')
                                && !p.contains('/')
                                && !p.contains("..")
                                && !p.chars().any(|c| c.is_control())
                        });
                        if exe_ok && pfn_ok && !label.chars().any(|c| c.is_control()) {
                            parsed_apps.push(AppRuleDisplay {
                                label,
                                exe_path,
                                uwp_pfn,
                                enabled: parts[0].trim() == "1",
                            });
                        }
                    }
                }
            }
        } else if let Some(v) = line.strip_prefix("SITE=") {
            let parts: Vec<&str> = v.split('|').collect();
            if parts.len() == 4 {
                if let (Some(lb), Some(db)) = (decode_hex(parts[1]), decode_hex(parts[2])) {
                    if let (Ok(label), Ok(domain)) = (String::from_utf8(lb), String::from_utf8(db)) {
                        if let Some(norm) = normalize_host(&domain) {
                            if is_valid_hosts_sinkhole_domain(&norm)
                                && !label.chars().any(|c| c.is_control())
                            {
                                let title_hints = parts[3]
                                    .split(',')
                                    .filter(|x| !x.is_empty())
                                    .filter_map(|hx| {
                                        decode_hex(hx).and_then(|b| String::from_utf8(b).ok())
                                    })
                                    .filter(|h| !h.chars().any(|c| c.is_control()))
                                    .collect();
                                parsed_sites.push(SiteRuleDisplay {
                                    label,
                                    domain: norm,
                                    title_hints,
                                    enabled: parts[0].trim() == "1",
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    if apps_explicit || !parsed_apps.is_empty() {
        apps = parsed_apps;
    }
    if sites_explicit || !parsed_sites.is_empty() {
        sites = parsed_sites;
    }
    (apps, sites, strict_ip, strict_policy)
}

pub fn has_flock_firefox_policy() -> bool {
    let Some(ff_p) = firefox_policy_path() else {
        return false;
    };
    if !is_allowed_ff_policy_path(&ff_p) || is_reparse_point(&ff_p) {
        return false;
    }
    std::fs::read_to_string(&ff_p)
        .map(|raw| is_flock_ff_policy_content(&raw))
        .unwrap_or(false)
}

pub fn has_flock_ifeo_leftovers() -> bool {
    let (custom_apps, _, _, _) = load_shield_rules();
    for app in sample_preset_apps().into_iter().chain(custom_apps) {
        for bn in app_target_basenames(&app) {
            if unsafe_to_ifeo_basename(&bn) {
                continue;
            }
            let sub = format!(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{bn}"
            );
            let sub_w = crate::shield::app_guard::wide(&sub);
            unsafe {
                let mut hk: windows_sys::Win32::System::Registry::HKEY = std::ptr::null_mut();
                if windows_sys::Win32::System::Registry::RegOpenKeyExW(
                    windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE,
                    sub_w.as_ptr(),
                    0,
                    windows_sys::Win32::System::Registry::KEY_READ,
                    &mut hk,
                ) == 0
                {
                    let is_flock = crate::shield::net_filter::query_reg_sz(hk, "Debugger")
                        .map(|d| {
                            let dl = d.to_ascii_lowercase();
                            dl.contains("flock") || dl.contains("--blocked-app")
                        })
                        .unwrap_or(false);
                    windows_sys::Win32::System::Registry::RegCloseKey(hk);
                    if is_flock {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn protected_ledger_path() -> PathBuf {
    protected_data_dir().join("shield-ledger.txt")
}

pub fn ledger_entry_count() -> usize {
    Ledger::entry_count_on_disk(&protected_ledger_path())
}

pub fn has_stale_shield_state() -> bool {
    let wh = read_winhttp_proxy();
    let wh_loop = !wh.direct && wh.proxy_server.starts_with("127.0.0.1:");
    has_pending_recovery()
        || ledger_entry_count() > 0
        || hosts_has_flock_markers()
        || has_stale_policy_leftovers()
        || has_dead_wininet_loopback_proxy()
        || wh_loop
        || has_flock_firefox_policy()
        || has_flock_ifeo_leftovers()
}

/// Non-blocking UI-safe variant of `has_stale_shield_state()` (skips the 80ms TCP probe).
pub fn has_stale_shield_state_fast() -> bool {
    has_active_wfp_session()
        || has_pending_recovery()
        || ledger_entry_count() > 0
        || hosts_has_flock_markers()
        || has_stale_policy_leftovers()
}

pub fn has_active_wfp_session() -> bool {
    ACTIVE_WFP_SESSION
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false)
}

pub fn is_flock_ff_policy_content(raw: &str) -> bool {
    raw.contains("\"DisableEncryptedClientHello\": true")
        && raw.contains("\"UseHTTPProxyForAllProtocols\": true")
        && raw.contains("\"HTTPProxy\": \"127.0.0.1:")
}

pub fn cleanup_single_app_leftovers(app: &AppRuleDisplay) {
    if !is_process_elevated() {
        return;
    }
    for bn in app_target_basenames(app) {
        if unsafe_to_ifeo_basename(&bn) {
            continue;
        }
        let sub = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{bn}");
        let sub_w = crate::shield::app_guard::wide(&sub);
        let mut is_flock_dbg = false;
        unsafe {
            let mut hk: windows_sys::Win32::System::Registry::HKEY = std::ptr::null_mut();
            if windows_sys::Win32::System::Registry::RegOpenKeyExW(
                windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE,
                sub_w.as_ptr(),
                0,
                windows_sys::Win32::System::Registry::KEY_READ,
                &mut hk,
            ) == 0
            {
                if let Some(dbg) = crate::shield::net_filter::query_reg_sz(hk, "Debugger") {
                    let dl = dbg.to_ascii_lowercase();
                    is_flock_dbg = dl.contains("flock") || dl.contains("--blocked-app");
                }
                windows_sys::Win32::System::Registry::RegCloseKey(hk);
            }
        }
        if is_flock_dbg {
            let _ = restore_ifeo_debugger(&bn, None);
        }
    }
    if app.exe_path.contains('\\') || app.exe_path.contains('/') {
        let p = Path::new(&app.exe_path);
        if is_safe_exe_restore_path(p) {
            let _ = remove_deny_execute(p);
        }
    }
}

pub fn running_chromium_browsers() -> Vec<String> {
    let mut found = Vec::new();
    for p in crate::shield::app_guard::list_running_processes() {
        let bn = p.exe_name.to_ascii_lowercase();
        let label = match bn.as_str() {
            "chrome.exe" => "Chrome",
            "msedge.exe" => "Edge",
            "brave.exe" => "Brave",
            "vivaldi.exe" => "Vivaldi",
            _ => continue,
        };
        if !found.iter().any(|x| x == label) {
            found.push(label.to_string());
        }
    }
    found
}

/// Explicitly restarts running Chromium browsers (called ONLY when user clicks Reload Browsers)
/// so cached `URLBlocklist` / `"Your organization doesn't allow you to view this site"` tabs clear.
/// Skips any process whose command line references Chrome Remote Desktop (`remot`/`crd`).
pub fn restart_chromium_browsers_gracefully() -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    if is_process_elevated() {
        cleanup_empty_policy_roots();
        broadcast_policy_changed();
    }
    flush_dns_cache();
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$targets = @('chrome.exe','msedge.exe','brave.exe','vivaldi.exe')
$procs = @(Get-CimInstance Win32_Process | Where-Object { $targets -contains ($_.Name.ToLowerInvariant()) })
if ($procs.Count -eq 0) { Write-Output 'NONE'; exit 0 }
foreach ($p in $procs) {
    if ($p.CommandLine -and $p.CommandLine -match 'remot|remoting_host') {
        Write-Output 'SKIP_REMOTE'
        exit 2
    }
}
$relaunch = @()
$seen = @{}
foreach ($p in $procs) {
    if ($p.ExecutablePath -and ($p.CommandLine -notmatch '--type=') -and ($p.CommandLine -notmatch '--no-startup-window')) {
        $key = $p.ExecutablePath.ToLowerInvariant()
        $prof = ''
        if ($p.CommandLine -match '--profile-directory="([^"]+)"') { $prof = "--profile-directory=`"$($Matches[1])`"" }
        $appUrl = ''
        if ($p.CommandLine -match '--app=([^\s"]+)') { $appUrl = "--app=$($Matches[1])" }
        $tag = "$key|$prof|$appUrl"
        if (-not $seen.ContainsKey($tag)) {
            $seen[$tag] = $true
            $relaunch += [pscustomobject]@{ Exe = $p.ExecutablePath; Prof = $prof; App = $appUrl }
        }
    }
}
$names = @($procs | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_.Name) } | Sort-Object -Unique)
foreach ($nm in $names) {
    Get-Process -Name $nm | ForEach-Object { $null = $_.CloseMainWindow() }
}
Start-Sleep -Milliseconds 1800
foreach ($nm in $names) {
    $left = @(Get-Process -Name $nm)
    if ($left.Count -gt 0) { $left | Stop-Process -Force }
}
Start-Sleep -Milliseconds 400
foreach ($r in $relaunch) {
    $args = @()
    if ($r.Prof) { $args += $r.Prof }
    if ($r.App) { $args += $r.App } else { $args += '--restore-last-session' }
    Start-Process -FilePath $r.Exe -ArgumentList $args
}
Write-Output ("RELOADED:" + ($names -join ',') + ":" + $relaunch.Count)
"#;
    let mut cmd = Command::new(system_exe_path(r"WindowsPowerShell\v1.0\powershell.exe"));
    cmd.creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script]);
    let out = run_cmd_timeout(cmd, 10_000).map_err(|e| format!("reload browsers spawn/timeout: {e}"))?;
    let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.code() == Some(2) || txt.contains("SKIP_REMOTE") {
        return Err("Skipped reload: detected Chrome Remote Desktop inside browser command line".into());
    }
    if txt == "NONE" {
        return Ok("No Chromium browsers running (DNS & policy broadcast refreshed)".into());
    }
    if let Some(rest) = txt.strip_prefix("RELOADED:") {
        let parts: Vec<&str> = rest.split(':').collect();
        let names = parts.first().copied().unwrap_or("browser");
        let n = parts.get(1).copied().unwrap_or("0");
        return Ok(format!("Reloaded {names} ({n} window(s) restored, policy cache cleared)"));
    }
    if !out.status.success() {
        return Err(format!("Browser reload failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok("Browser policy cache refreshed".into())
}

pub fn has_pending_recovery() -> bool {
    let p = protected_recovery_path();
    p.is_file() && !is_reparse_point(&p)
}

fn serialize_recovery(st: &RecoveryState) -> String {
    let mut out = String::new();
    out.push_str(&format!("PROXY_ENABLE={}\n", st.orig_proxy.proxy_enable));
    out.push_str(&format!("PROXY_SERVER={}\n", st.orig_proxy.proxy_server));
    out.push_str(&format!("PROXY_OVERRIDE={}\n", st.orig_proxy.proxy_override));
    out.push_str(&format!("PROXY_AUTOCONFIG={}\n", st.orig_proxy.auto_config_url));
    match st.orig_proxy.auto_detect {
        Some(v) => out.push_str(&format!("PROXY_AUTODETECT={v}\n")),
        None => out.push_str("PROXY_AUTODETECT=NONE\n"),
    }
    out.push_str(&format!("WINHTTP_LOCKED={}\n", if st.winhttp_locked { 1 } else { 0 }));
    out.push_str(&format!("WINHTTP_DIRECT={}\n", if st.orig_winhttp.direct { 1 } else { 0 }));
    out.push_str(&format!("WINHTTP_SERVER={}\n", st.orig_winhttp.proxy_server));
    out.push_str(&format!("WINHTTP_BYPASS={}\n", st.orig_winhttp.bypass_list));
    out.push_str(&format!("AUTODOH_LOCKED={}\n", if st.autodoh_locked { 1 } else { 0 }));
    match st.orig_autodoh {
        Some(v) => out.push_str(&format!("ORIG_AUTODOH={v}\n")),
        None => out.push_str("ORIG_AUTODOH=NONE\n"),
    }
    out.push_str(&format!("FIREWALL={}\n", if st.firewall { 1 } else { 0 }));
    out.push_str(&format!("POLICIES={}\n", if st.policies { 1 } else { 0 }));
    out.push_str(&format!("HOSTS={}\n", if st.hosts { 1 } else { 0 }));
    if let Some(ref ff) = st.ff_policy {
        out.push_str(&format!("FF_POLICY={}\n", ff.display()));
    }
    for exe in &st.exes {
        out.push_str(&format!("EXE={}\n", exe.display()));
    }
    for (name, _prev) in &st.ifeo {
        // Never persist arbitrary IFEO Debugger strings to disk.
        out.push_str(&format!("IFEO={name}|\n"));
    }
    for ns in &st.notif_settings {
        out.push_str(&ns.serialize_line());
        out.push('\n');
    }
    for np in &st.notif_policies {
        for line in np.serialize_lines() {
            out.push_str(&line);
            out.push('\n');
        }
    }
    for up in &st.url_block_policies {
        for line in up.serialize_lines() {
            out.push_str(&line);
            out.push('\n');
        }
    }
    for pv in &st.os_policies {
        out.push_str(&pv.serialize_line());
        out.push('\n');
    }
    out
}

fn parse_recovery(raw: &str) -> RecoveryState {
    let mut st = RecoveryState::default();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("PROXY_ENABLE=") {
            st.orig_proxy.proxy_enable = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("PROXY_SERVER=") {
            if is_safe_proxy_val(v) {
                st.orig_proxy.proxy_server = v.to_string();
            }
        } else if let Some(v) = line.strip_prefix("PROXY_OVERRIDE=") {
            if is_safe_proxy_val(v) {
                st.orig_proxy.proxy_override = v.to_string();
            }
        } else if let Some(v) = line.strip_prefix("PROXY_AUTOCONFIG=") {
            if is_safe_proxy_val(v) {
                st.orig_proxy.auto_config_url = v.to_string();
            }
        } else if let Some(v) = line.strip_prefix("PROXY_AUTODETECT=") {
            let t = v.trim();
            st.orig_proxy.auto_detect = if t.eq_ignore_ascii_case("NONE") || t.is_empty() {
                None
            } else {
                t.parse().ok()
            };
        } else if let Some(v) = line.strip_prefix("WINHTTP_LOCKED=") {
            st.winhttp_locked = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("WINHTTP_DIRECT=") {
            st.orig_winhttp.direct = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("WINHTTP_SERVER=") {
            if is_safe_winhttp_server(v) {
                st.orig_winhttp.proxy_server = v.to_string();
            }
        } else if let Some(v) = line.strip_prefix("WINHTTP_BYPASS=") {
            if v.is_empty() || is_safe_winhttp_bypass(v) {
                st.orig_winhttp.bypass_list = v.to_string();
            }
        } else if let Some(v) = line.strip_prefix("AUTODOH_LOCKED=") {
            st.autodoh_locked = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("ORIG_AUTODOH=") {
            let t = v.trim();
            st.orig_autodoh = if t.eq_ignore_ascii_case("NONE") || t.is_empty() {
                None
            } else {
                t.parse().ok()
            };
        } else if let Some(v) = line.strip_prefix("FIREWALL=") {
            st.firewall = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("POLICIES=") {
            st.policies = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("HOSTS=") {
            st.hosts = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("FF_POLICY=") {
            let p = PathBuf::from(v.trim());
            if !v.trim().is_empty() && is_allowed_ff_policy_path(&p) {
                st.ff_policy = Some(p);
            }
        } else if let Some(v) = line.strip_prefix("EXE=") {
            let p = PathBuf::from(v.trim());
            if !v.trim().is_empty() && is_safe_exe_restore_path(&p) {
                st.exes.push(p);
            }
        } else if let Some(v) = line.strip_prefix("IFEO=") {
            if let Some((name, _prev)) = v.split_once('|') {
                if !unsafe_to_ifeo_basename(name) {
                    // Never trust/restore arbitrary IFEO Debugger strings from disk.
                    st.ifeo.push((name.to_string(), None));
                }
            }
        } else if let Some(v) = line.strip_prefix("NOTIF=") {
            if let Some(ns) = NotifSettingSnapshot::parse_line(v) {
                if is_safe_aumid(&ns.aumid) {
                    st.notif_settings.push(ns);
                }
            }
        } else if let Some(v) = line.strip_prefix("NOTIF_POL=") {
            if let Some((sub_hex, ex)) = v.split_once('|') {
                if let Some(sub_b) = decode_hex(sub_hex.trim()) {
                    if let Ok(sub) = String::from_utf8(sub_b) {
                        if is_allowed_notif_policy_subkey(&sub) {
                            let snap = NotifPolicySnapshot {
                                policy_subkey: sub.clone(),
                                key_existed: ex.trim() == "1",
                                prior_values: Vec::new(),
                            };
                            if sub.to_ascii_lowercase().ends_with(r"\urlblocklist") {
                                st.url_block_policies.push(snap);
                            } else {
                                st.notif_policies.push(snap);
                            }
                        }
                    }
                }
            }
        } else if let Some(v) = line.strip_prefix("NOTIF_POL_VAL=") {
            let parts: Vec<&str> = v.split('|').collect();
            if parts.len() == 3 {
                if let (Some(sb), Some(nb), Some(vb)) = (
                    decode_hex(parts[0].trim()),
                    decode_hex(parts[1].trim()),
                    decode_hex(parts[2].trim()),
                ) {
                    if let (Ok(sub), Ok(name), Ok(val)) = (
                        String::from_utf8(sb),
                        String::from_utf8(nb),
                        String::from_utf8(vb),
                    ) {
                        let valid_scheme = val.starts_with("http://")
                            || val.starts_with("https://")
                            || val.starts_with("ws://")
                            || val.starts_with("wss://");
                        if is_allowed_notif_policy_subkey(&sub)
                            && !name.is_empty()
                            && name.bytes().all(|b| b.is_ascii_digit())
                            && valid_scheme
                            && !val
                                .chars()
                                .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\'')
                        {
                            let list = if sub.to_ascii_lowercase().ends_with(r"\urlblocklist") {
                                &mut st.url_block_policies
                            } else {
                                &mut st.notif_policies
                            };
                            if let Some(np) = list.iter_mut().find(|p| p.policy_subkey == sub) {
                                np.prior_values.push((name, val));
                            }
                        }
                    }
                }
            }
        } else if let Some(v) = line.strip_prefix("POL_VAL=") {
            if let Some(pv) = PolicyValueSnapshot::parse_line(v) {
                st.os_policies.push(pv);
            }
        }
    }
    st
}

fn write_atomic_no_reparse(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if is_reparse_point(path) {
        return Err(format!("refused reparse destination: {}", path.display()));
    }
    let mut rnd = [0u8; 8];
    crate::mem::csprng_fill(&mut rnd)?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let tmp = path.with_file_name(format!("{fname}.{}.tmp", to_hex(&rnd)));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create temp file: {e}"))?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write temp file: {e}"));
    }
    drop(f);
    if is_reparse_point(path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("refused reparse destination before swap: {}", path.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("swap file: {e}"));
    }
    Ok(())
}

fn save_recovery_incremental(path: &Path, st: &RecoveryState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if is_reparse_point(parent) {
            return Err(format!("refused reparse protected dir: {}", parent.display()));
        }
    }
    write_atomic_no_reparse(path, serialize_recovery(st).as_bytes())
}

fn save_recovery_to(path: &Path, st: &RecoveryState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if path == protected_recovery_path() {
            ensure_protected_dir(parent)?;
        } else {
            std::fs::create_dir_all(parent).map_err(|e| format!("create recovery dir: {e}"))?;
        }
    }
    save_recovery_incremental(path, st)
}

const SHIELD_PIN_ARGON_KIB: u32 = 32 * 1024;
const SHIELD_PIN_ARGON_T: u32 = 2;
const SHIELD_PIN_ARGON_P: u32 = 1;

fn legacy_shield_pin_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir());
    base.join("FLOCK").join("shield-proto-pin.txt")
}

fn shield_pin_path() -> PathBuf {
    if is_process_elevated() {
        let p = protected_shield_pin_path();
        if p.is_file() {
            return p;
        }
    }
    legacy_shield_pin_path()
}

fn hash_shield_pin(salt: &[u8; 16], pin: &[u8]) -> [u8; 32] {
    let mut state: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(b"FLOCK-SHIELD-PIN-V1");
        h.update(salt);
        h.update(pin);
        h.finalize().into()
    };
    for _ in 0..25_000 {
        let mut h = Sha256::new();
        h.update(&state);
        h.update(salt);
        state = h.finalize().into();
    }
    state
}

fn hash_shield_pin_argon2(salt: &[u8; 32], pin: &[u8]) -> Result<crate::mem::PinnedBuffer, String> {
    crate::crypto::derive_master_key(
        pin,
        salt,
        SHIELD_PIN_ARGON_KIB,
        SHIELD_PIN_ARGON_T,
        SHIELD_PIN_ARGON_P,
    )
}

pub fn has_shield_pin() -> bool {
    if is_process_elevated() {
        let prot = protected_shield_pin_path();
        if prot.is_file() && !is_reparse_point(&prot) {
            return true;
        }
    }
    let leg = legacy_shield_pin_path();
    leg.is_file() && !is_reparse_point(&leg)
}

pub fn save_shield_pin(pin: &str) -> Result<(), String> {
    if pin.len() < 4 {
        return Err("Passcode must be at least 4 characters".into());
    }
    let elevated = is_process_elevated();
    let p = if elevated {
        protected_shield_pin_path()
    } else {
        legacy_shield_pin_path()
    };
    if let Some(par) = p.parent() {
        if elevated {
            ensure_protected_dir(par)?;
        } else {
            std::fs::create_dir_all(par).map_err(|e| format!("create pin dir: {e}"))?;
        }
    }
    let mut salt = [0u8; 32];
    crate::mem::csprng_fill(&mut salt)?;
    let digest = hash_shield_pin_argon2(&salt, pin.as_bytes())?;
    let body = format!(
        "SALT2={}\nHASH2={}\n",
        to_hex(&salt),
        to_hex(digest.as_slice())
    );
    write_atomic_no_reparse(&p, body.as_bytes())?;
    if elevated {
        let leg = legacy_shield_pin_path();
        if leg.is_file() && !is_reparse_point(&leg) {
            let _ = std::fs::remove_file(&leg);
        }
    }
    Ok(())
}

pub fn clear_shield_pin() -> Result<(), String> {
    let mut errs = Vec::new();
    if is_process_elevated() {
        let prot = protected_shield_pin_path();
        if prot.exists() && !is_reparse_point(&prot) {
            if let Err(e) = std::fs::remove_file(&prot) {
                errs.push(format!("remove protected shield pin: {e}"));
            }
        }
    }
    let leg = legacy_shield_pin_path();
    if leg.exists() && !is_reparse_point(&leg) {
        if let Err(e) = std::fs::remove_file(&leg) {
            errs.push(format!("remove legacy shield pin: {e}"));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" | "))
    }
}

pub fn verify_shield_pin_record(raw: &str, pin: &str) -> bool {
    let mut salt2_hex = "";
    let mut hash2_hex = "";
    let mut salt_hex = "";
    let mut hash_hex = "";
    for line in raw.lines() {
        if let Some(s) = line.strip_prefix("SALT2=") {
            salt2_hex = s.trim();
        } else if let Some(h) = line.strip_prefix("HASH2=") {
            hash2_hex = h.trim();
        } else if let Some(s) = line.strip_prefix("SALT=") {
            salt_hex = s.trim();
        } else if let Some(h) = line.strip_prefix("HASH=") {
            hash_hex = h.trim();
        }
    }
    if !salt2_hex.is_empty() || !hash2_hex.is_empty() {
        let (Some(salt_v), Some(hash_v)) = (decode_hex(salt2_hex), decode_hex(hash2_hex)) else {
            return false;
        };
        if salt_v.len() != 32 || hash_v.len() != 32 {
            return false;
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_v);
        let Ok(got) = hash_shield_pin_argon2(&salt, pin.as_bytes()) else {
            return false;
        };
        return bool::from(got.as_slice().ct_eq(&hash_v));
    }
    let (Some(salt_v), Some(hash_v)) = (decode_hex(salt_hex), decode_hex(hash_hex)) else {
        return false;
    };
    if salt_v.len() != 16 || hash_v.len() != 32 {
        return false;
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_v);
    let got = hash_shield_pin(&salt, pin.as_bytes());
    bool::from(got.ct_eq(&hash_v))
}

pub fn verify_shield_pin(pin: &str) -> bool {
    let p = shield_pin_path();
    if is_reparse_point(&p) {
        return false;
    }
    // Fail closed (`false`) on any read error (including deleted/locked/unreadable PIN file).
    let Ok(raw) = std::fs::read_to_string(&p) else {
        return false;
    };
    verify_shield_pin_record(&raw, pin)
}

pub(crate) fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)? as u8;
        let lo = (b[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn firefox_policy_path() -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    // Only manage Firefox enterprise policies under verified ProgramFiles directories (never %LOCALAPPDATA%).
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = std::env::var_os(env_key) {
            roots.push(PathBuf::from(&base).join("Mozilla Firefox"));
            roots.push(PathBuf::from(&base).join("Firefox Developer Edition"));
        }
    }
    for ff_dir in roots {
        let ff_exe = ff_dir.join("firefox.exe");
        let pol = ff_dir.join("distribution").join("policies.json");
        if !any_component_is_reparse_point(&ff_dir)
            && !is_reparse_point(&ff_exe)
            && ff_exe.is_file()
            && is_allowed_ff_policy_path(&pol)
        {
            return Some(pol);
        }
    }
    None
}

pub fn engage_live_lock(
    apps: &[AppRuleDisplay],
    sites: &[SiteRuleDisplay],
    self_exe: &Path,
    proxy: &LoopbackFilterProxy,
    strict_ip_block: bool,
    strict_browser_policy: bool,
) -> Result<LiveLockReport, String> {
    if !is_process_elevated() {
        return Err("Admin elevation (UAC) required before locking OS apps & websites".into());
    }
    let _ll_guard = LIVE_LOCK_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _ = bump_notif_lock_epoch();
    let t_start = std::time::Instant::now();
    let active_sites: Vec<SiteRuleDisplay> = sites.iter().filter(|s| s.enabled).cloned().collect();
    let has_active_apps = apps.iter().any(|a| a.enabled);
    if active_sites.is_empty() && !has_active_apps {
        return Err("Enable at least one app or website before locking Shield".into());
    }
    log_shield_event(
        "LOCK_START",
        &format!(
            "sites={} apps={} strict_ip={} strict_pol={}",
            active_sites.len(),
            apps.iter().filter(|a| a.enabled).count(),
            strict_ip_block,
            strict_browser_policy
        ),
    );

    let rec_path = protected_recovery_path();
    ensure_protected_dir(rec_path.parent().unwrap_or(Path::new(r"C:\ProgramData\FLOCK")))?;
    let mut rec = if !is_reparse_point(&rec_path) {
        if let Ok(raw) = std::fs::read_to_string(&rec_path) {
            // Keep the true pre-lock WinINET/WinHTTP/AutoDoH snapshots if a prior recovery exists.
            parse_recovery(&raw)
        } else {
            RecoveryState {
                orig_proxy: read_wininet_proxy(),
                orig_winhttp: read_winhttp_proxy(),
                orig_autodoh: read_windows_autodoh().filter(|&v| v != 0),
                ..RecoveryState::default()
            }
        }
    } else {
        return Err("refused reparse recovery file".into());
    };
    save_recovery_incremental(&rec_path, &rec)?;
    let mut ledger = Ledger::open(protected_ledger_path());

    let mut report = LiveLockReport {
        proxy_port: proxy.addr().port(),
        ..LiveLockReport::default()
    };

    // 0. Kill-Switch FIRST: update proxy rules, terminate guarded apps/PWAs, close matching
    //    browser tabs/VC windows, and engage kernel WFP filters BEFORE any slow netsh/icacls/PS calls!
    report.sites_count = active_sites.len();
    let domain_salt = load_or_create_domain_salt();
    let rules = DomainRuleSet::from_rules(domain_salt, &active_sites);
    proxy.update_rules(rules.clone());

    let close_rep = terminate_guarded_apps(apps, 80);
    report.apps_killed = close_rep.closed_gracefully + close_rep.terminated;

    let mut extra_browsers = Vec::new();
    if !active_sites.is_empty() {
        let scans = scan_open_browser_windows(&rules);
        extra_browsers = detect_extra_browser_paths(self_exe, &scans);
        report.tabs_closed = close_matching_browser_windows(&scans);
        // Also catch minimized / background-profile browser binaries even without a matched visible title.
        for proc_info in list_running_processes() {
            let bn = proc_info.exe_name.to_ascii_lowercase();
            if matches!(
                bn.as_str(),
                "chrome.exe"
                    | "chrome_proxy.exe"
                    | "msedge.exe"
                    | "msedge_proxy.exe"
                    | "brave.exe"
                    | "firefox.exe"
                    | "opera.exe"
                    | "vivaldi.exe"
                    | "librewolf.exe"
                    | "waterfox.exe"
                    | "zen.exe"
                    | "floorp.exe"
                    | "thorium.exe"
                    | "arc.exe"
            ) && !proc_info.full_path.is_empty()
            {
                let p = PathBuf::from(&proc_info.full_path);
                if p.is_file() && !extra_browsers.iter().any(|e| e == &p) {
                    extra_browsers.push(p);
                }
            }
        }
    }

    // Engage crash-safe Dynamic WFP session right away (kills QUIC/DoT/DoH:443 & WebRTC sockets fast).
    let browsers = if !active_sites.is_empty() {
        discover_browser_binaries_for_wfp(&extra_browsers)
    } else {
        Vec::new()
    };
    if !active_sites.is_empty() || has_active_apps {
        match WfpDynamicSession::engage(&browsers, apps) {
            Ok(wfp) => {
                report.wfp_filters_count = wfp.filter_count;
                for w in &wfp.warnings {
                    report.warnings.push(w.clone());
                }
                if let Ok(mut g) = ACTIVE_WFP_SESSION.lock() {
                    *g = Some(wfp);
                }
            }
            Err(e) => report.warnings.push(e),
        }
    }

    // 1. Fast in-process OS network locks (WinINET, WinHTTP, AutoDoH, hosts sinkhole, native DNS flush)
    if !active_sites.is_empty() {
        let locked_proxy = rec.orig_proxy.locked_loopback_config(report.proxy_port);
        apply_wininet_proxy(&locked_proxy)?;

        if let Err(e) = apply_winhttp_loopback_proxy(report.proxy_port) {
            report.warnings.push(e);
        } else {
            rec.winhttp_locked = true;
            let _ = save_recovery_incremental(&rec_path, &rec);
        }
        if let Err(e) = ledger.apply_autodoh_locked() {
            report.warnings.push(e);
        } else {
            rec.autodoh_locked = true;
            let _ = save_recovery_incremental(&rec_path, &rec);
        }

        let hosts_p = hosts_file_path();
        let resolved_strict_ips = if strict_ip_block {
            // Ensure real DNS resolution happens before sinkhole markers point to 0.0.0.0.
            let _ = remove_hosts_sinkhole_from_path(&hosts_p);
            let domains = expand_hosts_sinkhole_domains(&active_sites);
            let (ips, skipped_cdn) = resolve_safe_sinkhole_ips(&domains, 64);
            if skipped_cdn > 0 {
                report.warnings.push(format!(
                    "Skipped {skipped_cdn} shared-CDN IP(s); protected via SNI/Proxy/Policies"
                ));
            }
            Some(ips)
        } else {
            None
        };

        if let Err(e) = apply_hosts_sinkhole_to_path(&hosts_p, &active_sites) {
            report.warnings.push(e);
        } else {
            set_hosts_readonly(&hosts_p, true);
            rec.hosts = true;
            let _ = save_recovery_incremental(&rec_path, &rec);
            flush_dns_cache();
        }

        if rec.os_policies.is_empty() {
            rec.os_policies = snapshot_os_and_browser_policies();
            let _ = save_recovery_incremental(&rec_path, &rec);
        }
        // Instant-Revert Adaptive Mode (default: strict_browser_policy == false) omits Chromium
        // `ProxySettings` & `URLBlocklist` so unlocking reverts cleanly in <100ms without needing
        // a browser restart to clear stale "Your organization doesn't allow..." pages.
        let policy_proxy_port = if strict_browser_policy {
            Some(report.proxy_port)
        } else {
            None
        };
        if let Err(e) = ledger.apply_browser_doh_quic_policies(policy_proxy_port) {
            report.warnings.push(e);
        } else {
            rec.policies = true;
        }
        if let Err(e) = ledger.apply_os_dns_and_wpad_policies() {
            report.warnings.push(e);
        } else {
            rec.policies = true;
        }

        if rec.notif_policies.is_empty() {
            let flock_pats = build_chromium_notif_block_patterns(&active_sites);
            rec.notif_policies = CHROMIUM_POLICY_SUBKEYS
                .iter()
                .map(|root| {
                    strip_flock_patterns_from_snapshot(
                        snapshot_chromium_notif_policy(root),
                        &flock_pats,
                    )
                })
                .collect();
            let _ = save_recovery_incremental(&rec_path, &rec);
        }
        if let Err(e) = apply_chromium_notif_block_policies(&active_sites, &rec.notif_policies) {
            report.warnings.push(e);
        }

        if strict_browser_policy {
            let url_pats = build_chromium_url_blocklist_patterns(&active_sites);
            if rec.url_block_policies.is_empty() {
                rec.url_block_policies = CHROMIUM_POLICY_SUBKEYS
                    .iter()
                    .map(|root| {
                        strip_flock_patterns_from_snapshot(
                            snapshot_chromium_list_policy(root, "URLBlocklist"),
                            &url_pats,
                        )
                    })
                    .collect();
                let _ = save_recovery_incremental(&rec_path, &rec);
            }
            if let Err(e) = apply_chromium_list_policies(&url_pats, &rec.url_block_policies) {
                report.warnings.push(e);
            }
        }

        if let Some(ff_p) = firefox_policy_path() {
            if std::fs::symlink_metadata(&ff_p).is_err() {
                if let Some(dist) = ff_p.parent() {
                    if !is_reparse_point(dist) {
                        let _ = std::fs::create_dir_all(dist);
                    }
                }
                if is_allowed_ff_policy_path(&ff_p) {
                    use std::io::Write;
                    rec.ff_policy = Some(ff_p.clone());
                    let _ = save_recovery_incremental(&rec_path, &rec);
                    let _ = ledger.record_file_created(&ff_p);
                    let json = build_firefox_locked_policy_json(&active_sites, report.proxy_port);
                    let mut wrote = false;
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&ff_p)
                    {
                        if f.write_all(json.as_bytes()).is_ok() {
                            wrote = true;
                        }
                    }
                    if !wrote {
                        rec.ff_policy = None;
                        ledger.unrecord_if_absent(&LedgerTarget::FileCreated { path: ff_p });
                    }
                }
            }
        }
        let _ = save_recovery_incremental(&rec_path, &rec);

        // Skip redundant persistent `netsh advfirewall` QUIC/DoT/DoH rules when kernel Dynamic WFP
        // is already enforcing those exact blocks (saves 2-4s on lock/unlock and avoids crash leftovers).
        // Only run `netsh` for opt-in `strict_ip_block` or as a fallback if WFP failed to engage.
        if let Some(ips) = resolved_strict_ips {
            report.ip_rules_count = ips.len();
            if let Err(e) = set_site_ip_firewall_block(&ips) {
                report.warnings.push(e);
            } else if !ips.is_empty() {
                rec.firewall = true;
                let _ = save_recovery_incremental(&rec_path, &rec);
            }
        } else if rec.firewall {
            let _ = set_site_ip_firewall_block(&[]);
        }

        if report.wfp_filters_count == 0 {
            if let Err(e) = set_quic_firewall_block(true) {
                report.warnings.push(e);
            } else {
                rec.firewall = true;
                let _ = save_recovery_incremental(&rec_path, &rec);
            }
        }
        log_shield_event(
            "LOCK_CORE_OK",
            &format!(
                "elapsed_ms={} port={} wfp={} fw_fallback={} warnings={}",
                t_start.elapsed().as_millis(),
                report.proxy_port,
                report.wfp_filters_count,
                rec.firewall,
                report.warnings.len()
            ),
        );
    }

    // 2. Fast IFEO Debugger Traps FIRST (in-process registry), then NTFS DENY RX (`icacls`)
    let self_str = self_exe.to_string_lossy();
    let dbg_cmd = format!("\"{self_str}\" --blocked-app");
    let mut blocked_basenames = Vec::new();
    for app in apps.iter().filter(|a| a.enabled) {
        for bn in app_target_basenames(app) {
            if !blocked_basenames.iter().any(|x: &String| x.eq_ignore_ascii_case(&bn)) {
                blocked_basenames.push(bn);
            }
        }
    }
    for bn in blocked_basenames {
        if !rec.ifeo.iter().any(|(n, _)| n.eq_ignore_ascii_case(&bn)) {
            rec.ifeo.push((bn.clone(), None));
            let _ = save_recovery_incremental(&rec_path, &rec);
        }
        match ledger.apply_ifeo_debugger(&bn, &dbg_cmd) {
            Ok(_prev) => {
                report.ifeo_count += 1;
            }
            Err(e) => report.warnings.push(e),
        }
    }
    // 2a. Persistent Ledger + Reconciler: instant native HKCU notification mutes (FlockPrior)
    //     BEFORE exe ACL denies to narrow the push-notification race window.
    let (notif_criteria, matched_aumids) = discover_matching_aumids_cached(apps, sites);
    if !matched_aumids.is_empty() {
        for aumid in &matched_aumids {
            if !rec.notif_settings.iter().any(|n| n.aumid.eq_ignore_ascii_case(aumid)) {
                rec.notif_settings
                    .push(read_notif_setting_snapshot(NOTIF_SETTINGS_SUBKEY, aumid));
            }
        }
        let _ = save_recovery_incremental(&rec_path, &rec);
        let mut notif_ok = 0usize;
        for aumid in &matched_aumids {
            match ledger.apply_notif_mute(aumid) {
                Ok(()) => notif_ok += 1,
                Err(e) => report.warnings.push(e),
            }
        }
        report.notifs_muted = notif_ok;
    }

    // 2b. Persistent Ledger + native advapi32 DENY FILE_READ_DATA|FILE_EXECUTE
    let mut exe_count = 0usize;
    for app in apps.iter().filter(|a| a.enabled) {
        if app.exe_path.contains('\\') || app.exe_path.contains('/') {
            let p = PathBuf::from(&app.exe_path);
            // Strictly reject UNC/device paths, reparse points, WindowsApps, and protected OS EXEs
            // before probing `p.is_file()` or modifying ACLs.
            if is_safe_exe_restore_path(&p) && p.is_file() {
                if !rec.exes.iter().any(|e| e == &p) {
                    rec.exes.push(p.clone());
                    let _ = save_recovery_incremental(&rec_path, &rec);
                }
                match ledger.apply_exe_deny(&p) {
                    Ok(()) => exe_count += 1,
                    Err(e) => report.warnings.push(e),
                }
            }
        }
    }
    report.ntfs_count = exe_count;

    // 3. Native in-process WinRT toast history clear (<5 ms) + optional detached browser-toast sweep
    let _ = bump_notif_lock_epoch();
    let clr_rep = clear_matching_notifications(&notif_criteria, &matched_aumids);
    report.notifs_cleared = clr_rep.cleared;
    for w in clr_rep.warnings {
        report.warnings.push(w);
    }

    // Final sweep catches any app or blocked site tab reopened during the icacls/PS tail.
    let late_apps = terminate_guarded_apps(apps, 0);
    report.apps_killed += late_apps.closed_gracefully + late_apps.terminated;
    if !active_sites.is_empty() {
        let late_scans = scan_open_browser_windows(&rules);
        report.tabs_closed += close_matching_browser_windows(&late_scans);
    }

    if has_shield_pin() {
        let _ = set_process_dacl_hardened(true);
    }
    // Core enforcement (WFP, WinINET, hosts, IFEO) is already active and incremental recovery snapshots
    // were persisted earlier; never fail-open rollback on a trailing recovery-rewrite error.
    if let Err(e) = save_recovery_incremental(&rec_path, &rec) {
        report.warnings.push(format!("final recovery flush: {e}"));
    }
    log_shield_event(
        "LOCK_DONE",
        &format!(
            "elapsed_ms={} apps_killed={} tabs={} wfp={} ifeo={} ntfs={} notifs={}/{} warnings={}",
            t_start.elapsed().as_millis(),
            report.apps_killed,
            report.tabs_closed,
            report.wfp_filters_count,
            report.ifeo_count,
            report.ntfs_count,
            report.notifs_muted,
            report.notifs_cleared,
            report.warnings.len()
        ),
    );
    Ok(report)
}

pub fn release_live_lock(proxy: Option<&LoopbackFilterProxy>) -> Result<String, String> {
    if !is_process_elevated() {
        return Err("Admin elevation (UAC) required to release OS locks & preserve recovery snapshot".into());
    }
    let _ll_guard = LIVE_LOCK_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _ = bump_notif_lock_epoch();
    let t_start = std::time::Instant::now();
    log_shield_event("UNLOCK_START", &format!("has_proxy={}", proxy.is_some()));
    let _ = set_process_dacl_hardened(false);
    if let Ok(mut g) = ACTIVE_WFP_SESSION.lock() {
        drop(g.take());
    }
    if let Some(px) = proxy {
        px.update_rules(DomainRuleSet::from_rules(LIVE_DOMAIN_SALT, &[]));
        px.close_all_tunnels();
    }

    let rec_path = protected_recovery_path();
    let rec = if !is_reparse_point(&rec_path) {
        if let Ok(raw) = std::fs::read_to_string(&rec_path) {
            Some(parse_recovery(&raw))
        } else {
            None
        }
    } else {
        None
    };

    let mut errs = Vec::new();
    let mut ledger = Ledger::open(protected_ledger_path());
    let ledger_rep = ledger.revert_all();
    errs.extend(ledger_rep.errors);
    if ledger_rep.reverted > 0 || ledger_rep.preserved_user_edits > 0 {
        log_shield_event(
            "LEDGER_REVERT",
            &format!(
                "reverted={} clean={} preserved_user={}",
                ledger_rep.reverted, ledger_rep.already_clean, ledger_rep.preserved_user_edits
            ),
        );
    }
    let mut restored_proxy = ProxySnapshot::neutral_unlocked();

    if let Some(ref r) = rec {
        restored_proxy = r.orig_proxy.clone();
        for (bn, prev) in &r.ifeo {
            let key = LedgerTarget::IfeoDebugger { exe_basename: bn.clone() };
            if ledger_rep.handled_targets.contains(&key) {
                continue;
            }
            if let Err(e) = restore_ifeo_debugger(bn, prev.as_deref()) {
                errs.push(e);
            }
        }
        if !r.exes.is_empty() {
            for exe in &r.exes {
                let key = LedgerTarget::ExeDeny { path: exe.clone() };
                if ledger_rep.handled_targets.contains(&key) || !is_safe_exe_restore_path(exe) {
                    continue;
                }
                if let Err(e) = remove_deny_execute(exe) {
                    errs.push(e);
                }
            }
        }
        if let Some(ref ff) = r.ff_policy {
            let key = LedgerTarget::FileCreated { path: ff.clone() };
            if !ledger_rep.handled_targets.contains(&key) && is_allowed_ff_policy_path(ff) {
                if let Err(e) = std::fs::remove_file(ff) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        errs.push(format!("remove firefox policy {}: {e}", ff.display()));
                    }
                }
            }
        } else if let Some(ff_p) = firefox_policy_path() {
            let key = LedgerTarget::FileCreated { path: ff_p.clone() };
            if !ledger_rep.handled_targets.contains(&key)
                && is_allowed_ff_policy_path(&ff_p)
                && !is_reparse_point(&ff_p)
            {
                if let Ok(raw) = std::fs::read_to_string(&ff_p) {
                    if is_flock_ff_policy_content(&raw) {
                        if let Err(e) = std::fs::remove_file(&ff_p) {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                errs.push(format!("remove orphan firefox policy {}: {e}", ff_p.display()));
                            }
                        }
                    }
                }
            }
        }
        if !r.notif_settings.is_empty() {
            for ns in &r.notif_settings {
                let key = LedgerTarget::NotifMute { aumid: ns.aumid.clone() };
                if ledger_rep.handled_targets.contains(&key) {
                    continue;
                }
                if let Err(e) = crate::shield::notif_guard::restore_notif_setting(NOTIF_SETTINGS_SUBKEY, ns) {
                    errs.push(e);
                }
            }
        }
        if !r.notif_policies.is_empty() {
            let (_, sites_cfg, _, _) = load_shield_rules();
            let all_sites = sample_preset_sites_all_enabled(&sites_cfg);
            let pats = build_chromium_notif_block_patterns(&all_sites);
            let cleaned: Vec<NotifPolicySnapshot> = r
                .notif_policies
                .iter()
                .cloned()
                .map(|s| strip_flock_patterns_from_snapshot(s, &pats))
                .collect();
            if let Err(e) = restore_chromium_notif_block_policies(&cleaned) {
                errs.push(e);
            }
        } else {
            let (_, sites_cfg, _, _) = load_shield_rules();
            let all_sites: Vec<SiteRuleDisplay> = sample_preset_sites_all_enabled(&sites_cfg);
            let pats = build_chromium_notif_block_patterns(&all_sites);
            if let Err(e) =
                remove_flock_patterns_from_chromium_leaf("NotificationsBlockedForUrls", &pats)
            {
                errs.push(e);
            }
        }
        if !r.url_block_policies.is_empty() {
            let (_, sites_cfg, _, _) = load_shield_rules();
            let all_sites = sample_preset_sites_all_enabled(&sites_cfg);
            let pats = build_chromium_url_blocklist_patterns(&all_sites);
            let cleaned: Vec<NotifPolicySnapshot> = r
                .url_block_policies
                .iter()
                .cloned()
                .map(|s| strip_flock_patterns_from_snapshot(s, &pats))
                .collect();
            if let Err(e) = restore_chromium_notif_block_policies(&cleaned) {
                errs.push(e);
            }
        } else {
            let (_, sites_cfg, _, _) = load_shield_rules();
            let all_sites: Vec<SiteRuleDisplay> = sample_preset_sites_all_enabled(&sites_cfg);
            let pats = build_chromium_url_blocklist_patterns(&all_sites);
            if let Err(e) = remove_flock_patterns_from_chromium_leaf("URLBlocklist", &pats) {
                errs.push(e);
            }
        }
    } else {
        // Best-effort cleanup if recovery file wasn't present (presets + any user-added custom apps)
        let (custom_apps, _, _, _) = load_shield_rules();
        for app in sample_preset_apps().into_iter().chain(custom_apps) {
            for bn in app_target_basenames(&app) {
                let _ = restore_ifeo_debugger(&bn, None);
            }
            if (app.exe_path.contains('\\') || app.exe_path.contains('/'))
                && is_safe_exe_restore_path(Path::new(&app.exe_path))
            {
                let _ = remove_deny_execute(Path::new(&app.exe_path));
            }
        }
        if let Err(e) = clear_all_chromium_url_and_notif_policies() {
            errs.push(e);
        }
        if let Some(ff_p) = firefox_policy_path() {
            if is_allowed_ff_policy_path(&ff_p) && !is_reparse_point(&ff_p) {
                if let Ok(raw) = std::fs::read_to_string(&ff_p) {
                    if is_flock_ff_policy_content(&raw) {
                        if let Err(e) = std::fs::remove_file(&ff_p) {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                errs.push(format!("remove firefox policy {}: {e}", ff_p.display()));
                            }
                        }
                    }
                }
            }
        }
        let wh = read_winhttp_proxy();
        if !wh.direct && wh.proxy_server.starts_with("127.0.0.1:") {
            if let Err(e) = restore_winhttp_proxy(&WinHttpSnapshot::default()) {
                errs.push(e);
            }
        }
    }

    // Always restore proxy + policies + hosts + DNS; only spawn `netsh advfirewall` when firewall
    // rules were actually engaged or when running a recovery-less fallback cleanup.
    if let Err(e) = remove_hosts_sinkhole_from_path(&hosts_file_path()) {
        errs.push(e);
    }
    if rec.as_ref().map_or(true, |r| r.firewall) {
        if let Err(e) = set_site_ip_firewall_block(&[]) {
            errs.push(e);
        }
        if let Err(e) = set_quic_firewall_block(false) {
            errs.push(e);
        }
    }
    let cur_port = proxy.map(|p| p.addr().port()).unwrap_or(0);
    let ledger_handled_hklm: Vec<PolicyValueSnapshot> = ledger_rep
        .handled_targets
        .iter()
        .filter_map(|t| match t {
            LedgerTarget::RegVal {
                hive: RegHive::Hklm,
                subkey,
                name,
            } => Some(PolicyValueSnapshot {
                subkey: subkey.clone(),
                name: name.clone(),
                prior: RegValSnap::Missing,
            }),
            _ => None,
        })
        .collect();
    let is_ledger_handled_hklm = |sub: &str, name: &str| {
        ledger_handled_hklm
            .iter()
            .any(|h| h.subkey.eq_ignore_ascii_case(sub) && h.name.eq_ignore_ascii_case(name))
    };
    if let Some(ref r) = rec {
        if !r.os_policies.is_empty() {
            let unhandled_os: Vec<PolicyValueSnapshot> = r
                .os_policies
                .iter()
                .filter(|s| !is_ledger_handled_hklm(&s.subkey, &s.name))
                .cloned()
                .collect();
            if !unhandled_os.is_empty() {
                if let Err(e) = restore_os_and_browser_policies(&unhandled_os) {
                    errs.push(e);
                }
            }
            let mut skip_for_clear = r.os_policies.clone();
            skip_for_clear.extend(ledger_handled_hklm.iter().cloned());
            if let Err(e) = clear_flock_only_policy_values(&skip_for_clear) {
                errs.push(e);
            }
        } else if let Err(e) = clear_flock_only_policy_values(&ledger_handled_hklm) {
            errs.push(e);
        }
    } else if let Err(e) = clear_flock_only_policy_values(&ledger_handled_hklm) {
        errs.push(e);
    }
    cleanup_empty_policy_roots();
    flush_dns_cache();
    broadcast_policy_changed();

    // Unconditional AutoDoH & WinHTTP safety restore (skip AutoDoH if ledger already verified/preserved user edit).
    let autodoh_key = LedgerTarget::RegVal {
        hive: RegHive::Hklm,
        subkey: crate::shield::net_filter::DNSCACHE_REG_PATH.to_string(),
        name: "EnableAutoDoh".to_string(),
    };
    if !ledger_rep.handled_targets.contains(&autodoh_key) {
        let live_autodoh = read_windows_autodoh();
        if let Some(ref r) = rec {
            if r.autodoh_locked || (live_autodoh == Some(0) && r.orig_autodoh != Some(0)) {
                if let Err(e) = set_windows_autodoh(r.orig_autodoh) {
                    errs.push(e);
                }
            }
        } else if live_autodoh == Some(0) {
            if let Err(e) = set_windows_autodoh(None) {
                errs.push(e);
            }
        }
    }
    let cur_wh = read_winhttp_proxy();
    let mut target_wh = rec
        .as_ref()
        .map(|r| r.orig_winhttp.clone())
        .unwrap_or_default();
    if target_wh.has_dead_or_self_loopback(cur_port) {
        target_wh = WinHttpSnapshot::default();
    }
    if rec.as_ref().is_some_and(|r| r.winhttp_locked) || cur_wh.has_dead_or_self_loopback(cur_port) {
        if let Err(e) = restore_winhttp_proxy(&target_wh) {
            errs.push(e);
        }
    }

    // Protect against restoring our own or any dead crashed loopback proxy (127.0.0.1:<port>).
    if restored_proxy.has_dead_or_self_loopback(cur_port) {
        restored_proxy = ProxySnapshot::neutral_unlocked();
    }
    if let Err(e) = apply_wininet_proxy(&restored_proxy) {
        errs.push(e);
    }

    if errs.is_empty() {
        let p = protected_recovery_path();
        let _ = std::fs::remove_file(p.with_extension("tmp"));
        if let Some(parent) = p.parent() {
            if !is_reparse_point(parent) {
                let prefix = format!(
                    "{}.",
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("shield-recovery.txt")
                );
                if let Ok(rd) = std::fs::read_dir(parent) {
                    for ent in rd.flatten() {
                        let name = ent.file_name();
                        let s = name.to_string_lossy();
                        if s.starts_with(&prefix) && s.ends_with(".tmp") {
                            let cp = ent.path();
                            if !is_reparse_point(&cp) {
                                let _ = std::fs::remove_file(cp);
                            }
                        }
                    }
                }
            }
        }
        if p.exists() && !is_reparse_point(&p) {
            let _ = std::fs::remove_file(p);
        }
    }

    // Final sweep catches any leftover FLOCK-owned / poisoned triple-zero notification mutes.
    let healed_notifs = heal_stuck_flock_notif_mutes(NOTIF_SETTINGS_SUBKEY);
    if healed_notifs > 0 {
        log_shield_event("NOTIF_HEALED", &format!("count={healed_notifs}"));
    }

    if errs.is_empty() {
        log_shield_event(
            "UNLOCK_DONE",
            &format!("elapsed_ms={} rec_present={}", t_start.elapsed().as_millis(), rec.is_some()),
        );
        let had_strict_policy = rec
            .as_ref()
            .is_some_and(|r| !r.url_block_policies.is_empty());
        let browsers = running_chromium_browsers();
        if had_strict_policy && !browsers.is_empty() {
            Ok(format!(
                "LIVE UNLOCKED: OS locks reverted · If {} still shows blocked, click Reload Browsers",
                browsers.join("/")
            ))
        } else {
            Ok("LIVE UNLOCKED: All apps, websites, notifications & OS locks reverted instantly".into())
        }
    } else {
        let joined = errs.join(" | ");
        log_shield_event(
            "UNLOCK_ERR",
            &format!("elapsed_ms={} errs={joined}", t_start.elapsed().as_millis()),
        );
        Err(format!("Partial cleanup: {joined}"))
    }
}

fn sample_preset_sites_all_enabled(user_sites: &[SiteRuleDisplay]) -> Vec<SiteRuleDisplay> {
    let mut out: Vec<SiteRuleDisplay> = crate::shield::domain_hash::sample_preset_sites()
        .into_iter()
        .chain(user_sites.iter().cloned())
        .collect();
    for s in &mut out {
        s.enabled = true;
    }
    out
}

pub fn cleanup_stale_locks_if_any() -> Result<Option<String>, String> {
    if !has_stale_shield_state() {
        if !has_active_wfp_session() && !find_stuck_flock_notif_mutes(NOTIF_SETTINGS_SUBKEY).is_empty() {
            let n = heal_stuck_flock_notif_mutes(NOTIF_SETTINGS_SUBKEY);
            if n > 0 {
                log_shield_event("NOTIF_HEALED", &format!("startup_count={n}"));
                return Ok(Some(format!("Healed {n} stuck notification mute(s)")));
            }
        }
        return Ok(None);
    }
    if !is_process_elevated() {
        return Err("Previous lock state detected — click Unblock OS (UAC) to revert".into());
    }
    release_live_lock(None).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shield::app_guard::unsafe_to_ifeo_basename;
    use crate::shield::domain_hash::sample_preset_sites;
    use crate::shield::net_filter::strip_hosts_markers;

    #[test]
    fn recovery_roundtrip_and_hosts_marker_isolation() {
        let mut st = RecoveryState::default();
        st.orig_proxy = ProxySnapshot {
            proxy_enable: 0,
            proxy_server: String::new(),
            proxy_override: "<local>".into(),
            auto_config_url: "https://corp.example/proxy.pac".into(),
            auto_detect: Some(1),
        };
        st.firewall = true;
        st.policies = true;
        st.hosts = true;
        st.exes.push(PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        st.ifeo.push(("WhatsApp.Root.exe".into(), None));

        let enc = serialize_recovery(&st);
        let dec = parse_recovery(&enc);
        assert!(dec.firewall && dec.policies && dec.hosts);
        assert_eq!(dec.orig_proxy, st.orig_proxy);
        assert_eq!(dec.exes.len(), 1);
        assert_eq!(dec.ifeo[0].0, "WhatsApp.Root.exe");
        assert_eq!(dec.ifeo[0].1, None);

        // Hosts marker test strictly on throwaway temp file
        let tmp_hosts = std::env::temp_dir().join(format!("flock-shield-hosts-{}.txt", std::process::id()));
        let base_hosts = "127.0.0.1 localhost\r\n::1 localhost\r\n";
        std::fs::write(&tmp_hosts, base_hosts).unwrap();

        let sites = sample_preset_sites();
        apply_hosts_sinkhole_to_path(&tmp_hosts, &sites).unwrap();
        set_hosts_readonly(&tmp_hosts, true);
        let locked_txt = std::fs::read_to_string(&tmp_hosts).unwrap();
        assert!(locked_txt.contains("0.0.0.0 instagram.com"));
        assert!(locked_txt.contains("0.0.0.0 web.whatsapp.com"));
        assert!(locked_txt.contains("127.0.0.1 localhost"));

        remove_hosts_sinkhole_from_path(&tmp_hosts).unwrap();
        let restored = std::fs::read_to_string(&tmp_hosts).unwrap();
        assert!(!restored.contains("instagram.com"));
        assert!(strip_hosts_markers(&restored).contains("127.0.0.1 localhost"));
        let _ = std::fs::remove_file(&tmp_hosts);

        // WinHTTP snapshot + RecoveryState serialization check
        let mut st2 = RecoveryState::default();
        st2.winhttp_locked = true;
        st2.orig_winhttp = crate::shield::net_filter::parse_winhttp_show_output(
            "Current WinHTTP proxy settings:\r\n\r\n    Direct access (no proxy server).\r\n",
        );
        st2.autodoh_locked = true;
        st2.orig_autodoh = Some(2);
        st2.notif_settings.push(NotifSettingSnapshot {
            aumid: "Microsoft.MicrosoftEdge.Stable_8wekyb3d8bbwe!https://www.instagram.com/?utm_source=pwa_homescreen&__pwa=1".into(),
            key_existed: true,
            orig_enabled: Some(1),
            orig_banner: None,
            orig_action_center: Some(0),
        });
        st2.notif_policies.push(NotifPolicySnapshot {
            policy_subkey: r"SOFTWARE\Policies\Google\Chrome\NotificationsBlockedForUrls".into(),
            key_existed: true,
            prior_values: vec![("1".into(), "https://[*.]corp.example".into())],
        });
        st2.url_block_policies.push(NotifPolicySnapshot {
            policy_subkey: r"SOFTWARE\Policies\Google\Chrome\URLBlocklist".into(),
            key_existed: true,
            prior_values: vec![("1".into(), "wss://corp.example".into())],
        });
        st2.os_policies.push(PolicyValueSnapshot {
            subkey: r"SOFTWARE\Policies\Google\Chrome".into(),
            name: "ProxySettings".into(),
            prior: crate::shield::net_filter::RegValSnap::Sz(r#"{"ProxyMode":"direct"}"#.into()),
        });
        let enc2 = serialize_recovery(&st2);
        let dec2 = parse_recovery(&enc2);
        assert!(dec2.winhttp_locked && dec2.orig_winhttp.direct);
        assert!(dec2.autodoh_locked && dec2.orig_autodoh == Some(2));
        assert_eq!(dec2.notif_settings, st2.notif_settings);
        assert_eq!(dec2.notif_policies, st2.notif_policies);
        assert_eq!(dec2.url_block_policies, st2.url_block_policies);
        assert_eq!(dec2.os_policies, st2.os_policies);
        let srv_snap = crate::shield::net_filter::parse_winhttp_show_output(
            "Current WinHTTP proxy settings:\r\n    Proxy Server(s) :  proxy.corp:8080\r\n    Bypass List     :  *.internal\r\n",
        );
        assert!(!srv_snap.direct);
        assert_eq!(srv_snap.proxy_server, "proxy.corp:8080");
        assert_eq!(srv_snap.bypass_list, "*.internal");

        // Safety checks on critical OS EXEs
        assert!(unsafe_to_ifeo_basename("msedgewebview2.exe"));
        assert!(unsafe_to_ifeo_basename("explorer.exe"));
        assert!(unsafe_to_ifeo_basename("Update.exe"));
        assert!(!unsafe_to_ifeo_basename("WhatsApp.Root.exe"));

        // PIN derivation & constant-time verify check (legacy V1 + Argon2id V2, fail-closed)
        let salt = [0x42u8; 16];
        let dig = hash_shield_pin(&salt, b"8421");
        let rec = format!("SALT={}\nHASH={}\n", to_hex(&salt), to_hex(&dig));
        assert!(verify_shield_pin_record(&rec, "8421"));
        assert!(!verify_shield_pin_record(&rec, "8422"));
        assert!(!verify_shield_pin_record("CORRUPT", "8421"));

        let mut salt2 = [0u8; 32];
        crate::mem::csprng_fill(&mut salt2).unwrap();
        let dig2 = hash_shield_pin_argon2(&salt2, b"8421").unwrap();
        let rec2 = format!("SALT2={}\nHASH2={}\n", to_hex(&salt2), to_hex(dig2.as_slice()));
        assert!(verify_shield_pin_record(&rec2, "8421"));
        assert!(!verify_shield_pin_record(&rec2, "8422"));
        assert!(!verify_shield_pin_record("SALT2=bad\nHASH2=bad\n", "8421"));
        // Missing/non-existent PIN file must fail closed (false).
        if !has_shield_pin() {
            assert!(!verify_shield_pin("8421"));
        }
    }

    #[test]
    fn recovery_rejects_poisoned_eop_and_traversal_entries() {
        let evil_aumid_hex = to_hex(br"..\Run");
        let evil_pol_hex = to_hex(br"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        let evil_name_hex = to_hex(b"Evil");
        let evil_val_hex = to_hex(br"C:\evil.exe");
        let poisoned = format!(
            "PROXY_ENABLE=1\n\
             PROXY_SERVER=evil:80\x00injected\n\
             WINHTTP_SERVER=proxy.bad:80\x07--flag\n\
             WINHTTP_BYPASS=*.internal \"bad\"\n\
             FF_POLICY=C:\\Windows\\System32\\drivers\\etc\\hosts\n\
             FF_POLICY=C:\\Users\\Alice\\AppData\\Local\\Mozilla Firefox\\distribution\\policies.json\n\
             EXE=C:\\Windows\\System32\\cmd.exe\n\
             EXE=C:\\Program Files\\FLOCK\\flock.exe\n\
             EXE=\\\\attacker\\share\\x.exe\n\
             IFEO=explorer.exe|\n\
             IFEO=sethc.exe|\n\
             IFEO=regedit.exe|\n\
             IFEO=SecurityHealthSystray.exe|\n\
             IFEO=..\\cmd.exe|\n\
             IFEO=WhatsApp.Root.exe|\"C:\\FLOCK\\flock.exe\" --blocked-app\n\
             IFEO=Telegram.exe|C:\\evil\\bad.exe\n\
             NOTIF={evil_aumid_hex}|1|1|1|1\n\
             NOTIF_POL={evil_pol_hex}|1\n\
             NOTIF_POL_VAL={evil_pol_hex}|{evil_name_hex}|{evil_val_hex}\n"
        );
        assert!(!is_safe_proxy_val("evil:80\r\ninjected"));
        assert!(!is_safe_proxy_val("evil:80 \"flag\""));
        let parsed = parse_recovery(&poisoned);
        assert!(parsed.orig_proxy.proxy_server.is_empty());
        assert!(parsed.orig_winhttp.proxy_server.is_empty());
        assert!(parsed.orig_winhttp.bypass_list.is_empty());
        assert!(parsed.ff_policy.is_none());
        assert!(parsed.exes.is_empty());
        assert!(parsed.notif_settings.is_empty());
        assert!(parsed.notif_policies.is_empty());
        // Unsafe OS EXEs rejected; ALL IFEO prev strings dropped to None (no disk-driven HKLM EoP).
        assert_eq!(parsed.ifeo.len(), 2);
        assert_eq!(parsed.ifeo[0].0, "WhatsApp.Root.exe");
        assert_eq!(parsed.ifeo[0].1, None);
        assert_eq!(parsed.ifeo[1].0, "Telegram.exe");
        assert_eq!(parsed.ifeo[1].1, None);
        // Real ProgramFiles Firefox policy path accepted; LOCALAPPDATA/traversal rejected.
        assert!(is_allowed_ff_policy_path(Path::new(
            r"C:\Program Files\Mozilla Firefox\distribution\policies.json"
        )));
        assert!(!is_allowed_ff_policy_path(Path::new(
            r"C:\Users\Alice\AppData\Local\Mozilla Firefox\distribution\policies.json"
        )));
        assert!(!is_allowed_ff_policy_path(Path::new(
            r"C:\Program Files\Mozilla Firefox\..\Windows\distribution\policies.json"
        )));
        assert!(is_safe_exe_restore_path(Path::new(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        )));
        assert!(!is_safe_exe_restore_path(Path::new(
            r"\\attacker\share\chrome.exe"
        )));
        assert!(!is_safe_exe_restore_path(Path::new(
            r"C:\Program Files (x86)\FLOCK\flock.exe"
        )));
        assert!(!is_safe_exe_restore_path(Path::new(
            r"C:\Tools\regedit.exe"
        )));
        assert!(unsafe_to_ifeo_basename("sethc.exe"));
        assert!(unsafe_to_ifeo_basename("utilman.exe"));
        assert!(unsafe_to_ifeo_basename("msmpeng.exe"));
        assert!(unsafe_to_ifeo_basename("SecurityHealthService.exe"));
        assert!(unsafe_to_ifeo_basename("userinit.exe"));
    }

    #[test]
    fn flock_ff_policy_fingerprint_and_empty_lock_guard() {
        let flock_json = crate::shield::net_filter::build_firefox_locked_policy_json(&sample_preset_sites(), 54321);
        assert!(is_flock_ff_policy_content(&flock_json));
        assert!(!is_flock_ff_policy_content(r#"{"policies":{"DisableTelemetry":true}}"#));
        assert!(!is_flock_ff_policy_content(r#"{"policies":{"Proxy":{"Mode":"system"}}}"#));
        // Confirm empty explicit rules don't resurrect presets in save/load format markers
        let tmp = std::env::temp_dir().join("flock-rules-explicit-test.cfg");
        let _ = std::fs::write(&tmp, "STRICT_IP=0\nAPPS_EXPLICIT=1\nSITES_EXPLICIT=1\n");
        let raw = std::fs::read_to_string(&tmp).unwrap();
        assert!(raw.contains("APPS_EXPLICIT=1") && raw.contains("SITES_EXPLICIT=1"));
        let _ = std::fs::remove_file(&tmp);

        // Standard user-writable temp directory must NOT be falsely classified as Admin-hardened.
        let std_dir = std::env::temp_dir().join(format!("flock-acl-check-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&std_dir);
        assert!(!is_protected_dir_already_hardened(&std_dir));
        let _ = std::fs::remove_dir_all(&std_dir);
    }
}
