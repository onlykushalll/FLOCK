use crate::defense::{is_system_low_memory, lower_worker_thread_priority};
use crate::gfx::{
    argb, format_eta_compact, wide, Canvas, FontPack, COL_AMBER, COL_AMBER_BORDER, COL_AMBER_GLOW,
    COL_BORDER, COL_BORDER_STRONG, COL_CARD_BOT, COL_CARD_TOP, COL_DIM, COL_EMERALD, COL_EMERALD_FILL_TOP, COL_EMERALD_GLOW,
    COL_INSET_TOP, COL_MUTED, COL_ROSE, COL_ROSE_GLOW, COL_SEALED_GLOW, COL_SEALED_INK, COL_SKY,
    COL_TEXT, COL_WHITE,
};
use crate::legacy::{available_phys_ram_bytes, HotkeyConfig};
use crate::shield::app_guard::{
    app_target_basenames, discover_system_apps, is_process_elevated, list_running_processes,
    relaunch_elevated, terminate_guarded_apps, AppRuleDisplay,
};
use crate::shield::browser_guard::{
    close_matching_browser_windows, scan_open_browser_windows, scan_open_browser_windows_fast,
};
use crate::shield::domain_hash::{
    is_valid_hosts_sinkhole_domain, normalize_host, DomainRuleSet, SiteRuleDisplay,
};
use crate::shield::live_guard::{
    cleanup_single_app_leftovers, clear_shield_pin, engage_live_lock,
    has_active_wfp_session, has_pending_recovery, has_shield_pin,
    has_stale_shield_state_fast, is_safe_exe_restore_path,
    load_or_create_domain_salt, load_shield_rules, log_shield_event, release_live_lock,
    restart_chromium_browsers_gracefully, save_shield_pin, save_shield_rules, verify_shield_pin,
    LIVE_DOMAIN_SALT,
};
use crate::shield::net_filter::LoopbackFilterProxy;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroize;
use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ShieldSubTab {
    Apps,
    Websites,
    Safety,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ShieldPinMode {
    SetPin,
    SetPinConfirm,
    VerifyUnlock,
    VerifyClearPin,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ShieldAction {
    SwitchSubTab(ShieldSubTab),
    ToggleLockState,
    ToggleApp(usize),
    ToggleSite(usize),
    RemoveApp(usize),
    RemoveSite(usize),
    RefreshApps,
    AddAppExe,
    ToggleAddSiteInput,
    SubmitAddSite,
    ScanBrowsers,
    BlockDetectedWindow(usize),
    DismissDetectedWindows,
    ToggleStrictIpBlock,
    ToggleStrictBrowserPolicy,
    TriggerPinSetupOrClear,
    CancelPinPrompt,
    SubmitPinPrompt,
    ForceCleanup,
    ReloadBrowsers,
    Scroll(i32),
}

#[derive(Clone)]
struct WatchCfg {
    apps: Vec<AppRuleDisplay>,
    sites: Vec<SiteRuleDisplay>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShieldOp {
    Lock,
    Unlock,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShieldPhase {
    Open,
    Busy {
        op: Option<ShieldOp>,
        prior_locked: bool,
        queued: Option<ShieldOp>,
    },
    Locked,
    Partial {
        failed: u8,
    },
    NeedsRepair,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedOpenWindow {
    pub host: String,
    pub process_name: String,
    pub already_blocked: bool,
}

pub enum BgShieldOutcome {
    Reloaded(Result<String, String>),
    Scanned {
        summary: String,
        windows: Vec<DetectedOpenWindow>,
    },
    AppsDetected(Vec<AppRuleDisplay>),
    Unlocked(Result<String, String>),
    Locked(Result<(String, Vec<String>), String>),
}

pub struct ShieldState {
    pub is_admin: bool,
    pub subtab: ShieldSubTab,
    pub phase: ShieldPhase,
    prev_non_busy_phase: ShieldPhase,
    pub last_warnings: Vec<String>,
    pub strict_ip_block: bool,
    pub strict_browser_policy: bool,
    pub apps: Vec<AppRuleDisplay>,
    pub sites: Vec<SiteRuleDisplay>,
    pub app_scroll: usize,
    pub site_scroll: usize,
    pub running_names: BTreeSet<String>,
    pub proxy: Option<Arc<LoopbackFilterProxy>>,
    pub adding_site: bool,
    pub site_input: String,
    pub pin_mode: Option<ShieldPinMode>,
    pub pin_input: String,
    pin_pending_new: String,
    pin_fail_count: u32,
    pin_lockout_until: Option<Instant>,
    bg_result: Arc<Mutex<Option<BgShieldOutcome>>>,
    pub domain_salt: [u8; 32],
    pub detected_windows: Vec<DetectedOpenWindow>,
    pub last_scan_summary: String,
    pub status_line: String,
    pub status_is_err: bool,
    pub skip_cleanup_on_exit: bool,
    watch_cfg: Arc<Mutex<WatchCfg>>,
    watch_stop: Option<Arc<AtomicBool>>,
    watch_done: Option<Arc<AtomicBool>>,
    watch_thread: Option<JoinHandle<()>>,
}

impl ShieldState {
    pub fn new(start_live_runtime: bool) -> Self {
        let is_admin = is_process_elevated();
        let (apps, sites, strict_ip_block, strict_browser_policy) = load_shield_rules();
        let domain_salt = if start_live_runtime && is_admin {
            load_or_create_domain_salt()
        } else {
            LIVE_DOMAIN_SALT
        };
        let proxy = if start_live_runtime {
            let active: Vec<SiteRuleDisplay> = sites.iter().filter(|s| s.enabled).cloned().collect();
            let rules = DomainRuleSet::from_rules(domain_salt, &active);
            LoopbackFilterProxy::start(0, rules, true).ok().map(Arc::new)
        } else {
            None
        };
        let running_names = if start_live_runtime {
            list_running_processes()
                .into_iter()
                .map(|p| p.exe_name.to_ascii_lowercase())
                .collect()
        } else {
            BTreeSet::new()
        };

        let stale_fast = if start_live_runtime {
            has_stale_shield_state_fast()
        } else {
            false
        };
        let (status_line, status_is_err) = if !start_live_runtime {
            ("Preview mode".into(), false)
        } else if is_admin && stale_fast {
            ("Checking previous blocking state...".into(), false)
        } else if is_admin {
            ("Ready to block apps and websites".into(), false)
        } else {
            ("Windows will ask for admin once to block apps and sites".into(), false)
        };

        let watch_cfg = Arc::new(Mutex::new(WatchCfg {
            apps: apps.clone(),
            sites: sites.clone(),
        }));

        Self {
            is_admin,
            subtab: ShieldSubTab::Apps,
            phase: if stale_fast {
                ShieldPhase::NeedsRepair
            } else {
                ShieldPhase::Open
            },
            prev_non_busy_phase: if stale_fast {
                ShieldPhase::NeedsRepair
            } else {
                ShieldPhase::Open
            },
            last_warnings: Vec::new(),
            strict_ip_block,
            strict_browser_policy,
            apps,
            sites,
            app_scroll: 0,
            site_scroll: 0,
            running_names,
            proxy,
            adding_site: false,
            site_input: String::new(),
            pin_mode: None,
            pin_input: String::new(),
            pin_pending_new: String::new(),
            pin_fail_count: 0,
            pin_lockout_until: None,
            bg_result: Arc::new(Mutex::new(None)),
            domain_salt,
            detected_windows: Vec::new(),
            last_scan_summary: "Click 'Scan Tabs' to inspect open browser windows.".into(),
            status_line,
            status_is_err,
            skip_cleanup_on_exit: false,
            watch_cfg,
            watch_stop: None,
            watch_done: None,
            watch_thread: None,
        }
    }

    pub fn is_locked(&self) -> bool {
        matches!(
            self.phase,
            ShieldPhase::Locked
                | ShieldPhase::Partial { .. }
                | ShieldPhase::Busy {
                    prior_locked: true,
                    ..
                }
        )
    }

    pub fn is_busy(&self) -> bool {
        matches!(self.phase, ShieldPhase::Busy { .. })
    }

    pub fn busy_op(&self) -> Option<ShieldOp> {
        match self.phase {
            ShieldPhase::Busy { op, .. } => op,
            _ => None,
        }
    }

    pub fn is_locking(&self) -> bool {
        self.busy_op() == Some(ShieldOp::Lock)
    }

    pub fn is_unlocking(&self) -> bool {
        self.busy_op() == Some(ShieldOp::Unlock)
    }

    pub fn needs_repair(&self) -> bool {
        matches!(self.phase, ShieldPhase::NeedsRepair)
    }

    pub fn is_effectively_locked(&self) -> bool {
        match self.phase {
            ShieldPhase::Busy { op: Some(op), .. } => op == ShieldOp::Lock,
            ShieldPhase::Busy {
                op: None,
                prior_locked,
                ..
            } => prior_locked,
            ShieldPhase::Locked | ShieldPhase::Partial { .. } => true,
            ShieldPhase::Open | ShieldPhase::NeedsRepair => false,
        }
    }

    pub fn active_rule_counts(&self) -> (usize, usize) {
        (
            self.apps.iter().filter(|a| a.enabled).count(),
            self.sites.iter().filter(|s| s.enabled).count(),
        )
    }

    pub fn has_active_rules(&self) -> bool {
        let (a, s) = self.active_rule_counts();
        a > 0 || s > 0
    }

    pub fn is_partial(&self) -> bool {
        matches!(self.phase, ShieldPhase::Partial { .. })
    }

    pub fn wants_lock(&self) -> bool {
        !matches!(self.phase, ShieldPhase::Locked)
            && !(matches!(self.phase, ShieldPhase::Busy { op: Some(ShieldOp::Lock), .. }))
    }

    pub fn wants_unlock(&self) -> bool {
        self.is_locked() || self.is_locking()
    }

    pub fn queued_op(&self) -> Option<ShieldOp> {
        match self.phase {
            ShieldPhase::Busy { queued, .. } => queued,
            _ => None,
        }
    }

    pub fn set_stale_hint(&mut self, stale: bool) {
        match self.phase {
            ShieldPhase::Open if stale => self.phase = ShieldPhase::NeedsRepair,
            ShieldPhase::NeedsRepair if !stale => self.phase = ShieldPhase::Open,
            _ => {}
        }
    }

    fn begin_bg(&mut self, op: Option<ShieldOp>) {
        let prior_locked = self.is_locked();
        if !matches!(self.phase, ShieldPhase::Busy { .. }) {
            self.prev_non_busy_phase = self.phase;
        }
        self.phase = ShieldPhase::Busy {
            op,
            prior_locked,
            queued: None,
        };
    }

    fn queue_op(&mut self, want: ShieldOp) {
        if let ShieldPhase::Busy {
            op, prior_locked, ..
        } = self.phase
        {
            self.phase = ShieldPhase::Busy {
                op,
                prior_locked,
                queued: Some(want),
            };
        }
    }

    fn finish_bg_restore(&mut self, locked: bool, stale: bool) {
        self.phase = if locked {
            if matches!(self.prev_non_busy_phase, ShieldPhase::Partial { .. }) {
                self.prev_non_busy_phase
            } else {
                ShieldPhase::Locked
            }
        } else if stale {
            ShieldPhase::NeedsRepair
        } else {
            ShieldPhase::Open
        };
        self.prev_non_busy_phase = self.phase;
    }

    pub fn clear_transient_scans(&mut self) {
        self.detected_windows.clear();
        self.last_scan_summary.clear();
    }

    pub fn sync_cfg(&self) {
        if let Ok(mut g) = self.watch_cfg.lock() {
            g.apps = self.apps.clone();
            g.sites = self.sites.clone();
        }
        let _ = save_shield_rules(
            &self.apps,
            &self.sites,
            self.strict_ip_block,
            self.strict_browser_policy,
        );
        if self.is_locked() {
            if let Some(ref px) = self.proxy {
                let active: Vec<SiteRuleDisplay> =
                    self.sites.iter().filter(|s| s.enabled).cloned().collect();
                px.update_rules(DomainRuleSet::from_rules(self.domain_salt, &active));
            }
        }
    }

    pub fn start_watchdog(&mut self) {
        self.stop_watchdog();
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let done_bg = done.clone();
        let cfg_arc = self.watch_cfg.clone();
        let salt = self.domain_salt;
        let handle = thread::spawn(move || {
            lower_worker_thread_priority();
            struct DoneGuard(Arc<AtomicBool>);
            impl Drop for DoneGuard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let _done_guard = DoneGuard(done_bg);
            let mut tick = 0u32;
            let mut avail_mb = available_phys_ram_bytes() / (1024 * 1024);
            while !stop_bg.load(Ordering::Relaxed) {
                if tick % 10 == 0 {
                    avail_mb = available_phys_ram_bytes() / (1024 * 1024);
                }
                let low_kernel = is_system_low_memory();
                let (sleep_slices, tab_mod) = if low_kernel || avail_mb < 512 {
                    (25usize, 3u32) // ~1.5s apps, ~4.5s tabs
                } else if avail_mb < 1024 {
                    (15usize, 3u32) // ~900ms apps, ~2.7s tabs
                } else {
                    (8usize, 3u32) // ~480ms apps, ~1.4s tabs
                };
                let cfg = cfg_arc.lock().ok().map(|g| g.clone());
                if let Some(cfg) = cfg {
                    let _ = terminate_guarded_apps(&cfg.apps, 80);
                    if tick % tab_mod == 0 && !stop_bg.load(Ordering::Relaxed) {
                        let active_sites: Vec<SiteRuleDisplay> =
                            cfg.sites.iter().filter(|s| s.enabled).cloned().collect();
                        if !active_sites.is_empty() {
                            let rules = DomainRuleSet::from_rules(salt, &active_sites);
                            let scans = scan_open_browser_windows_fast(&rules);
                            if !stop_bg.load(Ordering::Relaxed) {
                                let _ = close_matching_browser_windows(&scans);
                            }
                        }
                    }
                }
                tick = tick.wrapping_add(1);
                for _ in 0..sleep_slices {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(60));
                }
            }
        });
        self.watch_stop = Some(stop);
        self.watch_done = Some(done);
        self.watch_thread = Some(handle);
    }

    pub fn stop_watchdog(&mut self) {
        if let Some(ref s) = self.watch_stop {
            s.store(true, Ordering::Relaxed);
        }
        let done = self.watch_done.take();
        if let Some(h) = self.watch_thread.take() {
            let mut finished = done.is_none();
            if let Some(ref flag) = done {
                for _ in 0..40 {
                    if flag.load(Ordering::Acquire) {
                        finished = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            }
            if finished {
                let _ = h.join();
            } else {
                drop(h);
            }
        }
        self.watch_stop = None;
    }

    pub fn release_on_exit(&mut self) {
        self.stop_watchdog();
        if !self.skip_cleanup_on_exit
            && self.is_admin
            && (self.is_locked() || has_active_wfp_session() || has_pending_recovery())
        {
            log_shield_event("EXIT_RELEASE", "releasing Shield on process exit");
            let _ = release_live_lock(self.proxy.as_deref());
            self.phase = ShieldPhase::Open;
        }
    }

    /// Drains any finished non-blocking Shield background job (`ReloadBrowsers` / `ScanBrowsers` / lock / unlock).
    /// Returns the completed `BgShieldOutcome` so callers can sync UI status and HUD state.
    pub fn poll_bg_result(&mut self) -> Option<BgShieldOutcome> {
        let taken = self.bg_result.lock().ok().and_then(|mut g| g.take());
        let outcome = taken?;
        let was_locked = self.is_locked();
        let queued = self.queued_op();
        self.finish_bg_restore(was_locked, has_stale_shield_state_fast());
        match &outcome {
            BgShieldOutcome::Reloaded(res) => match res {
                Ok(msg) => {
                    self.status_line = msg.clone();
                    self.status_is_err = false;
                }
                Err(e) => {
                    self.status_line = e.clone();
                    self.status_is_err = true;
                }
            },
            BgShieldOutcome::Scanned { summary, windows } => {
                self.last_scan_summary = summary.clone();
                self.detected_windows = windows.clone();
                self.status_line = summary.clone();
                self.status_is_err = false;
            }
            BgShieldOutcome::AppsDetected(found) => {
                if was_locked {
                    self.status_line = format!("{} running process(es)", self.running_names.len());
                    self.status_is_err = false;
                } else {
                    let mut added = 0usize;
                    for cand in found {
                        let dup = self.apps.iter().any(|e| {
                            (e.uwp_pfn.is_some()
                                && e.uwp_pfn
                                    .as_deref()
                                    .zip(cand.uwp_pfn.as_deref())
                                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b)))
                                || (e.exe_path.contains('\\')
                                    && cand.exe_path.contains('\\')
                                    && e.exe_path.eq_ignore_ascii_case(&cand.exe_path))
                                || e.label.eq_ignore_ascii_case(&cand.label)
                        });
                        if !dup {
                            self.apps.push(cand.clone());
                            added += 1;
                        }
                    }
                    if added > 0 {
                        self.sync_cfg();
                    }
                    self.status_line = if added > 0 {
                        format!(
                            "Detected +{added} app(s) (OFF by default) · {} running",
                            self.running_names.len()
                        )
                    } else {
                        format!(
                            "All detected apps already listed · {} running",
                            self.running_names.len()
                        )
                    };
                    self.status_is_err = false;
                }
            }
            BgShieldOutcome::Unlocked(res) => match res {
                Ok(msg) => {
                    self.last_warnings.clear();
                    self.prev_non_busy_phase = ShieldPhase::Open;
                    self.finish_bg_restore(false, has_stale_shield_state_fast());
                    self.status_line = msg.clone();
                    self.status_is_err = false;
                }
                Err(e) => {
                    self.finish_bg_restore(was_locked, has_stale_shield_state_fast());
                    self.status_line = e.clone();
                    self.status_is_err = true;
                }
            },
            BgShieldOutcome::Locked(res) => match res {
                Ok((msg, warnings)) => {
                    self.last_warnings = warnings.clone();
                    self.phase = if warnings.is_empty() {
                        ShieldPhase::Locked
                    } else {
                        ShieldPhase::Partial {
                            failed: warnings.len().min(u8::MAX as usize) as u8,
                        }
                    };
                    self.prev_non_busy_phase = self.phase;
                    self.pin_mode = None;
                    self.pin_input.zeroize();
                    self.pin_pending_new.zeroize();
                    self.clear_transient_scans();
                    if queued != Some(ShieldOp::Unlock) {
                        self.start_watchdog();
                    }
                    self.status_line = msg.clone();
                    self.status_is_err = !warnings.is_empty();
                }
                Err(e) => {
                    self.last_warnings = vec![e.clone()];
                    self.finish_bg_restore(false, has_stale_shield_state_fast());
                    self.status_line = format!("Blocking couldn't start: {e}");
                    self.status_is_err = true;
                }
            },
        }
        self.refresh_running();
        if let Some(want) = queued {
            match want {
                ShieldOp::Lock => {
                    let _ = self.start_bg_lock_with_trigger("queued");
                }
                ShieldOp::Unlock => {
                    let _ = self.start_bg_unlock_with_trigger("queued");
                }
            }
        }
        Some(outcome)
    }

    pub fn start_bg_unlock(&mut self) -> Result<(), String> {
        self.start_bg_unlock_with_trigger("user_or_sync")
    }

    /// Non-blocking Shield unlock for the Win32 UI thread (<1ms return): signals watchdog stop
    /// immediately and joins/reverts OS locks on a background thread so UI never hangs at 96%.
    /// If another background Shield task is in flight, queues the unlock so transitions are never dropped.
    pub fn start_bg_unlock_with_trigger(&mut self, trigger: &str) -> Result<(), String> {
        if !self.is_admin {
            return Err("Admin elevation required to unlock OS Shield".into());
        }
        if self.is_busy() {
            self.queue_op(ShieldOp::Unlock);
            self.status_line = "Unlock queued (finishing current Shield task)...".into();
            self.status_is_err = false;
            log_shield_event("UNLOCK_QUEUED", trigger);
            return Ok(());
        }
        if !self.is_locked() && !has_stale_shield_state_fast() {
            self.set_stale_hint(false);
            return Ok(());
        }
        log_shield_event("UNLOCK_TRIGGER", trigger);
        // Detach watchdog handle & stop flag immediately (0ms wait on UI thread!).
        if let Some(ref s) = self.watch_stop {
            s.store(true, Ordering::Relaxed);
        }
        let old_stop = self.watch_stop.take();
        let old_done = self.watch_done.take();
        let old_thread = self.watch_thread.take();
        self.begin_bg(Some(ShieldOp::Unlock));
        self.status_line = "Unblocking Shield & reverting OS locks...".into();
        self.status_is_err = false;
        let slot = self.bg_result.clone();
        let px = self.proxy.clone();
        thread::spawn(move || {
            if let Some(ref s) = old_stop {
                s.store(true, Ordering::Relaxed);
            }
            if let Some(h) = old_thread {
                let mut done_ok = old_done.is_none();
                if let Some(ref flag) = old_done {
                    for _ in 0..40 {
                        if flag.load(Ordering::Acquire) {
                            done_ok = true;
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
                if done_ok {
                    let _ = h.join();
                } else {
                    drop(h);
                }
            }
            let res = release_live_lock(px.as_deref());
            if let Ok(mut g) = slot.lock() {
                *g = Some(BgShieldOutcome::Unlocked(res));
            }
        });
        Ok(())
    }

    pub fn start_bg_lock(&mut self) -> Result<(), String> {
        self.start_bg_lock_with_trigger("user_or_sync")
    }

    /// Non-blocking Shield lock for the Win32 UI thread (<1ms return).
    /// If another background Shield task is in flight, queues the lock so transitions are never dropped.
    pub fn start_bg_lock_with_trigger(&mut self, trigger: &str) -> Result<(), String> {
        if !self.is_admin {
            self.status_line = "Shield needs Admin No-UAC (run Install-Flock-AutoNoUAC.ps1)".into();
            self.status_is_err = true;
            return Err("Shield needs Admin elevation (run Install-Flock-AutoNoUAC.ps1)".into());
        }
        if self.is_busy() {
            self.queue_op(ShieldOp::Lock);
            self.status_line = "Lock queued (finishing current Shield task)...".into();
            self.status_is_err = false;
            log_shield_event("LOCK_QUEUED", trigger);
            return Ok(());
        }
        if matches!(self.phase, ShieldPhase::Locked) {
            return Ok(());
        }
        if !self.has_active_rules() {
            self.status_line = "No apps or sites selected — pick items in Blocked".into();
            self.status_is_err = false;
            return Ok(());
        }
        self.sync_cfg();
        log_shield_event("LOCK_TRIGGER", trigger);
        let Ok(self_exe) = std::env::current_exe() else {
            return Err("Cannot locate executable path".into());
        };
        if self.proxy.is_none() {
            let active: Vec<SiteRuleDisplay> =
                self.sites.iter().filter(|s| s.enabled).cloned().collect();
            let rules = DomainRuleSet::from_rules(self.domain_salt, &active);
            self.proxy = LoopbackFilterProxy::start(0, rules, true).ok().map(Arc::new);
        }
        let Some(px) = self.proxy.clone() else {
            return Err("Loopback filter proxy unavailable".into());
        };
        let apps = self.apps.clone();
        let sites = self.sites.clone();
        let strict_ip = self.strict_ip_block;
        let strict_pol = self.strict_browser_policy;
        let slot = self.bg_result.clone();
        self.begin_bg(Some(ShieldOp::Lock));
        self.status_line = "Engaging live Shield locks...".into();
        self.status_is_err = false;
        thread::spawn(move || {
            let res = engage_live_lock(&apps, &sites, &self_exe, &px, strict_ip, strict_pol).map(|rep| {
                let mut parts = Vec::new();
                if rep.apps_killed > 0 {
                    parts.push(format!("{} app{} closed", rep.apps_killed, if rep.apps_killed == 1 { "" } else { "s" }));
                }
                if rep.tabs_closed > 0 {
                    parts.push(format!("{} tab{} closed", rep.tabs_closed, if rep.tabs_closed == 1 { "" } else { "s" }));
                }
                if rep.notifs_muted > 0 {
                    parts.push(format!("{} muted", rep.notifs_muted));
                }
                let summary = if let Some(first_w) = rep.warnings.first() {
                    format!("Partly blocking — {first_w}")
                } else if parts.is_empty() {
                    "Blocking active".into()
                } else {
                    format!("Blocking active · {}", parts.join(" · "))
                };
                (summary, rep.warnings)
            });
            let skip_rollback = matches!(
                &res,
                Err(e)
                    if e.starts_with("Enable at least one app")
                        || e.starts_with("Admin elevation")
            );
            if let Err(ref err_s) = res {
                log_shield_event("LOCK_ERR", err_s);
                if !skip_rollback {
                    log_shield_event("LOCK_ROLLBACK", err_s);
                    let _ = release_live_lock(Some(&px));
                }
            }
            if let Ok(mut g) = slot.lock() {
                *g = Some(BgShieldOutcome::Locked(res));
            }
        });
        Ok(())
    }

    pub fn is_capturing_text(&self) -> bool {
        self.adding_site || self.pin_mode.is_some()
    }

    pub fn refresh_running(&mut self) {
        self.running_names = list_running_processes()
            .into_iter()
            .map(|p| p.exe_name.to_ascii_lowercase())
            .collect();
        self.set_stale_hint(has_stale_shield_state_fast());
    }
}

impl Drop for ShieldState {
    fn drop(&mut self) {
        self.pin_input.zeroize();
        self.pin_pending_new.zeroize();
        self.stop_watchdog();
    }
}

pub fn handle_shield_char(st: &mut ShieldState, ch: char) -> bool {
    if st.pin_mode.is_some() {
        if ch.is_ascii_graphic() || ch == ' ' {
            if st.pin_input.len() < 32 {
                st.pin_input.push(ch);
            }
            return true;
        }
        return false;
    }
    if st.adding_site {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '/' | ':' | '?' | '=' | '&' | '_') {
            if st.site_input.len() < 128 {
                st.site_input.push(ch.to_ascii_lowercase());
            }
            return true;
        }
    }
    false
}

pub fn handle_shield_keydown(st: &mut ShieldState, hwnd: HWND, vk: u32) -> bool {
    if st.pin_mode.is_some() {
        match vk {
            0x08 => {
                st.pin_input.pop();
                return true;
            }
            0x1B => {
                st.pin_mode = None;
                st.pin_input.zeroize();
                st.pin_pending_new.zeroize();
                return true;
            }
            0x0D => {
                submit_shield_pin(st);
                return true;
            }
            _ => return true,
        }
    }
    if st.adding_site {
        match vk {
            0x08 => {
                st.site_input.pop();
                return true;
            }
            0x1B => {
                st.adding_site = false;
                st.site_input.clear();
                return true;
            }
            0x0D => {
                submit_add_site(st);
                return true;
            }
            _ => return false,
        }
    }
    let _ = hwnd;
    false
}

fn perform_unlock(st: &mut ShieldState) {
    if let Err(e) = st.start_bg_unlock() {
        st.status_line = e;
        st.status_is_err = true;
    }
}

fn check_pin_lockout(st: &ShieldState) -> Option<u64> {
    st.pin_lockout_until.and_then(|until| {
        let now = Instant::now();
        if until > now {
            Some((until - now).as_secs().max(1))
        } else {
            None
        }
    })
}

fn record_pin_fail(st: &mut ShieldState) -> String {
    st.pin_fail_count = st.pin_fail_count.saturating_add(1);
    let secs = if st.pin_fail_count >= 9 {
        30
    } else if st.pin_fail_count >= 6 {
        15
    } else if st.pin_fail_count >= 3 {
        5
    } else {
        0
    };
    if secs > 0 {
        st.pin_lockout_until = Some(Instant::now() + Duration::from_secs(secs));
        format!("Incorrect Shield PIN — wait {secs}s")
    } else {
        "Incorrect Shield PIN".into()
    }
}

fn submit_shield_pin(st: &mut ShieldState) {
    let Some(mode) = st.pin_mode else { return };
    if matches!(mode, ShieldPinMode::VerifyUnlock | ShieldPinMode::VerifyClearPin) {
        if let Some(wait) = check_pin_lockout(st) {
            st.pin_input.zeroize();
            st.status_line = format!("Too many tries — wait {wait}s");
            st.status_is_err = true;
            return;
        }
    }
    let mut val = std::mem::take(&mut st.pin_input);
    match mode {
        ShieldPinMode::SetPin => {
            if val.len() < 4 {
                st.status_line = "Shield PIN must be at least 4 characters".into();
                st.status_is_err = true;
            } else if val != val.trim() {
                st.status_line = "Avoid leading or trailing spaces in Shield PIN".into();
                st.status_is_err = true;
            } else {
                st.pin_pending_new.zeroize();
                st.pin_pending_new = std::mem::take(&mut val);
                st.pin_mode = Some(ShieldPinMode::SetPinConfirm);
                st.status_line = "Re-enter Shield PIN to confirm".into();
                st.status_is_err = false;
            }
        }
        ShieldPinMode::SetPinConfirm => {
            if val != st.pin_pending_new {
                st.pin_pending_new.zeroize();
                st.pin_mode = Some(ShieldPinMode::SetPin);
                st.status_line = "PINs did not match — try setting again".into();
                st.status_is_err = true;
            } else {
                let res = save_shield_pin(&val);
                st.pin_pending_new.zeroize();
                match res {
                    Ok(()) => {
                        st.pin_mode = None;
                        st.status_line = "Shield PIN saved (extra lock on quit/unlock)".into();
                        st.status_is_err = false;
                    }
                    Err(e) => {
                        st.pin_mode = Some(ShieldPinMode::SetPin);
                        st.status_line = e;
                        st.status_is_err = true;
                    }
                }
            }
        }
        ShieldPinMode::VerifyUnlock => {
            if verify_shield_pin(&val) {
                st.pin_fail_count = 0;
                st.pin_lockout_until = None;
                st.pin_mode = None;
                perform_unlock(st);
            } else {
                st.status_line = record_pin_fail(st);
                st.status_is_err = true;
            }
        }
        ShieldPinMode::VerifyClearPin => {
            if verify_shield_pin(&val) {
                st.pin_fail_count = 0;
                st.pin_lockout_until = None;
                match clear_shield_pin() {
                    Ok(()) => {
                        st.pin_mode = None;
                        st.status_line = "Shield PIN guard removed".into();
                        st.status_is_err = false;
                    }
                    Err(e) => {
                        st.status_line = e;
                        st.status_is_err = true;
                    }
                }
            } else {
                st.status_line = record_pin_fail(st);
                st.status_is_err = true;
            }
        }
    }
    val.zeroize();
}

fn submit_add_site(st: &mut ShieldState) {
    if st.is_locked() {
        st.status_line = "Unlock Shield before adding sites".into();
        st.status_is_err = true;
        return;
    }
    let Some(clean) = normalize_host(&st.site_input) else {
        st.status_line = "Enter a valid domain (e.g. youtube.com)".into();
        st.status_is_err = true;
        return;
    };
    if !is_valid_hosts_sinkhole_domain(&clean) {
        st.status_line = "Domain invalid or reserved (localhost/IP/update blocked)".into();
        st.status_is_err = true;
        return;
    }
    if st.sites.iter().any(|s| s.domain.eq_ignore_ascii_case(&clean)) {
        st.status_line = format!("{clean} is already in Websites");
        st.status_is_err = true;
        return;
    }
    let title = crate::shield::domain_hash::clean_site_display_label(&clean);
    st.sites.push(SiteRuleDisplay {
        label: title,
        domain: clean.clone(),
        title_hints: vec![],
        enabled: true,
    });
    st.adding_site = false;
    st.site_input.clear();
    st.sync_cfg();
    st.status_line = format!("Added {clean} (armed)");
    st.status_is_err = false;
}

fn pick_exe_file(hwnd: HWND) -> Option<PathBuf> {
    let mut buf = vec![0u16; 1024];
    let filter: Vec<u16> = "Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = wide("Choose application to guard with FLOCK Shield");
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if unsafe { GetOpenFileNameW(&mut ofn) } != 0 {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let p = PathBuf::from(String::from_utf16_lossy(&buf[..end]));
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Returns `Some(true)` if the main window should close cleanly because an elevated relaunch was triggered.
pub fn handle_shield_action(st: &mut ShieldState, hwnd: HWND, act: ShieldAction) -> bool {
    match act {
        ShieldAction::SwitchSubTab(tb) => {
            if tb != ShieldSubTab::Websites {
                st.clear_transient_scans();
            }
            st.subtab = tb;
            st.adding_site = false;
        }
        ShieldAction::Scroll(delta) => {
            match st.subtab {
                ShieldSubTab::Apps => {
                    if delta > 0 {
                        st.app_scroll = st.app_scroll.saturating_add(1);
                    } else {
                        st.app_scroll = st.app_scroll.saturating_sub(1);
                    }
                }
                ShieldSubTab::Websites => {
                    if delta > 0 {
                        st.site_scroll = st.site_scroll.saturating_add(1);
                    } else {
                        st.site_scroll = st.site_scroll.saturating_sub(1);
                    }
                }
                ShieldSubTab::Safety => {}
            }
        }
        ShieldAction::ToggleLockState => {
            if !st.is_locked() || st.is_partial() {
                if !st.is_admin {
                    st.sync_cfg();
                    match relaunch_elevated(hwnd, "--gui --shield-autolock") {
                        Ok(()) => {
                            st.skip_cleanup_on_exit = true;
                            return true;
                        }
                        Err(e) => {
                            st.status_line = e;
                            st.status_is_err = true;
                        }
                    }
                    return false;
                }
                if let Err(e) = st.start_bg_lock() {
                    st.status_line = e;
                    st.status_is_err = true;
                }
            } else if has_shield_pin() {
                st.subtab = ShieldSubTab::Safety;
                st.pin_mode = Some(ShieldPinMode::VerifyUnlock);
                st.pin_input.zeroize();
                st.status_line = "Enter Shield PIN and press Enter to unlock".into();
                st.status_is_err = false;
            } else {
                perform_unlock(st);
            }
            st.refresh_running();
        }
        ShieldAction::ToggleApp(idx) => {
            if st.is_locked() || st.is_locking() {
                st.status_line = "Unlock Shield first before editing apps".into();
                st.status_is_err = true;
                return false;
            }
            if let Some(a) = st.apps.get_mut(idx) {
                a.enabled = !a.enabled;
            }
            st.sync_cfg();
        }
        ShieldAction::ToggleSite(idx) => {
            if st.is_locked() || st.is_locking() {
                st.status_line = "Unlock Shield first before editing sites".into();
                st.status_is_err = true;
                return false;
            }
            if let Some(s) = st.sites.get_mut(idx) {
                s.enabled = !s.enabled;
            }
            st.sync_cfg();
        }
        ShieldAction::RemoveApp(idx) => {
            if st.is_locked() || st.is_locking() || has_pending_recovery() {
                st.status_line = "Unblock / unlock Shield before removing apps".into();
                st.status_is_err = true;
                return false;
            }
            if idx < st.apps.len() {
                let removed = st.apps.remove(idx);
                if st.is_admin {
                    cleanup_single_app_leftovers(&removed);
                }
                st.app_scroll = st.app_scroll.min(st.apps.len().saturating_sub(1));
                st.sync_cfg();
                st.status_line = format!("Removed {} & cleaned leftover locks", removed.label);
                st.status_is_err = false;
            }
        }
        ShieldAction::RemoveSite(idx) => {
            if st.is_locked() || st.is_locking() || has_pending_recovery() {
                st.status_line = "Unblock / unlock Shield before removing sites".into();
                st.status_is_err = true;
                return false;
            }
            if idx < st.sites.len() {
                let removed = st.sites.remove(idx);
                st.site_scroll = st.site_scroll.min(st.sites.len().saturating_sub(1));
                st.sync_cfg();
                st.status_line = format!("Removed {}", removed.domain);
                st.status_is_err = false;
            }
        }
        ShieldAction::RefreshApps => {
            st.refresh_running();
            if st.is_locked() || st.is_busy() {
                st.status_line = format!("Refreshed · {} running process(es)", st.running_names.len());
                st.status_is_err = false;
                return false;
            }
            st.begin_bg(None);
            st.status_line = format!("Detecting installed apps · {} running...", st.running_names.len());
            st.status_is_err = false;
            let existing = st.apps.clone();
            let slot = st.bg_result.clone();
            thread::spawn(move || {
                let start_apps = crate::shield::notif_guard::discover_start_app_aumids();
                let found = discover_system_apps(&existing, &start_apps);
                if let Ok(mut g) = slot.lock() {
                    *g = Some(BgShieldOutcome::AppsDetected(found));
                }
            });
        }
        ShieldAction::AddAppExe => {
            if st.is_locked() || st.is_locking() {
                st.status_line = "Unlock Shield before adding apps".into();
                st.status_is_err = true;
                return false;
            }
            if let Some(p) = pick_exe_file(hwnd) {
                if !is_safe_exe_restore_path(&p) {
                    st.status_line = "Refused system/critical/UNC/reparse executable".into();
                    st.status_is_err = true;
                    return false;
                }
                let p_str = p.to_string_lossy().to_string();
                if st.apps.iter().any(|a| a.exe_path.eq_ignore_ascii_case(&p_str)) {
                    st.status_line = "Application already in list".into();
                    st.status_is_err = true;
                    return false;
                }
                let lbl = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Custom App")
                    .to_string();
                st.apps.push(AppRuleDisplay {
                    label: lbl.clone(),
                    exe_path: p_str,
                    uwp_pfn: None,
                    enabled: true,
                });
                st.sync_cfg();
                st.status_line = format!("Added {lbl} (armed)");
                st.status_is_err = false;
            }
        }
        ShieldAction::ToggleAddSiteInput => {
            if st.is_locked() || st.is_locking() {
                st.status_line = "Unlock Shield before adding sites".into();
                st.status_is_err = true;
                return false;
            }
            st.adding_site = !st.adding_site;
            st.site_input.clear();
        }
        ShieldAction::SubmitAddSite => submit_add_site(st),
        ShieldAction::ScanBrowsers => {
            if st.is_busy() {
                return false;
            }
            let active: Vec<SiteRuleDisplay> = st.sites.iter().filter(|s| s.enabled).cloned().collect();
            let all_sites: Vec<SiteRuleDisplay> = st.sites.clone();
            let salt = st.domain_salt;
            let slot = st.bg_result.clone();
            st.begin_bg(None);
            st.status_line = "Scanning open browser windows...".into();
            st.status_is_err = false;
            thread::spawn(move || {
                let rules = DomainRuleSet::from_rules(salt, &active);
                let scans = scan_open_browser_windows(&rules);
                let hits = scans.iter().filter(|s| !s.matched_rules.is_empty()).count();
                // Extract ONLY verified active-URL hosts (never guess from background tab titles)
                // and keep them strictly in memory (never written to logs or disk).
                let mut windows: Vec<DetectedOpenWindow> = Vec::new();
                for s in &scans {
                    let Some(ref raw_url) = s.active_url else {
                        continue;
                    };
                    let Some(host) = normalize_host(raw_url) else {
                        continue;
                    };
                    if !is_valid_hosts_sinkhole_domain(&host) {
                        continue;
                    }
                    if windows.iter().any(|w| w.host.eq_ignore_ascii_case(&host)) {
                        continue;
                    }
                    let already_blocked = all_sites
                        .iter()
                        .any(|r| r.enabled && r.domain.eq_ignore_ascii_case(&host));
                    windows.push(DetectedOpenWindow {
                        host,
                        process_name: s.process_name.clone(),
                        already_blocked,
                    });
                }
                let summary = if windows.is_empty() {
                    format!("Scanned {} window(s) · no blockable active URLs", scans.len())
                } else {
                    format!(
                        "Found {} active site(s) across {} window(s) · {} matched",
                        windows.len(),
                        scans.len(),
                        hits
                    )
                };
                if let Ok(mut g) = slot.lock() {
                    *g = Some(BgShieldOutcome::Scanned { summary, windows });
                }
            });
        }
        ShieldAction::BlockDetectedWindow(idx) => {
            if st.is_locked() || st.is_locking() {
                st.status_line = "Unlock blocking before adding sites".into();
                st.status_is_err = true;
                return false;
            }
            let Some(host) = st.detected_windows.get(idx).map(|w| w.host.clone()) else {
                return false;
            };
            let Some(clean) = normalize_host(&host) else {
                st.status_line = "Invalid hostname".into();
                st.status_is_err = true;
                return false;
            };
            if !is_valid_hosts_sinkhole_domain(&clean) {
                st.status_line = "Reserved or protected host cannot be blocked".into();
                st.status_is_err = true;
                return false;
            }
            if let Some(existing) = st.sites.iter_mut().find(|s| s.domain.eq_ignore_ascii_case(&clean)) {
                existing.enabled = true;
            } else {
                st.sites.push(SiteRuleDisplay {
                    label: crate::shield::domain_hash::clean_site_display_label(&clean),
                    domain: clean.clone(),
                    title_hints: vec![],
                    enabled: true,
                });
            }
            if let Some(w) = st.detected_windows.get_mut(idx) {
                w.already_blocked = true;
            }
            st.sync_cfg();
            st.status_line = format!("Blocked exact host {clean}");
            st.status_is_err = false;
        }
        ShieldAction::DismissDetectedWindows => {
            st.clear_transient_scans();
        }
        ShieldAction::ToggleStrictIpBlock => {
            if st.is_locked() || st.is_locking() {
                st.status_line = "Unlock Shield before changing CDN IP Block".into();
                st.status_is_err = true;
                return false;
            }
            st.strict_ip_block = !st.strict_ip_block;
            st.sync_cfg();
            st.status_line = if st.strict_ip_block {
                "CDN IP Block ON (skips shared Cloudflare/Fastly; Meta ASNs shared)".into()
            } else {
                "CDN IP Block Safe Off (SNI + ProxySettings + DoH/WPAD + WFP)".into()
            };
            st.status_is_err = false;
        }
        ShieldAction::ToggleStrictBrowserPolicy => {
            if st.is_locked() || st.is_locking() {
                st.status_line = "Unlock Shield before changing Policy Lock".into();
                st.status_is_err = true;
                return false;
            }
            st.strict_browser_policy = !st.strict_browser_policy;
            st.sync_cfg();
            st.status_line = if st.strict_browser_policy {
                "Policy Lock ON: URLBlocklist + ProxySettings (click Reload Browsers after unlock)".into()
            } else {
                "Instant Revert ON: hosts + WinINET + WFP (unlocks cleanly without browser restart)".into()
            };
            st.status_is_err = false;
        }
        ShieldAction::TriggerPinSetupOrClear => {
            if has_shield_pin() {
                st.pin_mode = Some(ShieldPinMode::VerifyClearPin);
                st.status_line = "Enter current Shield PIN to remove guard".into();
            } else {
                st.pin_mode = Some(ShieldPinMode::SetPin);
                st.status_line = "Set a 4+ character Shield PIN and press Enter".into();
            }
            st.pin_input.zeroize();
            st.status_is_err = false;
        }
        ShieldAction::CancelPinPrompt => {
            st.pin_mode = None;
            st.pin_input.zeroize();
            st.pin_pending_new.zeroize();
        }
        ShieldAction::SubmitPinPrompt => submit_shield_pin(st),
        ShieldAction::ReloadBrowsers => {
            if st.is_locked() {
                st.status_line = "Unlock Shield first before reloading browsers".into();
                st.status_is_err = true;
                return false;
            }
            if st.is_busy() {
                return false;
            }
            st.begin_bg(None);
            st.status_line = "Reloading browsers & clearing policy cache...".into();
            st.status_is_err = false;
            let slot = st.bg_result.clone();
            thread::spawn(move || {
                let res = restart_chromium_browsers_gracefully();
                if let Ok(mut g) = slot.lock() {
                    *g = Some(BgShieldOutcome::Reloaded(res));
                }
            });
        }
        ShieldAction::ForceCleanup => {
            if st.is_locked() && has_shield_pin() {
                st.subtab = ShieldSubTab::Safety;
                st.pin_mode = Some(ShieldPinMode::VerifyUnlock);
                st.pin_input.zeroize();
                st.status_line = "Enter Shield PIN to run reset & unlock".into();
                st.status_is_err = false;
                return false;
            }
            if !st.is_admin {
                match relaunch_elevated(hwnd, "--cleanup") {
                    Ok(()) => {
                        st.status_line = "Elevated cleanup launched".into();
                        st.status_is_err = false;
                    }
                    Err(e) => {
                        st.status_line = e;
                        st.status_is_err = true;
                    }
                }
            } else {
                perform_unlock(st);
            }
        }
    }
    false
}

/// Strips raw PackageFamilyName hashes and parenthetical technical suffixes for display.
pub fn clean_app_display_label(a: &AppRuleDisplay) -> String {
    let raw = a.label.trim();
    if raw.is_empty() {
        return "App".into();
    }
    let lowered = raw.to_ascii_lowercase();
    if lowered.contains("onedrive app") {
        return "Photos (OneDrive)".into();
    }
    let mut s = raw
        .replace("(Microsoft Store)", "")
        .replace("(Full Browser Block)", "")
        .replace("(Store App)", "")
        .replace("(Classic)", "")
        .trim()
        .to_string();
    // Turn raw package family names like "Clipchamp.Clipchamp_yxz26nhyzhsrt" into "Clipchamp".
    if let Some((left, _hash)) = s.rsplit_once('_') {
        if !left.contains(' ') && left.contains('.') {
            s = left.split('.').last().unwrap_or(left).to_string();
        }
    }
    let out = s.trim().to_string();
    if out.is_empty() {
        raw.to_string()
    } else {
        out
    }
}

fn clean_app_subtitle(a: &AppRuleDisplay, is_running: bool) -> String {
    let kind = if a.uwp_pfn.is_some() {
        "Store app"
    } else if a.exe_path.to_ascii_lowercase().contains("chrome.exe")
        || a.exe_path.to_ascii_lowercase().contains("brave.exe")
        || a.exe_path.to_ascii_lowercase().contains("firefox.exe")
        || a.exe_path.to_ascii_lowercase().contains("msedge.exe")
    {
        "Browser"
    } else {
        "Desktop app"
    };
    if is_running {
        format!("Running now · {kind}")
    } else if a.label.to_ascii_lowercase().contains("onedrive app") {
        "Store app · keeps OneDrive sync on".into()
    } else {
        kind.into()
    }
}

fn r(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT { left, top, right, bottom }
}

pub fn paint_shield_tab(
    st: &mut ShieldState,
    c: &Canvas,
    fonts: &FontPack,
    rc: RECT,
    hits: &mut Vec<(RECT, ShieldAction)>,
) {
    c.draw_glass_card(rc, 16.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, true);
    let pad = 12;
    let x0 = rc.left + pad;
    let x1 = rc.right - pad;
    let cw = x1 - x0;

    // Header bar with live lock toggle
    let hy = rc.top + 10;
    let locked = st.is_locked();
    let stale = st.needs_repair();
    let is_partial = matches!(st.phase, ShieldPhase::Partial { .. });
    let (badge, b_fg, b_bg) = if st.is_locking() {
        ("Turning on...", COL_AMBER, COL_AMBER_GLOW)
    } else if st.is_unlocking() {
        ("Turning off...", COL_SKY, COL_SEALED_GLOW)
    } else if is_partial {
        ("Partly blocking", COL_AMBER, COL_AMBER_GLOW)
    } else if locked {
        ("Blocking", COL_ROSE, COL_ROSE_GLOW)
    } else if stale {
        ("Needs repair", COL_AMBER, COL_AMBER_BORDER)
    } else {
        ("Not blocking", COL_EMERALD, COL_EMERALD_GLOW)
    };
    c.draw_text(fonts.f_bold, COL_TEXT, r(x0 + 2, hy, x0 + 180, hy + 24), "APP & SITE BLOCKING", 0, 1, true);
    c.draw_pill_badge(r(x0 + 2, hy + 24, x0 + 122, hy + 42), fonts.f_small, badge, b_fg, b_bg, b_fg);

    if st.busy_op().is_some() {
        let busy_lbl = if st.is_locking() {
            "Turning on..."
        } else {
            "Turning off..."
        };
        let btn_rc = r(x1 - 134, hy + 3, x1, hy + 41);
        c.draw_glass_card(btn_rc, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER_STRONG, false);
        c.draw_text(fonts.f_bold, COL_MUTED, btn_rc, busy_lbl, 1, 1, true);
    } else if !locked && stale {
        let ubtn = r(x1 - 210, hy + 3, x1 - 118, hy + 41);
        c.draw_glass_card(ubtn, 10.0, COL_AMBER, COL_AMBER_BORDER, COL_AMBER_BORDER, false);
        c.draw_text(fonts.f_bold, COL_WHITE, ubtn, "Fix", 1, 1, true);
        hits.push((ubtn, ShieldAction::ForceCleanup));
        let lbtn = r(x1 - 110, hy + 3, x1, hy + 41);
        c.draw_glass_card(lbtn, 10.0, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_EMERALD, false);
        c.draw_text(fonts.f_bold, COL_WHITE, lbtn, "Turn on", 1, 1, true);
        hits.push((lbtn, ShieldAction::ToggleLockState));
    } else if is_partial {
        let rbtn = r(x1 - 134, hy + 3, x1, hy + 41);
        c.draw_glass_card(rbtn, 10.0, COL_AMBER, COL_AMBER_BORDER, COL_AMBER_BORDER, false);
        c.draw_text(fonts.f_bold, COL_WHITE, rbtn, "Retry", 1, 1, true);
        hits.push((rbtn, ShieldAction::ToggleLockState));
    } else {
        let btn_lbl = if locked {
            "Turn off"
        } else {
            "Turn on"
        };
        let btn_rc = r(x1 - 134, hy + 3, x1, hy + 41);
        c.draw_glass_card(
            btn_rc,
            10.0,
            if locked { COL_AMBER } else { COL_EMERALD_FILL_TOP },
            if locked { COL_AMBER_BORDER } else { COL_EMERALD },
            if locked { COL_AMBER_BORDER } else { COL_EMERALD },
            false,
        );
        c.draw_text(fonts.f_bold, COL_WHITE, btn_rc, btn_lbl, 1, 1, true);
        hits.push((btn_rc, ShieldAction::ToggleLockState));
    }

    // Sub-tabs: Apps | Websites | Options
    let sy = hy + 50;
    let sw = (cw - 12) / 3;
    for (i, (lbl, tb)) in [
        ("Apps", ShieldSubTab::Apps),
        ("Websites", ShieldSubTab::Websites),
        ("Options", ShieldSubTab::Safety),
    ]
    .into_iter()
    .enumerate()
    {
        let tx = x0 + i as i32 * (sw + 6);
        let tr = r(tx, sy, tx + sw, sy + 30);
        let act = st.subtab == tb;
        c.draw_glass_card(
            tr,
            8.0,
            if act { COL_EMERALD_FILL_TOP } else { COL_INSET_TOP },
            if act { COL_EMERALD } else { COL_INSET_TOP },
            if act { COL_EMERALD } else { COL_BORDER },
            false,
        );
        c.draw_text(fonts.f_bold, if act { COL_WHITE } else { COL_TEXT }, tr, lbl, 1, 1, true);
        hits.push((tr, ShieldAction::SwitchSubTab(tb)));
    }

    let body = r(x0, sy + 38, x1, rc.bottom - 68);
    match st.subtab {
        ShieldSubTab::Apps => {
            let list_top = body.top + 32;
            let list_bot = body.bottom - 20;
            let vis_rows = ((list_bot - list_top + 6) / 52).max(1) as usize;
            let max_s = st.apps.len().saturating_sub(vis_rows);
            if st.app_scroll > max_s {
                st.app_scroll = max_s;
            }
            let enabled_cnt = st.apps.iter().filter(|a| a.enabled).count();
            c.draw_text(
                fonts.f_small,
                COL_MUTED,
                r(body.left + 2, body.top, body.right - 166, body.top + 26),
                &format!("APPS ({enabled_cnt} of {} selected)", st.apps.len()),
                0,
                1,
                true,
            );
            let ref_rc = r(body.right - 160, body.top, body.right - 96, body.top + 26);
            c.draw_glass_card(ref_rc, 7.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
            c.draw_text(fonts.f_small, COL_SKY, ref_rc, "Detect", 1, 1, true);
            hits.push((ref_rc, ShieldAction::RefreshApps));

            let add_rc = r(body.right - 90, body.top, body.right, body.top + 26);
            c.draw_glass_card(add_rc, 7.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
            c.draw_text(fonts.f_small, COL_EMERALD, add_rc, "+ Add App", 1, 1, true);
            hits.push((add_rc, ShieldAction::AddAppExe));

            let mut ry = list_top;
            let mut drawn = 0usize;
            for idx in st.app_scroll..st.apps.len() {
                if ry + 46 > list_bot {
                    break;
                }
                let a = &st.apps[idx];
                let row = r(body.left, ry, body.right, ry + 46);
                let exe_bn = Path::new(&a.exe_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase());
                let is_run = st.running_names.iter().any(|n| {
                    if let Some(ref bn) = exe_bn {
                        if n == bn {
                            return true;
                        }
                    }
                    if app_target_basenames(a).iter().any(|bn| n.eq_ignore_ascii_case(bn)) {
                        return true;
                    }
                    let lc = a.label.to_ascii_lowercase();
                    (lc.contains("whatsapp") && n.contains("whatsapp"))
                        || (lc.contains("discord") && n == "discord.exe")
                        || (lc.contains("telegram") && n == "telegram.exe")
                        || (lc.contains("instagram") && n.contains("instagram"))
                        || (lc.contains("snapchat") && n.contains("snapchat"))
                        || (lc.contains("tiktok") && n.contains("tiktok"))
                        || (lc.contains("photos") && (n == "photos.exe" || n == "onedrive.app.exe"))
                        || (lc.contains("snipping") && n == "snippingtool.exe")
                        || (lc.contains("chrome") && n == "chrome.exe")
                        || (lc.contains("brave") && n == "brave.exe")
                        || (lc.contains("firefox") && n == "firefox.exe")
                });
                c.draw_glass_card(
                    row,
                    9.0,
                    COL_INSET_TOP,
                    COL_INSET_TOP,
                    if a.enabled { COL_EMERALD } else { COL_BORDER },
                    false,
                );
                let text_r = if locked { row.right - 66 } else { row.right - 92 };
                let disp_lbl = clean_app_display_label(a);
                c.draw_text(fonts.f_bold, COL_TEXT, r(row.left + 10, row.top + 4, text_r, row.top + 23), &disp_lbl, 0, 1, true);
                let sub = clean_app_subtitle(a, is_run);
                c.draw_text(fonts.f_small, if is_run { COL_AMBER } else { COL_DIM }, r(row.left + 10, row.top + 23, text_r, row.top + 42), &sub, 0, 1, true);
                c.draw_toggle_switch(r(row.right - 56, row.top + 12, row.right - 10, row.top + 34), a.enabled);
                hits.push((row, ShieldAction::ToggleApp(idx)));
                if !locked {
                    let del_rc = r(row.right - 84, row.top + 11, row.right - 62, row.top + 35);
                    c.draw_glass_card(del_rc, 6.0, COL_CARD_TOP, COL_CARD_TOP, COL_BORDER, false);
                    c.draw_text(fonts.f_small, COL_ROSE, del_rc, "×", 1, 1, true);
                    hits.push((del_rc, ShieldAction::RemoveApp(idx)));
                }
                ry += 52;
                drawn += 1;
            }
            let first = if drawn == 0 { 0 } else { st.app_scroll + 1 };
            let last = st.app_scroll + drawn;
            c.draw_text(
                fonts.f_small,
                COL_DIM,
                r(body.left + 2, body.bottom - 18, body.right, body.bottom),
                &format!("Showing {first}–{last} of {} · Wheel scroll · × removes", st.apps.len()),
                0,
                1,
                true,
            );
        }
        ShieldSubTab::Websites => {
            c.draw_text(
                fonts.f_small,
                COL_MUTED,
                r(body.left + 2, body.top, body.right - 178, body.top + 26),
                &format!("SITES ({}/{})", st.sites.iter().filter(|s| s.enabled).count(), st.sites.len()),
                0,
                1,
                true,
            );
            let scan_rc = r(body.right - 172, body.top, body.right - 88, body.top + 26);
            c.draw_glass_card(scan_rc, 7.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
            c.draw_text(fonts.f_small, COL_SKY, scan_rc, "Scan Tabs", 1, 1, true);
            hits.push((scan_rc, ShieldAction::ScanBrowsers));

            let add_rc = r(body.right - 82, body.top, body.right, body.top + 26);
            c.draw_glass_card(add_rc, 7.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
            c.draw_text(fonts.f_small, COL_EMERALD, add_rc, if st.adding_site { "Cancel" } else { "+ Add Site" }, 1, 1, true);
            hits.push((add_rc, ShieldAction::ToggleAddSiteInput));

            let mut ry = body.top + 32;
            if st.adding_site {
                let ir = r(body.left, ry, body.right - 66, ry + 32);
                c.draw_glass_card(ir, 8.0, COL_CARD_TOP, COL_INSET_TOP, COL_EMERALD, false);
                let txt = if st.site_input.is_empty() {
                    "Type domain e.g. youtube.com + Enter".into()
                } else {
                    st.site_input.clone()
                };
                c.draw_text(fonts.f_small, if st.site_input.is_empty() { COL_DIM } else { COL_TEXT }, r(ir.left + 8, ir.top, ir.right - 6, ir.bottom), &txt, 0, 1, true);
                let save_rc = r(body.right - 60, ry, body.right, ry + 32);
                c.draw_glass_card(save_rc, 8.0, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_EMERALD, false);
                c.draw_text(fonts.f_small, COL_WHITE, save_rc, "Add", 1, 1, true);
                hits.push((save_rc, ShieldAction::SubmitAddSite));
                ry += 38;
            }

            if !locked && !st.detected_windows.is_empty() {
                let list_bot_est = body.bottom - 22;
                let max_pick = if list_bot_est - ry > 210 { 2 } else { 1 };
                let show_n = st.detected_windows.len().min(max_pick);
                let hdr_rc = r(body.left + 2, ry, body.right - 60, ry + 16);
                c.draw_text(
                    fonts.f_small,
                    COL_SEALED_INK,
                    hdr_rc,
                    "OPEN BROWSER WINDOWS (in memory only)",
                    0,
                    1,
                    true,
                );
                let clr_rc = r(body.right - 56, ry, body.right, ry + 16);
                c.draw_text(fonts.f_small, COL_DIM, clr_rc, "Clear", 2, 1, true);
                hits.push((clr_rc, ShieldAction::DismissDetectedWindows));
                ry += 18;
                for i in 0..show_n {
                    let dw = &st.detected_windows[i];
                    let row = r(body.left, ry, body.right, ry + 30);
                    c.draw_glass_card(row, 7.0, COL_SEALED_GLOW, COL_INSET_TOP, COL_SKY, false);
                    let app_lbl = dw.process_name.trim_end_matches(".exe");
                    let txt = format!("{} · {app_lbl}", dw.host);
                    c.draw_text(fonts.f_small, COL_TEXT, r(row.left + 8, row.top, row.right - 88, row.bottom), &txt, 0, 1, true);
                    if dw.already_blocked {
                        c.draw_text(fonts.f_small, COL_EMERALD, r(row.right - 82, row.top, row.right - 8, row.bottom), "Blocked", 2, 1, true);
                    } else {
                        let b_rc = r(row.right - 84, row.top + 4, row.right - 5, row.bottom - 4);
                        c.draw_glass_card(b_rc, 6.0, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_EMERALD, false);
                        c.draw_text(fonts.f_small, COL_WHITE, b_rc, "Block site", 1, 1, true);
                        hits.push((b_rc, ShieldAction::BlockDetectedWindow(i)));
                    }
                    ry += 34;
                }
                ry += 2;
            }

            let list_bot = body.bottom - 22;
            let vis_rows = ((list_bot - ry + 6) / 48).max(1) as usize;
            let max_s = st.sites.len().saturating_sub(vis_rows);
            if st.site_scroll > max_s {
                st.site_scroll = max_s;
            }
            let mut drawn = 0usize;
            for idx in st.site_scroll..st.sites.len() {
                if ry + 42 > list_bot {
                    break;
                }
                let s = &st.sites[idx];
                let row = r(body.left, ry, body.right, ry + 42);
                c.draw_glass_card(
                    row,
                    9.0,
                    COL_INSET_TOP,
                    COL_INSET_TOP,
                    if s.enabled { COL_EMERALD } else { COL_BORDER },
                    false,
                );
                let text_r = if locked { row.right - 66 } else { row.right - 92 };
                let is_preset = !crate::shield::domain_hash::preset_title_suffixes(&s.domain).is_empty();
                let s_sub = if is_preset {
                    format!("{} · app & web", s.domain)
                } else {
                    format!("{} · web only", s.domain)
                };
                c.draw_text(fonts.f_bold, COL_TEXT, r(row.left + 10, row.top + 3, text_r, row.top + 21), &s.label, 0, 1, true);
                c.draw_text(fonts.f_small, COL_DIM, r(row.left + 10, row.top + 21, text_r, row.top + 38), &s_sub, 0, 1, true);
                c.draw_toggle_switch(r(row.right - 56, row.top + 10, row.right - 10, row.top + 32), s.enabled);
                hits.push((row, ShieldAction::ToggleSite(idx)));
                if !locked {
                    let del_rc = r(row.right - 84, row.top + 9, row.right - 62, row.top + 33);
                    c.draw_glass_card(del_rc, 6.0, COL_CARD_TOP, COL_CARD_TOP, COL_BORDER, false);
                    c.draw_text(fonts.f_small, COL_ROSE, del_rc, "×", 1, 1, true);
                    hits.push((del_rc, ShieldAction::RemoveSite(idx)));
                }
                ry += 48;
                drawn += 1;
            }
            let first = if drawn == 0 { 0 } else { st.site_scroll + 1 };
            let last = st.site_scroll + drawn;
            let (blk, _alw) = st.proxy.as_ref().map(|p| p.stats()).unwrap_or((0, 0));
            c.draw_text(
                fonts.f_small,
                COL_SKY,
                r(body.left + 2, body.bottom - 20, body.right, body.bottom),
                &format!("Blocked attempts: {blk} · Showing {first}–{last} of {}", st.sites.len()),
                0,
                1,
                true,
            );
        }
        ShieldSubTab::Safety => {
            let body_h = body.bottom - body.top;
            let tight = body_h < 270;
            let tw3 = (cw - 12) / 3;
            let btn_h = if tight { 32 } else { 40 };
            let pin_set = has_shield_pin();
            let pin_rc = r(body.left, body.top + 2, body.left + tw3, body.top + 2 + btn_h);
            c.draw_glass_card(pin_rc, 9.0, COL_INSET_TOP, COL_INSET_TOP, if pin_set { COL_EMERALD } else { COL_BORDER }, false);
            c.draw_text(fonts.f_small, if pin_set { COL_EMERALD } else { COL_TEXT }, pin_rc, if pin_set { "Extra PIN: On" } else { "Extra PIN" }, 1, 1, true);
            hits.push((pin_rc, ShieldAction::TriggerPinSetupOrClear));

            let ip_rc = r(pin_rc.right + 6, body.top + 2, pin_rc.right + 6 + tw3, body.top + 2 + btn_h);
            c.draw_glass_card(ip_rc, 9.0, COL_INSET_TOP, COL_INSET_TOP, if st.strict_ip_block { COL_AMBER_BORDER } else { COL_EMERALD }, false);
            c.draw_text(fonts.f_small, if st.strict_ip_block { COL_AMBER } else { COL_MUTED }, ip_rc, if st.strict_ip_block { "Extra IP: On" } else { "Extra IP: Off" }, 1, 1, true);
            hits.push((ip_rc, ShieldAction::ToggleStrictIpBlock));

            let pol_rc = r(ip_rc.right + 6, body.top + 2, body.right, body.top + 2 + btn_h);
            c.draw_glass_card(pol_rc, 9.0, COL_INSET_TOP, COL_INSET_TOP, if st.strict_browser_policy { COL_AMBER_BORDER } else { COL_EMERALD }, false);
            c.draw_text(fonts.f_small, if st.strict_browser_policy { COL_AMBER } else { COL_EMERALD }, pol_rc, if st.strict_browser_policy { "Strict browser" } else { "Fast unblock" }, 1, 1, true);
            hits.push((pol_rc, ShieldAction::ToggleStrictBrowserPolicy));

            let warn_body = if let Some(first_w) = st.last_warnings.first() {
                format!("Last issue: {first_w}")
            } else if tight {
                "Admin prompt runs once. Fast unblock restores sites without restart.".into()
            } else {
                "Windows asks for admin once when turning blocking on or off. Leaving Fast unblock on restores websites immediately without restarting browsers.".into()
            };
            let cards: [(&str, &str, i32); 3] = if tight {
                [
                    ("HOW BLOCKING WORKS", "Closes selected apps & sites. Multi-tab work windows stay open.", 44),
                    ("EXTRA IP & BROWSER", "Leave Extra IP off if sites slow down. Strict needs Reload browsers.", 44),
                    ("STATUS & PERMISSIONS", &warn_body, 44),
                ]
            } else {
                [
                    ("HOW BLOCKING WORKS", "Closes selected apps and blocks selected websites and their notifications while on. Multi-tab work windows stay open.", 68),
                    ("EXTRA IP & BROWSER OPTIONS", "Leave Extra IP off if normal sites slow down. Strict browser lock is stronger but needs Reload browsers after turning off.", 72),
                    ("STATUS & PERMISSIONS", &warn_body, 72),
                ]
            };
            let gap = if tight { 4 } else { 7 };
            let mut ry = body.top + btn_h + if tight { 6 } else { 8 };
            let max_ry = body.bottom - 24;
            for (h_txt, b_txt, ch) in cards {
                if ry + 38 > max_ry {
                    break;
                }
                let use_h = ch.min(max_ry - ry);
                let cr = r(body.left, ry, body.right, ry + use_h);
                c.draw_glass_card(cr, 9.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
                c.draw_text(fonts.f_bold, COL_EMERALD, r(cr.left + 10, cr.top + if tight { 3 } else { 5 }, cr.right - 10, cr.top + if tight { 17 } else { 21 }), h_txt, 0, 1, true);
                c.draw_text(fonts.f_small, COL_MUTED, r(cr.left + 10, cr.top + if tight { 18 } else { 22 }, cr.right - 10, cr.bottom - if tight { 3 } else { 5 }), b_txt, 0, 0, false);
                ry += use_h + gap;
            }
            let st_txt = if stale {
                if tight { "Leftover settings found — click Turn off all blocking." } else { "Leftover blocking settings found — click Turn off all blocking below to repair." }
            } else if is_partial {
                "Some layers reported warnings — click Turn off all blocking or retry."
            } else if locked {
                "Blocking is currently on. Click Turn off all blocking to restore normal access."
            } else if tight {
                "Clean — no leftover blocking settings."
            } else {
                "Everything looks clean. No leftover blocking settings detected."
            };
            let st_col = if stale || is_partial || locked { COL_AMBER } else { COL_EMERALD };
            c.draw_text(fonts.f_small, st_col, r(body.left + 4, ry + 1, body.right - 4, body.bottom - 2), st_txt, 0, 0, false);
        }
    }

    // Persistent Unblock + Reload Browsers bar across ALL Shield sub-tabs
    let act_top = rc.bottom - 62;
    let act_bot = rc.bottom - 32;
    let ahw = (cw - 8) / 2;
    let unb_rc = r(x0, act_top, x0 + ahw, act_bot);
    c.draw_glass_card(
        unb_rc,
        8.0,
        if locked || stale { COL_AMBER } else { COL_INSET_TOP },
        if locked || stale { COL_AMBER_BORDER } else { COL_INSET_TOP },
        if locked || stale { COL_AMBER_BORDER } else { COL_BORDER },
        false,
    );
    c.draw_text(
        fonts.f_small,
        if locked || stale { COL_WHITE } else { COL_AMBER },
        unb_rc,
        "Turn off all blocking",
        1,
        1,
        true,
    );
    hits.push((unb_rc, ShieldAction::ForceCleanup));

    let rel_rc = r(unb_rc.right + 8, act_top, x1, act_bot);
    c.draw_glass_card(rel_rc, 8.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
    c.draw_text(fonts.f_small, COL_SKY, rel_rc, "Reload browsers", 1, 1, true);
    hits.push((rel_rc, ShieldAction::ReloadBrowsers));

    // Optional Shield PIN prompt overlay
    if let Some(mode) = st.pin_mode {
        hits.clear();
        c.fill_rect_solid(rc.left as f32, rc.top as f32, (rc.right - rc.left) as f32, (rc.bottom - rc.top) as f32, argb(105, 15, 23, 42));
        let dlg = r(x0 + 18, sy + 54, x1 - 18, sy + 206);
        c.draw_soft_shadow(dlg, 14.0, 12, 34);
        c.draw_glass_card(dlg, 14.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER_STRONG, true);
        let head = match mode {
            ShieldPinMode::SetPin => "SET EXTRA SHIELD PIN (4+ chars)",
            ShieldPinMode::SetPinConfirm => "CONFIRM EXTRA SHIELD PIN",
            ShieldPinMode::VerifyUnlock => "ENTER SHIELD PIN TO UNLOCK",
            ShieldPinMode::VerifyClearPin => "ENTER PIN TO REMOVE GUARD",
        };
        c.draw_text(fonts.f_bold, COL_AMBER, r(dlg.left + 14, dlg.top + 12, dlg.right - 14, dlg.top + 36), head, 1, 1, true);
        let box_rc = r(dlg.left + 20, dlg.top + 44, dlg.right - 20, dlg.top + 80);
        c.draw_glass_card(box_rc, 8.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
        let masked = if st.pin_input.is_empty() {
            "Type PIN and press Enter...".to_string()
        } else {
            "●".repeat(st.pin_input.len())
        };
        c.draw_text(fonts.f_bold, if st.pin_input.is_empty() { COL_DIM } else { COL_EMERALD }, box_rc, &masked, 1, 1, true);
        let ok_rc = r(dlg.left + 20, dlg.top + 92, dlg.left + (dlg.right - dlg.left) / 2 - 4, dlg.top + 128);
        c.draw_glass_card(ok_rc, 9.0, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_EMERALD, false);
        c.draw_text(fonts.f_bold, COL_WHITE, ok_rc, "Confirm", 1, 1, true);
        hits.push((ok_rc, ShieldAction::SubmitPinPrompt));
        let cn_rc = r(ok_rc.right + 8, dlg.top + 92, dlg.right - 20, dlg.top + 128);
        c.draw_glass_card(cn_rc, 9.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
        c.draw_text(fonts.f_bold, COL_MUTED, cn_rc, "Cancel", 1, 1, true);
        hits.push((cn_rc, ShieldAction::CancelPinPrompt));
    }

    // Bottom status bar inside Shield tab
    let bar = r(x0, rc.bottom - 29, x1, rc.bottom - 8);
    let col = if st.status_is_err { COL_ROSE } else { COL_MUTED };
    c.draw_text(fonts.f_small, col, bar, &st.status_line, 0, 1, true);
}

#[derive(Clone, PartialEq, Eq)]
pub enum HotkeyModalAction {
    SetTaps(u8),
    ApplyPreset(HotkeyConfig),
    Save,
    ResetDefault,
    Cancel,
}

pub fn paint_hotkey_modal(
    title: &str,
    draft: HotkeyConfig,
    err_msg: Option<&str>,
    c: &Canvas,
    fonts: &FontPack,
    w: i32,
    h: i32,
    hits: &mut Vec<(RECT, HotkeyModalAction)>,
) {
    c.fill_rect_solid(0.0, 0.0, w as f32, h as f32, argb(115, 15, 23, 42));
    let m = 22;
    let cw = w - m * 2;
    let top = (h - 336) / 2;
    let dlg = r(m, top, m + cw, top + 336);
    c.draw_soft_shadow(dlg, 16.0, 14, 38);
    c.draw_glass_card(dlg, 16.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, true);

    c.draw_text(fonts.f_title, COL_TEXT, r(dlg.left + 18, dlg.top + 14, dlg.right - 18, dlg.top + 42), title, 1, 1, true);
    c.draw_text(fonts.f_small, COL_MUTED, r(dlg.left + 18, dlg.top + 42, dlg.right - 18, dlg.top + 62), "Press any modifier + key combo on your keyboard", 1, 1, true);

    let key_box = r(dlg.left + 20, dlg.top + 70, dlg.right - 20, dlg.top + 120);
    c.draw_glass_card(key_box, 12.0, COL_INSET_TOP, COL_INSET_TOP, COL_EMERALD, false);
    c.draw_text(fonts.f_title, COL_EMERALD, key_box, &draft.display_label(), 1, 1, true);

    // Tap count pills
    c.draw_text(fonts.f_small, COL_MUTED, r(dlg.left + 20, dlg.top + 128, dlg.right - 20, dlg.top + 146), "Tap count:", 0, 1, true);
    let tw = (cw - 40 - 18) / 4;
    for (i, taps) in [1u8, 2, 3, 5].into_iter().enumerate() {
        let bx = dlg.left + 20 + i as i32 * (tw + 6);
        let tr = r(bx, dlg.top + 148, bx + tw, dlg.top + 178);
        let act = draft.taps == taps;
        c.draw_glass_card(tr, 8.0, if act { COL_EMERALD_FILL_TOP } else { COL_INSET_TOP }, if act { COL_EMERALD } else { COL_INSET_TOP }, if act { COL_EMERALD } else { COL_BORDER }, false);
        c.draw_text(fonts.f_bold, if act { COL_WHITE } else { COL_TEXT }, tr, &format!("{taps}×"), 1, 1, true);
        hits.push((tr, HotkeyModalAction::SetTaps(taps)));
    }

    // Quick presets
    c.draw_text(fonts.f_small, COL_MUTED, r(dlg.left + 20, dlg.top + 186, dlg.right - 20, dlg.top + 204), "Quick presets:", 0, 1, true);
    let presets = [
        ("Ctrl+Space ×5", HotkeyConfig::default()),
        ("Ctrl+Shift+Space", HotkeyConfig { mod_ctrl: true, mod_shift: true, mod_alt: false, vk: 0x20, taps: 1 }),
        ("Ctrl+Alt+L", HotkeyConfig { mod_ctrl: true, mod_shift: false, mod_alt: true, vk: b'L' as u16, taps: 1 }),
        ("F9 ×2", HotkeyConfig { mod_ctrl: false, mod_shift: false, mod_alt: false, vk: 0x78, taps: 2 }),
    ];
    let pw = (cw - 40 - 8) / 2;
    for (i, (lbl, cfg)) in presets.into_iter().enumerate() {
        let px = dlg.left + 20 + (i as i32 % 2) * (pw + 8);
        let py = dlg.top + 206 + (i as i32 / 2) * 32;
        let pr = r(px, py, px + pw, py + 28);
        c.draw_glass_card(pr, 7.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
        c.draw_text(fonts.f_small, COL_TEXT, pr, lbl, 1, 1, true);
        hits.push((pr, HotkeyModalAction::ApplyPreset(cfg)));
    }

    let status_txt = err_msg.unwrap_or("Same main passcode unlocks both files and blocking");
    let status_col = if err_msg.is_some() { COL_ROSE } else { COL_DIM };
    c.draw_text(fonts.f_small, status_col, r(dlg.left + 16, dlg.top + 269, dlg.right - 16, dlg.top + 288), status_txt, 1, 1, true);

    let bw = (cw - 40 - 12) / 3;
    let b_save = r(dlg.left + 20, dlg.top + 292, dlg.left + 20 + bw, dlg.top + 324);
    let b_rst = r(b_save.right + 6, dlg.top + 292, b_save.right + 6 + bw, dlg.top + 324);
    let b_cnl = r(b_rst.right + 6, dlg.top + 292, dlg.right - 20, dlg.top + 324);
    c.draw_glass_card(b_save, 9.0, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_EMERALD, false);
    c.draw_text(fonts.f_bold, COL_WHITE, b_save, "Save Key", 1, 1, true);
    hits.push((b_save, HotkeyModalAction::Save));
    c.draw_glass_card(b_rst, 9.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
    c.draw_text(fonts.f_bold, COL_MUTED, b_rst, "Reset", 1, 1, true);
    hits.push((b_rst, HotkeyModalAction::ResetDefault));
    c.draw_glass_card(b_cnl, 9.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
    c.draw_text(fonts.f_bold, COL_ROSE, b_cnl, "Cancel", 1, 1, true);
    hits.push((b_cnl, HotkeyModalAction::Cancel));
}

#[allow(dead_code)]
fn _keep_format_eta_used() -> String {
    format_eta_compact(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shield_pin_confirm_whitespace_and_cooldown_invariants() {
        let mut st = ShieldState::new(false);
        st.pin_mode = Some(ShieldPinMode::SetPin);

        // Short PIN rejected
        st.pin_input = "12".into();
        submit_shield_pin(&mut st);
        assert!(st.pin_mode == Some(ShieldPinMode::SetPin));
        assert!(st.status_is_err);

        // Leading/trailing space rejected instead of silently trimmed
        st.pin_input = " 1234 ".into();
        submit_shield_pin(&mut st);
        assert!(st.pin_mode == Some(ShieldPinMode::SetPin));
        assert!(st.status_is_err);

        // Valid entry transitions to confirm step; mismatch resets cleanly & wipes pending
        st.pin_input = "9876".into();
        submit_shield_pin(&mut st);
        assert!(st.pin_mode == Some(ShieldPinMode::SetPinConfirm));
        assert!(st.pin_input.is_empty());

        st.pin_input = "9875".into();
        submit_shield_pin(&mut st);
        assert!(st.pin_mode == Some(ShieldPinMode::SetPin));
        assert!(st.pin_pending_new.is_empty());
        assert!(st.status_is_err);

        // Backoff triggers after 3 consecutive fails
        assert!(check_pin_lockout(&st).is_none());
        let _ = record_pin_fail(&mut st);
        let _ = record_pin_fail(&mut st);
        let msg3 = record_pin_fail(&mut st);
        assert!(msg3.contains("wait 5s"));
        assert!(check_pin_lockout(&st).is_some());

        // Async queue retains transition request inside ShieldPhase::Busy
        st.is_admin = true;
        st.begin_bg(Some(ShieldOp::Unlock));
        assert!(st.start_bg_lock().is_ok());
        assert_eq!(st.queued_op(), Some(ShieldOp::Lock));
        assert!(st.start_bg_unlock().is_ok());
        assert_eq!(st.queued_op(), Some(ShieldOp::Unlock));

        let clip = AppRuleDisplay {
            label: "Clipchamp.Clipchamp_yxz26nhyzhsrt (Store App)".into(),
            exe_path: "Clipchamp.Clipchamp_yxz26nhyzhsrt".into(),
            uwp_pfn: Some("Clipchamp.Clipchamp_yxz26nhyzhsrt".into()),
            enabled: false,
        };
        assert_eq!(clean_app_display_label(&clip), "Clipchamp");
        let od = AppRuleDisplay {
            label: "Microsoft Photos (OneDrive App)".into(),
            exe_path: "OneDrive.App.exe".into(),
            uwp_pfn: Some("Microsoft.OneDrive.Photos_8wekyb3d8bbwe".into()),
            enabled: true,
        };
        assert_eq!(clean_app_display_label(&od), "Photos (OneDrive)");
    }
}
