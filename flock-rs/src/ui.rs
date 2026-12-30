use crate::container::{
    create_container, unlock_container, ItemKind, OpenVaultSession, UnlockOutcome,
    DEFAULT_ARGON_KIB, DEFAULT_AUTOLOCK_SECS, DEFAULT_SLOT_BYTES, MIN_NEW_PIN_LEN,
};
use crate::defense::{
    boost_ui_thread_priority, detect_instrumentation, enable_light_titlebar,
    is_system_low_memory, set_capture_exclusion, verify_text_integrity, MitigationReport,
};
use crate::gfx::{
    argb, format_eta_compact, wide, Canvas, FontPack, GdipSession, COL_AMBER, COL_AMBER_BORDER,
    COL_AMBER_GLOW, COL_BORDER, COL_BORDER_STRONG, COL_CARD_BOT, COL_CARD_TOP, COL_DIM,
    COL_EMERALD, COL_EMERALD_FILL_BOT, COL_EMERALD_FILL_TOP, COL_EMERALD_GLOW, COL_HOVER_BOT,
    COL_HOVER_TOP, COL_INSET_BOT, COL_INSET_TOP, COL_MUTED, COL_ROSE, COL_ROSE_BORDER,
    COL_ROSE_GLOW, COL_SEALED_GLOW, COL_SEALED_INK, COL_SKY, COL_SUBTLE, COL_TEXT, COL_WHITE,
};
use crate::hud::{
    install_hotkey_hook, is_altgr_active, set_hotkey_busy,
    set_hotkey_config_live, set_hotkey_recording_paused, set_shield_hotkey_config_live,
    uninstall_hotkey_hook, HudController, HudPinPacket, WM_APP_HOTKEY_TOGGLE, WM_APP_HUD_UNLOCK,
    WM_APP_SHIELD_HOTKEY_TOGGLE,
};
use crate::legacy::{
    auto_lock_config_enabled, capture_block_config_enabled, clear_auth_fail_persistent,
    default_shield_hotkey, default_vault_container_path, estimate_dirs_workload,
    estimate_files_workload, estimate_folder_lock_secs,
    estimate_session_workload, harder_encryption_config_enabled, hotkey_config,
    list_fguard_dpapi_entries, list_guard_dpapi_entries, load_guard_hashes,
    lock_all_unlocked_combined_v3_with_prog, lock_guard_paths_on_exit, name_sha256,
    notify_explorer_dir, overlay_config_enabled, path_sha256, persistent_lockout_secs_remaining,
    reconcile_v3_file_lock_state, reconcile_v3_lock_state, record_auth_fail_persistent,
    register_files_unlocked_batch, register_folder_unlocked_into_session, release_sealed_file,
    release_sealed_folder, reseal_all_open_combined_with_prog, reseal_all_open_files_with_prog,
    reseal_all_open_folders_fast, reseal_all_open_folders_with_prog, seal_all_unlocked_guarded_v3,
    seal_file_into_session_with_prog, seal_folder_with_prog, sealed_folder_mode_label, set_auto_lock_config_enabled,
    set_capture_block_config_enabled, set_harder_encryption_config_enabled, set_hotkey_config,
    set_overlay_config_enabled, set_shield_hotkey_config, set_shield_sync_config_enabled,
    set_strict_deny_for_sealed_folders, shield_hotkey_config, shield_sync_config_enabled,
    stream_file_work_units, strip_ntfs_deny, sync_fguard_from_session,
    sync_guard_index_from_session, system_perf_profile, take_last_restore_collision_note,
    recover_interrupted_v5_locks, unlock_all_guarded_combined_with_prog, unlock_guard_paths_for_overlay,
    unseal_all_locked_files_with_prog, unseal_all_locked_folders_with_prog,
    unseal_file_from_session_with_prog, unseal_folder_with_prog, GuardEntry, HotkeyConfig,
    ProgressTracker,
};
use crate::shield::app_guard::{system_dir, system_exe_path};
use crate::shield::live_guard::{
    cleanup_stale_locks_if_any, has_shield_pin, has_stale_shield_state_fast, log_shield_event,
};

fn explorer_exe_path() -> PathBuf {
    system_dir()
        .parent()
        .map(|win_dir| win_dir.join("explorer.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"))
}

fn spawn_close_explorer_windows(entries: Vec<GuardEntry>) {
    if entries.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let co_hr = unsafe {
            windows_sys::Win32::System::Com::CoInitializeEx(
                ptr::null(),
                2, /* COINIT_APARTMENTTHREADED */
            )
        };
        close_explorer_windows_for_entries(&entries);
        if co_hr == 0 || co_hr == 1 {
            unsafe { windows_sys::Win32::System::Com::CoUninitialize() };
        }
    });
}

fn spawn_refresh_explorer_windows(paths: Vec<(String, isize)>) {
    if paths.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let co_hr = unsafe {
            windows_sys::Win32::System::Com::CoInitializeEx(
                ptr::null(),
                2, /* COINIT_APARTMENTTHREADED */
            )
        };
        for (fp, root_hwnd) in paths {
            refresh_explorer_window_for_path(&fp, root_hwnd);
        }
        if co_hr == 0 || co_hr == 1 {
            unsafe { windows_sys::Win32::System::Com::CoUninitialize() };
        }
    });
}
use crate::shield_ui::{
    handle_shield_action, handle_shield_char, handle_shield_keydown, paint_hotkey_modal,
    paint_shield_tab, BgShieldOutcome, HotkeyModalAction, ShieldAction, ShieldState,
};
use crate::mem::{csprng_shuffle, PinnedBuffer, SplitKey};
use crate::overlay::{
    close_explorer_windows_for_entries, install_explorer_hooks, refresh_explorer_window_for_path,
    scan_explorer_targets, uninstall_explorer_hooks, OverlayController, OverlayUnlockEvent,
    WM_APP_EXPLORER_SYNC, WM_APP_EXPLORER_UNLOCK,
};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;
use windows_sys::core::{GUID, PWSTR};
use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateSolidBrush, DeleteDC,
    DeleteObject, EndPaint, FillRect, InvalidateRect, SelectObject, UpdateWindow, PAINTSTRUCT,
    SRCCOPY,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, CREATE_NO_WINDOW};

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount() -> u32;
    fn RegisterApplicationRestart(pwz_commandline: *const u16, dw_flags: u32) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn ChangeWindowMessageFilterEx(
        hwnd: HWND,
        message: u32,
        action: u32,
        p_change_filter_struct: *mut core::ffi::c_void,
    ) -> i32;
}
const MSGFLT_ALLOW: u32 = 1;
use windows_sys::Win32::UI::Accessibility::HWINEVENTHOOK;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
    OPENFILENAMEW,
};
use windows_sys::Win32::UI::HiDpi::SetProcessDpiAwarenessContext;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, FOS_ALLOWMULTISELECT, FOS_FILEMUSTEXIST, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST,
    FOS_PICKFOLDERS, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, SIGDN_FILESYSPATH,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, FindWindowW, GetClientRect, GetCursorPos, GetMessageW, GetSystemMetrics,
    IsIconic, IsWindowVisible, KillTimer, LoadCursorW, LoadIconW, MessageBoxW, PeekMessageW, PostMessageW,
    PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SetCursor, SetForegroundWindow,
    SetTimer, SetWindowPos, ShowWindow, SystemParametersInfoW, TrackPopupMenu, TranslateMessage,
    HHOOK,
    HICON, IDC_ARROW, IDC_HAND, MB_ICONERROR, MB_OK, MF_SEPARATOR, MF_STRING, MINMAXINFO, MSG,
    PBT_APMSUSPEND, PM_REMOVE, SM_CXSCREEN, SM_CYSCREEN, SPI_GETWORKAREA, SWP_NOACTIVATE,
    SWP_NOZORDER, SW_RESTORE,
    SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_CHAR, WM_CLOSE, WM_COMMAND,
    WM_CREATE, WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION, WM_ERASEBKGND, WM_GETMINMAXINFO,
    WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL,
    WM_NULL, WM_PAINT, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETCURSOR, WM_SIZE,
    WM_SYSKEYDOWN, WM_TIMER, WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_EX_TOOLWINDOW,
    WS_OVERLAPPEDWINDOW, WS_POPUP, WTS_SESSION_LOCK,
};

const TIMER_TICK_ID: usize = 1;
const TIMER_BUSY_ANIM_ID: usize = 2;
const TICK_MS: u32 = 250;
const BUSY_ANIM_TICK_MS: u32 = 33;
const WM_APP_JOB_DONE: u32 = WM_APP + 101;
const WM_APP_TRAY: u32 = WM_APP + 102;
const WM_APP_BRING_TO_FRONT: u32 = WM_APP + 250;
pub const WM_APP_GRACEFUL_QUIT: u32 = WM_APP + 251;
pub const MAIN_WINDOW_CLASS: &str = "FlockNotesMainW5";
const UI_WINDOW_CLASS: &str = "FlockNotesUiW5";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const TRAY_CMD_OPEN: usize = 1001;
const TRAY_CMD_LOCK: usize = 1002;
const TRAY_CMD_QUIT: usize = 1003;
const TRAY_CMD_NEW_NOTE: usize = 1004;

const MAX_PIN_LEN: usize = 96;
const WIN_W: i32 = 480;
const WIN_H: i32 = 696;
const CLASS_NAME: &str = "FlockNotesMainW5";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Locked,
    InitVault,
    Unlocked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Folders,
    Files,
    Shield,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsSubTab {
    General,
    Security,
    Keys,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VaultFilter {
    All,
    Notes,
    Files,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PadMode {
    Pin,
    Passphrase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PinPurpose {
    Unlock,
    InitMain,
    InitDecoy,
    RekeyActive,
    RekeyConfirm,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditField {
    Title,
    Body,
}

#[derive(Clone, PartialEq, Eq)]
enum Action {
    PadChar(u8),
    PadBackspace,
    PadClear,
    PadToggleMode,
    PadToggleShift,
    ToggleScramble,
    SubmitPin,
    CancelInit,
    SelectTab(Tab),
    SwitchSettingsSubTab(SettingsSubTab),
    SetVaultFilter(VaultFilter),
    SelectItem(u64),
    CloseItemDetail,
    NewNote,
    ToggleEditNote,
    FocusEditField(EditField),
    SaveNoteEdit,
    ImportFile,
    ExportItem,
    DeleteItem,
    LockNow,
    SetAutolockSecs(u32),
    AdjustAutolockSecs(i32),
    ToggleOverlayEnabled,
    ToggleAutoRelockExplorer,
    ToggleHarderEncryption,
    ToggleCaptureBlock,
    ToggleAutostart,
    StartRekey,
    CancelRekey,
    ProtectFolder,
    ToggleFolderLock(usize),
    OpenFolderExplorer(usize),
    RemoveProtectedFolder(usize),
    ProtectFiles,
    ToggleFileLock(usize),
    OpenFileParent(usize),
    RemoveProtectedFile(usize),
    LockAllDirs,
    UnlockAllDirs,
    LockAllFiles,
    UnlockAllFiles,
    LockAllItems,
    UnlockAllItems,
    LockEverything,
    RequestUnlockAllDirs,
    RequestUnlockAllFiles,
    FixShieldRepair,
    ForceCleanupShield,
    ToggleAbout,
    AboutScroll(i32),
    ScrollList(i32),
    OpenHotkeyModal,
    OpenShieldHotkeyModal,
    ToggleShieldSync,
    HotkeyModalAct(HotkeyModalAction),
    ShieldAct(ShieldAction),
    QuitApp,
}

#[derive(Clone)]
struct HitTarget {
    rect: RECT,
    action: Action,
}

enum JobOutcome {
    Unlock {
        res: Result<UnlockOutcome, String>,
        instrumented: bool,
    },
    Init {
        res: Result<(), String>,
    },
    Rekey {
        res: Result<SplitKey, String>,
    },
    FolderOp {
        session: Option<OpenVaultSession>,
        msg: Result<String, String>,
        refresh_dir: Option<PathBuf>,
        open_explorer: bool,
        hud_locked: Option<usize>,
        hud_unlocked: Option<usize>,
        explicit_unlock_hold: Option<bool>,
    },
    HudUnlock {
        res: Result<UnlockOutcome, String>,
        unseal_res: Option<Result<(usize, u32, usize, u64), String>>,
        unsealed_dirs: Vec<PathBuf>,
        instrumented: bool,
        locked_count: usize,
        shield_only: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HotkeyModalTarget {
    Vault,
    Shield,
}

struct AppState {
    hwnd: HWND,
    ui_hwnd: HWND,
    app_icon: HICON,
    tray_added: bool,
    tray_retry_ticks: u32,
    msg_taskbar_created: u32,
    explicit_quit: bool,
    baseline_text_sha: Option<[u8; 32]>,
    wda_mode: u32,
    screen: Screen,
    app_unlocked: bool,
    tab: Tab,
    settings_subtab: SettingsSubTab,
    vault_filter: VaultFilter,
    pad_mode: PadMode,
    pad_shift: bool,
    scramble_pad: bool,
    overlay_enabled: bool,
    auto_relock_explorer: bool,
    harder_encryption: bool,
    capture_block: bool,
    autostart_enabled: bool,
    task_enabled_cached: bool,
    autostart_busy: bool,
    autostart_rx: Arc<Mutex<Option<(bool, bool, Option<Result<String, String>>)>>>,
    startup_cleanup_rx: Arc<Mutex<Option<(bool, Result<Option<String>, String>)>>>,
    cleaned_up_on_exit: bool,
    hotkey_cfg: HotkeyConfig,
    shield_hotkey_cfg: HotkeyConfig,
    shield_sync_with_vault: bool,
    pending_sync_shield_lock: bool,
    pending_sync_shield_unlock: bool,
    hotkey_modal: bool,
    hotkey_modal_target: HotkeyModalTarget,
    hotkey_draft: HotkeyConfig,
    hotkey_err: Option<String>,
    shield: ShieldState,
    digits_layout: [u8; 10],
    pass_layout: Vec<u8>,
    pin_buf: PinnedBuffer,
    pin_len: usize,
    purpose: PinPurpose,
    init_main_buf: Option<PinnedBuffer>,
    rekey_new_buf: Option<PinnedBuffer>,
    vault_path: PathBuf,
    guard_hashes: Vec<GuardEntry>,
    fail_count: u32,
    lockout_ms: u32,
    busy: bool,
    busy_started: Option<std::time::Instant>,
    busy_disp_frac: f32,
    busy_last_anim: Option<std::time::Instant>,
    job_epoch: u64,
    job_result: Arc<Mutex<VecDeque<(u64, JobOutcome)>>>,
    prog: Arc<ProgressTracker>,
    status_msg: String,
    status_is_err: bool,
    session: Option<OpenVaultSession>,
    selected_item_id: Option<u64>,
    active_item_buf: Option<PinnedBuffer>,
    editing_note: bool,
    edit_field: EditField,
    editor_name: String,
    editor_buf: Option<PinnedBuffer>,
    editor_len: usize,
    folder_idle_ms: u32,
    app_idle_ms: u32,
    unlock_grace_ms: u32,
    ever_seen_open_tab: bool,
    temp_explorer_peek: bool,
    peek_sub_entries: Vec<GuardEntry>,
    prev_input_dw: u32,
    anim_tick: u32,
    folder_mode_cache: std::collections::HashMap<u64, &'static str>,
    confirm_unlock_dirs: bool,
    confirm_unlock_files: bool,
    list_scroll: usize,
    viewer_scroll: usize,
    show_about: bool,
    about_scroll: usize,
    overlay: Option<OverlayController>,
    hud: Option<HudController>,
    explorer_hooks: Vec<HWINEVENTHOOK>,
    hotkey_hook: HHOOK,
    hits: Vec<HitTarget>,
    hover_idx: Option<usize>,
    fonts: FontPack,
}

impl AppState {
    fn new(
        baseline_text_sha: Option<[u8; 32]>,
        _mitigations: MitigationReport,
        initial_vault: Option<PathBuf>,
    ) -> Result<Self, String> {
        let start_shield_live = initial_vault.is_none();
        let vault_path = initial_vault.unwrap_or_else(default_vault_container_path);
        let screen = if vault_path.exists() {
            Screen::Locked
        } else {
            Screen::InitVault
        };
        let purpose = if screen == Screen::InitVault {
            PinPurpose::InitMain
        } else {
            PinPurpose::Unlock
        };
        let hk_cfg = hotkey_config();
        let shk_cfg = shield_hotkey_config();
        let shield_sync = shield_sync_config_enabled();
        let task_enabled_cached = false;
        let autostart_enabled = false;
        let mut s = Self {
            hwnd: ptr::null_mut(),
            ui_hwnd: ptr::null_mut(),
            app_icon: ptr::null_mut(),
            tray_added: false,
            tray_retry_ticks: 0,
            msg_taskbar_created: 0,
            explicit_quit: false,
            baseline_text_sha,
            wda_mode: 0,
            screen,
            app_unlocked: false,
            tab: Tab::Folders,
            settings_subtab: SettingsSubTab::General,
            vault_filter: VaultFilter::All,
            pad_mode: PadMode::Pin,
            pad_shift: false,
            scramble_pad: false,
            overlay_enabled: overlay_config_enabled(),
            auto_relock_explorer: auto_lock_config_enabled(),
            harder_encryption: harder_encryption_config_enabled(),
            capture_block: capture_block_config_enabled(),
            autostart_enabled,
            task_enabled_cached,
            autostart_busy: false,
            autostart_rx: Arc::new(Mutex::new(None)),
            startup_cleanup_rx: Arc::new(Mutex::new(None)),
            cleaned_up_on_exit: false,
            hotkey_cfg: hk_cfg,
            shield_hotkey_cfg: shk_cfg,
            shield_sync_with_vault: shield_sync,
            pending_sync_shield_lock: false,
            pending_sync_shield_unlock: false,
            hotkey_modal: false,
            hotkey_modal_target: HotkeyModalTarget::Vault,
            hotkey_draft: hk_cfg,
            hotkey_err: None,
            shield: ShieldState::new(start_shield_live),
            digits_layout: *b"1234567890",
            pass_layout: b"abcdefghijklmnopqrstuvwxyz0123456789-_!@#.".to_vec(),
            pin_buf: PinnedBuffer::new(MAX_PIN_LEN)?,
            pin_len: 0,
            purpose,
            init_main_buf: None,
            rekey_new_buf: None,
            vault_path,
            guard_hashes: load_guard_hashes(),
            fail_count: 0,
            lockout_ms: 0,
            busy: false,
            busy_started: None,
            busy_disp_frac: 0.0,
            busy_last_anim: None,
            job_epoch: 0,
            job_result: Arc::new(Mutex::new(VecDeque::new())),
            prog: Arc::new(ProgressTracker::new()),
            status_msg: if screen == Screen::InitVault {
                "Step 1 of 2: Set Main PIN".into()
            } else {
                "Enter PIN to open workspace".into()
            },
            status_is_err: false,
            session: None,
            selected_item_id: None,
            active_item_buf: None,
            editing_note: false,
            edit_field: EditField::Body,
            editor_name: String::new(),
            editor_buf: None,
            editor_len: 0,
            folder_idle_ms: 0,
            app_idle_ms: 0,
            unlock_grace_ms: 0,
            ever_seen_open_tab: false,
            temp_explorer_peek: false,
            peek_sub_entries: Vec::new(),
            prev_input_dw: 0,
            anim_tick: 0,
            folder_mode_cache: std::collections::HashMap::new(),
            confirm_unlock_dirs: false,
            confirm_unlock_files: false,
            list_scroll: 0,
            viewer_scroll: 0,
            show_about: false,
            about_scroll: 0,
            overlay: None,
            hud: None,
            explorer_hooks: Vec::new(),
            hotkey_hook: ptr::null_mut(),
            hits: Vec::new(),
            hover_idx: None,
            fonts: FontPack::new(),
        };
        s.refresh_pads();
        Ok(s)
    }

    fn refresh_pads(&mut self) {
        self.digits_layout = *b"1234567890";
        if self.scramble_pad {
            let _ = csprng_shuffle(&mut self.digits_layout);
        }
        let _ = csprng_shuffle(&mut self.pass_layout);
    }

    fn clear_pin(&mut self) {
        self.pin_buf.wipe_now();
        self.pin_len = 0;
    }

    fn push_pin_byte(&mut self, b: u8) {
        if self.pin_len < MAX_PIN_LEN {
            self.pin_buf.as_mut_slice()[self.pin_len] = b;
            self.pin_len += 1;
        }
    }

    fn pop_pin_byte(&mut self) {
        if self.pin_len > 0 {
            self.pin_len -= 1;
            self.pin_buf.as_mut_slice()[self.pin_len] = 0;
        }
    }

    fn clear_active_item(&mut self) {
        self.active_item_buf = None;
        self.selected_item_id = None;
        self.editing_note = false;
        self.edit_field = EditField::Body;
        self.editor_buf = None;
        self.editor_len = 0;
        self.editor_name.zeroize();
        self.viewer_scroll = 0;
        self.hover_idx = None;
    }

    fn reseal_folders_and_sync_overlay(&mut self) {
        if let Some(ref mut sess) = self.session {
            if reseal_all_open_folders_fast(sess, true, None, None) > 0 {
                self.guard_hashes = load_guard_hashes();
            }
        } else {
            let _ = seal_all_unlocked_guarded_v3(&self.vault_path, None, None);
            self.guard_hashes = load_guard_hashes();
        }
        self.ever_seen_open_tab = false;
        self.temp_explorer_peek = false;
        self.peek_sub_entries.clear();
        if let Some(ref ov) = self.overlay {
            ov.sync_explorer(self.overlay_enabled, &self.guard_hashes, &[]);
        }
    }

    fn scram_to_locked(&mut self, msg: &str) {
        if self.temp_explorer_peek {
            self.reseal_folders_and_sync_overlay();
        }
        self.clear_active_item();
        self.clear_pin();
        self.init_main_buf = None;
        self.rekey_new_buf = None;
        self.session = None;
        self.app_unlocked = false;
        self.busy = false;
        self.busy_started = None;
        self.job_epoch = self.job_epoch.wrapping_add(1);
        self.pending_sync_shield_lock = false;
        self.pending_sync_shield_unlock = false;
        self.folder_mode_cache.clear();
        if self.hotkey_modal {
            self.hotkey_modal = false;
            self.hotkey_err = None;
            set_hotkey_recording_paused(false);
        }
        self.show_about = false;
        self.about_scroll = 0;
        if let Some(ref hud) = self.hud {
            hud.hide_if_busy();
        }
        set_hotkey_busy(false, 0);
        self.screen = if self.vault_path.exists() {
            Screen::Locked
        } else {
            Screen::InitVault
        };
        self.purpose = if self.screen == Screen::InitVault {
            PinPurpose::InitMain
        } else {
            PinPurpose::Unlock
        };
        self.tab = Tab::Folders;
        self.settings_subtab = SettingsSubTab::General;
        self.folder_idle_ms = 0;
        self.app_idle_ms = 0;
        self.unlock_grace_ms = 0;
        self.ever_seen_open_tab = false;
        self.list_scroll = 0;
        self.confirm_unlock_dirs = false;
        self.confirm_unlock_files = false;
        self.hover_idx = None;
        self.status_msg = msg.to_string();
        self.status_is_err = false;
        self.refresh_pads();
        update_tray_tooltip(self);
        invalidate(self.ui_hwnd);
    }

    #[inline]
    fn owner_hwnd(&self) -> HWND {
        if !self.ui_hwnd.is_null() {
            self.ui_hwnd
        } else {
            self.hwnd
        }
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.clear_active_item();
        self.clear_pin();
        self.init_main_buf = None;
        self.rekey_new_buf = None;
        self.session = None;
    }
}

#[allow(dead_code)]
pub fn run_gui(
    baseline_text_sha: Option<[u8; 32]>,
    mitigations: MitigationReport,
    initial_vault: Option<PathBuf>,
    start_hidden: bool,
) -> i32 {
    run_gui_ex(baseline_text_sha, mitigations, initial_vault, start_hidden, false)
}

pub fn run_gui_ex(
    baseline_text_sha: Option<[u8; 32]>,
    mitigations: MitigationReport,
    initial_vault: Option<PathBuf>,
    start_hidden: bool,
    shield_autolock: bool,
) -> i32 {
    // Bulletproof single-instance check; waits briefly when handing off to an elevated Shield relaunch.
    let mtx_name = wide("Local\\FlockNotes_V5_Singleton");
    let instance_mtx = unsafe {
        let mut acquired = ptr::null_mut();
        let max_tries = if shield_autolock { 40 } else { 1 };
        for i in 0..max_tries {
            let h = CreateMutexW(ptr::null(), 0, mtx_name.as_ptr());
            if windows_sys::Win32::Foundation::GetLastError() == 183 /* ERROR_ALREADY_EXISTS */ {
                if !h.is_null() {
                    CloseHandle(h);
                }
                if i + 1 < max_tries {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                }
                let cls = wide(CLASS_NAME);
                for _ in 0..16 {
                    let existing = FindWindowW(cls.as_ptr(), ptr::null());
                    if !existing.is_null() {
                        if !start_hidden {
                            PostMessageW(existing, WM_APP_BRING_TO_FRONT, 0, 0);
                        }
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                return 0;
            }
            acquired = h;
            break;
        }
        acquired
    };
    // Ensure Windows Restart Manager (`RestartApps=1`) always restarts FLOCK silently in tray mode.
    unsafe {
        let restart_args = wide("--tray");
        let _ = RegisterApplicationRestart(restart_args.as_ptr(), 0);
    }

    let _gdip = match GdipSession::start() {
        Some(g) => g,
        None => {
            if !instance_mtx.is_null() {
                unsafe { CloseHandle(instance_mtx) };
            }
            return 1;
        }
    };
    unsafe {
        // UNAWARE_GDISCALED (-5): renders 1:1 on 100% displays (PC 1) and crisply scales GDI/DirectWrite
        // 480x696 -> 720x1044 on 150% displays (PC 2) instead of shrinking to 2/3 size.
        SetProcessDpiAwarenessContext((-5isize) as windows_sys::Win32::UI::HiDpi::DPI_AWARENESS_CONTEXT);
    }
    let is_custom_vault = initial_vault.is_some();
    let state = match AppState::new(baseline_text_sha, mitigations, initial_vault) {
        Ok(s) => Box::new(s),
        Err(_) => {
            if !instance_mtx.is_null() {
                unsafe { CloseHandle(instance_mtx) };
            }
            return 1;
        }
    };
    let state_ptr = Box::into_raw(state);

    let class_name = wide(CLASS_NAME);
    let win_title = wide("Flock Notes");

    unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        let app_icon = LoadIconW(hinst, 1usize as windows_sys::core::PCWSTR);
        (*state_ptr).app_icon = app_icon;

        let daemon_wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: app_icon,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: app_icon,
        };
        RegisterClassExW(&daemon_wc);

        let ui_cls = wide(UI_WINDOW_CLASS);
        let ui_wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(ui_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: app_icon,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            hbrBackground: CreateSolidBrush(0x00FA_F7F4),
            lpszMenuName: ptr::null(),
            lpszClassName: ui_cls.as_ptr(),
            hIconSm: app_icon,
        };
        RegisterClassExW(&ui_wc);

        // Daemon host is 0x0 WS_POPUP | WS_EX_TOOLWINDOW — never shown and never on the taskbar.
        // The 480x696 UI window (`FlockNotesUiW5`) is created strictly on demand and destroyed on close.
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            win_title.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            state_ptr as *const _,
        );
        if hwnd.is_null() {
            drop(Box::from_raw(state_ptr));
            if !instance_mtx.is_null() {
                CloseHandle(instance_mtx);
            }
            return 1;
        }

        // Synchronous and first: nothing can be locking yet. A no-op unless a lock was interrupted.
        recover_interrupted_v5_locks();

        // Offload synchronous NTFS/OneDrive folder sweep and Get-StartApps cache warm-up so message pump starts in <20ms.
        std::thread::spawn(|| {
            unlock_guard_paths_for_overlay();
        });
        crate::shield::notif_guard::warm_start_apps_cache_async();

        (*state_ptr).overlay = OverlayController::create(hwnd, baseline_text_sha);
        (*state_ptr).hud = HudController::create(hwnd);
        sync_hud_hotkey_labels(&*state_ptr);
        (*state_ptr).explorer_hooks = install_explorer_hooks(hwnd);
        set_hotkey_config_live((*state_ptr).hotkey_cfg);
        set_shield_hotkey_config_live(
            !(*state_ptr).shield_sync_with_vault,
            (*state_ptr).shield_hotkey_cfg,
        );
        (*state_ptr).hotkey_hook = install_hotkey_hook(hwnd);
        add_tray_icon(&mut *state_ptr);

        if shield_autolock && (*state_ptr).shield.is_admin {
            (*state_ptr).tab = Tab::Shield;
            handle_shield_action(&mut (*state_ptr).shield, hwnd, ShieldAction::ToggleLockState);
        }

        log_shield_event(
            "WINDOW_START",
            &format!(
                "start_hidden={start_hidden} shield_autolock={shield_autolock} admin={} custom_vault={}",
                (*state_ptr).shield.is_admin,
                is_custom_vault
            ),
        );

        if !start_hidden {
            show_main_window(&mut *state_ptr, "startup_gui");
        }

        if (*state_ptr).shield.is_admin && !shield_autolock {
            spawn_startup_cleanup_if_needed(&mut *state_ptr);
        }
        spawn_autostart_refresh(&mut *state_ptr);

        let mut msg: MSG = std::mem::zeroed();
        boost_ui_thread_priority();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if !instance_mtx.is_null() {
            CloseHandle(instance_mtx);
        }
        msg.wParam as i32
    }
}

unsafe extern "system" fn ui_wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongPtrW, SetWindowLongPtrW, CREATESTRUCTW, GWLP_USERDATA,
    };

    if msg == WM_CREATE {
        let cs = &*(lparam as *const CREATESTRUCTW);
        let ptr = cs.lpCreateParams as *mut AppState;
        (*ptr).ui_hwnd = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);
        return 0;
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let st = &mut *ptr;

    match msg {
        WM_ERASEBKGND => {
            let hdc = wparam as windows_sys::Win32::Graphics::Gdi::HDC;
            if !hdc.is_null() {
                let mut rc: RECT = std::mem::zeroed();
                GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(0x00FA_F7F4);
                if !br.is_null() {
                    FillRect(hdc, &rc, br);
                    DeleteObject(br as _);
                }
            }
            1
        }
        WM_GETMINMAXINFO => {
            let mmi = &mut *(lparam as *mut MINMAXINFO);
            mmi.ptMinTrackSize.x = 440;
            mmi.ptMinTrackSize.y = 560;
            0
        }
        WM_DPICHANGED => {
            let suggested = &*(lparam as *const RECT);
            SetWindowPos(
                hwnd,
                ptr::null_mut(),
                suggested.left,
                suggested.top,
                suggested.right - suggested.left,
                suggested.bottom - suggested.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
            invalidate(hwnd);
            0
        }
        WM_SIZE => {
            st.hover_idx = None;
            invalidate(hwnd);
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rc);
            let w = (rc.right - rc.left).max(1);
            let h = (rc.bottom - rc.top).max(1);
            let mem_dc = CreateCompatibleDC(hdc);
            let bmp = if !mem_dc.is_null() {
                CreateCompatibleBitmap(hdc, w, h)
            } else {
                ptr::null_mut()
            };
            let mut painted = false;
            if !mem_dc.is_null() && !bmp.is_null() {
                let old_bmp = SelectObject(mem_dc, bmp as _);
                if let Some(canvas) = Canvas::from_hdc(mem_dc) {
                    paint_app(st, &canvas, w, h);
                    BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
                    painted = true;
                }
                SelectObject(mem_dc, old_bmp);
            }
            if !bmp.is_null() {
                DeleteObject(bmp as _);
            }
            if !mem_dc.is_null() {
                DeleteDC(mem_dc);
            }
            if !painted {
                let br = CreateSolidBrush(0x00FA_F7F4);
                if !br.is_null() {
                    FillRect(hdc, &rc, br);
                    DeleteObject(br as _);
                }
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_MOUSEMOVE => {
            st.app_idle_ms = 0;
            let (x, y) = unpack_xy(lparam);
            let hit = hit_find(&st.hits, x, y);
            if hit != st.hover_idx {
                st.hover_idx = hit;
                invalidate(hwnd);
            }
            0
        }
        WM_SETCURSOR => {
            if st.hover_idx.is_some() {
                SetCursor(LoadCursorW(ptr::null_mut(), IDC_HAND));
                1
            } else {
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
        }
        WM_LBUTTONDOWN => {
            st.app_idle_ms = 0;
            if st.busy {
                return 0;
            }
            let (x, y) = unpack_xy(lparam);
            if let Some(idx) = hit_find(&st.hits, x, y) {
                let action = st.hits[idx].action.clone();
                handle_action(st, action);
                invalidate(st.ui_hwnd);
            }
            0
        }
        WM_MOUSEWHEEL => {
            st.app_idle_ms = 0;
            let delta = ((wparam >> 16) & 0xFFFF) as i16;
            let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
            if st.screen == Screen::Unlocked {
                if is_main && st.show_about {
                    if delta < 0 {
                        st.about_scroll = st.about_scroll.saturating_add(1);
                    } else {
                        st.about_scroll = st.about_scroll.saturating_sub(1);
                    }
                } else if st.tab == Tab::Shield && is_main {
                    handle_shield_action(
                        &mut st.shield,
                        hwnd,
                        ShieldAction::Scroll(if delta < 0 { 1 } else { -1 }),
                    );
                } else if st.tab == Tab::Files && (st.active_item_buf.is_some() || st.editing_note) {
                    if delta < 0 {
                        st.viewer_scroll = st.viewer_scroll.saturating_add(3);
                    } else {
                        st.viewer_scroll = st.viewer_scroll.saturating_sub(3);
                    }
                } else if delta < 0 {
                    st.list_scroll = st.list_scroll.saturating_add(1);
                } else {
                    st.list_scroll = st.list_scroll.saturating_sub(1);
                }
                invalidate(hwnd);
            }
            0
        }
        WM_CHAR => {
            st.app_idle_ms = 0;
            let ch = (wparam & 0xFFFF) as u16;
            if st.hotkey_modal {
                return 0;
            }
            let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
            if st.screen == Screen::Unlocked && is_main && st.tab == Tab::Shield && st.shield.is_capturing_text() {
                if ch >= 32 && ch <= 126 {
                    if handle_shield_char(&mut st.shield, ch as u8 as char) {
                        invalidate(hwnd);
                    }
                }
                return 0;
            }
            if st.screen == Screen::Unlocked && st.editing_note {
                if ch >= 32 && ch <= 126 {
                    if st.edit_field == EditField::Title {
                        if st.editor_name.len() < 96 {
                            st.editor_name.push(ch as u8 as char);
                        }
                    } else if let Some(ref mut buf) = st.editor_buf {
                        if st.editor_len < buf.len() {
                            buf.as_mut_slice()[st.editor_len] = ch as u8;
                            st.editor_len += 1;
                        }
                    }
                    invalidate(hwnd);
                } else if ch == 13 {
                    if st.edit_field == EditField::Title {
                        st.edit_field = EditField::Body;
                    } else if let Some(ref mut buf) = st.editor_buf {
                        if st.editor_len + 2 <= buf.len() {
                            buf.as_mut_slice()[st.editor_len] = b'\r';
                            buf.as_mut_slice()[st.editor_len + 1] = b'\n';
                            st.editor_len += 2;
                        }
                    }
                    invalidate(hwnd);
                }
            } else if (st.screen != Screen::Unlocked
                || matches!(st.purpose, PinPurpose::RekeyActive | PinPurpose::RekeyConfirm))
                && !st.busy
                && st.lockout_ms == 0
                && ch >= 32
                && ch <= 126
            {
                st.push_pin_byte(ch as u8);
                invalidate(hwnd);
            }
            0
        }
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            st.app_idle_ms = 0;
            let vk = wparam as u32;
            if st.hotkey_modal {
                use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
                    GetAsyncKeyState, VK_CONTROL, VK_ESCAPE, VK_LCONTROL, VK_LMENU, VK_LSHIFT,
                    VK_MENU, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_SHIFT,
                };
                if vk == VK_ESCAPE as u32 {
                    st.hotkey_modal = false;
                    st.hotkey_err = None;
                    set_hotkey_recording_paused(false);
                    invalidate(hwnd);
                    return 0;
                }
                let is_mod = matches!(
                    vk as u16,
                    x if x == VK_CONTROL
                        || x == VK_LCONTROL
                        || x == VK_RCONTROL
                        || x == VK_SHIFT
                        || x == VK_LSHIFT
                        || x == VK_RSHIFT
                        || x == VK_MENU
                        || x == VK_LMENU
                        || x == VK_RMENU
                );
                if !is_mod && HotkeyConfig::is_supported_vk(vk as u16) {
                    let ralt = unsafe { (GetAsyncKeyState(VK_RMENU as i32) as u16 & 0x8000) != 0 };
                    let lalt = unsafe { (GetAsyncKeyState(VK_LMENU as i32) as u16 & 0x8000) != 0 };
                    let lctrl = unsafe { (GetAsyncKeyState(VK_LCONTROL as i32) as u16 & 0x8000) != 0 };
                    let rctrl = unsafe { (GetAsyncKeyState(VK_RCONTROL as i32) as u16 & 0x8000) != 0 };
                    let is_altgr = is_altgr_active();
                    let ctrl = unsafe {
                        (lctrl && !is_altgr)
                            || rctrl
                            || ((GetAsyncKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0
                                && !is_altgr)
                    };
                    let shift = unsafe {
                        (GetAsyncKeyState(VK_SHIFT as i32) as u16 & 0x8000) != 0
                            || (GetAsyncKeyState(VK_LSHIFT as i32) as u16 & 0x8000) != 0
                            || (GetAsyncKeyState(VK_RSHIFT as i32) as u16 & 0x8000) != 0
                    };
                    let alt = unsafe {
                        lalt || ralt || (GetAsyncKeyState(VK_MENU as i32) as u16 & 0x8000) != 0
                    };
                    let next = HotkeyConfig {
                        mod_ctrl: ctrl,
                        mod_shift: shift,
                        mod_alt: alt,
                        vk: vk as u16,
                        taps: st.hotkey_draft.taps,
                    };
                    st.hotkey_draft = next;
                    st.hotkey_err = next.validate().err().map(str::to_string);
                    invalidate(hwnd);
                }
                return 0;
            }
            if msg == WM_SYSKEYDOWN {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
            if st.screen == Screen::Unlocked && is_main && st.tab == Tab::Shield && st.shield.is_capturing_text() {
                if handle_shield_keydown(&mut st.shield, hwnd, vk) {
                    invalidate(hwnd);
                }
                return 0;
            }
            if st.screen == Screen::Unlocked && st.editing_note {
                if vk == 0x08 {
                    if st.edit_field == EditField::Title {
                        st.editor_name.pop();
                    } else if st.editor_len > 0 {
                        st.editor_len -= 1;
                        if let Some(ref mut buf) = st.editor_buf {
                            buf.as_mut_slice()[st.editor_len] = 0;
                        }
                    }
                    invalidate(hwnd);
                } else if vk == 0x1B {
                    st.editing_note = false;
                    st.editor_buf = None;
                    st.editor_len = 0;
                    st.editor_name.zeroize();
                    st.hover_idx = None;
                    invalidate(hwnd);
                } else if vk == 0x09 {
                    st.edit_field = if st.edit_field == EditField::Title {
                        EditField::Body
                    } else {
                        EditField::Title
                    };
                    invalidate(hwnd);
                }
            } else if st.screen == Screen::Unlocked
                && st.show_about
                && st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false)
            {
                if vk == 0x26 {
                    st.about_scroll = st.about_scroll.saturating_sub(1);
                    invalidate(hwnd);
                } else if vk == 0x28 {
                    st.about_scroll = st.about_scroll.saturating_add(1);
                    invalidate(hwnd);
                } else if vk == 0x21 {
                    st.about_scroll = st.about_scroll.saturating_sub(3);
                    invalidate(hwnd);
                } else if vk == 0x22 {
                    st.about_scroll = st.about_scroll.saturating_add(3);
                    invalidate(hwnd);
                } else if vk == 0x1B {
                    st.show_about = false;
                    st.hover_idx = None;
                    invalidate(hwnd);
                }
            } else if st.screen == Screen::Unlocked && st.active_item_buf.is_some() {
                if vk == 0x26 {
                    st.viewer_scroll = st.viewer_scroll.saturating_sub(1);
                    invalidate(hwnd);
                } else if vk == 0x28 {
                    st.viewer_scroll = st.viewer_scroll.saturating_add(1);
                    invalidate(hwnd);
                } else if vk == 0x21 {
                    st.viewer_scroll = st.viewer_scroll.saturating_sub(8);
                    invalidate(hwnd);
                } else if vk == 0x22 {
                    st.viewer_scroll = st.viewer_scroll.saturating_add(8);
                    invalidate(hwnd);
                } else if vk == 0x1B {
                    st.clear_active_item();
                    invalidate(hwnd);
                }
            } else if st.screen != Screen::Unlocked
                || matches!(st.purpose, PinPurpose::RekeyActive | PinPurpose::RekeyConfirm)
            {
                if vk == 0x0D {
                    submit_pin(st);
                    invalidate(hwnd);
                } else if vk == 0x1B
                    && matches!(st.purpose, PinPurpose::RekeyActive | PinPurpose::RekeyConfirm)
                {
                    st.clear_pin();
                    st.rekey_new_buf = None;
                    st.purpose = PinPurpose::Unlock;
                    invalidate(hwnd);
                } else if !st.busy && vk == 0x08 {
                    st.pop_pin_byte();
                    invalidate(hwnd);
                }
            }
            0
        }
        WM_CLOSE => {
            if !st.explicit_quit && !st.busy && st.screen == Screen::Unlocked && !st.temp_explorer_peek {
                st.scram_to_locked("Enter PIN to open workspace");
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if st.ui_hwnd == hwnd {
                st.ui_hwnd = ptr::null_mut();
            }
            if st.hotkey_modal {
                st.hotkey_modal = false;
                st.hotkey_err = None;
                set_hotkey_recording_paused(false);
            }
            st.hover_idx = None;
            st.hits.clear();
            // Do NOT call PostQuitMessage(0): the hidden daemon host keeps running in tray.
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongPtrW, SetWindowLongPtrW, CREATESTRUCTW, GWLP_USERDATA,
    };

    if msg == WM_CREATE {
        let cs = &*(lparam as *const CREATESTRUCTW);
        let ptr = cs.lpCreateParams as *mut AppState;
        (*ptr).hwnd = hwnd;
        let tb_w = wide("TaskbarCreated");
        let tb_msg = RegisterWindowMessageW(tb_w.as_ptr());
        (*ptr).msg_taskbar_created = tb_msg;
        // Allow ONLY bring-to-front (Start Menu/Search relaunch) and TaskbarCreated (Explorer restart)
        // across UIPI from Medium-Integrity processes. Never allow quit/unlock/hotkey messages.
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_APP_BRING_TO_FRONT, MSGFLT_ALLOW, ptr::null_mut());
        if tb_msg != 0 {
            let _ = ChangeWindowMessageFilterEx(hwnd, tb_msg, MSGFLT_ALLOW, ptr::null_mut());
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);
        WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
        SetTimer(hwnd, TIMER_TICK_ID, TICK_MS, None);
        return 0;
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() {
        if msg == WM_DESTROY {
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let st = &mut *ptr;

    match msg {
        WM_APP_JOB_DONE => {
            let mut batch = Vec::new();
            if let Ok(mut g) = st.job_result.lock() {
                while let Some(item) = g.pop_front() {
                    batch.push(item);
                }
            }
            if !batch.is_empty() {
                for (epoch, job) in batch {
                    finish_background_job(st, epoch, job);
                }
                invalidate(st.ui_hwnd);
            }
            0
        }
        WM_APP_EXPLORER_SYNC => {
            if !st.busy {
                sync_explorer_state(st);
            }
            0
        }
        WM_APP_HOTKEY_TOGGLE => {
            handle_hotkey_toggle(st);
            0
        }
        WM_APP_SHIELD_HOTKEY_TOGGLE => {
            handle_shield_hotkey_toggle(st);
            0
        }
        WM_APP_HUD_UNLOCK => {
            handle_hud_pin_submit(st, lparam);
            0
        }
        WM_APP_EXPLORER_UNLOCK => {
            let ev = st
                .overlay
                .as_ref()
                .and_then(|ov| ov.shared_event.lock().ok().and_then(|mut g| g.take()));
            if let Some(event) = ev {
                handle_explorer_unlock(st, event);
                invalidate(st.ui_hwnd);
            }
            0
        }
        WM_APP_BRING_TO_FRONT => {
            show_main_window(st, "bring_to_front");
            0
        }
        WM_APP_GRACEFUL_QUIT => {
            // Only honor external `--stop-tray` updater shutdown when Shield is not actively locked.
            if !st.shield.is_locked() && !st.shield.is_locking() {
                log_shield_event("GRACEFUL_QUIT", "external --stop-tray request");
                st.explicit_quit = true;
                DestroyWindow(hwnd);
            }
            0
        }
        WM_APP_TRAY => {
            let ev_msg = (lparam & 0xFFFF) as u32;
            if ev_msg == WM_LBUTTONUP || ev_msg == WM_LBUTTONDBLCLK {
                show_main_window(st, "tray_click");
            } else if ev_msg == WM_RBUTTONUP {
                show_tray_menu(hwnd);
            }
            0
        }
        WM_COMMAND => {
            let cmd = (wparam & 0xFFFF) as usize;
            match cmd {
                TRAY_CMD_OPEN => {
                    show_main_window(st, "tray_menu_open");
                }
                TRAY_CMD_NEW_NOTE => {
                    show_main_window(st, "tray_new_note");
                    if st.screen == Screen::Unlocked && !st.busy {
                        handle_action(st, Action::NewNote);
                        invalidate(st.ui_hwnd);
                        if !st.ui_hwnd.is_null() {
                            UpdateWindow(st.ui_hwnd);
                        }
                    }
                }
                TRAY_CMD_LOCK => {
                    let has_open = has_any_open_folder(st);
                    if has_open && st.auto_relock_explorer {
                        if st.busy {
                            st.status_msg = "Operation in progress — wait before signing out.".into();
                            st.status_is_err = true;
                            invalidate(st.ui_hwnd);
                        } else {
                            spawn_async_reseal(st, "Locked on sign-out.");
                            st.clear_active_item();
                            st.clear_pin();
                            st.init_main_buf = None;
                            st.rekey_new_buf = None;
                            st.app_unlocked = false;
                            st.show_about = false;
                            st.about_scroll = 0;
                            st.screen = if st.vault_path.exists() { Screen::Locked } else { Screen::InitVault };
                            st.purpose = if st.screen == Screen::InitVault { PinPurpose::InitMain } else { PinPurpose::Unlock };
                            st.tab = Tab::Folders;
                            st.settings_subtab = SettingsSubTab::General;
                            st.folder_idle_ms = 0;
                            st.app_idle_ms = 0;
                            st.unlock_grace_ms = 0;
                            st.ever_seen_open_tab = false;
                            st.list_scroll = 0;
                            st.hover_idx = None;
                            st.status_msg = "Locking open items...".into();
                            st.status_is_err = false;
                            st.refresh_pads();
                            update_tray_tooltip(st);
                            invalidate(st.ui_hwnd);
                        }
                    } else {
                        st.temp_explorer_peek = false;
                        st.scram_to_locked(if has_open {
                            "Signed out (items stay unlocked until hotkey)."
                        } else {
                            "Signed out."
                        });
                    }
                }
                TRAY_CMD_QUIT => {
                    request_quit_app(st);
                }
                _ => {}
            }
            0
        }
        WM_TIMER => {
            if wparam == TIMER_TICK_ID {
                on_timer_tick(st);
            } else if wparam == TIMER_BUSY_ANIM_ID {
                on_busy_anim_tick(st);
            }
            0
        }
        WM_WTSSESSION_CHANGE => {
            let code = wparam as u32;
            // Respect Manual mode (`auto_relock_explorer == false`): only auto-lock OS Shield on Win+L
            // when Auto-Lock Everything is explicitly enabled. Always sign out the FLOCK UI cleanly.
            if code == WTS_SESSION_LOCK {
                log_shield_event(
                    "WTS_SESSION_LOCK",
                    &format!(
                        "auto_lock={} sync={}",
                        st.auto_relock_explorer, st.shield_sync_with_vault
                    ),
                );
                if st.auto_relock_explorer
                    && st.shield_sync_with_vault
                    && st.shield.is_admin
                    && st.shield.wants_lock()
                {
                    let _ = st.shield.start_bg_lock_with_trigger("wts_session_lock");
                }
                st.scram_to_locked("Signed out on session lock.");
            }
            0
        }
        WM_POWERBROADCAST => {
            if wparam as u32 == PBT_APMSUSPEND {
                log_shield_event(
                    "PBT_APMSUSPEND",
                    &format!(
                        "auto_lock={} sync={}",
                        st.auto_relock_explorer, st.shield_sync_with_vault
                    ),
                );
                if st.auto_relock_explorer
                    && st.shield_sync_with_vault
                    && st.shield.is_admin
                    && st.shield.wants_lock()
                {
                    let _ = st.shield.start_bg_lock_with_trigger("power_suspend");
                }
                st.scram_to_locked("Signed out before sleep.");
            }
            1
        }
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 && !st.cleaned_up_on_exit {
                st.cleaned_up_on_exit = true;
                st.explicit_quit = true;
                st.shield.release_on_exit();
                if st.temp_explorer_peek {
                    st.reseal_folders_and_sync_overlay();
                }
                lock_guard_paths_on_exit();
                st.scram_to_locked("Session ending.");
            }
            0
        }
        WM_CLOSE => {
            if st.explicit_quit {
                DestroyWindow(hwnd);
            } else {
                if st.screen == Screen::Unlocked && !st.temp_explorer_peek {
                    st.scram_to_locked("Enter PIN to open workspace");
                }
                hide_or_destroy_ui_window(st);
            }
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_TICK_ID);
            KillTimer(hwnd, TIMER_BUSY_ANIM_ID);
            WTSUnRegisterSessionNotification(hwnd);
            uninstall_hotkey_hook(st.hotkey_hook);
            st.hotkey_hook = ptr::null_mut();
            uninstall_explorer_hooks(&st.explorer_hooks);
            st.explorer_hooks.clear();
            if let Some(ref hud) = st.hud {
                hud.destroy();
            }
            st.hud = None;
            if let Some(ref ov) = st.overlay {
                ov.destroy();
            }
            st.overlay = None;
            if !st.cleaned_up_on_exit {
                st.cleaned_up_on_exit = true;
                if st.temp_explorer_peek {
                    if let Some(ref mut sess) = st.session {
                        let _ = reseal_all_open_folders_fast(sess, true, None, None);
                    }
                }
                st.shield.release_on_exit();
                if st.explicit_quit {
                    lock_guard_paths_on_exit();
                }
            }
            hide_or_destroy_ui_window(st);
            remove_tray_icon(st);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            drop(Box::from_raw(ptr));
            PostQuitMessage(0);
            0
        }
        _ => {
            if st.msg_taskbar_created != 0 && msg == st.msg_taskbar_created {
                st.tray_added = false;
                st.tray_retry_ticks = 0;
                add_tray_icon(st);
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
    }
}

fn collect_temp_open_entries(st: &AppState) -> Vec<GuardEntry> {
    if !st.temp_explorer_peek || !st.auto_relock_explorer {
        return Vec::new();
    }
    let mut out: Vec<GuardEntry> = st
        .session
        .as_ref()
        .map(|s| {
            s.sealed_folders
                .iter()
                .filter(|f| !f.is_sealed)
                .map(|f| {
                    let fname = short_name(Path::new(&f.folder_path));
                    GuardEntry {
                        path_hash: path_sha256(&f.folder_path),
                        name_hash: name_sha256(&fname),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    out.extend(st.peek_sub_entries.iter().copied());
    out
}

fn sync_explorer_state(st: &mut AppState) -> (bool, bool) {
    let explorer_cls = wide("CabinetWClass");
    let explorer_present = unsafe { !FindWindowW(explorer_cls.as_ptr(), ptr::null()).is_null() };
    let ov_visible = st.overlay.as_ref().map(|o| o.is_visible()).unwrap_or(false);
    let open_entries = collect_temp_open_entries(st);

    if st.busy || (!ov_visible && st.guard_hashes.is_empty() && open_entries.is_empty()) {
        return (explorer_present, false);
    }
    if open_entries.is_empty() && !ov_visible {
        let stride = if is_system_low_memory() { 4 } else { 2 };
        if st.anim_tick % stride != 0 {
            return (explorer_present, false);
        }
    }

    let mut open_folder_visible = false;
    if explorer_present || ov_visible {
        if let Some(ref ov) = st.overlay {
            let scan = ov.sync_explorer(st.overlay_enabled, &st.guard_hashes, &open_entries);
            open_folder_visible = scan.open_folder_visible;
            if !st.overlay_enabled && scan.locked_target.is_some() {
                spawn_close_explorer_windows(st.guard_hashes.clone());
            }
        } else if !open_entries.is_empty() {
            let scan = scan_explorer_targets(&[], &open_entries);
            open_folder_visible = scan.open_folder_visible;
        }
    }

    if !open_entries.is_empty() {
        if open_folder_visible {
            st.ever_seen_open_tab = true;
        }
        if st.unlock_grace_ms == 0 && !st.busy {
            if (st.ever_seen_open_tab && !open_folder_visible) || !explorer_present {
                spawn_async_reseal(st, "Folder auto-locked on close/navigation.");
            }
        }
    }
    (explorer_present, open_folder_visible)
}

fn on_busy_anim_tick(st: &mut AppState) {
    if !st.busy {
        if !st.hwnd.is_null() {
            unsafe {
                KillTimer(st.hwnd, TIMER_BUSY_ANIM_ID);
            }
        }
        return;
    }
    let now = std::time::Instant::now();
    let dt = st
        .busy_last_anim
        .map(|prev| now.saturating_duration_since(prev).as_secs_f32().clamp(0.005, 0.2))
        .unwrap_or(0.033);
    st.busy_last_anim = Some(now);
    let target = st.prog.live_status().frac;
    let alpha = 1.0 - (-dt * 15.0).exp();
    let next = st.busy_disp_frac + (target - st.busy_disp_frac) * alpha;
    st.busy_disp_frac = next.max(st.busy_disp_frac).clamp(0.02, 1.0);
    st.anim_tick = st.anim_tick.wrapping_add(1);
    if !st.ui_hwnd.is_null() && unsafe { IsWindowVisible(st.ui_hwnd) != 0 } {
        invalidate(st.ui_hwnd);
    }
}

fn strip_shield_progress_suffix(msg: &str) -> &str {
    for suffix in [" · Shield unlocking", " · Shield locking"] {
        if let Some(stripped) = msg.strip_suffix(suffix) {
            return stripped;
        }
    }
    msg
}

fn is_gallery_indexed_media_path(p: &Path) -> bool {
    let lower = p.to_string_lossy().to_ascii_lowercase();
    lower.contains("\\pictures\\")
        || lower.ends_with("\\pictures")
        || lower.contains("\\screenshots")
}

fn show_main_window(st: &mut AppState, reason: &str) {
    if st.hwnd.is_null() {
        return;
    }
    log_shield_event("WINDOW_SHOW", reason);
    unsafe {
        if st.ui_hwnd.is_null() {
            let hinst = GetModuleHandleW(ptr::null());
            let ui_cls = wide(UI_WINDOW_CLASS);
            let title = wide(&format!("Flock Notes v{APP_VERSION}"));
            let mut wa = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            let (wa_l, wa_t, wa_w, wa_h) = if SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                &mut wa as *mut RECT as *mut _,
                0,
            ) != 0
                && wa.right > wa.left
                && wa.bottom > wa.top
            {
                (wa.left, wa.top, wa.right - wa.left, wa.bottom - wa.top)
            } else {
                (0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN))
            };
            let win_w = WIN_W.min((wa_w - 16).max(440));
            let win_h = WIN_H.min((wa_h - 12).max(560));
            let x = if wa_w > win_w { wa_l + (wa_w - win_w) / 2 } else { wa_l };
            let y = if wa_h > win_h { wa_t + (wa_h - win_h) / 2 } else { wa_t };
            let state_ptr = st as *mut AppState;
            let ui_h = CreateWindowExW(
                0,
                ui_cls.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                x,
                y,
                win_w,
                win_h,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                state_ptr as *const _,
            );
            if ui_h.is_null() {
                return;
            }
            st.ui_hwnd = ui_h;
            enable_light_titlebar(ui_h);
            st.wda_mode = set_capture_exclusion(ui_h, st.capture_block);
        }
        let cmd = if IsIconic(st.ui_hwnd) != 0 {
            SW_RESTORE
        } else {
            SW_SHOWNORMAL
        };
        ShowWindow(st.ui_hwnd, cmd);
        InvalidateRect(st.ui_hwnd, ptr::null(), 0);
        UpdateWindow(st.ui_hwnd);
        SetForegroundWindow(st.ui_hwnd);
    }
}

fn hide_or_destroy_ui_window(st: &mut AppState) {
    if !st.ui_hwnd.is_null() {
        let h = st.ui_hwnd;
        st.ui_hwnd = ptr::null_mut();
        unsafe {
            DestroyWindow(h);
        }
    }
}

fn spawn_startup_cleanup_if_needed(st: &mut AppState) {
    if !st.shield.is_admin || !has_stale_shield_state_fast() {
        return;
    }
    let rx = st.startup_cleanup_rx.clone();
    std::thread::spawn(move || {
        let res = cleanup_stale_locks_if_any();
        let still_stale = has_stale_shield_state_fast();
        if let Ok(mut g) = rx.lock() {
            *g = Some((still_stale, res));
        }
    });
}

fn spawn_autostart_refresh(st: &mut AppState) {
    if st.autostart_busy {
        return;
    }
    st.autostart_busy = true;
    let rx = st.autostart_rx.clone();
    std::thread::spawn(move || {
        let task_en = is_scheduled_task_enabled();
        let run_en = task_en || is_hkcu_run_enabled();
        if let Ok(mut g) = rx.lock() {
            *g = Some((task_en, run_en, None));
        }
    });
}

fn spawn_autostart_toggle(st: &mut AppState, enable: bool) {
    if st.autostart_busy {
        st.status_msg = "Updating startup preference...".into();
        st.status_is_err = false;
        return;
    }
    st.autostart_busy = true;
    st.status_msg = "Updating startup preference...".into();
    st.status_is_err = false;
    let rx = st.autostart_rx.clone();
    std::thread::spawn(move || {
        let res = set_autostart_enabled(enable);
        let task_en = is_scheduled_task_enabled();
        let run_en = task_en || is_hkcu_run_enabled();
        if let Ok(mut g) = rx.lock() {
            *g = Some((task_en, run_en, Some(res)));
        }
    });
}

fn on_timer_tick(st: &mut AppState) {
    st.anim_tick = st.anim_tick.wrapping_add(1);
    st.unlock_grace_ms = st.unlock_grace_ms.saturating_sub(TICK_MS);
    let mut dirty_async = false;
    if let Some((task_en, auto_en, toggle_res)) = st
        .autostart_rx
        .lock()
        .ok()
        .and_then(|mut g| g.take())
    {
        st.autostart_busy = false;
        st.task_enabled_cached = task_en;
        st.autostart_enabled = auto_en;
        if let Some(res) = toggle_res {
            let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
            match res {
                Ok(msg) => {
                    st.status_msg = if is_main {
                        msg
                    } else if auto_en {
                        "Run in system tray enabled".into()
                    } else {
                        "Run in system tray disabled".into()
                    };
                    st.status_is_err = false;
                }
                Err(e) => {
                    st.status_msg = if is_main {
                        e
                    } else {
                        "Could not update startup preference".into()
                    };
                    st.status_is_err = true;
                }
            }
        }
        dirty_async = true;
    }
    if let Some((still_stale, res)) = st
        .startup_cleanup_rx
        .lock()
        .ok()
        .and_then(|mut g| g.take())
    {
        st.shield.set_stale_hint(still_stale);
        match res {
            Ok(Some(msg)) => {
                st.shield.status_line = msg;
                st.shield.status_is_err = false;
            }
            Ok(None) => {
                let px = st
                    .shield
                    .proxy
                    .as_ref()
                    .map(|p| format!("127.0.0.1:{}", p.addr().port()))
                    .unwrap_or_else(|| "off".into());
                st.shield.status_line = if crate::shield::live_guard::is_installed_protected() {
                    format!("Admin No-UAC armed · Loopback {px} · Protected install")
                } else {
                    format!("Admin armed · Loopback {px} · Ready for Live Shield")
                };
                st.shield.status_is_err = false;
            }
            Err(e) => {
                st.shield.status_line = e;
                st.shield.status_is_err = true;
            }
        }
        dirty_async = true;
    }
    if dirty_async {
        invalidate(st.ui_hwnd);
    }
    if !st.tray_added && st.tray_retry_ticks < 240 {
        st.tray_retry_ticks = st.tray_retry_ticks.saturating_add(1);
        if st.tray_retry_ticks % 8 == 0 {
            add_tray_icon(st);
        }
    }
    if let Some(outcome) = st.shield.poll_bg_result() {
        let followup_busy = st.shield.is_busy();
        let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
        let viewing_decoy = st.screen == Screen::Unlocked && !is_main;
        if !followup_busy {
            match outcome {
                BgShieldOutcome::Unlocked(res) => match &res {
                    Ok(_) => {
                        if !viewing_decoy {
                            let base = strip_shield_progress_suffix(&st.status_msg).to_string();
                            if base == "Locking Shield..."
                                || base.starts_with("Unlocking Shield via ")
                            {
                                st.status_msg = "Shield unlocked".into();
                                st.status_is_err = false;
                            } else if base != st.status_msg {
                                st.status_msg = format!("{base} · Shield unlocked");
                                st.status_is_err = false;
                            }
                        }
                        if let Some(ref hud) = st.hud {
                            if hud.is_shield_op() && !st.busy {
                                hud.complete_unlocking(1);
                            }
                        }
                    }
                    Err(e) => {
                        if !viewing_decoy {
                            let base = strip_shield_progress_suffix(&st.status_msg).to_string();
                            if base == "Locking Shield..."
                                || base.starts_with("Unlocking Shield via ")
                            {
                                st.status_msg = format!("Shield unlock error: {e}");
                                st.status_is_err = true;
                            } else if base != st.status_msg {
                                st.status_msg = format!("{base} · Shield: {e}");
                                st.status_is_err = true;
                            } else if is_main && st.tab == Tab::Shield {
                                st.status_msg = format!("Shield unlock error: {e}");
                                st.status_is_err = true;
                            }
                        }
                        if let Some(ref hud) = st.hud {
                            if hud.is_shield_op() && !st.busy {
                                hud.show_prompt(1, Some(e), true);
                            }
                        }
                    }
                },
                BgShieldOutcome::Locked(res) => match &res {
                    Ok(_) => {
                        if !viewing_decoy {
                            let base = strip_shield_progress_suffix(&st.status_msg).to_string();
                            if base == "Locking Shield..." {
                                st.status_msg = "Shield locked".into();
                                st.status_is_err = false;
                            } else if base != st.status_msg {
                                st.status_msg = format!("{base} · Shield locked");
                                st.status_is_err = false;
                            }
                        }
                        if let Some(ref hud) = st.hud {
                            if hud.is_shield_op() && !st.busy {
                                hud.show_locked(1);
                            }
                        }
                    }
                    Err(e) => {
                        if !viewing_decoy {
                            let base = strip_shield_progress_suffix(&st.status_msg).to_string();
                            if base == "Locking Shield..." {
                                st.status_msg = format!("Shield lock rolled back: {e}");
                                st.status_is_err = true;
                            } else if base != st.status_msg {
                                st.status_msg = format!("{base} · Shield error: {e}");
                                st.status_is_err = true;
                            } else if is_main && st.tab == Tab::Shield {
                                st.status_msg = format!("Shield lock rolled back: {e}");
                                st.status_is_err = true;
                            }
                        }
                        if let Some(ref hud) = st.hud {
                            if hud.is_shield_op() && !st.busy {
                                hud.hide_if_busy();
                            }
                        }
                    }
                },
                BgShieldOutcome::Reloaded(_)
                | BgShieldOutcome::Scanned(_)
                | BgShieldOutcome::AppsDetected(_) => {}
            }
        }
        invalidate(st.ui_hwnd);
    }
    if st.lockout_ms > 0 {
        st.lockout_ms = st.lockout_ms.saturating_sub(TICK_MS);
        if st.lockout_ms == 0 {
            st.status_msg = "Enter PIN to open workspace".into();
            st.status_is_err = false;
        }
        invalidate(st.ui_hwnd);
    }

    let (_explorer_present, open_folder_visible) = sync_explorer_state(st);
    let open_entries = collect_temp_open_entries(st);

    let mut lii = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    let (has_recent_input, input_idle_ms) = if unsafe { GetLastInputInfo(&mut lii) != 0 } {
        let now_ticks = unsafe { GetTickCount() };
        let diff = now_ticks.wrapping_sub(lii.dwTime);
        let changed = lii.dwTime != st.prev_input_dw;
        st.prev_input_dw = lii.dwTime;
        (changed || diff < 1000, diff)
    } else {
        (false, 0)
    };

    if st.busy && st.screen == Screen::Unlocked {
        invalidate(st.ui_hwnd);
    }

    if !open_entries.is_empty() && !st.busy {
        if detect_instrumentation(st.baseline_text_sha.as_ref()) {
            st.scram_to_locked("Session closed.");
            show_ad_dialog(st.owner_hwnd());
            return;
        }
        let limit_secs = st
            .session
            .as_ref()
            .map(|s| s.autolock_secs)
            .unwrap_or(DEFAULT_AUTOLOCK_SECS);
        let limit_ms = limit_secs.saturating_mul(1000);

        if has_recent_input && open_folder_visible {
            st.folder_idle_ms = 0;
        } else if !open_folder_visible {
            st.folder_idle_ms = st.folder_idle_ms.saturating_add(TICK_MS);
        } else {
            st.folder_idle_ms = input_idle_ms.max(st.folder_idle_ms.saturating_add(TICK_MS));
        }

        if st.folder_idle_ms >= limit_ms {
            st.folder_idle_ms = 0;
            spawn_async_reseal(st, &format!("Auto-locked folder after {}s idle", limit_secs));
        } else if st.anim_tick % 4 == 0 {
            update_tray_tooltip(st);
            if st.screen == Screen::Unlocked {
                invalidate(st.ui_hwnd);
            }
        }
    } else if st.screen == Screen::Unlocked && st.app_unlocked && !st.busy {
        if detect_instrumentation(st.baseline_text_sha.as_ref()) {
            st.scram_to_locked("Session closed.");
            show_ad_dialog(st.owner_hwnd());
            return;
        }
        let app_limit_secs = st
            .session
            .as_ref()
            .map(|s| s.autolock_secs.max(120))
            .unwrap_or(180);
        if has_recent_input {
            st.app_idle_ms = 0;
        } else {
            st.app_idle_ms = st.app_idle_ms.saturating_add(TICK_MS);
            if st.app_idle_ms >= app_limit_secs.saturating_mul(1000) {
                st.scram_to_locked("Signed out due to inactivity.");
            }
        }
    } else if st.screen == Screen::Locked
        && !st.ui_hwnd.is_null()
        && unsafe { IsWindowVisible(st.ui_hwnd) != 0 }
        && st.anim_tick % 2 == 0
    {
        invalidate(st.ui_hwnd);
    }
}

fn handle_explorer_unlock(st: &mut AppState, event: OverlayUnlockEvent) {
    match event {
        OverlayUnlockEvent::MainReady {
            folder_path,
            root_hwnd,
            session,
            unsealed_dirs,
            sub_entries,
            unseal_res,
        } => {
            if let Some(ref ov) = st.overlay {
                ov.hide_immediately();
            }
            match unseal_res {
                Ok((d_cnt, _d_files, f_cnt, _bytes)) => {
                    st.guard_hashes = load_guard_hashes();
                    st.folder_idle_ms = 0;
                    st.unlock_grace_ms = 2500;
                    st.ever_seen_open_tab = false;
                    st.temp_explorer_peek = st.auto_relock_explorer;
                    st.peek_sub_entries = sub_entries;
                    let limit = session.autolock_secs;
                    for dp in &unsealed_dirs {
                        notify_explorer_dir(dp);
                    }
                    notify_explorer_dir(Path::new(&folder_path));
                    spawn_refresh_explorer_windows(vec![(folder_path.clone(), root_hwnd)]);
                    let mut shield_tail = String::new();
                    let mut shield_err = false;
                    if st.shield_sync_with_vault
                        && (st.shield.wants_unlock() || has_stale_shield_state_fast())
                    {
                        if has_shield_pin() {
                            shield_tail = " · Shield PIN required".into();
                        } else {
                            match st.shield.start_bg_unlock_with_trigger("explorer_unlock") {
                                Ok(()) if st.shield.is_busy() => {
                                    shield_tail = " · Shield unlocking".into()
                                }
                                Ok(()) => {}
                                Err(e) => {
                                    shield_tail = format!(" · Shield: {e}");
                                    shield_err = true;
                                }
                            }
                        }
                    }
                    st.status_msg = if st.auto_relock_explorer {
                        format!("Unlocked {d_cnt} dir(s), {f_cnt} file(s) (auto-locks in {limit}s){shield_tail}")
                    } else {
                        format!("Unlocked {d_cnt} dir(s), {f_cnt} file(s) · stays open{shield_tail}")
                    };
                    st.status_is_err = shield_err;
                    if st.app_unlocked || st.auto_relock_explorer {
                        st.session = Some(session);
                    }
                    if let Some(ref hud) = st.hud {
                        hud.show_unlocked(d_cnt.saturating_add(f_cnt).max(1));
                    }
                    update_tray_tooltip(st);
                }
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
    }
}

fn drain_hotkey_messages(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while PeekMessageW(&mut msg, hwnd, WM_APP_HOTKEY_TOGGLE, WM_APP_HOTKEY_TOGGLE, PM_REMOVE) != 0 {}
        while PeekMessageW(&mut msg, hwnd, WM_APP_SHIELD_HOTKEY_TOGGLE, WM_APP_SHIELD_HOTKEY_TOGGLE, PM_REMOVE) != 0 {}
    }
}

fn push_job(slot: &Arc<Mutex<VecDeque<(u64, JobOutcome)>>>, epoch: u64, outcome: JobOutcome) {
    if let Ok(mut g) = slot.lock() {
        g.push_back((epoch, outcome));
    }
}

fn sync_hud_hotkey_labels(st: &AppState) {
    if let Some(ref hud) = st.hud {
        let v_lbl = st.hotkey_cfg.display_label();
        let s_lbl = if st.shield_sync_with_vault {
            v_lbl.clone()
        } else {
            st.shield_hotkey_cfg.display_label()
        };
        hud.set_hotkey_labels(&v_lbl, &s_lbl);
    }
}

fn request_quit_app(st: &mut AppState) {
    let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
    if st.shield.is_locked() && has_shield_pin() {
        if is_main {
            st.tab = Tab::Shield;
            st.status_msg = "Shield PIN active — unlock Shield first or run --cleanup".into();
        } else if st.screen == Screen::Unlocked {
            st.status_msg = "Cannot exit right now.".into();
        } else {
            st.status_msg = "Close blocked while protection is active.".into();
        }
        st.status_is_err = true;
        show_main_window(st, "quit_blocked_shield_pin");
        return;
    }
    st.explicit_quit = true;
    unsafe { DestroyWindow(st.hwnd) };
}

fn set_app_busy(st: &mut AppState, busy: bool, cooldown_ms: u32) {
    st.busy = busy;
    let now = std::time::Instant::now();
    st.busy_started = if busy { Some(now) } else { None };
    st.busy_last_anim = if busy { Some(now) } else { None };
    st.busy_disp_frac = if busy { 0.02 } else { 0.0 };
    if !st.hwnd.is_null() {
        unsafe {
            if busy {
                SetTimer(st.hwnd, TIMER_BUSY_ANIM_ID, BUSY_ANIM_TICK_MS, None);
            } else {
                KillTimer(st.hwnd, TIMER_BUSY_ANIM_ID);
            }
        }
    }
    set_hotkey_busy(busy, cooldown_ms);
    if busy || cooldown_ms > 0 {
        drain_hotkey_messages(st.hwnd);
    }
}

fn spawn_async_reseal(st: &mut AppState, done_msg: &str) {
    if st.busy {
        return;
    }
    let mut sess_opt = st.session.take();
    let open_count = if let Some(ref sess) = sess_opt {
        let dc = sess.sealed_folders.iter().filter(|f| !f.is_sealed).count();
        let fc = sess.sealed_files.iter().filter(|f| !f.is_sealed).count();
        let c = dc + fc;
        if c == 0 {
            st.session = sess_opt;
            return;
        }
        c
    } else {
        let dc = list_guard_dpapi_entries().iter().filter(|(s, _)| !*s).count();
        let fc = list_fguard_dpapi_entries().iter().filter(|(s, _, _)| !*s).count();
        let c = dc + fc;
        if c == 0 {
            return;
        }
        c
    };
    st.pending_sync_shield_unlock = false;
    if st.shield_sync_with_vault && st.shield.wants_lock() {
        if st.shield.start_bg_lock().is_ok() {
            st.pending_sync_shield_lock = false;
        } else {
            st.pending_sync_shield_lock = true;
        }
    }
    set_app_busy(st, true, 0);
    st.temp_explorer_peek = false;
    st.ever_seen_open_tab = false;
    if let Some(ref sess) = sess_opt {
        let (eb, ef, hd) = estimate_session_workload(sess, true);
        st.prog.begin_prep_smart(2, ef.max(open_count as u64), eb, hd, false);
    } else {
        st.prog.begin_prep_smart(
            2,
            open_count.max(1) as u64,
            0,
            harder_encryption_config_enabled(),
            false,
        );
    }
    if let Some(ref hud) = st.hud {
        hud.set_shield_op(false);
        hud.show_locking(&format!("Auto-locking {open_count} item(s)..."), st.prog.clone());
    }
    let prog = st.prog.clone();
    let slot = st.job_result.clone();
    let epoch = st.job_epoch;
    let hwnd_val = st.hwnd as isize;
    let vault_path = st.vault_path.clone();
    let msg_owned = done_msg.to_string();

    std::thread::spawn(move || {
        let outcome = if let Some(ref mut sess) = sess_opt {
            match reseal_all_open_combined_with_prog(sess, true, Some(&prog)) {
                Ok((dc, fc)) => JobOutcome::FolderOp {
                    session: sess_opt,
                    msg: Ok(msg_owned),
                    refresh_dir: None,
                    open_explorer: false,
                    hud_locked: Some((dc + fc).max(1)),
                    hud_unlocked: None,
                    explicit_unlock_hold: Some(false),
                },
                Err(e) => JobOutcome::FolderOp {
                    session: sess_opt,
                    msg: Err(e),
                    refresh_dir: None,
                    open_explorer: false,
                    hud_locked: None,
                    hud_unlocked: None,
                    explicit_unlock_hold: None,
                },
            }
        } else {
            match lock_all_unlocked_combined_v3_with_prog(&vault_path, Some(&prog)) {
                Ok((dc, _dfiles, fc, _b)) => JobOutcome::FolderOp {
                    session: None,
                    msg: Ok(msg_owned),
                    refresh_dir: None,
                    open_explorer: false,
                    hud_locked: Some((dc + fc).max(1)),
                    hud_unlocked: None,
                    explicit_unlock_hold: Some(false),
                },
                Err(e) => JobOutcome::FolderOp {
                    session: None,
                    msg: Err(e),
                    refresh_dir: None,
                    open_explorer: false,
                    hud_locked: None,
                    hud_unlocked: None,
                    explicit_unlock_hold: None,
                },
            }
        };
        push_job(&slot, epoch, outcome);
        unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
    });
}

fn handle_hotkey_toggle(st: &mut AppState) {
    drain_hotkey_messages(st.hwnd);
    if st.busy {
        return;
    }
    let entries = list_guard_dpapi_entries();
    let fentries = list_fguard_dpapi_entries();
    let is_main_open = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
    let (unlocked_cnt, locked_cnt) = if is_main_open {
        let sess = st.session.as_ref().unwrap();
        let ud = sess.sealed_folders.iter().filter(|s| !s.is_sealed).count();
        let uf = sess.sealed_files.iter().filter(|s| !s.is_sealed && Path::new(&s.file_path).exists()).count();
        let ld = sess.sealed_folders.iter().filter(|s| s.is_sealed).count();
        let lf = sess.sealed_files.iter().filter(|s| s.is_sealed).count();
        (ud + uf, ld + lf)
    } else {
        let ud = entries.iter().filter(|(sealed, _)| !*sealed).count();
        let uf = fentries.iter().filter(|(sealed, _, p)| !*sealed && Path::new(p).exists()).count();
        let ld = entries.iter().filter(|(sealed, _)| *sealed).count();
        let lf = fentries.iter().filter(|(sealed, _, _)| *sealed).count();
        (ud + uf, ld + lf)
    };

    if unlocked_cnt > 0 {
        if !st.overlay_enabled {
            let to_close: Vec<GuardEntry> = entries
                .iter()
                .filter(|(s, _)| !*s)
                .map(|(_, p)| GuardEntry {
                    path_hash: path_sha256(p),
                    name_hash: name_sha256(&short_name(Path::new(p))),
                })
                .collect();
            spawn_close_explorer_windows(to_close);
        }
        // Engage OS Shield IN PARALLEL immediately so apps/VC/sites die in <500ms instead of
        // waiting 10-15s for folder/file encryption to complete first!
        st.pending_sync_shield_unlock = false;
        st.pending_sync_shield_lock = false;
        if st.shield_sync_with_vault && st.shield.wants_lock() {
            if st.shield.start_bg_lock_with_trigger("hotkey_lock_all").is_err() {
                st.pending_sync_shield_lock = true;
            }
        }
        set_app_busy(st, true, 0);
        st.temp_explorer_peek = false;
        st.ever_seen_open_tab = false;
        if let Some(ref sess) = st.session {
            let (eb, ef, hd) = estimate_session_workload(sess, true);
            st.prog.begin_prep_smart(2, ef.max(unlocked_cnt as u64), eb, hd, false);
        } else {
            st.prog.begin_prep_smart(
                2,
                unlocked_cnt.max(1) as u64,
                0,
                harder_encryption_config_enabled(),
                false,
            );
        }
        if let Some(ref hud) = st.hud {
            hud.set_shield_op(false);
            hud.show_locking(
                &format!("Locking {unlocked_cnt} item(s)..."),
                st.prog.clone(),
            );
        }
        let prog = st.prog.clone();
        let slot = st.job_result.clone();
        let epoch = st.job_epoch;
        let hwnd_val = st.hwnd as isize;
        let vault_path = st.vault_path.clone();

        if let Some(mut sess) = st.session.take() {
            if sess.has_audit_priv {
                std::thread::spawn(move || {
                    let outcome = match reseal_all_open_combined_with_prog(&mut sess, true, Some(&prog)) {
                        Ok((dc, fc)) => JobOutcome::FolderOp {
                            session: Some(sess),
                            msg: Ok(format!("Locked {dc} dir(s), {fc} file(s)")),
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: Some((dc + fc).max(unlocked_cnt)),
                            hud_unlocked: None,
                            explicit_unlock_hold: Some(false),
                        },
                        Err(e) => JobOutcome::FolderOp {
                            session: Some(sess),
                            msg: Err(e),
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: None,
                            hud_unlocked: None,
                            explicit_unlock_hold: None,
                        },
                    };
                    push_job(&slot, epoch, outcome);
                    unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                });
                return;
            }
            st.session = Some(sess);
        }

        std::thread::spawn(move || {
            let res = lock_all_unlocked_combined_v3_with_prog(&vault_path, Some(&prog));
            let outcome = match res {
                Ok((dc, dfiles, fc, _b)) => JobOutcome::FolderOp {
                    session: None,
                    msg: Ok(format!("Locked {dc} dir(s) ({dfiles} files), {fc} file(s)")),
                    refresh_dir: None,
                    open_explorer: false,
                    hud_locked: Some((dc + fc).max(1)),
                    hud_unlocked: None,
                    explicit_unlock_hold: Some(false),
                },
                Err(e) => JobOutcome::FolderOp {
                    session: None,
                    msg: Err(e),
                    refresh_dir: None,
                    open_explorer: false,
                    hud_locked: None,
                    hud_unlocked: None,
                    explicit_unlock_hold: None,
                },
            };
            push_job(&slot, epoch, outcome);
            unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
        });
    } else if locked_cnt > 0 {
        trigger_hud_unlock_prompt(st, locked_cnt, false);
    } else if st.shield_sync_with_vault {
        handle_shield_hotkey_toggle(st);
    } else if !(st.screen == Screen::Unlocked && !is_main_open) {
        st.status_msg = "Protect a directory or file first inside FLOCK".into();
        st.status_is_err = false;
        show_main_window(st, "hotkey_no_items");
    }
}

fn handle_shield_hotkey_toggle(st: &mut AppState) {
    drain_hotkey_messages(st.hwnd);
    if st.busy {
        return;
    }
    let effectively_locked = st.shield.is_effectively_locked();
    if effectively_locked {
        trigger_hud_unlock_prompt(st, 1, true);
        return;
    }
    let is_main_open = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
    let viewing_decoy = st.screen == Screen::Unlocked && !is_main_open;
    match st.shield.start_bg_lock() {
        Ok(()) => {
            if st.shield.is_busy() {
                if !viewing_decoy {
                    st.status_msg = "Locking Shield...".into();
                    st.status_is_err = false;
                }
                if let Some(ref hud) = st.hud {
                    hud.set_shield_op(true);
                }
            }
        }
        Err(e) => {
            if !viewing_decoy {
                st.tab = Tab::Shield;
                st.status_msg = e;
                st.status_is_err = true;
                show_main_window(st, "shield_hotkey_err");
            }
        }
    }
    invalidate(st.ui_hwnd);
}

fn trigger_hud_unlock_prompt(st: &AppState, locked_cnt: usize, shield_only: bool) {
    if let Some(ref hud) = st.hud {
        if hud.is_prompt_open() {
            hud.hide_now();
        } else {
            let pen = persistent_lockout_secs_remaining();
            let err = if pen > 0 {
                Some(format!("Access locked for {pen}s"))
            } else {
                None
            };
            hud.show_prompt(locked_cnt, err.as_deref(), shield_only);
        }
    }
}

fn handle_hud_pin_submit(st: &mut AppState, lparam: LPARAM) {
    if lparam == 0 {
        return;
    }
    let pkt = unsafe { Box::from_raw(lparam as *mut HudPinPacket) };
    let copy = pkt.buf;
    let shield_only = pkt.shield_only;
    let locked_dirs = list_guard_dpapi_entries().iter().filter(|(s, _)| *s).count();
    let locked_files = list_fguard_dpapi_entries().iter().filter(|(s, _, _)| *s).count();
    let locked_cnt = if shield_only { 1 } else { (locked_dirs + locked_files).max(1) };
    let pen = persistent_lockout_secs_remaining();
    if pen > 0 {
        drop(copy);
        if let Some(ref hud) = st.hud {
            hud.show_prompt(
                locked_cnt,
                Some(&format!("Wait {pen}s before trying again")),
                shield_only,
            );
        }
        return;
    }
    if st.busy {
        drop(copy);
        if let Some(ref hud) = st.hud {
            hud.show_prompt(locked_cnt, Some("Busy — try again"), shield_only);
        }
        return;
    }

    set_app_busy(st, true, 0);
    st.prog.begin_prep_smart(
        3,
        locked_cnt as u64,
        0,
        harder_encryption_config_enabled(),
        true,
    );
    if let Some(ref hud) = st.hud {
        hud.set_shield_op(shield_only);
        hud.show_unlocking(st.prog.clone());
    }

    let instrumented = detect_instrumentation(st.baseline_text_sha.as_ref());
    let vault_path = st.vault_path.clone();
    let prog = st.prog.clone();
    let slot = st.job_result.clone();
    let epoch = st.job_epoch;
    let hwnd_val = st.hwnd as isize;

    std::thread::spawn(move || {
        let mut res = unlock_container(&vault_path, copy.as_slice(), DEFAULT_ARGON_KIB, true);
        drop(copy);
        if instrumented {
            if let Ok(UnlockOutcome::Opened(ref sess)) = res {
                if sess.has_audit_priv {
                    res = Ok(UnlockOutcome::Denied);
                }
            }
        }
        let mut unseal_res = None;
        let mut unsealed_dirs = Vec::new();
        match &mut res {
            Ok(UnlockOutcome::Opened(ref mut sess)) if sess.has_audit_priv => {
                clear_auth_fail_persistent();
                if !shield_only {
                    let (eb, ef, hd) = estimate_session_workload(sess, false);
                    prog.seed_workload(eb, ef, hd);
                    prog.advance_prep(12);
                    let persist_unlock = !auto_lock_config_enabled();
                    let _ = take_last_restore_collision_note();
                    let ures = unlock_all_guarded_combined_with_prog(sess, persist_unlock, Some(&prog));
                    if ures.is_ok() {
                        unsealed_dirs = sess
                            .sealed_folders
                            .iter()
                            .map(|s| PathBuf::from(&s.folder_path))
                            .collect();
                    }
                    unseal_res = Some(ures);
                } else {
                    prog.commit_work(100, 1);
                    prog.add_work(100);
                    unseal_res = Some(Ok((0, 0, 0, 0)));
                }
            }
            Ok(UnlockOutcome::Opened(_)) | Ok(UnlockOutcome::Denied) => {
                // Non-main passcodes do not launch the app UI from the folder HUD; behave uniformly as Denied.
                res = Ok(UnlockOutcome::Denied);
                let _ = record_auth_fail_persistent();
            }
            Err(_) => {}
        }
        push_job(
            &slot,
            epoch,
            JobOutcome::HudUnlock {
                res,
                unseal_res,
                unsealed_dirs,
                instrumented,
                locked_count: locked_cnt,
                shield_only,
            },
        );
        unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
    });
}

fn has_any_open_folder(st: &AppState) -> bool {
    st.session
        .as_ref()
        .map(|s| {
            s.sealed_folders.iter().any(|f| !f.is_sealed)
                || s.sealed_files.iter().any(|f| !f.is_sealed)
        })
        .unwrap_or(false)
}

fn handle_action(st: &mut AppState, act: Action) {
    match act {
        Action::PadChar(b) => {
            let ch = if st.pad_mode == PadMode::Passphrase && st.pad_shift && b.is_ascii_lowercase() {
                b.to_ascii_uppercase()
            } else {
                b
            };
            st.push_pin_byte(ch);
        }
        Action::PadBackspace => st.pop_pin_byte(),
        Action::PadClear => st.clear_pin(),
        Action::PadToggleMode => {
            st.pad_mode = if st.pad_mode == PadMode::Pin { PadMode::Passphrase } else { PadMode::Pin };
            st.pad_shift = false;
            st.clear_pin();
        }
        Action::PadToggleShift => st.pad_shift = !st.pad_shift,
        Action::ToggleScramble => {
            st.scramble_pad = !st.scramble_pad;
            st.refresh_pads();
            st.status_is_err = false;
            st.status_msg = if st.scramble_pad {
                "Keypad randomized".into()
            } else {
                "Standard keypad active".into()
            };
        }
        Action::SubmitPin => submit_pin(st),
        Action::CancelInit => {
            st.clear_pin();
            st.hover_idx = None;
            if st.purpose == PinPurpose::InitDecoy {
                st.init_main_buf = None;
                st.purpose = PinPurpose::InitMain;
                st.status_msg = format!("Step 1 of 2: Set Main PIN ({MIN_NEW_PIN_LEN}+ chars)");
                st.status_is_err = false;
                st.refresh_pads();
            } else {
                st.init_main_buf = None;
                if st.vault_path.exists() {
                    st.screen = Screen::Locked;
                    st.purpose = PinPurpose::Unlock;
                    st.status_msg = "Enter PIN to open workspace".into();
                    st.status_is_err = false;
                }
            }
        }
        Action::SelectTab(t) => {
            st.tab = t;
            st.show_about = false;
            st.confirm_unlock_dirs = false;
            st.confirm_unlock_files = false;
            st.list_scroll = 0;
            st.hover_idx = None;
            st.clear_active_item();
            if t == Tab::Settings && st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false) {
                spawn_autostart_refresh(st);
            }
        }
        Action::SwitchSettingsSubTab(sub) => {
            let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
            if is_main {
                st.settings_subtab = sub;
                st.confirm_unlock_dirs = false;
                st.confirm_unlock_files = false;
                st.hover_idx = None;
                if sub == SettingsSubTab::General {
                    spawn_autostart_refresh(st);
                }
            }
        }
        Action::SetVaultFilter(f) => {
            st.vault_filter = f;
            st.list_scroll = 0;
            st.hover_idx = None;
            st.clear_active_item();
        }
        Action::SelectItem(id) => {
            st.clear_active_item();
            if let Some(ref sess) = st.session {
                match sess.open_item_pinned(id) {
                    Ok(buf) => {
                        st.selected_item_id = Some(id);
                        st.active_item_buf = Some(buf);
                        st.tab = Tab::Files;
                        st.status_is_err = false;
                    }
                    Err(e) => {
                        let sh_tail = if st.shield.is_locked() {
                            " · Shield active"
                        } else if st.shield.is_locking() {
                            " · Shield locking"
                        } else {
                            ""
                        };
                        st.status_msg = format!("{e}{sh_tail}");
                        st.status_is_err = true;
                    }
                }
            }
        }
        Action::CloseItemDetail => st.clear_active_item(),
        Action::NewNote => {
            st.clear_active_item();
            if let Ok(buf) = PinnedBuffer::new(32 * 1024) {
                st.editing_note = true;
                st.edit_field = EditField::Body;
                st.editor_name = format!("Note-{}.txt", st.session.as_ref().map(|s| s.items.len() + 1).unwrap_or(1));
                st.editor_buf = Some(buf);
                st.editor_len = 0;
                st.tab = Tab::Files;
            }
        }
        Action::ToggleEditNote => {
            let Some(id) = st.selected_item_id else {
                return;
            };
            let Some(ref active) = st.active_item_buf else {
                return;
            };
            let Some(ref sess) = st.session else {
                return;
            };
            let Some(meta) = sess.items.iter().find(|i| i.id == id) else {
                return;
            };
            if meta.kind != ItemKind::Note && !is_text_ext(&meta.name) {
                st.status_msg = "Binary file: use Export to open safely.".into();
                return;
            }
            if let Ok(mut buf) = PinnedBuffer::new(active.len().max(32 * 1024)) {
                let copy_len = active.len().min(buf.len());
                buf.as_mut_slice()[..copy_len].copy_from_slice(&active.as_slice()[..copy_len]);
                st.editor_name = meta.name.clone();
                st.editor_buf = Some(buf);
                st.editor_len = copy_len;
                st.editing_note = true;
                st.edit_field = EditField::Body;
                st.active_item_buf = None;
            }
        }
        Action::FocusEditField(f) => st.edit_field = f,
        Action::SaveNoteEdit => {
            if !st.editing_note {
                return;
            }
            let title = if st.editor_name.trim().is_empty() {
                "Untitled.txt".to_string()
            } else {
                st.editor_name.trim().to_string()
            };
            let data = st
                .editor_buf
                .as_ref()
                .map(|b| b.as_slice()[..st.editor_len].to_vec())
                .unwrap_or_default();
            let sel_id = st.selected_item_id;
            if let Some(ref mut sess) = st.session {
                match sess.add_or_update_item(sel_id, ItemKind::Note, &title, &data) {
                    Ok(new_id) => match sess.save_container() {
                        Ok(_) => {
                            st.editing_note = false;
                            st.selected_item_id = Some(new_id);
                            st.active_item_buf = sess.open_item_pinned(new_id).ok();
                            st.status_msg = format!("Saved '{title}'");
                            st.status_is_err = false;
                        }
                        Err(e) => {
                            st.status_msg = format!("Save failed: {e}");
                            st.status_is_err = true;
                        }
                    },
                    Err(e) => {
                        let sh_tail = if st.shield.is_locked() {
                            " · Shield active"
                        } else if st.shield.is_locking() {
                            " · Shield locking"
                        } else {
                            ""
                        };
                        st.status_msg = format!("{e}{sh_tail}");
                        st.status_is_err = true;
                    }
                }
            }
        }
        Action::ImportFile => {
            if let Some(path) = pick_open_file(st.owner_hwnd(), "All Files\0*.*\0\0") {
                if let Ok(bytes) = std::fs::read(&path) {
                    let name = short_name(&path);
                    if let Some(ref mut sess) = st.session {
                        match sess.add_or_update_item(None, ItemKind::File, &name, &bytes).and_then(|id| {
                            sess.save_container()?;
                            Ok(id)
                        }) {
                            Ok(id) => {
                                st.tab = Tab::Files;
                                st.selected_item_id = Some(id);
                                st.active_item_buf = sess.open_item_pinned(id).ok();
                                st.status_msg = format!("Imported '{name}'");
                                st.status_is_err = false;
                            }
                            Err(e) => {
                                st.status_msg = e;
                                st.status_is_err = true;
                            }
                        }
                    }
                }
            }
        }
        Action::ExportItem => {
            let (Some(id), Some(ref buf)) = (st.selected_item_id, &st.active_item_buf) else {
                return;
            };
            let name = st
                .session
                .as_ref()
                .and_then(|s| s.items.iter().find(|i| i.id == id).map(|i| i.name.clone()))
                .unwrap_or_else(|| "export.bin".into());
            if let Some(out) = pick_save_file(st.owner_hwnd(), &name) {
                match std::fs::write(&out, buf.as_slice()) {
                    Ok(_) => {
                        st.status_msg = format!("Exported to {}", short_name(&out));
                        st.status_is_err = false;
                    }
                    Err(e) => {
                        st.status_msg = e.to_string();
                        st.status_is_err = true;
                    }
                }
            }
        }
        Action::DeleteItem => {
            let Some(id) = st.selected_item_id else {
                return;
            };
            if let Some(ref mut sess) = st.session {
                if sess.delete_item(id) {
                    match sess.save_container() {
                        Ok(_) => {
                            st.clear_active_item();
                            st.status_msg = "Item deleted".into();
                            st.status_is_err = false;
                        }
                        Err(e) => {
                            st.status_msg = format!("Delete save failed: {e}");
                            st.status_is_err = true;
                        }
                    }
                }
            }
        }
        Action::LockNow => st.scram_to_locked("Signed out cleanly."),
        Action::SetAutolockSecs(secs) => {
            if let Some(ref mut sess) = st.session {
                let prev = sess.autolock_secs;
                sess.autolock_secs = secs.clamp(5, 3600);
                match sess.save_container() {
                    Ok(_) => {
                        st.folder_idle_ms = 0;
                        st.status_msg = format!("Idle auto-lock set to {}s", sess.autolock_secs);
                        st.status_is_err = false;
                    }
                    Err(e) => {
                        sess.autolock_secs = prev;
                        st.status_msg = format!("Could not save idle timeout: {e}");
                        st.status_is_err = true;
                    }
                }
            }
        }
        Action::AdjustAutolockSecs(delta) => {
            if let Some(ref mut sess) = st.session {
                let prev = sess.autolock_secs;
                let next = (sess.autolock_secs as i32 + delta).clamp(5, 3600) as u32;
                sess.autolock_secs = next;
                match sess.save_container() {
                    Ok(_) => {
                        st.folder_idle_ms = 0;
                        st.status_msg = format!("Idle auto-lock set to {}s", sess.autolock_secs);
                        st.status_is_err = false;
                    }
                    Err(e) => {
                        sess.autolock_secs = prev;
                        st.status_msg = format!("Could not save idle timeout: {e}");
                        st.status_is_err = true;
                    }
                }
            }
        }
        Action::ToggleOverlayEnabled => {
            if st.busy {
                return;
            }
            let next = !st.overlay_enabled;
            st.overlay_enabled = next;
            let _ = set_overlay_config_enabled(next);
            if !next {
                if let Some(ref ov) = st.overlay {
                    ov.hide_immediately();
                }
                spawn_close_explorer_windows(st.guard_hashes.clone());
                st.status_msg = "Enabling strict No-Access lock...".into();
            } else {
                st.status_msg = "Enabling Explorer view-area overlay...".into();
            }
            st.status_is_err = false;
            set_app_busy(st, true, 0);
            let slot = st.job_result.clone();
            let epoch = st.job_epoch;
            let hwnd_val = st.hwnd as isize;
            std::thread::spawn(move || {
                set_strict_deny_for_sealed_folders(!next);
                let msg = if next {
                    "Explorer view-area overlay ON".to_string()
                } else {
                    "Strict No-Access ON — locked folders blocked from CMD & Explorer".to_string()
                };
                push_job(
                    &slot,
                    epoch,
                    JobOutcome::FolderOp {
                        session: None,
                        msg: Ok(msg),
                        refresh_dir: None,
                        open_explorer: false,
                        hud_locked: None,
                        hud_unlocked: None,
                        explicit_unlock_hold: None,
                    },
                );
                unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
            });
        }
        Action::ToggleAutoRelockExplorer => {
            let next = !st.auto_relock_explorer;
            match set_auto_lock_config_enabled(next) {
                Ok(_) => {
                    st.auto_relock_explorer = next;
                    if next {
                        if has_any_open_folder(st) {
                            st.temp_explorer_peek = true;
                            st.folder_idle_ms = 0;
                            st.unlock_grace_ms = 2500;
                            st.ever_seen_open_tab = false;
                        }
                        st.status_msg = "Auto-Lock Everything (Idle / Close) ON".into();
                    } else {
                        st.temp_explorer_peek = false;
                        st.ever_seen_open_tab = false;
                        st.folder_idle_ms = 0;
                        st.status_msg = format!(
                            "Manual lock mode — folders stay unlocked until {}",
                            st.hotkey_cfg.display_label()
                        );
                    }
                    st.status_is_err = false;
                    if let Some(ref ov) = st.overlay {
                        let open_entries = collect_temp_open_entries(st);
                        ov.sync_explorer(st.overlay_enabled, &st.guard_hashes, &open_entries);
                    }
                }
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
        Action::ToggleHarderEncryption => {
            let next = !st.harder_encryption;
            match set_harder_encryption_config_enabled(next) {
                Ok(_) => {
                    st.harder_encryption = next;
                    st.status_msg = if next {
                        "Large folders will be fully encrypted (slower to lock).".into()
                    } else {
                        "Large folders will use fast hide (not encrypted).".into()
                    };
                    st.status_is_err = false;
                }
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
        Action::ToggleCaptureBlock => {
            let next = !st.capture_block;
            match set_capture_block_config_enabled(next) {
                Ok(_) => {
                    st.capture_block = next;
                    st.wda_mode = if !st.ui_hwnd.is_null() {
                        set_capture_exclusion(st.ui_hwnd, next)
                    } else if next {
                        17
                    } else {
                        0
                    };
                    if let Some(ref hud) = st.hud {
                        hud.set_capture_block(next);
                    }
                    if let Some(ref ov) = st.overlay {
                        ov.set_capture_block(next);
                    }
                    st.status_msg = if next {
                        "Screen capture blocked — hidden from screenshots and screen share.".into()
                    } else {
                        "Screen capture allowed — visible in remote desktop / screen share.".into()
                    };
                    st.status_is_err = false;
                }
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
        Action::ToggleAutostart => {
            let next = !st.autostart_enabled;
            spawn_autostart_toggle(st, next);
        }
        Action::StartRekey => {
            st.clear_pin();
            st.rekey_new_buf = None;
            st.hover_idx = None;
            st.purpose = PinPurpose::RekeyActive;
            st.status_msg = format!("Step 1 of 2: Enter new PIN ({MIN_NEW_PIN_LEN}+ chars)");
            st.status_is_err = false;
        }
        Action::CancelRekey => {
            st.clear_pin();
            st.hover_idx = None;
            if st.purpose == PinPurpose::RekeyConfirm {
                st.rekey_new_buf = None;
                st.purpose = PinPurpose::RekeyActive;
                st.status_msg = format!("Step 1 of 2: Enter new PIN ({MIN_NEW_PIN_LEN}+ chars)");
                st.status_is_err = false;
            } else {
                st.rekey_new_buf = None;
                st.purpose = PinPurpose::Unlock;
                st.status_msg = "Cancelled".into();
                st.status_is_err = false;
            }
        }
        Action::ProtectFolder => {
            if st.busy || !st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false) {
                return;
            }
            match pick_folder(st.owner_hwnd(), "Choose folder to guard with FLOCK") {
                Ok(Some(folder)) => {
                    let auto_lock = st.auto_relock_explorer;
                    if let Some(mut sess) = st.session.take() {
                        set_app_busy(st, true, 0);
                        st.status_msg = format!("Adding {} (unlocked default)...", short_name(&folder));
                        st.status_is_err = false;
                        let slot = st.job_result.clone();
                        let epoch = st.job_epoch;
                        let hwnd_val = st.hwnd as isize;
                        let hk_lbl = st.hotkey_cfg.display_label();
                        std::thread::spawn(move || {
                            let gallery_note = if is_gallery_indexed_media_path(&folder) {
                                " · Note: Explorer Gallery may show cached Windows Search thumbnails until excluded from indexing"
                            } else {
                                ""
                            };
                            let msg = register_folder_unlocked_into_session(&mut sess, &folder).map(|(cnt, _)| {
                                format!(
                                    "Guarded {} ({cnt} files · {hk_lbl} locks){gallery_note}",
                                    short_name(&folder)
                                )
                            });
                            let ok = msg.is_ok();
                            push_job(
                                &slot,
                                epoch,
                                JobOutcome::FolderOp {
                                    session: Some(sess),
                                    msg,
                                    refresh_dir: Some(folder),
                                    open_explorer: false,
                                    hud_locked: None,
                                    hud_unlocked: None,
                                    explicit_unlock_hold: if ok && auto_lock { Some(true) } else { None },
                                },
                            );
                            unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                        });
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
        Action::ToggleFolderLock(idx) => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if let Some(sf) = sess.sealed_folders.get(idx).cloned() {
                    let p = PathBuf::from(&sf.folder_path);
                    set_app_busy(st, true, 0);
                    st.prog.begin_prep_smart(
                        2,
                        sf.file_count.max(1) as u64,
                        sf.total_bytes,
                        harder_encryption_config_enabled(),
                        false,
                    );
                    let prog = st.prog.clone();
                    let slot = st.job_result.clone();
                    let epoch = st.job_epoch;
                    let hwnd_val = st.hwnd as isize;

                    if sf.is_sealed {
                        if let Some(ref ov) = st.overlay {
                            ov.hide_immediately();
                        }
                        let auto_lock = st.auto_relock_explorer;
                        st.status_msg = format!("Unlocking {}...", short_name(&p));
                        if let Some(ref hud) = st.hud {
                            hud.set_shield_op(false);
                            hud.show_unlocking(prog.clone());
                        }
                        std::thread::spawn(move || {
                            let _ = take_last_restore_collision_note();
                            let msg = unseal_folder_with_prog(&mut sess, &p, !auto_lock, Some(&prog))
                                .map(|_| append_collision_note(format!("{} unlocked", short_name(&p))));
                            let hud_ok = msg.is_ok();
                            push_job(
                                &slot,
                                epoch,
                                JobOutcome::FolderOp {
                                    session: Some(sess),
                                    msg,
                                    refresh_dir: Some(p),
                                    open_explorer: hud_ok,
                                    hud_locked: None,
                                    hud_unlocked: if hud_ok { Some(1) } else { None },
                                    explicit_unlock_hold: if hud_ok { Some(auto_lock) } else { None },
                                },
                            );
                            unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                        });
                    } else {
                        st.status_msg = format!("Locking {}...", short_name(&p));
                        if let Some(ref hud) = st.hud {
                            hud.set_shield_op(false);
                            hud.show_locking(&format!("Locking {}...", short_name(&p)), prog.clone());
                        }
                        std::thread::spawn(move || {
                            let msg = seal_folder_with_prog(&mut sess, &p, true, Some(&prog))
                                .map(|_| format!("Locked {}", short_name(&p)));
                            let hud_ok = msg.is_ok();
                            push_job(
                                &slot,
                                epoch,
                                JobOutcome::FolderOp {
                                    session: Some(sess),
                                    msg,
                                    refresh_dir: Some(p),
                                    open_explorer: false,
                                    hud_locked: if hud_ok { Some(1) } else { None },
                                    hud_unlocked: None,
                                    explicit_unlock_hold: Some(false),
                                },
                            );
                            unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                        });
                    }
                } else {
                    st.session = Some(sess);
                }
            }
        }
        Action::OpenFolderExplorer(idx) => {
            if let Some(ref sess) = st.session {
                if let Some(sf) = sess.sealed_folders.get(idx) {
                    if sf.is_sealed && !st.overlay_enabled {
                        st.status_msg = "Strict No-Access active — unlock folder first".into();
                        st.status_is_err = true;
                        return;
                    }
                    strip_ntfs_deny(Path::new(&sf.folder_path));
                    notify_explorer_dir(Path::new(&sf.folder_path));
                    let _ = Command::new(explorer_exe_path()).arg(&sf.folder_path).spawn();
                }
            }
        }
        Action::RemoveProtectedFolder(idx) => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if let Some(sf) = sess.sealed_folders.get(idx).cloned() {
                    let p = PathBuf::from(&sf.folder_path);
                    set_app_busy(st, true, 0);
                    st.status_msg = format!("Removing {}...", short_name(&p));
                    let slot = st.job_result.clone();
                    let epoch = st.job_epoch;
                    let hwnd_val = st.hwnd as isize;
                    std::thread::spawn(move || {
                        let msg = release_sealed_folder(&mut sess, &p)
                            .map(|out| format!("Removed {}", short_name(Path::new(&out))));
                        push_job(
                            &slot,
                            epoch,
                            JobOutcome::FolderOp {
                                session: Some(sess),
                                msg,
                                refresh_dir: Some(p),
                                open_explorer: false,
                                hud_locked: None,
                                hud_unlocked: None,
                                explicit_unlock_hold: None,
                            },
                        );
                        unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                    });
                } else {
                    st.session = Some(sess);
                }
            }
        }
        Action::ProtectFiles => {
            if st.busy || !st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false) {
                return;
            }
            match pick_files(st.owner_hwnd(), "Select file(s) to encrypt & protect with FLOCK") {
                Ok(files) if !files.is_empty() => {
                    let auto_lock = st.auto_relock_explorer;
                    if let Some(mut sess) = st.session.take() {
                        set_app_busy(st, true, 0);
                        st.status_msg = format!("Adding {} file(s)...", files.len());
                        st.status_is_err = false;
                        let slot = st.job_result.clone();
                        let epoch = st.job_epoch;
                        let hwnd_val = st.hwnd as isize;
                        let hk_lbl = st.hotkey_cfg.display_label();
                        std::thread::spawn(move || {
                            let msg = register_files_unlocked_batch(&mut sess, &files).map(|(added, _)| {
                                if added == 0 {
                                    "Updated file entry (already protected)".into()
                                } else {
                                    format!("Protected {added} file(s) (Unlocked · Lock All or {hk_lbl} locks)")
                                }
                            });
                            let ok = msg.is_ok();
                            push_job(
                                &slot,
                                epoch,
                                JobOutcome::FolderOp {
                                    session: Some(sess),
                                    msg,
                                    refresh_dir: None,
                                    open_explorer: false,
                                    hud_locked: None,
                                    hud_unlocked: None,
                                    explicit_unlock_hold: if ok && auto_lock { Some(true) } else { None },
                                },
                            );
                            unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                        });
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
        Action::ToggleFileLock(idx) => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if let Some(sfi) = sess.sealed_files.get(idx).cloned() {
                    let p = PathBuf::from(&sfi.file_path);
                    set_app_busy(st, true, 0);
                    st.prog.begin_prep_smart(
                        2,
                        1,
                        sfi.file_bytes,
                        harder_encryption_config_enabled(),
                        false,
                    );
                    st.prog.commit_work(stream_file_work_units(sfi.file_bytes), 1);
                    let prog = st.prog.clone();
                    let slot = st.job_result.clone();
                    let epoch = st.job_epoch;
                    let hwnd_val = st.hwnd as isize;
                    let auto_lock = st.auto_relock_explorer;
                    if sfi.is_sealed {
                        st.status_msg = format!("Unlocking {}...", short_name(&p));
                        if let Some(ref hud) = st.hud {
                            hud.set_shield_op(false);
                            hud.show_unlocking(prog.clone());
                        }
                        std::thread::spawn(move || {
                            let _ = take_last_restore_collision_note();
                            let msg = unseal_file_from_session_with_prog(&mut sess, &p, !auto_lock, Some(&prog))
                                .map(|_| append_collision_note(format!("{} decrypted & restored", short_name(&p))));
                            let hud_ok = msg.is_ok();
                            push_job(
                                &slot,
                                epoch,
                                JobOutcome::FolderOp {
                                    session: Some(sess),
                                    msg,
                                    refresh_dir: p.parent().map(|pp| pp.to_path_buf()),
                                    open_explorer: false,
                                    hud_locked: None,
                                    hud_unlocked: if hud_ok { Some(1) } else { None },
                                    explicit_unlock_hold: if hud_ok { Some(auto_lock) } else { None },
                                },
                            );
                            unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                        });
                    } else {
                        st.status_msg = format!("Encrypting {}...", short_name(&p));
                        if let Some(ref hud) = st.hud {
                            hud.set_shield_op(false);
                            hud.show_locking(&format!("Encrypting {}...", short_name(&p)), prog.clone());
                        }
                        std::thread::spawn(move || {
                            let msg = seal_file_into_session_with_prog(&mut sess, &p, true, Some(&prog))
                                .map(|_| format!("Encrypted & locked {}", short_name(&p)));
                            let hud_ok = msg.is_ok();
                            push_job(
                                &slot,
                                epoch,
                                JobOutcome::FolderOp {
                                    session: Some(sess),
                                    msg,
                                    refresh_dir: p.parent().map(|pp| pp.to_path_buf()),
                                    open_explorer: false,
                                    hud_locked: if hud_ok { Some(1) } else { None },
                                    hud_unlocked: None,
                                    explicit_unlock_hold: Some(false),
                                },
                            );
                            unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                        });
                    }
                } else {
                    st.session = Some(sess);
                }
            }
        }
        Action::OpenFileParent(idx) => {
            if let Some(ref sess) = st.session {
                if let Some(sfi) = sess.sealed_files.get(idx) {
                    if sfi.is_sealed {
                        st.status_msg = "File is encrypted & locked — click Unlock first".into();
                        st.status_is_err = true;
                        return;
                    }
                    let fp = Path::new(&sfi.file_path);
                    if !fp.exists() {
                        st.status_msg = format!("File missing on disk: {}", short_name(fp));
                        st.status_is_err = true;
                        return;
                    }
                    let _ = Command::new(explorer_exe_path())
                        .arg(format!("/select,{}", sfi.file_path))
                        .spawn();
                }
            }
        }
        Action::RemoveProtectedFile(idx) => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if let Some(sfi) = sess.sealed_files.get(idx).cloned() {
                    let p = PathBuf::from(&sfi.file_path);
                    set_app_busy(st, true, 0);
                    st.status_msg = format!("Removing {}...", short_name(&p));
                    let slot = st.job_result.clone();
                    let epoch = st.job_epoch;
                    let hwnd_val = st.hwnd as isize;
                    std::thread::spawn(move || {
                        let msg = release_sealed_file(&mut sess, &p)
                            .map(|out| format!("Removed {} from FLOCK", short_name(Path::new(&out))));
                        push_job(
                            &slot,
                            epoch,
                            JobOutcome::FolderOp {
                                session: Some(sess),
                                msg,
                                refresh_dir: p.parent().map(|pp| pp.to_path_buf()),
                                open_explorer: false,
                                hud_locked: None,
                                hud_unlocked: None,
                                explicit_unlock_hold: None,
                            },
                        );
                        unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                    });
                } else {
                    st.session = Some(sess);
                }
            }
        }
        Action::LockAllDirs => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if !sess.has_audit_priv {
                    st.session = Some(sess);
                    return;
                }
                if !st.overlay_enabled {
                    let entries = list_guard_dpapi_entries();
                    let to_close: Vec<GuardEntry> = entries
                        .iter()
                        .filter(|(s, _)| !*s)
                        .map(|(_, p)| GuardEntry {
                            path_hash: path_sha256(p),
                            name_hash: name_sha256(&short_name(Path::new(p))),
                        })
                        .collect();
                    spawn_close_explorer_windows(to_close);
                }
                // Single-tab action: locks ONLY folders (never secretly changes app/site blocking).
                set_app_busy(st, true, 0);
                st.temp_explorer_peek = false;
                st.ever_seen_open_tab = false;
                let (eb, ef, hd) = estimate_dirs_workload(&sess, true);
                st.prog.begin_prep_smart(2, ef.max(1), eb, hd, false);
                st.status_msg = "Locking all folders...".into();
                st.status_is_err = false;
                if let Some(ref hud) = st.hud {
                    hud.set_shield_op(false);
                    hud.show_locking("Locking directories...", st.prog.clone());
                }
                let prog = st.prog.clone();
                let slot = st.job_result.clone();
                let epoch = st.job_epoch;
                let hwnd_val = st.hwnd as isize;
                std::thread::spawn(move || {
                    let outcome = match reseal_all_open_folders_with_prog(&mut sess, true, Some(&prog)) {
                        Ok(dc) => JobOutcome::FolderOp {
                            session: Some(sess),
                            msg: Ok(format!("Locked {dc} dir(s)")),
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: if dc > 0 { Some(dc) } else { None },
                            hud_unlocked: None,
                            explicit_unlock_hold: Some(false),
                        },
                        Err(e) => JobOutcome::FolderOp {
                            session: Some(sess),
                            msg: Err(e),
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: None,
                            hud_unlocked: None,
                            explicit_unlock_hold: None,
                        },
                    };
                    push_job(&slot, epoch, outcome);
                    unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                });
            }
        }
        Action::UnlockAllDirs => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if !sess.has_audit_priv {
                    st.session = Some(sess);
                    return;
                }
                if let Some(ref ov) = st.overlay {
                    ov.hide_immediately();
                }
                // Single-tab action: unlocks ONLY folders (never secretly drops app/site blocking).
                set_app_busy(st, true, 0);
                let (eb, ef, hd) = estimate_dirs_workload(&sess, false);
                st.prog.begin_prep_smart(2, ef.max(1), eb, hd, false);
                st.status_msg = "Unlocking all folders...".into();
                st.status_is_err = false;
                if let Some(ref hud) = st.hud {
                    hud.set_shield_op(false);
                    hud.show_unlocking(st.prog.clone());
                }
                let prog = st.prog.clone();
                let slot = st.job_result.clone();
                let epoch = st.job_epoch;
                let hwnd_val = st.hwnd as isize;
                let auto_lock = st.auto_relock_explorer;
                std::thread::spawn(move || {
                    let _ = take_last_restore_collision_note();
                    let msg = unseal_all_locked_folders_with_prog(&mut sess, !auto_lock, Some(&prog))
                        .map(|(dc, df, _)| append_collision_note(format!("Unlocked {dc} dir(s) ({df} files)")));
                    let ok = msg.is_ok();
                    let open_cnt = sess.sealed_folders.iter().filter(|f| !f.is_sealed).count();
                    if ok {
                        for sf in &sess.sealed_folders {
                            notify_explorer_dir(Path::new(&sf.folder_path));
                        }
                    }
                    push_job(
                        &slot,
                        epoch,
                        JobOutcome::FolderOp {
                            session: Some(sess),
                            msg,
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: None,
                            hud_unlocked: if ok { Some(open_cnt.max(1)) } else { None },
                            explicit_unlock_hold: if ok { Some(auto_lock) } else { None },
                        },
                    );
                    unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                });
            }
        }
        Action::LockAllFiles => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if !sess.has_audit_priv {
                    st.session = Some(sess);
                    return;
                }
                // Single-tab action: locks ONLY standalone files (never secretly changes app/site blocking).
                set_app_busy(st, true, 0);
                let (eb, ef, hd) = estimate_files_workload(&sess, true);
                st.prog.begin_prep_smart(2, ef.max(1), eb, hd, false);
                st.status_msg = "Locking all files...".into();
                st.status_is_err = false;
                if let Some(ref hud) = st.hud {
                    hud.set_shield_op(false);
                    hud.show_locking("Locking files...", st.prog.clone());
                }
                let prog = st.prog.clone();
                let slot = st.job_result.clone();
                let epoch = st.job_epoch;
                let hwnd_val = st.hwnd as isize;
                std::thread::spawn(move || {
                    let outcome = match reseal_all_open_files_with_prog(&mut sess, true, Some(&prog)) {
                        Ok((fc, _)) => JobOutcome::FolderOp {
                            session: Some(sess),
                            msg: Ok(format!("Encrypted & locked {fc} file(s)")),
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: if fc > 0 { Some(fc) } else { None },
                            hud_unlocked: None,
                            explicit_unlock_hold: None,
                        },
                        Err(e) => JobOutcome::FolderOp {
                            session: Some(sess),
                            msg: Err(e),
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: None,
                            hud_unlocked: None,
                            explicit_unlock_hold: None,
                        },
                    };
                    push_job(&slot, epoch, outcome);
                    unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                });
            }
        }
        Action::UnlockAllFiles => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if !sess.has_audit_priv {
                    st.session = Some(sess);
                    return;
                }
                // Single-tab action: unlocks ONLY standalone files (never secretly drops app/site blocking).
                set_app_busy(st, true, 0);
                let (eb, ef, hd) = estimate_files_workload(&sess, false);
                st.prog.begin_prep_smart(2, ef.max(1), eb, hd, false);
                st.status_msg = "Unlocking all files...".into();
                st.status_is_err = false;
                if let Some(ref hud) = st.hud {
                    hud.set_shield_op(false);
                    hud.show_unlocking(st.prog.clone());
                }
                let prog = st.prog.clone();
                let slot = st.job_result.clone();
                let epoch = st.job_epoch;
                let hwnd_val = st.hwnd as isize;
                let auto_lock = st.auto_relock_explorer;
                std::thread::spawn(move || {
                    let _ = take_last_restore_collision_note();
                    let msg = unseal_all_locked_files_with_prog(&mut sess, !auto_lock, Some(&prog))
                        .map(|(fc, _)| append_collision_note(format!("Unlocked {fc} standalone file(s)")));
                    let ok = msg.is_ok();
                    push_job(
                        &slot,
                        epoch,
                        JobOutcome::FolderOp {
                            session: Some(sess),
                            msg,
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: None,
                            hud_unlocked: if ok { Some(1) } else { None },
                            explicit_unlock_hold: None,
                        },
                    );
                    unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                });
            }
        }
        Action::LockAllItems => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if !sess.has_audit_priv {
                    st.session = Some(sess);
                    return;
                }
                if !st.overlay_enabled {
                    let entries = list_guard_dpapi_entries();
                    let to_close: Vec<GuardEntry> = entries
                        .iter()
                        .filter(|(s, _)| !*s)
                        .map(|(_, p)| GuardEntry {
                            path_hash: path_sha256(p),
                            name_hash: name_sha256(&short_name(Path::new(p))),
                        })
                        .collect();
                    spawn_close_explorer_windows(to_close);
                }
                // Engage OS Shield IN PARALLEL immediately (no 10-15s delay behind file encryption).
                st.pending_sync_shield_unlock = false;
                st.pending_sync_shield_lock = false;
                if st.shield_sync_with_vault && st.shield.wants_lock() {
                    if st.shield.start_bg_lock_with_trigger("ui_lock_all").is_err() {
                        st.pending_sync_shield_lock = true;
                    }
                }
                set_app_busy(st, true, 0);
                st.temp_explorer_peek = false;
                st.ever_seen_open_tab = false;
                let (eb, ef, hd) = estimate_session_workload(&sess, true);
                st.prog.begin_prep_smart(2, ef.max(1), eb, hd, false);
                st.status_msg = if st.shield_sync_with_vault {
                    "Locking dirs, files & Shield...".into()
                } else {
                    "Locking all directories & files...".into()
                };
                st.status_is_err = false;
                if let Some(ref hud) = st.hud {
                    hud.set_shield_op(false);
                    hud.show_locking("Locking all items...", st.prog.clone());
                }
                let prog = st.prog.clone();
                let slot = st.job_result.clone();
                let epoch = st.job_epoch;
                let hwnd_val = st.hwnd as isize;
                std::thread::spawn(move || {
                    let outcome = match reseal_all_open_combined_with_prog(&mut sess, true, Some(&prog)) {
                        Ok((dc, fc)) => {
                            let tot_locked = sess.sealed_folders.iter().filter(|f| f.is_sealed).count()
                                + sess.sealed_files.iter().filter(|f| f.is_sealed).count();
                            JobOutcome::FolderOp {
                                session: Some(sess),
                                msg: Ok(format!("Locked {dc} dir(s), {fc} file(s)")),
                                refresh_dir: None,
                                open_explorer: false,
                                hud_locked: Some(tot_locked.max(1)),
                                hud_unlocked: None,
                                explicit_unlock_hold: Some(false),
                            }
                        }
                        Err(e) => JobOutcome::FolderOp {
                            session: Some(sess),
                            msg: Err(e),
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: None,
                            hud_unlocked: None,
                            explicit_unlock_hold: None,
                        },
                    };
                    push_job(&slot, epoch, outcome);
                    unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                });
            }
        }
        Action::UnlockAllItems => {
            if st.busy {
                return;
            }
            if let Some(mut sess) = st.session.take() {
                if !sess.has_audit_priv {
                    st.session = Some(sess);
                    return;
                }
                if let Some(ref ov) = st.overlay {
                    ov.hide_immediately();
                }
                // Unlock OS Shield IN PARALLEL immediately (no 10-15s wait behind folder decryption).
                st.pending_sync_shield_lock = false;
                st.pending_sync_shield_unlock = false;
                let mut shield_note = "";
                let mut shield_unlocking = false;
                if st.shield_sync_with_vault
                    && (st.shield.wants_unlock() || has_stale_shield_state_fast())
                {
                    if has_shield_pin() {
                        shield_note = " (Shield PIN required)";
                    } else if st.shield.start_bg_unlock_with_trigger("ui_unlock_all").is_err() {
                        st.pending_sync_shield_unlock = true;
                    } else if st.shield.is_busy() {
                        shield_unlocking = true;
                    }
                }
                set_app_busy(st, true, 0);
                let (eb, ef, hd) = estimate_session_workload(&sess, false);
                st.prog.begin_prep_smart(2, ef.max(1), eb, hd, false);
                st.status_msg = if shield_unlocking {
                    "Unlocking dirs, files & Shield...".into()
                } else if !shield_note.is_empty() {
                    format!("Unlocking all directories & files...{shield_note}")
                } else {
                    "Unlocking all directories & files...".into()
                };
                st.status_is_err = false;
                if let Some(ref hud) = st.hud {
                    hud.set_shield_op(false);
                    hud.show_unlocking(st.prog.clone());
                }
                let prog = st.prog.clone();
                let slot = st.job_result.clone();
                let epoch = st.job_epoch;
                let hwnd_val = st.hwnd as isize;
                let auto_lock = st.auto_relock_explorer;
                std::thread::spawn(move || {
                    let _ = take_last_restore_collision_note();
                    let msg = unlock_all_guarded_combined_with_prog(&mut sess, !auto_lock, Some(&prog)).map(
                        |(dc, _df, fc, _b)| append_collision_note(format!("Unlocked {dc} dir(s), {fc} file(s)")),
                    );
                    let ok = msg.is_ok();
                    let open_cnt = sess.sealed_folders.iter().filter(|f| !f.is_sealed).count()
                        + sess.sealed_files.iter().filter(|f| !f.is_sealed).count();
                    if ok {
                        for sf in &sess.sealed_folders {
                            notify_explorer_dir(Path::new(&sf.folder_path));
                        }
                    }
                    push_job(
                        &slot,
                        epoch,
                        JobOutcome::FolderOp {
                            session: Some(sess),
                            msg,
                            refresh_dir: None,
                            open_explorer: false,
                            hud_locked: None,
                            hud_unlocked: if ok { Some(open_cnt.max(1)) } else { None },
                            explicit_unlock_hold: if ok { Some(auto_lock) } else { None },
                        },
                    );
                    unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
                });
            }
        }
        Action::LockEverything => {
            st.confirm_unlock_dirs = false;
            st.confirm_unlock_files = false;
            let (du, _dl) = folder_lock_counts(st);
            let (fu, _fl) = file_lock_counts(st);
            if du + fu > 0 {
                handle_action(st, Action::LockAllItems);
            } else if st.shield.wants_lock() {
                if !st.shield.is_admin {
                    st.tab = Tab::Shield;
                    st.status_msg = "Windows will ask for admin once to block apps and sites.".into();
                    st.status_is_err = false;
                    let owner = st.owner_hwnd();
                    let _ = handle_shield_action(&mut st.shield, owner, ShieldAction::ToggleLockState);
                } else {
                    match st.shield.start_bg_lock_with_trigger("top_lock_everything") {
                        Ok(()) => {
                            st.status_msg = "Turning on app & site blocking...".into();
                            st.status_is_err = false;
                        }
                        Err(e) => {
                            st.status_msg = e;
                            st.status_is_err = true;
                        }
                    }
                }
            } else {
                st.status_msg = "Everything is already locked.".into();
                st.status_is_err = false;
            }
        }
        Action::RequestUnlockAllDirs => {
            if st.confirm_unlock_dirs {
                st.confirm_unlock_dirs = false;
                handle_action(st, Action::UnlockAllDirs);
            } else {
                st.confirm_unlock_dirs = true;
                st.confirm_unlock_files = false;
                st.status_msg = "Click 'Confirm?' again to unlock all folders.".into();
                st.status_is_err = false;
            }
        }
        Action::RequestUnlockAllFiles => {
            if st.confirm_unlock_files {
                st.confirm_unlock_files = false;
                handle_action(st, Action::UnlockAllFiles);
            } else {
                st.confirm_unlock_files = true;
                st.confirm_unlock_dirs = false;
                st.status_msg = "Click 'Confirm?' again to unlock all files.".into();
                st.status_is_err = false;
            }
        }
        Action::FixShieldRepair => {
            st.confirm_unlock_dirs = false;
            st.confirm_unlock_files = false;
            let owner = st.owner_hwnd();
            let _ = handle_shield_action(&mut st.shield, owner, ShieldAction::ForceCleanup);
            st.status_msg = st.shield.status_line.clone();
            st.status_is_err = st.shield.status_is_err;
        }
        Action::ForceCleanupShield => {
            st.confirm_unlock_dirs = false;
            st.confirm_unlock_files = false;
            let owner = st.owner_hwnd();
            let _ = handle_shield_action(&mut st.shield, owner, ShieldAction::ForceCleanup);
            st.status_msg = st.shield.status_line.clone();
            st.status_is_err = st.shield.status_is_err;
        }
        Action::ToggleAbout => {
            let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
            if is_main {
                st.show_about = !st.show_about;
                st.about_scroll = 0;
                st.hover_idx = None;
            }
        }
        Action::AboutScroll(delta) => {
            if delta > 0 {
                st.about_scroll = st.about_scroll.saturating_add(1);
            } else {
                st.about_scroll = st.about_scroll.saturating_sub(1);
            }
        }
        Action::ScrollList(delta) => {
            if delta > 0 {
                st.list_scroll = st.list_scroll.saturating_add(1);
            } else {
                st.list_scroll = st.list_scroll.saturating_sub(1);
            }
        }
        Action::ToggleShieldSync => {
            let next = !st.shield_sync_with_vault;
            match set_shield_sync_config_enabled(next) {
                Ok(_) => {
                    st.shield_sync_with_vault = next;
                    set_shield_hotkey_config_live(!next, st.shield_hotkey_cfg);
                    sync_hud_hotkey_labels(st);
                    if next {
                        st.status_msg = format!(
                            "Unified lock ON — {} locks files, folders & Shield (same passcode)",
                            st.hotkey_cfg.display_label()
                        );
                        st.status_is_err = false;
                    } else if st.hotkey_cfg == st.shield_hotkey_cfg {
                        st.status_msg =
                            "Separate Shield key ON — warning: matches Vault key, change one in Keys".into();
                        st.status_is_err = true;
                    } else {
                        st.status_msg = format!(
                            "Separate Shield key ON — {} locks Shield (same passcode)",
                            st.shield_hotkey_cfg.display_label()
                        );
                        st.status_is_err = false;
                    }
                }
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
        Action::OpenHotkeyModal => {
            st.hotkey_modal = true;
            st.hotkey_modal_target = HotkeyModalTarget::Vault;
            st.hotkey_draft = st.hotkey_cfg;
            st.hotkey_err = None;
            set_hotkey_recording_paused(true);
        }
        Action::OpenShieldHotkeyModal => {
            st.hotkey_modal = true;
            st.hotkey_modal_target = HotkeyModalTarget::Shield;
            st.hotkey_draft = st.shield_hotkey_cfg;
            st.hotkey_err = None;
            set_hotkey_recording_paused(true);
        }
        Action::HotkeyModalAct(ma) => match ma {
            HotkeyModalAction::SetTaps(t) => {
                st.hotkey_draft.taps = t;
                st.hotkey_err = st.hotkey_draft.validate().err().map(str::to_string);
            }
            HotkeyModalAction::ApplyPreset(cfg) => {
                st.hotkey_draft = cfg;
                st.hotkey_err = cfg.validate().err().map(str::to_string);
            }
            HotkeyModalAction::ResetDefault => {
                st.hotkey_draft = match st.hotkey_modal_target {
                    HotkeyModalTarget::Vault => HotkeyConfig::default(),
                    HotkeyModalTarget::Shield => default_shield_hotkey(),
                };
                st.hotkey_err = None;
            }
            HotkeyModalAction::Cancel => {
                st.hotkey_modal = false;
                st.hotkey_err = None;
                set_hotkey_recording_paused(false);
            }
            HotkeyModalAction::Save => match st.hotkey_modal_target {
                HotkeyModalTarget::Vault => {
                    if st.hotkey_draft == st.shield_hotkey_cfg {
                        st.hotkey_err = Some("Shortcut matches Shield key — choose another".into());
                    } else {
                        match set_hotkey_config(st.hotkey_draft) {
                            Ok(()) => {
                                st.hotkey_cfg = st.hotkey_draft;
                                set_hotkey_config_live(st.hotkey_cfg);
                                sync_hud_hotkey_labels(st);
                                st.hotkey_modal = false;
                                st.hotkey_err = None;
                                set_hotkey_recording_paused(false);
                                st.status_msg = format!("Vault shortcut updated to {}", st.hotkey_cfg.display_label());
                                st.status_is_err = false;
                            }
                            Err(e) => {
                                st.hotkey_err = Some(e);
                            }
                        }
                    }
                }
                HotkeyModalTarget::Shield => {
                    if st.hotkey_draft == st.hotkey_cfg {
                        st.hotkey_err = Some("Shield key must differ from Vault shortcut".into());
                    } else {
                        match set_shield_hotkey_config(st.hotkey_draft) {
                            Ok(()) => {
                                st.shield_hotkey_cfg = st.hotkey_draft;
                                set_shield_hotkey_config_live(
                                    !st.shield_sync_with_vault,
                                    st.shield_hotkey_cfg,
                                );
                                sync_hud_hotkey_labels(st);
                                st.hotkey_modal = false;
                                st.hotkey_err = None;
                                set_hotkey_recording_paused(false);
                                st.status_msg = format!(
                                    "Shield shortcut updated to {} (same passcode)",
                                    st.shield_hotkey_cfg.display_label()
                                );
                                st.status_is_err = false;
                            }
                            Err(e) => {
                                st.hotkey_err = Some(e);
                            }
                        }
                    }
                }
            },
        },
        Action::ShieldAct(sa) => {
            let owner = st.owner_hwnd();
            let need_exit_for_uac = handle_shield_action(&mut st.shield, owner, sa);
            if need_exit_for_uac {
                st.explicit_quit = false;
                unsafe { DestroyWindow(st.hwnd) };
            }
        }
        Action::QuitApp => {
            request_quit_app(st);
        }
    }
}

fn submit_pin(st: &mut AppState) {
    if st.lockout_ms > 0 || st.busy {
        return;
    }
    if st.pin_len == 0 {
        st.status_msg = match st.purpose {
            PinPurpose::RekeyActive => "Enter a new PIN before continuing.".into(),
            PinPurpose::RekeyConfirm => "Re-enter the new PIN to confirm.".into(),
            _ => "Enter your PIN first.".into(),
        };
        st.status_is_err = true;
        return;
    }

    match st.purpose {
        PinPurpose::InitMain => {
            if st.pin_len < MIN_NEW_PIN_LEN {
                st.status_msg = format!("Use at least {MIN_NEW_PIN_LEN} characters for Main PIN.");
                st.status_is_err = true;
                return;
            }
            let Ok(mut copy) = PinnedBuffer::new(st.pin_len) else {
                st.status_msg = "Could not allocate secure PIN buffer.".into();
                st.status_is_err = true;
                return;
            };
            copy.as_mut_slice().copy_from_slice(&st.pin_buf.as_slice()[..st.pin_len]);
            st.init_main_buf = Some(copy);
            st.clear_pin();
            st.purpose = PinPurpose::InitDecoy;
            st.status_msg = format!("Step 2 of 2: Set Backup Profile PIN ({MIN_NEW_PIN_LEN}+ chars)");
            st.status_is_err = false;
            st.refresh_pads();
        }
        PinPurpose::InitDecoy => {
            if st.pin_len < MIN_NEW_PIN_LEN {
                st.status_msg = format!("Use at least {MIN_NEW_PIN_LEN} characters for Backup PIN.");
                st.status_is_err = true;
                return;
            }
            if st.init_main_buf.is_none() {
                st.purpose = PinPurpose::InitMain;
                st.status_msg = "Step 1 missing — enter Main PIN again.".into();
                st.status_is_err = true;
                return;
            }
            let Ok(mut decoy_copy) = PinnedBuffer::new(st.pin_len) else {
                st.status_msg = "Could not allocate secure PIN buffer.".into();
                st.status_is_err = true;
                return;
            };
            decoy_copy.as_mut_slice().copy_from_slice(&st.pin_buf.as_slice()[..st.pin_len]);
            let Some(main_buf) = st.init_main_buf.take() else { return };
            if main_buf.as_slice() == decoy_copy.as_slice() {
                st.init_main_buf = Some(main_buf);
                st.clear_pin();
                st.status_msg = "Both passcodes must differ.".into();
                st.status_is_err = true;
                return;
            }
            st.clear_pin();
            set_app_busy(st, true, 0);
            st.status_msg = "Creating workspace...".into();
            st.status_is_err = false;

            let vault_path = st.vault_path.clone();
            let slot_bytes = DEFAULT_SLOT_BYTES;
            let hwnd_val = st.hwnd as isize;
            let slot = st.job_result.clone();
            let epoch = st.job_epoch;
            std::thread::spawn(move || {
                let res = create_container(
                    &vault_path,
                    main_buf.as_slice(),
                    decoy_copy.as_slice(),
                    slot_bytes,
                    DEFAULT_ARGON_KIB,
                );
                drop(main_buf);
                drop(decoy_copy);
                push_job(&slot, epoch, JobOutcome::Init { res });
                unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
            });
        }
        PinPurpose::RekeyActive => {
            if st.pin_len < MIN_NEW_PIN_LEN {
                st.status_msg = format!("New passcode must be at least {MIN_NEW_PIN_LEN} characters.");
                st.status_is_err = true;
                return;
            }
            if st.session.is_none() {
                st.clear_pin();
                st.rekey_new_buf = None;
                st.purpose = PinPurpose::Unlock;
                st.status_msg = "Session closed — sign in again to change passcode.".into();
                st.status_is_err = true;
                return;
            }
            let Ok(mut new_pw) = PinnedBuffer::new(st.pin_len) else {
                st.status_msg = "Could not allocate secure PIN buffer.".into();
                st.status_is_err = true;
                return;
            };
            new_pw.as_mut_slice().copy_from_slice(&st.pin_buf.as_slice()[..st.pin_len]);
            st.rekey_new_buf = Some(new_pw);
            st.clear_pin();
            st.purpose = PinPurpose::RekeyConfirm;
            st.status_msg = "Step 2 of 2: Re-enter new PIN to confirm".into();
            st.status_is_err = false;
        }
        PinPurpose::RekeyConfirm => {
            if st.session.is_none() {
                st.clear_pin();
                st.rekey_new_buf = None;
                st.purpose = PinPurpose::Unlock;
                st.status_msg = "Session closed — sign in again to change passcode.".into();
                st.status_is_err = true;
                return;
            }
            let Some(new_pw) = st.rekey_new_buf.take() else {
                st.clear_pin();
                st.purpose = PinPurpose::RekeyActive;
                st.status_msg = format!("Step 1 of 2: Enter new PIN ({MIN_NEW_PIN_LEN}+ chars)");
                st.status_is_err = true;
                return;
            };
            if new_pw.as_slice() != &st.pin_buf.as_slice()[..st.pin_len] {
                st.clear_pin();
                st.rekey_new_buf = None;
                st.purpose = PinPurpose::RekeyActive;
                st.status_msg = "Passcodes did not match — try Step 1 again.".into();
                st.status_is_err = true;
                return;
            }
            st.clear_pin();
            let Some(ref sess) = st.session else { return };
            let salt = sess.container_salt;
            let argon_kib = sess.argon_kib;
            set_app_busy(st, true, 0);
            st.status_msg = "Updating passcode...".into();
            st.status_is_err = false;
            let hwnd_val = st.hwnd as isize;
            let slot = st.job_result.clone();
            let epoch = st.job_epoch;
            std::thread::spawn(move || {
                let res = crate::crypto::derive_master_key(
                    new_pw.as_slice(),
                    &salt,
                    argon_kib,
                    crate::container::DEFAULT_ARGON_T,
                    crate::container::DEFAULT_ARGON_P,
                )
                .and_then(|k| SplitKey::from_pinned(&k));
                drop(new_pw);
                push_job(&slot, epoch, JobOutcome::Rekey { res });
                unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
            });
        }
        PinPurpose::Unlock => {
            let Ok(mut copy) = PinnedBuffer::new(st.pin_len) else { return };
            copy.as_mut_slice().copy_from_slice(&st.pin_buf.as_slice()[..st.pin_len]);
            st.clear_pin();
            set_app_busy(st, true, 0);
            st.status_msg = "Opening workspace...".into();
            st.status_is_err = false;
            let instrumented = detect_instrumentation(st.baseline_text_sha.as_ref());
            let vault_path = st.vault_path.clone();
            let hwnd_val = st.hwnd as isize;
            let slot = st.job_result.clone();
            let epoch = st.job_epoch;

            std::thread::spawn(move || {
                let mut res = unlock_container(&vault_path, copy.as_slice(), DEFAULT_ARGON_KIB, true);
                drop(copy);
                if instrumented {
                    if let Ok(UnlockOutcome::Opened(ref sess)) = res {
                        if sess.has_audit_priv {
                            res = Ok(UnlockOutcome::Denied);
                        }
                    }
                }
                push_job(&slot, epoch, JobOutcome::Unlock { res, instrumented });
                unsafe { PostMessageW(hwnd_val as HWND, WM_APP_JOB_DONE, 0, 0) };
            });
        }
    }
}

fn refresh_folder_mode_cache(st: &mut AppState) {
    st.folder_mode_cache.clear();
    if let Some(ref sess) = st.session {
        for sf in &sess.sealed_folders {
            if sf.is_sealed {
                st.folder_mode_cache.insert(sf.id, sealed_folder_mode_label(sf));
            }
        }
    }
}

fn append_collision_note(base: String) -> String {
    match take_last_restore_collision_note() {
        Some(note) => format!("{base} · {note}"),
        None => base,
    }
}

fn finish_background_job(st: &mut AppState, epoch: u64, outcome: JobOutcome) {
    if epoch != st.job_epoch {
        return;
    }
    set_app_busy(st, false, 900);
    match outcome {
        JobOutcome::Init { res } => match res {
            Ok(_) => {
                st.screen = Screen::Locked;
                st.purpose = PinPurpose::Unlock;
                st.status_msg = "Workspace ready. Sign in to continue.".into();
                st.status_is_err = false;
                st.refresh_pads();
            }
            Err(e) => {
                st.purpose = PinPurpose::InitMain;
                st.status_msg = e;
                st.status_is_err = true;
            }
        },
        JobOutcome::Rekey { res } => {
            st.purpose = PinPurpose::Unlock;
            st.rekey_new_buf = None;
            match res {
                Ok(new_split) => {
                    if let Some(ref mut sess) = st.session {
                        let prev_key = std::mem::replace(&mut sess.slot_key, new_split);
                        match sess.save_container() {
                            Ok(_) => {
                                st.status_msg = "Passcode updated cleanly.".into();
                                st.status_is_err = false;
                            }
                            Err(e) => {
                                // Restore previous live key if persisting the updated container failed.
                                sess.slot_key = prev_key;
                                st.status_msg = e;
                                st.status_is_err = true;
                            }
                        }
                    } else {
                        st.status_msg = "Session closed before passcode could be saved.".into();
                        st.status_is_err = true;
                    }
                }
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
        JobOutcome::Unlock { res, instrumented } => {
            if instrumented {
                st.scram_to_locked("Denied.");
                show_ad_dialog(st.owner_hwnd());
                return;
            }
            match res {
                Ok(UnlockOutcome::Opened(mut sess)) => {
                    let is_main = sess.has_audit_priv;
                    if is_main {
                        let d_rep = reconcile_v3_lock_state(&mut sess);
                        let f_rep = reconcile_v3_file_lock_state(&mut sess);
                        if d_rep || f_rep {
                            let _ = sess.save_container();
                        }
                        let _ = sync_guard_index_from_session(&sess);
                        let _ = sync_fguard_from_session(&sess);
                        st.guard_hashes = load_guard_hashes();
                    }
                    st.fail_count = 0;
                    st.lockout_ms = 0;
                    st.app_unlocked = true;
                    st.session = Some(sess);
                    refresh_folder_mode_cache(st);
                    st.screen = Screen::Unlocked;
                    st.tab = if is_main { Tab::Folders } else { Tab::Files };
                    st.app_idle_ms = 0;
                    st.list_scroll = 0;
                    st.hover_idx = None;
                    st.clear_active_item();
                    if let Some(ref hud) = st.hud {
                        if hud.is_prompt_open() {
                            hud.hide_now();
                        }
                    }
                    // Signing into the FLOCK GUI inspects the workspace WITHOUT silently unlocking Shield.
                    // Explicit Unlock All / HUD / Explorer / Shield-tab actions unlock Shield instead.
                    let shield_note = if is_main && (st.shield.is_locked() || st.shield.is_locking()) {
                        " · Shield active"
                    } else if is_main && has_stale_shield_state_fast() {
                        st.shield.set_stale_hint(true);
                        " · Stale Shield locks"
                    } else {
                        ""
                    };
                    st.status_msg = if is_main {
                        format!("Workspace unlocked{shield_note}")
                    } else {
                        "Local notes synced".into()
                    };
                    st.status_is_err = false;
                    update_tray_tooltip(st);
                }
                Ok(UnlockOutcome::Denied) => {
                    st.fail_count += 1;
                    st.refresh_pads();
                    st.status_is_err = true;
                    if st.fail_count >= 4 {
                        st.lockout_ms = 10_000;
                        st.status_msg = "Too many attempts · wait 10s".into();
                    } else {
                        st.lockout_ms = 1_500;
                        st.status_msg = "Incorrect PIN".into();
                    }
                }
                Err(e) => {
                    st.status_msg = e;
                    st.status_is_err = true;
                }
            }
        }
        JobOutcome::FolderOp {
            session,
            msg,
            refresh_dir,
            open_explorer,
            hud_locked,
            hud_unlocked,
            explicit_unlock_hold,
        } => {
            if let Some(h) = explicit_unlock_hold {
                st.temp_explorer_peek = h && st.auto_relock_explorer;
                if st.temp_explorer_peek {
                    st.folder_idle_ms = 0;
                    st.unlock_grace_ms = 2500;
                    st.ever_seen_open_tab = false;
                }
            }
            if let Some(sess) = session {
                if st.app_unlocked || st.temp_explorer_peek {
                    st.session = Some(sess);
                    refresh_folder_mode_cache(st);
                }
            }
            if let Some(n) = hud_locked {
                if let Some(ref hud) = st.hud {
                    hud.complete_locking(n);
                }
            } else if let Some(n) = hud_unlocked {
                if let Some(ref hud) = st.hud {
                    hud.complete_unlocking(n);
                }
            } else if let Some(ref hud) = st.hud {
                hud.hide_if_busy();
            }
            let want_shield_lock = std::mem::take(&mut st.pending_sync_shield_lock);
            let want_shield_unlock = std::mem::take(&mut st.pending_sync_shield_unlock);
            let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
            let mut sync_tail = String::new();
            let mut sync_err = false;
            if msg.is_ok()
                && hud_locked.is_some()
                && want_shield_lock
                && st.shield.wants_lock()
            {
                match st.shield.start_bg_lock() {
                    Ok(()) if st.shield.is_busy() => sync_tail = " · Shield locking".into(),
                    Ok(()) => {}
                    Err(e) => {
                        sync_tail = format!(" · {e}");
                        sync_err = true;
                    }
                }
            } else if msg.is_ok()
                && hud_unlocked.is_some()
                && want_shield_unlock
                && (st.shield.wants_unlock() || has_stale_shield_state_fast())
            {
                if has_shield_pin() {
                    sync_tail = " · Shield PIN required".into();
                } else {
                    match st.shield.start_bg_unlock_with_trigger("ui_unlock_all") {
                        Ok(()) if st.shield.is_busy() => sync_tail = " · Shield unlocking".into(),
                        Ok(()) => {}
                        Err(e) => {
                            sync_tail = format!(" · Shield: {e}");
                            sync_err = true;
                        }
                    }
                }
            }
            if st.screen == Screen::Unlocked && is_main {
                match msg {
                    Ok(m) => {
                        st.status_msg = format!("{m}{sync_tail}");
                        st.status_is_err = sync_err;
                    }
                    Err(e) => {
                        let sh_tail = if st.shield.is_locked() {
                            " · Shield active"
                        } else if st.shield.is_locking() {
                            " · Shield locking"
                        } else {
                            ""
                        };
                        st.status_msg = format!("{e}{sh_tail}");
                        st.status_is_err = true;
                    }
                }
            } else if st.screen == Screen::Locked && msg.is_err() {
                st.status_msg = "Could not lock all items — sign in to retry.".into();
                st.status_is_err = true;
            }
            update_tray_tooltip(st);
            st.guard_hashes = load_guard_hashes();
            if !st.overlay_enabled && hud_locked.is_some() {
                spawn_close_explorer_windows(st.guard_hashes.clone());
            }
            if let Some(ref ov) = st.overlay {
                let open_entries = collect_temp_open_entries(st);
                ov.sync_explorer(st.overlay_enabled, &st.guard_hashes, &open_entries);
            }
            if let Some(ref dir) = refresh_dir {
                notify_explorer_dir(dir);
                if open_explorer {
                    let _ = Command::new(explorer_exe_path()).arg(dir).spawn();
                }
            }
        }
        JobOutcome::HudUnlock {
            res,
            unseal_res,
            unsealed_dirs,
            instrumented,
            locked_count,
            shield_only,
        } => {
            if instrumented {
                if let Some(ref hud) = st.hud {
                    hud.hide_now();
                }
                show_ad_dialog(st.owner_hwnd());
                return;
            }
            match res {
                Ok(UnlockOutcome::Opened(sess)) => {
                    if sess.has_audit_priv {
                        if shield_only {
                            if has_shield_pin() {
                                let msg_str = "Extra Shield PIN active — unlock inside Shield tab".to_string();
                                let viewing_main = st.app_unlocked
                                    && st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
                                if st.screen == Screen::Unlocked && viewing_main {
                                    st.tab = Tab::Shield;
                                    st.status_msg = msg_str.clone();
                                    st.status_is_err = true;
                                }
                                if let Some(ref hud) = st.hud {
                                    hud.show_prompt(1, Some(&msg_str), true);
                                }
                                return;
                            }
                            let s_res = st.shield.start_bg_unlock_with_trigger("hud_shield_only");
                            let (msg_str, is_err) = match s_res {
                                Ok(()) if st.shield.is_busy() => (
                                    format!("Unlocking Shield via {}...", st.shield_hotkey_cfg.display_label()),
                                    false,
                                ),
                                Ok(()) => ("Shield already unlocked".into(), false),
                                Err(e) => (e, true),
                            };
                            let viewing_main = st.app_unlocked && st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
                            if st.screen == Screen::Unlocked && viewing_main {
                                st.status_msg = msg_str.clone();
                                st.status_is_err = is_err;
                            }
                            if let Some(ref hud) = st.hud {
                                if !is_err {
                                    hud.set_shield_op(true);
                                    if !st.shield.is_busy() {
                                        hud.complete_unlocking(1);
                                    }
                                } else {
                                    hud.show_prompt(1, Some(&msg_str), true);
                                }
                            }
                            return;
                        }
                        if let Some(ref ov) = st.overlay {
                            ov.hide_immediately();
                        }
                        let unlock_ok = unseal_res.as_ref().map(|r| r.is_ok()).unwrap_or(false);
                        let mut shield_tail = String::new();
                        if unlock_ok
                            && st.shield_sync_with_vault
                            && (st.shield.wants_unlock() || has_stale_shield_state_fast())
                        {
                            if has_shield_pin() {
                                shield_tail = " · Shield PIN required".into();
                            } else {
                                match st.shield.start_bg_unlock_with_trigger("hud_unlock_all") {
                                    Ok(()) if st.shield.is_busy() => {
                                        shield_tail = " · Shield unlocking".into()
                                    }
                                    Ok(()) => {}
                                    Err(e) => shield_tail = format!(" · Shield: {e}"),
                                }
                            }
                        }
                        st.temp_explorer_peek = st.auto_relock_explorer && unlock_ok;
                        st.ever_seen_open_tab = false;
                        st.folder_idle_ms = 0;
                        st.unlock_grace_ms = if st.temp_explorer_peek { 2500 } else { 0 };
                        let viewing_main = st.app_unlocked && st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
                        if viewing_main || st.temp_explorer_peek {
                            st.session = Some(sess);
                            refresh_folder_mode_cache(st);
                        }
                        let (cnt, msg_str, is_err) = match unseal_res {
                            Some(Ok((dc, dfiles, fc, _))) => (
                                dc.saturating_add(fc).max(1),
                                append_collision_note(format!(
                                    "Unlocked {dc} dir(s) ({dfiles} files), {fc} file(s) via {}{shield_tail}",
                                    st.hotkey_cfg.display_label()
                                )),
                                false,
                            ),
                            Some(Err(e)) => (0, e, true),
                            None => (1, "Unlocked".into(), false),
                        };
                        if st.screen == Screen::Unlocked && viewing_main {
                            st.status_msg = msg_str.clone();
                            st.status_is_err = is_err;
                        }
                        if let Some(ref hud) = st.hud {
                            if !is_err {
                                hud.set_shield_op(false);
                                hud.complete_unlocking(cnt);
                            } else {
                                hud.show_prompt(locked_count, Some(&msg_str), shield_only);
                            }
                        }
                        update_tray_tooltip(st);
                        st.guard_hashes = load_guard_hashes();
                        let mut refresh_list = Vec::with_capacity(unsealed_dirs.len());
                        for d in &unsealed_dirs {
                            notify_explorer_dir(d);
                            refresh_list.push((d.to_string_lossy().to_string(), 0isize));
                        }
                        spawn_refresh_explorer_windows(refresh_list);
                    } else {
                        let err = "Incorrect passcode — try again";
                        if let Some(ref hud) = st.hud {
                            hud.show_prompt(locked_count, Some(err), shield_only);
                        }
                    }
                }
                Ok(UnlockOutcome::Denied) => {
                    let pen = persistent_lockout_secs_remaining();
                    let err = if pen > 0 {
                        format!("Wrong passcode · wait {pen}s")
                    } else {
                        "Incorrect passcode — try again".into()
                    };
                    if let Some(ref hud) = st.hud {
                        hud.show_prompt(locked_count, Some(&err), shield_only);
                    }
                }
                Err(e) => {
                    if let Some(ref hud) = st.hud {
                        hud.show_prompt(locked_count, Some(&e), shield_only);
                    }
                }
            }
        }
    }
}

// ============================================================================
// GDI+ Light Frosted Pearl Liquid-Glass UI Renderer (440 x 660)
// ============================================================================
fn paint_app(st: &mut AppState, c: &Canvas, w: i32, h: i32) {
    st.hits.clear();
    let phase = (st.anim_tick as f32) * 0.04;
    c.draw_liquid_background_phase(w, h, phase);

    match st.screen {
        Screen::Locked => paint_locked_or_init(st, c, w, h, false),
        Screen::InitVault => paint_locked_or_init(st, c, w, h, true),
        Screen::Unlocked => paint_unlocked(st, c, w, h),
    }
}

fn paint_locked_or_init(st: &mut AppState, c: &Canvas, w: i32, h: i32, is_init: bool) {
    let m = 18;
    let cw = (w - m * 2).max(340);
    let ch = (h - m * 2).max(540);
    let cx = (w - cw) / 2;
    let cy = (h - ch) / 2;
    let pulse = ((st.anim_tick as f32) * 0.08).sin() * 0.5 + 0.5;
    let card_rc = rect(cx, cy, cx + cw, cy + ch);

    c.draw_soft_shadow(card_rc, 16.0, 10, 26);
    c.draw_glass_card(card_rc, 16.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, true);

    // Centered Neutral Workspace Emblem (preserves Flock Notes stealth)
    c.draw_workspace_emblem((cx + cw / 2) as f32, (cy + 52) as f32, 1.0, false, pulse);
    c.draw_text(
        st.fonts.f_hero,
        COL_TEXT,
        rect(cx + 20, cy + 82, cx + cw - 20, cy + 112),
        if is_init { "Flock Setup" } else { "Flock Notes" },
        1,
        1,
        true,
    );
    let sub = if is_init {
        format!("Configure primary & backup workspace PINs · v{APP_VERSION}")
    } else {
        format!("Local Markdown, Code Snippets & Notes · v{APP_VERSION}")
    };
    c.draw_text(st.fonts.f_small, COL_MUTED, rect(cx + 20, cy + 114, cx + cw - 20, cy + 134), &sub, 1, 1, true);

    if is_init && (st.purpose == PinPurpose::InitDecoy || st.vault_path.exists()) {
        push_btn(st, c, rect(cx + cw - 84, cy + 16, cx + cw - 16, cy + 46), "Back", COL_INSET_TOP, COL_BORDER, COL_MUTED, Action::CancelInit);
    } else if !is_init {
        push_btn(
            st,
            c,
            rect(cx + cw - 98, cy + 16, cx + cw - 16, cy + 46),
            if st.scramble_pad { "Random" } else { "Standard" },
            if st.scramble_pad { COL_AMBER_GLOW } else { COL_INSET_TOP },
            if st.scramble_pad { COL_AMBER_BORDER } else { COL_BORDER },
            if st.scramble_pad { COL_AMBER } else { COL_MUTED },
            Action::ToggleScramble,
        );
    }

    // Crisp status feedback line
    let st_col = if st.busy { COL_AMBER } else if st.status_is_err { COL_ROSE } else { COL_EMERALD };
    let st_text = if st.lockout_ms > 0 {
        format!("Please wait {}s...", (st.lockout_ms + 999) / 1000)
    } else {
        st.status_msg.clone()
    };
    c.draw_text(st.fonts.f_ui, st_col, rect(cx + 20, cy + 142, cx + cw - 20, cy + 166), &st_text, 1, 1, true);

    // PIN input field + Text/PIN mode toggle
    let box_rc = rect(cx + 20, cy + 174, cx + cw - 20, cy + 220);
    c.draw_glass_card(
        box_rc,
        12.0,
        COL_CARD_TOP,
        COL_INSET_TOP,
        if st.status_is_err { COL_ROSE_BORDER } else if st.pin_len > 0 { COL_EMERALD } else { COL_BORDER_STRONG },
        false,
    );
    let blink = if (st.anim_tick / 2) % 2 == 0 && !st.busy { "|" } else { "" };
    let dots = if st.pin_len == 0 {
        format!("Enter workspace PIN... {blink}")
    } else {
        let extra = if st.pin_len > 14 { "+" } else { "" };
        format!("{}{extra}{blink}", "● ".repeat(st.pin_len.min(14)))
    };
    c.draw_text(
        if st.pin_len == 0 { st.fonts.f_ui } else { st.fonts.f_title },
        if st.pin_len == 0 { COL_SUBTLE } else { COL_EMERALD },
        rect(box_rc.left + 14, box_rc.top, box_rc.right - 92, box_rc.bottom),
        &dots,
        0,
        1,
        true,
    );
    push_btn(
        st,
        c,
        rect(box_rc.right - 84, box_rc.top + 6, box_rc.right - 6, box_rc.bottom - 6),
        if st.pad_mode == PadMode::Pin { "Text" } else { "PIN" },
        COL_INSET_TOP,
        COL_BORDER,
        COL_TEXT,
        Action::PadToggleMode,
    );

    // Keypad grid cleanly spaced inside card
    let pad_y = cy + 234;
    let pad_avail_h = (cy + ch - 78 - pad_y).max(190);
    paint_mouse_pad(st, c, cx + 20, pad_y, cw - 40, pad_avail_h);

    let submit_label = if st.busy {
        "Opening..."
    } else {
        match st.purpose {
            PinPurpose::InitMain => "Next",
            PinPurpose::InitDecoy => "Create Workspace",
            _ => "Open Workspace",
        }
    };
    push_btn(
        st,
        c,
        rect(cx + 20, cy + ch - 64, cx + cw - 20, cy + ch - 18),
        submit_label,
        if st.busy { COL_INSET_TOP } else { COL_EMERALD_FILL_TOP },
        if st.busy { COL_AMBER_BORDER } else { COL_EMERALD },
        if st.busy { COL_MUTED } else { COL_WHITE },
        Action::SubmitPin,
    );
}

fn paint_mouse_pad(st: &mut AppState, c: &Canvas, x: i32, y: i32, width: i32, avail_h: i32) {
    if st.pad_mode == PadMode::Pin {
        let cols = 3;
        let gap = 9;
        let bw = (width - gap * (cols - 1)) / cols;
        let bh = ((avail_h - gap * 3) / 4).clamp(46, 68);
        let pad_total_h = bh * 4 + gap * 3;
        let pad_y0 = y + ((avail_h - pad_total_h) / 2).max(0);
        for r in 0..4 {
            for col in 0..3 {
                let bx = x + col * (bw + gap);
                let by = pad_y0 + r * (bh + gap);
                let rc = rect(bx, by, bx + bw, by + bh);
                match (r, col) {
                    (3, 0) => push_btn(st, c, rc, "Clear", COL_INSET_TOP, COL_BORDER, COL_AMBER, Action::PadClear),
                    (3, 1) => {
                        let ch = st.digits_layout[9];
                        push_btn(st, c, rc, &String::from(ch as char), COL_CARD_TOP, COL_BORDER, COL_TEXT, Action::PadChar(ch));
                    }
                    (3, 2) => {
                        push_btn(st, c, rc, "", COL_INSET_TOP, COL_BORDER, COL_ROSE, Action::PadBackspace);
                        c.draw_backspace_icon(rc, COL_ROSE);
                    }
                    _ => {
                        let idx = (r * 3 + col) as usize;
                        let ch = st.digits_layout[idx];
                        push_btn(st, c, rc, &String::from(ch as char), COL_CARD_TOP, COL_BORDER, COL_TEXT, Action::PadChar(ch));
                    }
                }
            }
        }
    } else {
        let cols = 7;
        let gap = 5;
        let bw = (width - gap * (cols - 1)) / cols;
        let bh = ((avail_h - gap * 6) / 7).clamp(26, 36);
        for idx in 0..st.pass_layout.len().min(42) {
            let r = idx / 7;
            let col = idx % 7;
            let bx = x + (col as i32) * (bw + gap);
            let by = y + (r as i32) * (bh + gap);
            let raw = st.pass_layout[idx];
            let shown = if st.pad_shift && raw.is_ascii_lowercase() {
                raw.to_ascii_uppercase()
            } else {
                raw
            };
            push_btn(st, c, rect(bx, by, bx + bw, by + bh), &String::from(shown as char), COL_CARD_TOP, COL_BORDER, COL_TEXT, Action::PadChar(raw));
        }
        let ry = y + 6 * (bh + gap);
        let q = (width - gap * 3) / 4;
        push_btn(st, c, rect(x, ry, x + q, ry + bh), if st.pad_shift { "SHIFT" } else { "Shift" }, if st.pad_shift { COL_EMERALD_FILL_TOP } else { COL_INSET_TOP }, COL_BORDER, if st.pad_shift { COL_WHITE } else { COL_TEXT }, Action::PadToggleShift);
        push_btn(st, c, rect(x + q + gap, ry, x + 2 * q + gap, ry + bh), "Space", COL_INSET_TOP, COL_BORDER, COL_TEXT, Action::PadChar(b' '));
        let bs_rc = rect(x + 2 * (q + gap), ry, x + 3 * q + 2 * gap, ry + bh);
        push_btn(st, c, bs_rc, "", COL_INSET_TOP, COL_BORDER, COL_ROSE, Action::PadBackspace);
        c.draw_backspace_icon(bs_rc, COL_ROSE);
        push_btn(st, c, rect(x + 3 * (q + gap), ry, x + width, ry + bh), "Clear", COL_INSET_TOP, COL_BORDER, COL_AMBER, Action::PadClear);
    }
}

fn paint_unlocked(st: &mut AppState, c: &Canvas, w: i32, h: i32) {
    let m = 14;
    let cw = w - m * 2;
    let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);

    // Top Header Bar (clean disguise kept in Decoy mode)
    c.draw_glass_card(rect(m, 10, m + cw, 58), 14.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, true);
    c.draw_workspace_emblem((m + 24) as f32, 34.0, 0.62, true, 0.5);
    c.draw_text(
        st.fonts.f_title,
        COL_TEXT,
        rect(m + 45, 13, m + 190, 38),
        "Flock Notes",
        0,
        1,
        true,
    );
    c.draw_text(
        st.fonts.f_small,
        COL_DIM,
        rect(m + 46, 36, m + 190, 52),
        &format!("v{APP_VERSION}"),
        0,
        1,
        true,
    );

    if is_main {
        push_btn(
            st,
            c,
            rect(m + cw - 122, 18, m + cw - 88, 50),
            "i",
            if st.show_about { COL_EMERALD_FILL_TOP } else { COL_INSET_TOP },
            if st.show_about { COL_EMERALD } else { COL_BORDER },
            if st.show_about { COL_WHITE } else { COL_SEALED_INK },
            Action::ToggleAbout,
        );
        push_btn(st, c, rect(m + cw - 82, 18, m + cw - 8, 50), "Sign Out", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::LockNow);
    } else {
        c.draw_pill_badge(
            rect(m + cw - 190, 22, m + cw - 94, 46),
            st.fonts.f_small,
            "Local Sync",
            COL_EMERALD,
            COL_EMERALD_GLOW,
            COL_EMERALD,
        );
        push_btn(st, c, rect(m + cw - 88, 18, m + cw - 8, 50), "Sign Out", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::LockNow);
    }

    if matches!(st.purpose, PinPurpose::RekeyActive | PinPurpose::RekeyConfirm) {
        let st_col = if st.busy { COL_AMBER } else if st.status_is_err { COL_ROSE } else { COL_EMERALD };
        c.draw_dot((m + 8) as f32, 74.0, 3.5, st_col);
        c.draw_text(st.fonts.f_small, st_col, rect(m + 18, 64, m + cw - 6, 84), &st.status_msg, 0, 1, true);
        paint_rekey_sheet(st, c, w, h);
        return;
    }

    // Persistent Post-Login Status Bar (MAIN MODE ONLY — hidden in Decoy so "Notes" disguise holds)
    let body_top = if is_main {
        let sb_top = 64;
        let sb_bot = 114;
        let sb = rect(m, sb_top, m + cw, sb_bot);
        let (du, dl) = folder_lock_counts(st);
        let (fu, fl) = file_lock_counts(st);
        let sh_locked = st.shield.is_locked();
        let sh_partial = matches!(st.shield.phase, crate::shield_ui::ShieldPhase::Partial { .. });
        let sh_repair = st.shield.needs_repair();
        let is_busy = st.busy || st.shield.is_busy();
        let any_open = du + fu > 0 || !sh_locked;
        let any_locked = dl + fl > 0 || sh_locked;

        let (pill, p_fg, p_bg, brd) = if sh_repair || sh_partial {
            ("Needs repair", COL_AMBER, COL_AMBER_GLOW, COL_AMBER_BORDER)
        } else if is_busy {
            ("Working…", COL_AMBER, COL_AMBER_GLOW, COL_AMBER_BORDER)
        } else if any_locked && !any_open {
            ("All locked", COL_SEALED_INK, COL_SEALED_GLOW, COL_SKY)
        } else if any_locked && any_open {
            ("Partly locked", COL_AMBER, COL_AMBER_GLOW, COL_AMBER_BORDER)
        } else {
            ("Unlocked", COL_EMERALD, COL_EMERALD_GLOW, COL_EMERALD)
        };
        c.draw_glass_card(sb, 12.0, COL_CARD_TOP, COL_CARD_BOT, brd, false);
        c.draw_pill_badge(rect(sb.left + 8, sb.top + 6, sb.left + 104, sb.top + 26), st.fonts.f_small, pill, p_fg, p_bg, p_fg);

        let auto_lbl = if st.auto_relock_explorer {
            let lim = st.session.as_ref().map(|s| s.autolock_secs).unwrap_or(DEFAULT_AUTOLOCK_SECS);
            format!("Auto {lim}s")
        } else {
            "Manual".into()
        };
        c.draw_text(
            st.fonts.f_small,
            COL_DIM,
            rect(sb.left + 110, sb.top + 6, sb.right - 156, sb.top + 26),
            &auto_lbl,
            0,
            1,
            true,
        );

        let summary_line = if st.status_is_err {
            st.status_msg.clone()
        } else if st.busy {
            let live = st.prog.live_status();
            let pct = if live.finished { 100 } else { ((st.busy_disp_frac.max(live.frac).clamp(0.0, 0.99)) * 100.0).floor() as u32 };
            format!("{} {pct}%", st.status_msg.trim_end_matches("..."))
        } else if sh_repair {
            "Leftover blocking settings — click Fix".into()
        } else if sh_partial {
            st.shield.last_warnings.first().cloned().unwrap_or_else(|| "One blocking layer had a warning".into())
        } else {
            let item_txt = if du + dl + fu + fl == 0 {
                "No folders/files yet".to_string()
            } else {
                format!("{} open · {} locked", du + fu, dl + fl)
            };
            let blk_txt = if sh_locked { "blocking on" } else { "blocking off" };
            format!("{item_txt} · {blk_txt}")
        };
        let s_col = if st.status_is_err { COL_ROSE } else { COL_MUTED };
        c.draw_text(st.fonts.f_small, s_col, rect(sb.left + 10, sb.top + 27, sb.right - 156, sb.bottom - 5), &summary_line, 0, 1, true);

        if sh_repair || sh_partial {
            push_btn(st, c, rect(sb.right - 148, sb.top + 8, sb.right - 8, sb.bottom - 8), "Fix", COL_AMBER, COL_AMBER_BORDER, COL_WHITE, Action::FixShieldRepair);
        } else if is_busy {
            let bar_rc = rect(sb.right - 148, sb.top + 22, sb.right - 10, sb.top + 28);
            let live = st.prog.live_status();
            let el_ms = st.busy_started.map(|t| t.elapsed().as_millis().min(u32::MAX as u128) as u32).unwrap_or(0);
            c.draw_progress_bar(bar_rc, 3.0, st.busy_disp_frac.max(live.frac).clamp(0.05, 1.0), el_ms, COL_SKY, COL_EMERALD_FILL_TOP, COL_EMERALD);
        } else if any_open {
            push_btn(st, c, rect(sb.right - 148, sb.top + 8, sb.right - 8, sb.bottom - 8), "Lock everything", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::LockEverything);
        } else {
            c.draw_pill_badge(rect(sb.right - 142, sb.top + 11, sb.right - 10, sb.bottom - 11), st.fonts.f_small, "All locked", COL_SEALED_INK, COL_SEALED_GLOW, COL_SKY);
        }
        120
    } else {
        let st_col = if st.busy { COL_AMBER } else if st.status_is_err { COL_ROSE } else { COL_EMERALD };
        c.draw_dot((m + 8) as f32, 74.0, 3.5, st_col);
        c.draw_text(st.fonts.f_small, st_col, rect(m + 18, 64, m + cw - 6, 84), &st.status_msg, 0, 1, true);
        88
    };

    // Bottom Dock: 3 plain tabs in Main (Private | Blocked | Settings); 3 disguised tabs in Decoy
    let nav_y = h - 58;
    c.draw_glass_card(rect(m, nav_y, m + cw, h - 10), 14.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, true);
    let tabs_vec: Vec<(Tab, &str)> = if is_main {
        vec![
            (Tab::Folders, "Private"),
            (Tab::Shield, "Blocked"),
            (Tab::Settings, "Settings"),
        ]
    } else {
        vec![
            (Tab::Files, "All Notes"),
            (Tab::Folders, "Snippets"),
            (Tab::Settings, "Preferences"),
        ]
    };
    let n_tabs = tabs_vec.len() as i32;
    let nav_w = (cw - 6 * (n_tabs + 1)) / n_tabs;
    for (i, (t, lbl)) in tabs_vec.iter().enumerate() {
        let bx = m + 6 + (i as i32) * (nav_w + 6);
        let act = if is_main && *t == Tab::Folders {
            matches!(st.tab, Tab::Folders | Tab::Files)
        } else {
            st.tab == *t
        };
        push_btn(
            st,
            c,
            rect(bx, nav_y + 6, bx + nav_w, h - 16),
            lbl,
            if act { COL_EMERALD_FILL_TOP } else { COL_INSET_TOP },
            if act { COL_EMERALD } else { COL_BORDER },
            if act { COL_WHITE } else { COL_TEXT },
            Action::SelectTab(*t),
        );
    }

    let body_rc = rect(m, body_top, m + cw, nav_y - 8);
    if is_main && st.show_about {
        paint_about_panel(st, c, body_rc);
    } else {
        match st.tab {
            Tab::Folders | Tab::Files if is_main => paint_private_tab(st, c, body_rc),
            Tab::Folders => paint_decoy_snippets_tab(st, c, body_rc),
            Tab::Files => paint_files_tab(st, c, body_rc),
            Tab::Shield if is_main => {
                let mut sh_hits = Vec::new();
                paint_shield_tab(&mut st.shield, c, &st.fonts, body_rc, &mut sh_hits);
                for (hr, ha) in sh_hits {
                    st.hits.push(HitTarget { rect: hr, action: Action::ShieldAct(ha) });
                }
            }
            Tab::Shield => paint_files_tab(st, c, body_rc),
            Tab::Settings => paint_settings_tab(st, c, body_rc),
        }
    }

    if is_main && st.hotkey_modal {
        st.hits.clear();
        let mut hk_hits = Vec::new();
        let modal_title = match st.hotkey_modal_target {
            HotkeyModalTarget::Vault if st.shield_sync_with_vault => "Lock everything shortcut",
            HotkeyModalTarget::Vault => "Private items shortcut",
            HotkeyModalTarget::Shield => "Blocking shortcut",
        };
        paint_hotkey_modal(modal_title, st.hotkey_draft, st.hotkey_err.as_deref(), c, &st.fonts, w, h, &mut hk_hits);
        for (hr, ha) in hk_hits {
            st.hits.push(HitTarget { rect: hr, action: Action::HotkeyModalAct(ha) });
        }
    }
}

fn paint_about_panel(st: &mut AppState, c: &Canvas, rc: RECT) {
    c.draw_glass_card(rc, 16.0, COL_CARD_TOP, COL_CARD_BOT, COL_EMERALD, true);
    c.draw_text(
        st.fonts.f_bold,
        COL_TEXT,
        rect(rc.left + 16, rc.top + 12, rc.right - 96, rc.top + 38),
        &format!("ABOUT FLOCK v{APP_VERSION} · TIMINGS & SECURITY"),
        0,
        1,
        true,
    );
    push_btn(
        st,
        c,
        rect(rc.right - 88, rc.top + 10, rc.right - 14, rc.top + 40),
        "Close",
        COL_INSET_TOP,
        COL_BORDER,
        COL_MUTED,
        Action::ToggleAbout,
    );

    let (cores, avail_mb, tot_mb, _tier) = system_perf_profile();
    let hw_line = format!(
        "{cores} CPU threads · {avail_mb}/{tot_mb} MB free · Encrypt large: {}",
        if st.harder_encryption { "ON" } else { "OFF" }
    );
    let hw_rc = rect(rc.left + 14, rc.top + 46, rc.right - 14, rc.top + 92);
    c.draw_glass_card(hw_rc, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
    c.draw_dot((hw_rc.left + 12) as f32, (hw_rc.top + 15) as f32, 3.5, COL_EMERALD);
    c.draw_text(
        st.fonts.f_bold,
        COL_TEXT,
        rect(hw_rc.left + 22, hw_rc.top + 4, hw_rc.right - 12, hw_rc.top + 24),
        &hw_line,
        0,
        1,
        true,
    );
    c.draw_text(
        st.fonts.f_small,
        COL_SEALED_INK,
        rect(hw_rc.left + 12, hw_rc.top + 23, hw_rc.right - 12, hw_rc.bottom - 4),
        "Plain guide to protection modes, permissions & recovery",
        0,
        1,
        true,
    );

    let about_hk = format!("Press {} anywhere to lock or unlock everything", st.hotkey_cfg.display_label());
    let sections: [(&str, &str, &str, u32, u32); 6] = [
        (
            "LOCKED · ENCRYPTED",
            "Files & folders unreadable without your passcode",
            "All standalone files, smaller folders, and large folders when 'Encrypt large folders' is on use strong encryption.",
            COL_EMERALD,
            COL_EMERALD_GLOW,
        ),
        (
            "HIDDEN · NOT ENCRYPTED",
            "Fast hide for very large folders (weaker)",
            "When 'Encrypt large folders' is off, large folders are moved out of sight quickly without encryption. Turn it on for full protection.",
            COL_AMBER,
            COL_AMBER_GLOW,
        ),
        (
            "APP & SITE BLOCKING",
            "Closes selected apps and blocks websites & alerts",
            "Leaves multi-tab work windows open. Windows asks for admin permission once when turning blocking on or off.",
            COL_SEALED_INK,
            COL_SEALED_GLOW,
        ),
        (
            "FORGOT PIN?",
            "There is no reset or backdoor",
            "Encrypted vaults cannot be opened without your passcode. Keep your passcode safe, and keep backups of important files.",
            COL_ROSE,
            COL_ROSE_GLOW,
        ),
        (
            "ONEDRIVE & PHOTOS",
            "Cloud copies stay visible in OneDrive",
            "Private photos work best in a local folder outside OneDrive and Pictures so Gallery and cloud history don't keep previews.",
            COL_AMBER,
            COL_AMBER_GLOW,
        ),
        (
            "SHORTCUT KEY",
            about_hk.as_str(),
            "You can change the shortcut in Settings → General. Extra presses while locking or unlocking are safely ignored.",
            COL_MUTED,
            COL_INSET_BOT,
        ),
    ];

    let list_top = rc.top + 100;
    let footer_h = 38;
    let card_h = 94;
    let gap = 8;
    let max_cards = ((rc.bottom - list_top - footer_h) / (card_h + gap)).max(1) as usize;
    let max_scroll = sections.len().saturating_sub(max_cards);
    if st.about_scroll > max_scroll {
        st.about_scroll = max_scroll;
    }

    let mut y = list_top;
    for (badge, headline, detail, accent, tint) in sections.iter().skip(st.about_scroll).take(max_cards) {
        let card = rect(rc.left + 14, y, rc.right - 14, y + card_h);
        c.draw_glass_card(card, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
        c.draw_pill_badge(
            rect(card.left + 10, card.top + 8, (card.left + 250).min(card.right - 10), card.top + 26),
            st.fonts.f_small,
            badge,
            *accent,
            *tint,
            *accent,
        );
        c.draw_text(
            st.fonts.f_bold,
            COL_TEXT,
            rect(card.left + 10, card.top + 29, card.right - 10, card.top + 48),
            headline,
            0,
            1,
            true,
        );
        c.draw_text(
            st.fonts.f_small,
            COL_MUTED,
            rect(card.left + 10, card.top + 49, card.right - 10, card.bottom - 5),
            detail,
            0,
            0,
            false,
        );
        y += card_h + gap;
    }

    let fy = rc.bottom - 34;
    let show_end = (st.about_scroll + max_cards).min(sections.len());
    c.draw_text(
        st.fonts.f_small,
        COL_DIM,
        rect(rc.left + 16, fy, rc.right - 140, rc.bottom - 6),
        &format!("Scroll / Wheel: {}-{} of {} · Esc closes", st.about_scroll + 1, show_end, sections.len()),
        0,
        1,
        true,
    );
    if st.about_scroll > 0 {
        push_btn(st, c, rect(rc.right - 134, fy + 1, rc.right - 76, rc.bottom - 7), "Prev", COL_INSET_TOP, COL_BORDER, COL_TEXT, Action::AboutScroll(-1));
    }
    if show_end < sections.len() {
        push_btn(st, c, rect(rc.right - 72, fy + 1, rc.right - 14, rc.bottom - 7), "Next", COL_INSET_TOP, COL_BORDER, COL_TEXT, Action::AboutScroll(1));
    }
}

fn paint_decoy_snippets_tab(st: &mut AppState, c: &Canvas, rc: RECT) {
    c.draw_text(
        st.fonts.f_bold,
        COL_TEXT,
        rect(rc.left + 2, rc.top + 2, rc.right - 2, rc.top + 24),
        "QUICK REFERENCE SNIPPETS",
        0,
        1,
        true,
    );
    let items: Vec<(u64, String, u32)> = st
        .session
        .as_ref()
        .map(|s| s.items.iter().map(|i| (i.id, i.name.clone(), i.plain_len)).collect())
        .unwrap_or_default();
    if items.is_empty() {
        let empty_rc = rect(rc.left, rc.top + 30, rc.right, rc.bottom);
        c.draw_glass_card(empty_rc, 14.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, false);
        c.draw_text(st.fonts.f_ui, COL_MUTED, empty_rc, "No saved snippets yet.\r\nUse '+ Note' in All Notes to add one.", 1, 1, false);
        return;
    }
    let mut y = rc.top + 30;
    let card_h = 68;
    let max_cards = ((rc.bottom - y - 34) / (card_h + 8)).max(1) as usize;
    if st.list_scroll >= items.len() {
        st.list_scroll = items.len().saturating_sub(1);
    }
    for (id, name, sz) in items.iter().skip(st.list_scroll).take(max_cards) {
        let card = rect(rc.left, y, rc.right, y + card_h);
        let hovered = st.hover_idx == Some(st.hits.len());
        let (ext, col, bg) = if name.ends_with(".rs") {
            ("RUST", COL_AMBER, COL_AMBER_GLOW)
        } else if name.ends_with(".json") {
            ("JSON", COL_SEALED_INK, COL_SEALED_GLOW)
        } else if name.ends_with(".ps1") {
            ("PS1", COL_SEALED_INK, COL_SEALED_GLOW)
        } else {
            (if name.ends_with(".md") { "MD" } else { "DOC" }, COL_EMERALD, COL_EMERALD_GLOW)
        };
        c.draw_glass_card(
            card,
            12.0,
            if hovered { COL_HOVER_TOP } else { COL_CARD_TOP },
            if hovered { COL_HOVER_BOT } else { COL_CARD_BOT },
            if hovered { COL_EMERALD } else { COL_BORDER },
            true,
        );
        c.draw_pill_badge(rect(card.left + 12, card.top + 11, card.left + 68, card.top + 33), st.fonts.f_small, ext, col, bg, col);
        c.draw_text(st.fonts.f_bold, COL_TEXT, rect(card.left + 78, card.top + 10, card.right - 76, card.top + 34), name, 0, 1, true);
        c.draw_text(st.fonts.f_small, COL_DIM, rect(card.left + 14, card.top + 38, card.right - 14, card.top + 58), &format!("{sz} B · Click to view or edit"), 0, 1, true);
        st.hits.push(HitTarget { rect: card, action: Action::SelectItem(*id) });
        y += card_h + 8;
    }
    if items.len() > max_cards {
        let py = rc.bottom - 30;
        push_btn(st, c, rect(rc.left, py, rc.left + 98, py + 26), "▲ Up", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(-1));
        push_btn(st, c, rect(rc.left + 106, py, rc.left + 204, py + 26), "▼ Down", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(1));
    }
}

fn folder_lock_counts(st: &AppState) -> (usize, usize) {
    let Some(ref sess) = st.session else {
        return (0, 0);
    };
    let unlocked = sess.sealed_folders.iter().filter(|f| !f.is_sealed).count();
    let locked = sess.sealed_folders.iter().filter(|f| f.is_sealed).count();
    (unlocked, locked)
}

fn file_lock_counts(st: &AppState) -> (usize, usize) {
    let Some(ref sess) = st.session else {
        return (0, 0);
    };
    let unlocked = sess
        .sealed_files
        .iter()
        .filter(|f| !f.is_sealed && Path::new(&f.file_path).exists())
        .count();
    let locked = sess.sealed_files.iter().filter(|f| f.is_sealed).count();
    (unlocked, locked)
}

fn combined_lock_counts(st: &AppState) -> (usize, usize) {
    let (du, dl) = folder_lock_counts(st);
    let (fu, fl) = file_lock_counts(st);
    (du + fu, dl + fl)
}

fn paint_batch_action_bar(
    st: &mut AppState,
    c: &Canvas,
    rc: RECT,
    add_label: &str,
    add_short: &str,
    lock_label: &str,
    unlock_label: &str,
    busy_label: &str,
    add_act: Action,
    lock_act: Action,
    unlock_act: Action,
    has_unlocked: bool,
    has_locked: bool,
) -> i32 {
    let w = rc.right - rc.left;
    let gap = 6;
    if st.busy {
        let live = st.prog.live_status();
        let disp = st.busy_disp_frac.max(live.frac).clamp(0.02, 1.0);
        let pct = if live.finished { 100 } else { ((disp * 100.0).floor() as u32).min(99) };
        let tot_files = live.files_total;
        let done_files = live.files_done.min(tot_files);
        let counts = if tot_files > 1 {
            format!(" ({done_files}/{tot_files})")
        } else {
            String::new()
        };
        let started = *st.busy_started.get_or_insert_with(std::time::Instant::now);
        let el_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        let eta_s = if pct < 99 {
            live.eta_secs.map(|e| format!(" ~{}", format_eta_compact(e))).unwrap_or_default()
        } else {
            String::new()
        };
        let lbl = format!("{busy_label} {pct}%{counts}{eta_s}");
        push_btn(
            st,
            c,
            rect(rc.left, rc.top, rc.right, rc.top + 42),
            &lbl,
            COL_AMBER,
            COL_AMBER,
            COL_WHITE,
            add_act,
        );
        let bar_rc = rect(rc.left, rc.top + 46, rc.right, rc.top + 52);
        c.draw_progress_bar(bar_rc, 3.0, disp, el_ms, COL_SKY, COL_EMERALD_FILL_TOP, COL_EMERALD);
        return rc.top + 56;
    }

    if has_unlocked && has_locked {
        let bw_all = ((w - gap * 2) * 32 / 100).max(122);
        let bw_add = w - gap * 2 - bw_all * 2;
        push_btn(st, c, rect(rc.left, rc.top, rc.left + bw_add, rc.top + 42), add_short, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, add_act);
        let lx = rc.left + bw_add + gap;
        push_btn(st, c, rect(lx, rc.top, lx + bw_all, rc.top + 42), lock_label, COL_CARD_TOP, COL_AMBER_BORDER, COL_AMBER, lock_act);
        let ux = lx + bw_all + gap;
        push_btn(st, c, rect(ux, rc.top, rc.right, rc.top + 42), unlock_label, COL_SKY, COL_SEALED_INK, COL_WHITE, unlock_act);
    } else if has_unlocked {
        let bw_lock = (w * 38 / 100).max(134);
        let bw_add = w - gap - bw_lock;
        push_btn(st, c, rect(rc.left, rc.top, rc.left + bw_add, rc.top + 42), add_label, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, add_act);
        push_btn(st, c, rect(rc.left + bw_add + gap, rc.top, rc.right, rc.top + 42), lock_label, COL_CARD_TOP, COL_AMBER_BORDER, COL_AMBER, lock_act);
    } else if has_locked {
        let bw_un = (w * 38 / 100).max(134);
        let bw_add = w - gap - bw_un;
        push_btn(st, c, rect(rc.left, rc.top, rc.left + bw_add, rc.top + 42), add_label, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, add_act);
        push_btn(st, c, rect(rc.left + bw_add + gap, rc.top, rc.right, rc.top + 42), unlock_label, COL_SKY, COL_SEALED_INK, COL_WHITE, unlock_act);
    } else {
        push_btn(st, c, rect(rc.left, rc.top, rc.right, rc.top + 42), add_label, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, add_act);
    }

    // Cross-category combined control strip (non-truncated pill widths at 448px bar width)
    let (du, dl) = folder_lock_counts(st);
    let (fu, fl) = file_lock_counts(st);
    let has_dirs = du + dl > 0;
    let has_files = fu + fl > 0;
    let (tot_unlocked, tot_locked) = combined_lock_counts(st);
    if (has_dirs || has_files) && (tot_unlocked > 0 || tot_locked > 0) {
        let sy = rc.top + 48;
        let strip = rect(rc.left, sy, rc.right, sy + 34);
        c.draw_glass_card(strip, 10.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, false);
        c.draw_text(
            st.fonts.f_small,
            COL_MUTED,
            rect(strip.left + 12, sy, strip.right - 224, sy + 34),
            &format!(
                "All · {} {} · {} {}",
                du + dl,
                if du + dl == 1 { "dir" } else { "dirs" },
                fu + fl,
                if fu + fl == 1 { "file" } else { "files" },
            ),
            0,
            1,
            true,
        );
        if tot_unlocked > 0 && tot_locked > 0 {
            let bw = 102;
            push_btn(st, c, rect(strip.right - bw * 2 - 12, sy + 3, strip.right - bw - 16, sy + 31), "Lock All", COL_CARD_TOP, COL_AMBER_BORDER, COL_AMBER, Action::LockAllItems);
            push_btn(st, c, rect(strip.right - bw - 8, sy + 3, strip.right - 4, sy + 31), "Unlock All", COL_SKY, COL_SEALED_INK, COL_WHITE, Action::UnlockAllItems);
        } else if tot_unlocked > 0 {
            push_btn(st, c, rect(strip.right - 166, sy + 3, strip.right - 4, sy + 31), "Lock All Items", COL_CARD_TOP, COL_AMBER_BORDER, COL_AMBER, Action::LockAllItems);
        } else {
            push_btn(st, c, rect(strip.right - 166, sy + 3, strip.right - 4, sy + 31), "Unlock All Items", COL_SKY, COL_SEALED_INK, COL_WHITE, Action::UnlockAllItems);
        }
        return sy + 40;
    }

    rc.top + 50
}

fn paint_private_tab(st: &mut AppState, c: &Canvas, rc: RECT) {
    let w = rc.right - rc.left;
    let gap = 8;
    let half_w = (w - gap) / 2;

    // Clean 2-button add bar (no 4-tier lock soup; Lock everything lives in the status bar)
    push_btn(
        st,
        c,
        rect(rc.left, rc.top, rc.left + half_w, rc.top + 38),
        "+ Add Folder",
        COL_EMERALD_FILL_TOP,
        COL_EMERALD,
        COL_WHITE,
        Action::ProtectFolder,
    );
    push_btn(
        st,
        c,
        rect(rc.left + half_w + gap, rc.top, rc.right, rc.top + 38),
        "+ Add File",
        COL_CARD_TOP,
        COL_EMERALD,
        COL_EMERALD,
        Action::ProtectFiles,
    );

    let folders = st.session.as_ref().map(|s| s.sealed_folders.clone()).unwrap_or_default();
    let files = st.session.as_ref().map(|s| s.sealed_files.clone()).unwrap_or_default();
    let (du, dl) = folder_lock_counts(st);
    let (fu, fl) = file_lock_counts(st);
    let autolock = st.session.as_ref().map(|s| s.autolock_secs).unwrap_or(DEFAULT_AUTOLOCK_SECS);
    let rem = autolock.saturating_sub(st.folder_idle_ms / 1000);

    let body_top = rc.top + 46;
    if folders.is_empty() && files.is_empty() {
        let empty_rc = rect(rc.left, body_top, rc.right, rc.bottom);
        c.draw_glass_card(empty_rc, 14.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, false);
        c.draw_text(
            st.fonts.f_ui,
            COL_MUTED,
            rect(empty_rc.left + 26, empty_rc.top + 36, empty_rc.right - 26, empty_rc.bottom - 24),
            "Nothing private added yet.\r\n\r\nClick '+ Add Folder' or '+ Add File' above.\r\nUse 'Lock everything' at the top or Ctrl+Space ×5 anytime.",
            1,
            1,
            false,
        );
        return;
    }

    enum PrivRow {
        FolderHeader,
        FolderCard(usize),
        FileHeader,
        FileCard(usize),
    }
    let mut items: Vec<PrivRow> = Vec::new();
    if !folders.is_empty() {
        items.push(PrivRow::FolderHeader);
        for i in 0..folders.len() {
            items.push(PrivRow::FolderCard(i));
        }
    }
    if !files.is_empty() {
        items.push(PrivRow::FileHeader);
        for i in 0..files.len() {
            items.push(PrivRow::FileCard(i));
        }
    }

    let row_h = |r: &PrivRow| -> i32 {
        match r {
            PrivRow::FolderHeader | PrivRow::FileHeader => 28,
            PrivRow::FolderCard(_) | PrivRow::FileCard(_) => 82,
        }
    };
    let total_rows = items.len();
    if st.list_scroll >= total_rows {
        st.list_scroll = total_rows.saturating_sub(1);
    }

    let list_bot = rc.bottom - 28;
    let mut y = body_top;
    let mut drawn = 0usize;
    for row in items.iter().skip(st.list_scroll) {
        let rh = row_h(row);
        if y + rh > list_bot && drawn > 0 {
            break;
        }
        match *row {
            PrivRow::FolderHeader => {
                c.draw_text(
                    st.fonts.f_bold,
                    COL_TEXT,
                    rect(rc.left + 2, y + 2, rc.left + 160, y + 26),
                    &format!("FOLDERS ({})", folders.len()),
                    0,
                    1,
                    true,
                );
                let un_lbl = if st.confirm_unlock_dirs { "Confirm?" } else { "Unlock all" };
                let un_fg = if st.confirm_unlock_dirs { COL_WHITE } else { COL_SEALED_INK };
                let un_bg = if st.confirm_unlock_dirs { COL_AMBER } else { COL_CARD_TOP };
                let un_brd = if st.confirm_unlock_dirs { COL_AMBER_BORDER } else { COL_SKY };
                if du > 0 && dl > 0 {
                    push_btn(st, c, rect(rc.right - 168, y + 2, rc.right - 88, y + 24), "Lock all", COL_CARD_TOP, COL_AMBER_BORDER, COL_AMBER, Action::LockAllDirs);
                    push_btn(st, c, rect(rc.right - 82, y + 2, rc.right, y + 24), un_lbl, un_bg, un_brd, un_fg, Action::RequestUnlockAllDirs);
                } else if du > 0 {
                    push_btn(st, c, rect(rc.right - 84, y + 2, rc.right, y + 24), "Lock all", COL_CARD_TOP, COL_AMBER_BORDER, COL_AMBER, Action::LockAllDirs);
                } else if dl > 0 {
                    push_btn(st, c, rect(rc.right - 88, y + 2, rc.right, y + 24), un_lbl, un_bg, un_brd, un_fg, Action::RequestUnlockAllDirs);
                }
            }
            PrivRow::FolderCard(idx) => {
                let sf = &folders[idx];
                let mode = st.folder_mode_cache.get(&sf.id).copied().unwrap_or("AES-256");
                let is_unenc = sf.is_sealed && mode != "AES-256";
                let (dot_col, badge_txt, b_fg, b_bg, b_brd) = if !sf.is_sealed {
                    let lbl = if st.auto_relock_explorer && st.temp_explorer_peek {
                        format!("Open · {rem}s")
                    } else {
                        "Open".into()
                    };
                    (COL_EMERALD_FILL_TOP, lbl, COL_EMERALD, COL_EMERALD_GLOW, COL_EMERALD)
                } else if is_unenc {
                    (COL_AMBER_BORDER, "Hidden · not encrypted".into(), COL_AMBER, COL_AMBER_GLOW, COL_AMBER_BORDER)
                } else {
                    (COL_SKY, "Locked · encrypted".into(), COL_SEALED_INK, COL_SEALED_GLOW, COL_SKY)
                };
                let card = rect(rc.left, y, rc.right, y + rh);
                c.draw_glass_card(card, 11.0, COL_CARD_TOP, COL_CARD_BOT, if is_unenc { COL_AMBER_BORDER } else { COL_BORDER }, false);
                c.draw_dot((card.left + 14) as f32, (card.top + 18) as f32, 4.0, dot_col);
                let badge_w = if is_unenc { 148 } else if sf.is_sealed { 130 } else { 78 };
                c.draw_text(
                    st.fonts.f_bold,
                    COL_TEXT,
                    rect(card.left + 25, card.top + 6, card.right - badge_w - 16, card.top + 28),
                    &short_name(Path::new(&sf.folder_path)),
                    0,
                    1,
                    true,
                );
                c.draw_pill_badge(
                    rect(card.right - badge_w - 10, card.top + 8, card.right - 10, card.top + 28),
                    st.fonts.f_small,
                    &badge_txt,
                    b_fg,
                    b_bg,
                    b_brd,
                );
                let cloud_tag = if is_gallery_indexed_media_path(Path::new(&sf.folder_path)) {
                    " · OneDrive/Photos"
                } else {
                    ""
                };
                let sub = format!(
                    "{} · {} files{cloud_tag}",
                    fmt_size(sf.total_bytes),
                    sf.file_count,
                );
                c.draw_text(st.fonts.f_small, COL_DIM, rect(card.left + 12, card.top + 29, card.right - 12, card.top + 46), &sub, 0, 1, true);
                if sf.is_sealed {
                    let bw_u = (card.right - card.left - 30) * 62 / 100;
                    push_btn(st, c, rect(card.left + 10, card.top + 49, card.left + 10 + bw_u, card.top + 75), "Unlock", COL_SKY, COL_SEALED_INK, COL_WHITE, Action::ToggleFolderLock(idx));
                    push_btn(st, c, rect(card.left + 18 + bw_u, card.top + 49, card.right - 10, card.top + 75), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFolder(idx));
                } else {
                    let iw = card.right - card.left - 20;
                    let g3 = 6;
                    let bw3 = (iw - g3 * 2) / 3;
                    push_btn(st, c, rect(card.left + 10, card.top + 49, card.left + 10 + bw3, card.top + 75), "Open", COL_CARD_TOP, COL_EMERALD, COL_EMERALD, Action::OpenFolderExplorer(idx));
                    push_btn(st, c, rect(card.left + 10 + bw3 + g3, card.top + 49, card.left + 10 + 2 * bw3 + g3, card.top + 75), "Lock", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::ToggleFolderLock(idx));
                    push_btn(st, c, rect(card.left + 10 + 2 * (bw3 + g3), card.top + 49, card.right - 10, card.top + 75), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFolder(idx));
                }
            }
            PrivRow::FileHeader => {
                c.draw_text(
                    st.fonts.f_bold,
                    COL_TEXT,
                    rect(rc.left + 2, y + 2, rc.left + 160, y + 26),
                    &format!("FILES ({})", files.len()),
                    0,
                    1,
                    true,
                );
                let un_lbl = if st.confirm_unlock_files { "Confirm?" } else { "Unlock all" };
                let un_fg = if st.confirm_unlock_files { COL_WHITE } else { COL_SEALED_INK };
                let un_bg = if st.confirm_unlock_files { COL_AMBER } else { COL_CARD_TOP };
                let un_brd = if st.confirm_unlock_files { COL_AMBER_BORDER } else { COL_SKY };
                if fu > 0 && fl > 0 {
                    push_btn(st, c, rect(rc.right - 168, y + 2, rc.right - 88, y + 24), "Lock all", COL_CARD_TOP, COL_AMBER_BORDER, COL_AMBER, Action::LockAllFiles);
                    push_btn(st, c, rect(rc.right - 82, y + 2, rc.right, y + 24), un_lbl, un_bg, un_brd, un_fg, Action::RequestUnlockAllFiles);
                } else if fu > 0 {
                    push_btn(st, c, rect(rc.right - 84, y + 2, rc.right, y + 24), "Lock all", COL_CARD_TOP, COL_AMBER_BORDER, COL_AMBER, Action::LockAllFiles);
                } else if fl > 0 {
                    push_btn(st, c, rect(rc.right - 88, y + 2, rc.right, y + 24), un_lbl, un_bg, un_brd, un_fg, Action::RequestUnlockAllFiles);
                }
            }
            PrivRow::FileCard(idx) => {
                let sfi = &files[idx];
                let fp = Path::new(&sfi.file_path);
                let missing = !sfi.is_sealed && !fp.exists();
                let (dot_col, badge_txt, b_fg, b_bg, b_brd) = if missing {
                    (COL_ROSE, "Missing", COL_ROSE, COL_ROSE_GLOW, COL_ROSE_BORDER)
                } else if sfi.is_sealed {
                    (COL_SKY, "Locked · encrypted", COL_SEALED_INK, COL_SEALED_GLOW, COL_SKY)
                } else {
                    (COL_EMERALD_FILL_TOP, "Open", COL_EMERALD, COL_EMERALD_GLOW, COL_EMERALD)
                };
                let card = rect(rc.left, y, rc.right, y + rh);
                c.draw_glass_card(card, 11.0, COL_CARD_TOP, COL_CARD_BOT, if missing { COL_ROSE_BORDER } else { COL_BORDER }, false);
                c.draw_dot((card.left + 14) as f32, (card.top + 18) as f32, 4.0, dot_col);
                let badge_w = if sfi.is_sealed { 130 } else { 78 };
                c.draw_text(
                    st.fonts.f_bold,
                    COL_TEXT,
                    rect(card.left + 25, card.top + 6, card.right - badge_w - 16, card.top + 28),
                    &short_name(fp),
                    0,
                    1,
                    true,
                );
                c.draw_pill_badge(
                    rect(card.right - badge_w - 10, card.top + 8, card.right - 10, card.top + 28),
                    st.fonts.f_small,
                    badge_txt,
                    b_fg,
                    b_bg,
                    b_brd,
                );
                let parent_disp = fp.parent().map(|p| compact_path(p, 34)).unwrap_or_default();
                let sub = format!("{} · {parent_disp}", fmt_size(sfi.file_bytes));
                c.draw_text(st.fonts.f_small, COL_DIM, rect(card.left + 12, card.top + 29, card.right - 12, card.top + 46), &sub, 0, 1, true);
                if sfi.is_sealed {
                    let bw_u = (card.right - card.left - 30) * 62 / 100;
                    push_btn(st, c, rect(card.left + 10, card.top + 49, card.left + 10 + bw_u, card.top + 75), "Unlock", COL_SKY, COL_SEALED_INK, COL_WHITE, Action::ToggleFileLock(idx));
                    push_btn(st, c, rect(card.left + 18 + bw_u, card.top + 49, card.right - 10, card.top + 75), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFile(idx));
                } else {
                    let iw = card.right - card.left - 20;
                    let g3 = 6;
                    let bw3 = (iw - g3 * 2) / 3;
                    push_btn(st, c, rect(card.left + 10, card.top + 49, card.left + 10 + bw3, card.top + 75), "Show", COL_CARD_TOP, COL_EMERALD, COL_EMERALD, Action::OpenFileParent(idx));
                    push_btn(st, c, rect(card.left + 10 + bw3 + g3, card.top + 49, card.left + 10 + 2 * bw3 + g3, card.top + 75), "Lock", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::ToggleFileLock(idx));
                    push_btn(st, c, rect(card.left + 10 + 2 * (bw3 + g3), card.top + 49, card.right - 10, card.top + 75), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFile(idx));
                }
            }
        }
        y += rh + 7;
        drawn += 1;
    }

    let fy = rc.bottom - 24;
    if st.list_scroll > 0 || st.list_scroll + drawn < total_rows {
        let can_up = st.list_scroll > 0;
        let can_dn = st.list_scroll + drawn < total_rows;
        if can_up {
            push_btn(st, c, rect(rc.left, fy, rc.left + 80, fy + 22), "▲ Up", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(-1));
        }
        if can_dn {
            push_btn(st, c, rect(rc.left + 86, fy, rc.left + 166, fy + 22), "▼ Down", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(1));
        }
        c.draw_text(
            st.fonts.f_small,
            COL_DIM,
            rect(rc.left + 174, fy, rc.right, fy + 22),
            &format!("{}–{} of {} · scroll", st.list_scroll + 1, st.list_scroll + drawn, total_rows),
            2,
            1,
            true,
        );
    } else {
        c.draw_text(
            st.fonts.f_small,
            COL_DIM,
            rect(rc.left + 2, fy, rc.right, fy + 22),
            &format!("Shortcut: {} locks everything", st.hotkey_cfg.display_label()),
            0,
            1,
            true,
        );
    }
}

fn paint_folders_tab(st: &mut AppState, c: &Canvas, rc: RECT) {
    let (dir_unlocked, dir_locked) = folder_lock_counts(st);
    let list_top = paint_batch_action_bar(
        st,
        c,
        rc,
        "+ Protect Dir",
        "+ Protect Dir",
        "Lock All Dirs",
        "Unlock All Dirs",
        "Processing Dirs...",
        Action::ProtectFolder,
        Action::LockAllDirs,
        Action::UnlockAllDirs,
        dir_unlocked > 0,
        dir_locked > 0,
    );

    // Direct flat layout (zero outer container wrapper around item cards)
    c.draw_text(
        st.fonts.f_bold,
        COL_TEXT,
        rect(rc.left + 2, list_top + 2, rc.left + 220, list_top + 24),
        "GUARDED DIRECTORIES",
        0,
        1,
        true,
    );
    c.draw_text(
        st.fonts.f_small,
        COL_DIM,
        rect(rc.left + 224, list_top + 2, rc.right - 2, list_top + 24),
        &format!("{} toggles all", st.hotkey_cfg.display_label()),
        2,
        1,
        true,
    );

    let rows = st.session.as_ref().map(|s| s.sealed_folders.clone()).unwrap_or_default();
    let autolock = st.session.as_ref().map(|s| s.autolock_secs).unwrap_or(DEFAULT_AUTOLOCK_SECS);
    let rem = autolock.saturating_sub(st.folder_idle_ms / 1000);

    if rows.is_empty() {
        let empty_rc = rect(rc.left, list_top + 30, rc.right, rc.bottom);
        c.draw_glass_card(empty_rc, 14.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, false);
        c.draw_text(
            st.fonts.f_ui,
            COL_MUTED,
            rect(empty_rc.left + 28, empty_rc.top + 40, empty_rc.right - 28, empty_rc.bottom - 24),
            "No directories guarded yet.\r\n\r\nClick '+ Protect Directory' to guard Downloads or any project.\r\nAll items lock & unlock together on Ctrl+Space ×5 or Lock/Unlock All.",
            1,
            1,
            false,
        );
        return;
    }

    let body_top = list_top + 30;
    let card_h = 90;
    let gap = 8;
    let max_cards = ((rc.bottom - body_top - 32) / (card_h + gap)).max(1) as usize;
    if st.list_scroll >= rows.len() {
        st.list_scroll = rows.len().saturating_sub(1);
    }
    let mut ry = body_top;
    for (idx, sf) in rows.iter().skip(st.list_scroll).take(max_cards).enumerate() {
        let real_idx = idx + st.list_scroll;
        let is_strict = sf.is_sealed && !st.overlay_enabled;
        let card = rect(rc.left, ry, rc.right, ry + card_h);
        let brd = if is_strict { COL_ROSE_BORDER } else { COL_BORDER };
        c.draw_glass_card(card, 12.0, COL_CARD_TOP, COL_CARD_BOT, brd, true);
        c.draw_dot(
            (card.left + 16) as f32,
            (card.top + 20) as f32,
            4.5,
            if is_strict { COL_ROSE } else if sf.is_sealed { COL_SKY } else { COL_EMERALD_FILL_TOP },
        );

        let fname = short_name(Path::new(&sf.folder_path));
        c.draw_text(st.fonts.f_bold, COL_TEXT, rect(card.left + 28, card.top + 8, card.right - 118, card.top + 32), &fname, 0, 1, true);
        let badge_txt = if is_strict {
            "No Access".into()
        } else if sf.is_sealed {
            "Locked".into()
        } else if st.auto_relock_explorer && st.temp_explorer_peek {
            format!("Open · {rem}s")
        } else {
            "Unlocked".into()
        };
        c.draw_pill_badge(
            rect(card.right - 110, card.top + 9, card.right - 12, card.top + 31),
            st.fonts.f_small,
            &badge_txt,
            if is_strict { COL_ROSE } else if sf.is_sealed { COL_SEALED_INK } else { COL_EMERALD },
            if is_strict { COL_ROSE_GLOW } else if sf.is_sealed { COL_SEALED_GLOW } else { COL_EMERALD_GLOW },
            if is_strict { COL_ROSE_BORDER } else if sf.is_sealed { COL_SKY } else { COL_EMERALD },
        );

        let cloud_tag = if is_gallery_indexed_media_path(Path::new(&sf.folder_path)) {
            " · Photos/Cloud"
        } else {
            ""
        };
        let sub = if sf.is_sealed {
            let m_lbl = st.folder_mode_cache.get(&sf.id).copied().unwrap_or("AES-256");
            format!(
                "{} · {} files · {} · {m_lbl}{cloud_tag}",
                compact_path(Path::new(&sf.folder_path), if cloud_tag.is_empty() { 28 } else { 20 }),
                sf.file_count,
                fmt_size(sf.total_bytes)
            )
        } else {
            let (is_aes, est_s) = estimate_folder_lock_secs(
                Path::new(&sf.folder_path),
                sf.file_count,
                sf.total_bytes,
                st.harder_encryption,
            );
            let mode_tag = if is_aes {
                format!("Est ~{} AES", format_eta_compact(est_s.max(1)))
            } else {
                "<1s V5 ACL".into()
            };
            format!(
                "{} · {} · {mode_tag}{cloud_tag}",
                compact_path(Path::new(&sf.folder_path), if cloud_tag.is_empty() { 28 } else { 20 }),
                fmt_size(sf.total_bytes)
            )
        };
        c.draw_text(st.fonts.f_small, COL_DIM, rect(card.left + 14, card.top + 31, card.right - 14, card.top + 49), &sub, 0, 1, true);

        let bw2 = (card.right - card.left - 34) / 2;
        if sf.is_sealed {
            if st.overlay_enabled {
                let inner_w = card.right - card.left - 24;
                let gap3 = 8;
                let bw3 = (inner_w - gap3 * 2) / 3;
                push_btn(st, c, rect(card.left + 12, card.top + 52, card.left + 12 + bw3, card.top + 82), "Unlock", COL_SKY, COL_SEALED_INK, COL_WHITE, Action::ToggleFolderLock(real_idx));
                push_btn(st, c, rect(card.left + 12 + bw3 + gap3, card.top + 52, card.left + 12 + 2 * bw3 + gap3, card.top + 82), "Open", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::OpenFolderExplorer(real_idx));
                push_btn(st, c, rect(card.left + 12 + 2 * (bw3 + gap3), card.top + 52, card.right - 12, card.top + 82), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFolder(real_idx));
            } else {
                push_btn(st, c, rect(card.left + 12, card.top + 52, card.left + 12 + bw2 + 28, card.top + 82), "Unlock Dir", COL_SKY, COL_SEALED_INK, COL_WHITE, Action::ToggleFolderLock(real_idx));
                push_btn(st, c, rect(card.left + 22 + bw2 + 28, card.top + 52, card.right - 12, card.top + 82), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFolder(real_idx));
            }
        } else {
            let inner_w = card.right - card.left - 24;
            let gap3 = 8;
            let bw3 = (inner_w - gap3 * 2) / 3;
            push_btn(st, c, rect(card.left + 12, card.top + 52, card.left + 12 + bw3, card.top + 82), "Open Dir", COL_CARD_TOP, COL_EMERALD, COL_EMERALD, Action::OpenFolderExplorer(real_idx));
            push_btn(st, c, rect(card.left + 12 + bw3 + gap3, card.top + 52, card.left + 12 + 2 * bw3 + gap3, card.top + 82), "Lock Now", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::ToggleFolderLock(real_idx));
            push_btn(st, c, rect(card.left + 12 + 2 * (bw3 + gap3), card.top + 52, card.right - 12, card.top + 82), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFolder(real_idx));
        }
        ry += card_h + gap;
    }
    if rows.len() > max_cards {
        let py = rc.bottom - 30;
        push_btn(st, c, rect(rc.left, py, rc.left + 98, py + 26), "▲ Up", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(-1));
        push_btn(st, c, rect(rc.left + 106, py, rc.left + 204, py + 26), "▼ Down", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(1));
    }
}

fn paint_main_file_locker_tab(st: &mut AppState, c: &Canvas, rc: RECT) {
    let (file_unlocked, file_locked) = file_lock_counts(st);
    let list_top = paint_batch_action_bar(
        st,
        c,
        rc,
        "+ Protect File(s)",
        "+ Add File",
        "Lock All Files",
        "Unlock All Files",
        "Processing Files...",
        Action::ProtectFiles,
        Action::LockAllFiles,
        Action::UnlockAllFiles,
        file_unlocked > 0,
        file_locked > 0,
    );

    c.draw_text(
        st.fonts.f_bold,
        COL_TEXT,
        rect(rc.left + 2, list_top + 2, rc.left + 210, list_top + 24),
        "ENCRYPTED FILES",
        0,
        1,
        true,
    );
    c.draw_text(
        st.fonts.f_small,
        COL_DIM,
        rect(rc.left + 214, list_top + 2, rc.right - 2, list_top + 24),
        "AES-256-GCM + X25519 V3",
        2,
        1,
        true,
    );

    let rows = st.session.as_ref().map(|s| s.sealed_files.clone()).unwrap_or_default();
    if rows.is_empty() {
        let empty_rc = rect(rc.left, list_top + 30, rc.right, rc.bottom);
        c.draw_glass_card(empty_rc, 14.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, false);
        c.draw_text(
            st.fonts.f_ui,
            COL_MUTED,
            rect(empty_rc.left + 28, empty_rc.top + 40, empty_rc.right - 28, empty_rc.bottom - 24),
            "No standalone files protected yet.\r\n\r\nClick '+ Protect File(s)' to select any file(s).\r\nWhen locked, full contents are AES-256-GCM encrypted & removed from disk.",
            1,
            1,
            false,
        );
        return;
    }

    let body_top = list_top + 30;
    let card_h = 90;
    let gap = 8;
    let max_cards = ((rc.bottom - body_top - 32) / (card_h + gap)).max(1) as usize;
    if st.list_scroll >= rows.len() {
        st.list_scroll = rows.len().saturating_sub(1);
    }
    let mut ry = body_top;
    for (idx, sfi) in rows.iter().skip(st.list_scroll).take(max_cards).enumerate() {
        let real_idx = idx + st.list_scroll;
        let fp = Path::new(&sfi.file_path);
        let missing = !sfi.is_sealed && !fp.exists();
        let (dot_col, badge_fg, badge_bg, badge_brd) = if missing {
            (COL_ROSE, COL_ROSE, COL_ROSE_GLOW, COL_ROSE_BORDER)
        } else if sfi.is_sealed {
            (COL_SKY, COL_SEALED_INK, COL_SEALED_GLOW, COL_SKY)
        } else {
            (COL_EMERALD_FILL_TOP, COL_EMERALD, COL_EMERALD_GLOW, COL_EMERALD)
        };
        let card = rect(rc.left, ry, rc.right, ry + card_h);
        c.draw_glass_card(card, 12.0, COL_CARD_TOP, COL_CARD_BOT, if missing { COL_ROSE_BORDER } else { COL_BORDER }, true);
        c.draw_dot((card.left + 16) as f32, (card.top + 20) as f32, 4.5, dot_col);

        let fname = short_name(fp);
        c.draw_text(st.fonts.f_bold, COL_TEXT, rect(card.left + 28, card.top + 8, card.right - 118, card.top + 32), &fname, 0, 1, true);
        let badge_txt = if missing {
            "Missing"
        } else if sfi.is_sealed {
            "Encrypted"
        } else {
            "Unlocked"
        };
        c.draw_pill_badge(
            rect(card.right - 110, card.top + 9, card.right - 12, card.top + 31),
            st.fonts.f_small,
            badge_txt,
            badge_fg,
            badge_bg,
            badge_brd,
        );

        let parent_disp = fp.parent().map(|p| compact_path(p, 36)).unwrap_or_default();
        let sub = format!("{parent_disp} · {}", fmt_size(sfi.file_bytes));
        c.draw_text(st.fonts.f_small, COL_DIM, rect(card.left + 14, card.top + 31, card.right - 14, card.top + 49), &sub, 0, 1, true);

        if sfi.is_sealed {
            let bw_l = (card.right - card.left - 34) * 62 / 100;
            push_btn(st, c, rect(card.left + 12, card.top + 52, card.left + 12 + bw_l, card.top + 82), "Unlock File", COL_SKY, COL_SEALED_INK, COL_WHITE, Action::ToggleFileLock(real_idx));
            push_btn(st, c, rect(card.left + 22 + bw_l, card.top + 52, card.right - 12, card.top + 82), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFile(real_idx));
        } else {
            let inner_w = card.right - card.left - 24;
            let gap3 = 8;
            let bw3 = (inner_w - gap3 * 2) / 3;
            push_btn(st, c, rect(card.left + 12, card.top + 52, card.left + 12 + bw3, card.top + 82), "Locate", COL_CARD_TOP, COL_EMERALD, COL_EMERALD, Action::OpenFileParent(real_idx));
            push_btn(st, c, rect(card.left + 12 + bw3 + gap3, card.top + 52, card.left + 12 + 2 * bw3 + gap3, card.top + 82), "Lock Now", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::ToggleFileLock(real_idx));
            push_btn(st, c, rect(card.left + 12 + 2 * (bw3 + gap3), card.top + 52, card.right - 12, card.top + 82), "Remove", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::RemoveProtectedFile(real_idx));
        }
        ry += card_h + gap;
    }
    if rows.len() > max_cards {
        let py = rc.bottom - 30;
        push_btn(st, c, rect(rc.left, py, rc.left + 98, py + 26), "▲ Up", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(-1));
        push_btn(st, c, rect(rc.left + 106, py, rc.left + 204, py + 26), "▼ Down", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(1));
    }
}

fn paint_files_tab(st: &mut AppState, c: &Canvas, rc: RECT) {
    if st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false) {
        paint_main_file_locker_tab(st, c, rc);
        return;
    }
    let w = rc.right - rc.left;

    if st.editing_note || st.active_item_buf.is_some() {
        c.draw_glass_card(rc, 16.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, true);
        let ty = rc.top + 12;
        push_btn(st, c, rect(rc.left + 12, ty, rc.left + 84, ty + 32), "← Back", COL_INSET_TOP, COL_BORDER, COL_TEXT, Action::CloseItemDetail);

        if st.editing_note {
            push_btn(st, c, rect(rc.right - 110, ty, rc.right - 12, ty + 32), "Save Note", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::SaveNoteEdit);
            let title_rc = rect(rc.left + 12, ty + 42, rc.right - 12, ty + 76);
            let t_act = st.edit_field == EditField::Title;
            let t_lbl = if t_act { format!("Title: {}|", st.editor_name) } else { format!("Title: {}", st.editor_name) };
            c.draw_glass_card(title_rc, 10.0, COL_INSET_TOP, COL_INSET_BOT, if t_act { COL_EMERALD } else { COL_BORDER }, false);
            c.draw_text(st.fonts.f_bold, COL_TEXT, rect(title_rc.left + 12, title_rc.top, title_rc.right - 12, title_rc.bottom), &t_lbl, 0, 1, true);
            st.hits.push(HitTarget { rect: title_rc, action: Action::FocusEditField(EditField::Title) });

            let body_rc = rect(rc.left + 12, ty + 84, rc.right - 12, rc.bottom - 12);
            let b_act = st.edit_field == EditField::Body;
            c.draw_glass_card(body_rc, 12.0, COL_INSET_TOP, COL_INSET_BOT, if b_act { COL_EMERALD } else { COL_BORDER }, false);
            st.hits.push(HitTarget { rect: body_rc, action: Action::FocusEditField(EditField::Body) });
            let txt = st.editor_buf.as_ref().map(|b| String::from_utf8_lossy(&b.as_slice()[..st.editor_len]).to_string()).unwrap_or_default();
            let disp = if b_act { format!("{txt}|") } else { txt };
            c.draw_text(st.fonts.f_mono, COL_TEXT, rect(body_rc.left + 12, body_rc.top + 10, body_rc.right - 12, body_rc.bottom - 10), &disp, 0, 0, false);
        } else if st.active_item_buf.is_some() {
            let bw = 66;
            push_btn(st, c, rect(rc.right - 216, ty, rc.right - 216 + bw, ty + 32), "Edit", COL_INSET_TOP, COL_BORDER, COL_TEXT, Action::ToggleEditNote);
            push_btn(st, c, rect(rc.right - 144, ty, rc.right - 144 + bw, ty + 32), "Export", COL_INSET_TOP, COL_BORDER, COL_EMERALD, Action::ExportItem);
            push_btn(st, c, rect(rc.right - 72, ty, rc.right - 12, ty + 32), "Delete", COL_INSET_TOP, COL_BORDER, COL_ROSE, Action::DeleteItem);

            let item_name = st
                .selected_item_id
                .and_then(|id| st.session.as_ref()?.items.iter().find(|i| i.id == id).map(|i| i.name.clone()))
                .unwrap_or_default();
            c.draw_text(st.fonts.f_bold, COL_TEXT, rect(rc.left + 14, ty + 40, rc.right - 14, ty + 62), &item_name, 0, 1, true);

            let view_rc = rect(rc.left + 12, ty + 68, rc.right - 12, rc.bottom - 12);
            c.draw_glass_card(view_rc, 12.0, COL_INSET_TOP, COL_INSET_BOT, COL_BORDER, false);
            if let Some(ref buf) = st.active_item_buf {
                let body = buf.as_slice();
                if is_image_ext(&item_name) || looks_like_image(body) {
                    let img_rc = rect(view_rc.left + 12, view_rc.top + 12, view_rc.right - 12, view_rc.bottom - 24);
                    let _ = c.draw_image_bytes(body, img_rc);
                } else {
                    let full_text = match std::str::from_utf8(body) {
                        Ok(txt) => txt.to_string(),
                        Err(_) => {
                            let mut h = Sha256::new();
                            h.update(body);
                            let dig = h.finalize();
                            let hex: String = body.iter().take(96).map(|b| format!("{b:02X} ")).collect();
                            format!("Binary ({} B)\r\nSHA-256: {:02x?}\r\n\r\n{}", body.len(), &dig[..8], hex)
                        }
                    };
                    let lines: Vec<&str> = full_text.lines().collect();
                    let max_scroll = lines.len().saturating_sub(1);
                    if st.viewer_scroll > max_scroll {
                        st.viewer_scroll = max_scroll;
                    }
                    let slice = lines[st.viewer_scroll..].join("\r\n");
                    c.draw_text(st.fonts.f_mono, COL_TEXT, rect(view_rc.left + 12, view_rc.top + 10, view_rc.right - 12, view_rc.bottom - 28), &slice, 0, 0, false);
                    c.draw_text(
                        st.fonts.f_small,
                        COL_DIM,
                        rect(view_rc.left + 12, view_rc.bottom - 24, view_rc.right - 12, view_rc.bottom - 6),
                        &format!("Line {} / {} · Mouse wheel or ↑/↓ · Esc back", st.viewer_scroll + 1, lines.len().max(1)),
                        2,
                        1,
                        true,
                    );
                }
            }
        }
        return;
    }

    let fw = (w - 16 - 166) / 3;
    let ty = rc.top;
    for (i, (f, lbl)) in [(VaultFilter::All, "All"), (VaultFilter::Notes, "Notes"), (VaultFilter::Files, "Files")].iter().enumerate() {
        let bx = rc.left + (i as i32) * (fw + 5);
        let act = st.vault_filter == *f;
        push_btn(st, c, rect(bx, ty, bx + fw, ty + 36), lbl, if act { COL_EMERALD_FILL_TOP } else { COL_CARD_TOP }, if act { COL_EMERALD } else { COL_BORDER }, if act { COL_WHITE } else { COL_TEXT }, Action::SetVaultFilter(*f));
    }
    push_btn(st, c, rect(rc.right - 160, ty, rc.right - 82, ty + 36), "+ Note", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::NewNote);
    push_btn(st, c, rect(rc.right - 76, ty, rc.right, ty + 36), "+ File", COL_CARD_TOP, COL_BORDER, COL_TEXT, Action::ImportFile);

    let items: Vec<(u64, String, u32, ItemKind)> = st
        .session
        .as_ref()
        .map(|s| {
            s.items
                .iter()
                .filter(|i| match st.vault_filter {
                    VaultFilter::All => true,
                    VaultFilter::Notes => i.kind == ItemKind::Note,
                    VaultFilter::Files => i.kind == ItemKind::File,
                })
                .map(|i| (i.id, i.name.clone(), i.plain_len, i.kind))
                .collect()
        })
        .unwrap_or_default();

    let list_top = ty + 46;
    let row_h = 54;
    let max_rows = ((rc.bottom - list_top - 34) / row_h).max(1) as usize;
    if st.list_scroll >= items.len() && !items.is_empty() {
        st.list_scroll = items.len() - 1;
    }

    for (vis, (id, name, sz, kind)) in items.iter().skip(st.list_scroll).take(max_rows).enumerate() {
        let y0 = list_top + (vis as i32) * row_h;
        let row = rect(rc.left, y0, rc.right, y0 + row_h - 6);
        let tag = if is_image_ext(name) { "IMG" } else if *kind == ItemKind::Note { "NOTE" } else { "FILE" };
        let (tag_col, tag_bg) = if *kind == ItemKind::Note {
            (COL_EMERALD, COL_EMERALD_GLOW)
        } else {
            (COL_SEALED_INK, COL_SEALED_GLOW)
        };
        let hovered = st.hover_idx == Some(st.hits.len());
        c.draw_glass_card(
            row,
            10.0,
            if hovered { COL_HOVER_TOP } else { COL_CARD_TOP },
            if hovered { COL_HOVER_BOT } else { COL_CARD_BOT },
            if hovered { COL_EMERALD } else { COL_BORDER },
            false,
        );
        c.draw_pill_badge(rect(row.left + 10, row.top + 11, row.left + 62, row.bottom - 11), st.fonts.f_small, tag, tag_col, tag_bg, tag_col);
        c.draw_text(st.fonts.f_bold, COL_TEXT, rect(row.left + 72, row.top, row.right - 78, row.bottom), name, 0, 1, true);
        c.draw_text(st.fonts.f_small, COL_DIM, rect(row.right - 72, row.top, row.right - 12, row.bottom), &format!("{sz} B"), 2, 1, true);
        st.hits.push(HitTarget { rect: row, action: Action::SelectItem(*id) });
    }

    if items.len() > max_rows {
        let py = rc.bottom - 30;
        push_btn(st, c, rect(rc.left, py, rc.left + 98, py + 26), "▲ Up", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(-1));
        push_btn(st, c, rect(rc.left + 106, py, rc.left + 204, py + 26), "▼ Down", COL_CARD_TOP, COL_BORDER, COL_MUTED, Action::ScrollList(1));
    }
}

fn paint_settings_tab(st: &mut AppState, c: &Canvas, rc: RECT) {
    c.draw_glass_card(rc, 16.0, COL_CARD_TOP, COL_CARD_BOT, COL_BORDER, true);
    let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);

    if !is_main {
        // Disguised clean Preferences pane for normal/backup workspace (zero locker controls)
        c.draw_text(st.fonts.f_bold, COL_TEXT, rect(rc.left + 16, rc.top + 14, rc.right - 100, rc.top + 36), "WORKSPACE PREFERENCES", 0, 1, true);
        c.draw_pill_badge(rect(rc.right - 104, rc.top + 12, rc.right - 16, rc.top + 36), st.fonts.f_small, "Offline Mode", COL_EMERALD, COL_EMERALD_GLOW, COL_EMERALD);

        let info_rc = rect(rc.left + 16, rc.top + 46, rc.right - 16, rc.top + 104);
        c.draw_glass_card(info_rc, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
        c.draw_text(st.fonts.f_bold, COL_TEXT, rect(info_rc.left + 12, info_rc.top + 8, info_rc.right - 12, info_rc.top + 28), "Local Storage Profile", 0, 1, true);
        c.draw_text(st.fonts.f_small, COL_MUTED, rect(info_rc.left + 12, info_rc.top + 28, info_rc.right - 12, info_rc.top + 50), "Markdown notes & code snippets saved locally on this device.", 0, 1, true);

        let mut ty = rc.top + 118;
        let row_h = 48;
        let toggles = [
            ("Shuffle PIN Keypad", "Randomize digit layout on the sign-in screen", st.scramble_pad, Action::ToggleScramble),
            ("Run in System Tray", "Keep quick note workspace available in tray", st.autostart_enabled, Action::ToggleAutostart),
        ];
        for (title, sub, val, act) in toggles {
            let r = rect(rc.left + 16, ty, rc.right - 16, ty + row_h);
            c.draw_glass_card(r, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
            c.draw_text(st.fonts.f_bold, COL_TEXT, rect(r.left + 12, r.top + 6, r.right - 74, r.top + 24), title, 0, 1, true);
            c.draw_text(st.fonts.f_small, COL_DIM, rect(r.left + 12, r.top + 24, r.right - 74, r.top + 42), sub, 0, 1, true);
            c.draw_toggle_switch(rect(r.right - 60, r.top + 13, r.right - 12, r.top + 35), val);
            st.hits.push(HitTarget { rect: r, action: act });
            ty += row_h + 10;
        }

        push_btn(st, c, rect(rc.left + 16, ty + 6, rc.right - 16, ty + 46), "Change Workspace PIN", COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::StartRekey);

        let foot = rect(rc.left + 16, rc.bottom - 50, rc.right - 16, rc.bottom - 10);
        c.draw_glass_card(foot, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
        c.draw_dot((foot.left + 14) as f32, (foot.top + 20) as f32, 3.5, COL_EMERALD);
        c.draw_text(st.fonts.f_small, COL_MUTED, rect(foot.left + 24, foot.top, foot.right - 126, foot.bottom), &format!("Flock Notes v{APP_VERSION} · Ready"), 0, 1, true);
        push_btn(st, c, rect(foot.right - 120, foot.top + 5, foot.right - 8, foot.bottom - 5), "Exit App", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::QuitApp);
        return;
    }

    let cur_secs = st.session.as_ref().map(|s| s.autolock_secs).unwrap_or(DEFAULT_AUTOLOCK_SECS);
    let hk_lbl = st.hotkey_cfg.display_label();
    let shk_lbl = st.shield_hotkey_cfg.display_label();
    let text_ok = verify_text_integrity(st.baseline_text_sha.as_ref());
    let shield_ok = st.capture_block && st.wda_mode == 17 && text_ok;

    let pad = 14;
    let x0 = rc.left + pad;
    let x1 = rc.right - pad;
    let cw = x1 - x0;

    // 2 clean sub-tabs: General | Advanced
    let sy = rc.top + 12;
    let sw = (cw - 8) / 2;
    for (i, (lbl, tb)) in [
        ("General", SettingsSubTab::General),
        ("Advanced", SettingsSubTab::Security),
    ]
    .into_iter()
    .enumerate()
    {
        let tx = x0 + (i as i32) * (sw + 8);
        let tr = rect(tx, sy, if i == 1 { x1 } else { tx + sw }, sy + 30);
        let act = st.settings_subtab == tb || (i == 1 && st.settings_subtab == SettingsSubTab::Keys);
        c.draw_glass_card(
            tr,
            8.0,
            if act { COL_EMERALD_FILL_TOP } else { COL_INSET_TOP },
            if act { COL_EMERALD } else { COL_INSET_TOP },
            if act { COL_EMERALD } else { COL_BORDER },
            false,
        );
        c.draw_text(
            st.fonts.f_bold,
            if act { COL_WHITE } else { COL_TEXT },
            tr,
            lbl,
            1,
            1,
            true,
        );
        st.hits.push(HitTarget {
            rect: tr,
            action: Action::SwitchSettingsSubTab(tb),
        });
    }

    let foot_top = rc.bottom - 48;
    let body_top = sy + 38;
    let body_bot = foot_top - 8;
    let body_h = (body_bot - body_top).max(240);
    let compact = body_h < 390;

    match st.settings_subtab {
        SettingsSubTab::General => {
            let tight = body_h < 330;
            let gap = if tight { 6 } else { 8 };
            let row_h = if tight { 42 } else { 46 };
            let idle_h = if tight { 82 } else { 96 };

            // Auto-lock card
            let idle_rc = rect(x0, body_top, x1, body_top + idle_h);
            c.draw_glass_card(idle_rc, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
            c.draw_text(
                st.fonts.f_bold,
                COL_TEXT,
                rect(idle_rc.left + 12, idle_rc.top + 6, idle_rc.right - 72, idle_rc.top + 28),
                "Auto-lock when idle",
                0,
                1,
                true,
            );
            c.draw_toggle_switch(
                rect(idle_rc.right - 58, idle_rc.top + 7, idle_rc.right - 10, idle_rc.top + 29),
                st.auto_relock_explorer,
            );
            st.hits.push(HitTarget {
                rect: rect(idle_rc.left, idle_rc.top, idle_rc.right, idle_rc.top + 36),
                action: Action::ToggleAutoRelockExplorer,
            });
            let idle_sub = if st.auto_relock_explorer {
                format!("Locks open folders after {cur_secs}s of no use")
            } else {
                "Off — folders stay open until you lock them".into()
            };
            c.draw_text(
                st.fonts.f_small,
                COL_DIM,
                rect(idle_rc.left + 12, idle_rc.top + 28, idle_rc.right - 12, idle_rc.top + 46),
                &idle_sub,
                0,
                1,
                true,
            );
            let preset_y = idle_rc.top + if tight { 48 } else { 52 };
            let preset_h = (idle_rc.bottom - 10 - preset_y).clamp(24, 30);
            let inner_w = cw - 20;
            let presets = [(15u32, "15s"), (30, "30s"), (60, "60s"), (120, "2m"), (300, "5m")];
            let pw = (inner_w - 20) / 5;
            for (i, (secs, lbl)) in presets.iter().enumerate() {
                let bx = idle_rc.left + 10 + (i as i32) * (pw + 5);
                let br = if i == 4 { idle_rc.right - 10 } else { bx + pw };
                let act = st.auto_relock_explorer && cur_secs == *secs;
                push_btn(
                    st,
                    c,
                    rect(bx, preset_y, br, preset_y + preset_h),
                    lbl,
                    if act { COL_EMERALD_FILL_TOP } else { COL_CARD_TOP },
                    if act { COL_EMERALD } else { COL_BORDER },
                    if act { COL_WHITE } else { COL_TEXT },
                    Action::SetAutolockSecs(*secs),
                );
            }

            let mut ty = idle_rc.bottom + gap;
            let login_sub = if st.autostart_enabled {
                "Starts quietly in the tray when you sign in"
            } else {
                "Off — open Flock Notes manually"
            };
            draw_settings_toggle_row(st, c, x0, x1, ty, row_h, "Start at login", login_sub, st.autostart_enabled, Action::ToggleAutostart);
            ty += row_h + gap;

            // Main shortcut row
            let hk_rc = rect(x0, ty, x1, ty + row_h);
            c.draw_glass_card(hk_rc, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
            c.draw_text(st.fonts.f_bold, COL_TEXT, rect(hk_rc.left + 12, hk_rc.top + 4, hk_rc.right - 96, hk_rc.top + row_h / 2 + 1), "Shortcut key", 0, 1, true);
            c.draw_text(st.fonts.f_small, COL_DIM, rect(hk_rc.left + 12, hk_rc.top + row_h / 2 + 1, hk_rc.right - 96, hk_rc.bottom - 4), &hk_lbl, 0, 1, true);
            push_btn(st, c, rect(hk_rc.right - 88, hk_rc.top + 8, hk_rc.right - 10, hk_rc.bottom - 8), "Change", COL_CARD_TOP, COL_EMERALD, COL_EMERALD, Action::OpenHotkeyModal);
            ty += row_h + gap;

            if !st.shield_sync_with_vault && ty + row_h + 44 <= body_bot {
                let shk_rc = rect(x0, ty, x1, ty + row_h);
                c.draw_glass_card(shk_rc, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
                c.draw_text(st.fonts.f_bold, COL_TEXT, rect(shk_rc.left + 12, shk_rc.top + 4, shk_rc.right - 96, shk_rc.top + row_h / 2 + 1), "Blocking shortcut", 0, 1, true);
                c.draw_text(st.fonts.f_small, COL_DIM, rect(shk_rc.left + 12, shk_rc.top + row_h / 2 + 1, shk_rc.right - 96, shk_rc.bottom - 4), &shk_lbl, 0, 1, true);
                push_btn(st, c, rect(shk_rc.right - 88, shk_rc.top + 8, shk_rc.right - 10, shk_rc.bottom - 8), "Change", COL_CARD_TOP, COL_SKY, COL_SKY, Action::OpenShieldHotkeyModal);
                ty += row_h + gap;
            }

            let rekey_h = (body_bot - ty).clamp(34, 42);
            push_btn(
                st,
                c,
                rect(x0, ty, x1, ty + rekey_h),
                "Change passcode",
                COL_EMERALD_FILL_TOP,
                COL_EMERALD,
                COL_WHITE,
                Action::StartRekey,
            );
        }
        SettingsSubTab::Security | SettingsSubTab::Keys => {
            let tight = body_h < 330;
            let row_h = if tight { 36 } else if compact { 42 } else { 46 };
            let row_gap = if tight { 4 } else { 6 };

            let hard_sub = if st.harder_encryption {
                "On: full encryption (slower on huge folders)"
            } else {
                "Off: fast hide on large folders (not encrypted)"
            };
            let sync_sub = if st.shield_sync_with_vault {
                "On: Lock everything also turns on blocking"
            } else {
                "Off: control blocking separately"
            };
            let cap_sub = if st.capture_block {
                "On: hidden from screenshots & screen share"
            } else {
                "Off: visible in remote desktop (RDP)"
            };
            let ov_sub = if st.overlay_enabled {
                "On: covers files inside Explorer (legacy)"
            } else {
                "Off: blocks folder access directly (recommended)"
            };
            let mut ty = body_top;
            let toggles = [
                ("Encrypt large folders", hard_sub, st.harder_encryption, Action::ToggleHarderEncryption),
                ("Link blocking to Lock everything", sync_sub, st.shield_sync_with_vault, Action::ToggleShieldSync),
                ("Block screen capture", cap_sub, st.capture_block, Action::ToggleCaptureBlock),
                ("Legacy Explorer overlay", ov_sub, st.overlay_enabled, Action::ToggleOverlayEnabled),
            ];
            for (title, sub, val, act) in toggles {
                draw_settings_toggle_row(st, c, x0, x1, ty, row_h, title, sub, val, act);
                ty += row_h + row_gap;
            }

            let btn_h = if tight { 28 } else { 34 };
            let btn_gap = 6;
            let info_h = (body_bot - btn_h - btn_gap - ty - 4).clamp(60, 82);
            let info_rc = rect(x0, ty + 2, x1, ty + 2 + info_h);
            c.draw_glass_card(info_rc, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
            c.draw_text(
                st.fonts.f_bold,
                COL_SEALED_INK,
                rect(info_rc.left + 12, info_rc.top + 5, info_rc.right - 12, info_rc.top + 21),
                "HELP & FORGOT PIN",
                0,
                1,
                true,
            );
            c.draw_text(
                st.fonts.f_small,
                COL_MUTED,
                rect(info_rc.left + 12, info_rc.top + 22, info_rc.right - 12, info_rc.bottom - 4),
                "No backdoor — encrypted files need your PIN. Admin is asked once for blocking.",
                0,
                0,
                false,
            );

            let by = info_rc.bottom + btn_gap;
            let bw = (cw - 8) / 2;
            push_btn(
                st,
                c,
                rect(x0, by, x0 + bw, (by + btn_h).min(body_bot)),
                "Turn off all blocking",
                if st.shield.is_locked() || st.shield.needs_repair() { COL_AMBER } else { COL_CARD_TOP },
                COL_AMBER_BORDER,
                if st.shield.is_locked() || st.shield.needs_repair() { COL_WHITE } else { COL_AMBER },
                Action::ForceCleanupShield,
            );
            push_btn(
                st,
                c,
                rect(x0 + bw + 8, by, x1, (by + btn_h).min(body_bot)),
                "About & details",
                COL_CARD_TOP,
                COL_BORDER_STRONG,
                COL_SEALED_INK,
                Action::ToggleAbout,
            );
        }
    }

    let foot = rect(x0, foot_top, x1, rc.bottom - 10);
    c.draw_glass_card(foot, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
    let foot_lbl = format!("Flock Notes v{APP_VERSION} · {}", if st.shield.is_locked() { "Blocking on" } else { "Ready" });
    c.draw_dot((foot.left + 14) as f32, (foot.top + 19) as f32, 3.5, if shield_ok { COL_EMERALD } else { COL_AMBER_BORDER });
    c.draw_text(st.fonts.f_small, COL_MUTED, rect(foot.left + 24, foot.top, foot.right - 114, foot.bottom), &foot_lbl, 0, 1, true);
    push_btn(st, c, rect(foot.right - 108, foot.top + 4, foot.right - 6, foot.bottom - 4), "Quit app", COL_CARD_TOP, COL_BORDER, COL_ROSE, Action::QuitApp);
}

fn draw_settings_toggle_row(
    st: &mut AppState,
    c: &Canvas,
    x0: i32,
    x1: i32,
    y: i32,
    row_h: i32,
    title: &str,
    sub: &str,
    val: bool,
    act: Action,
) {
    let r = rect(x0, y, x1, y + row_h);
    c.draw_glass_card(r, 10.0, COL_INSET_TOP, COL_INSET_TOP, COL_BORDER, false);
    let mid_y = r.top + row_h / 2;
    c.draw_text(
        st.fonts.f_bold,
        COL_TEXT,
        rect(r.left + 12, r.top + 3, r.right - 68, mid_y + 1),
        title,
        0,
        1,
        true,
    );
    c.draw_text(
        st.fonts.f_small,
        COL_DIM,
        rect(r.left + 12, mid_y + 1, r.right - 68, r.bottom - 3),
        sub,
        0,
        1,
        true,
    );
    let sw = rect(r.right - 58, r.top + (row_h - 22) / 2, r.right - 10, r.top + (row_h + 22) / 2);
    c.draw_toggle_switch(sw, val);
    st.hits.push(HitTarget { rect: r, action: act });
}

fn paint_rekey_sheet(st: &mut AppState, c: &Canvas, w: i32, h: i32) {
    let m = 16;
    let cw = w - m * 2;
    let cy = 94;
    let ch = h - cy - 16;
    let is_main = st.session.as_ref().map(|s| s.has_audit_priv).unwrap_or(false);
    let confirming = st.purpose == PinPurpose::RekeyConfirm;
    let heading = match (confirming, is_main) {
        (true, true) => "Confirm Main Passcode",
        (true, false) => "Confirm Workspace PIN",
        (false, true) => "New Main Passcode",
        (false, false) => "New Workspace PIN",
    };
    c.draw_glass_card(rect(m, cy, m + cw, cy + ch), 16.0, COL_CARD_TOP, COL_CARD_BOT, COL_EMERALD, true);
    c.draw_text(
        st.fonts.f_title,
        COL_TEXT,
        rect(m + 18, cy + 14, m + cw - 100, cy + 44),
        heading,
        0,
        1,
        true,
    );
    push_btn(
        st,
        c,
        rect(m + cw - 94, cy + 14, m + cw - 16, cy + 44),
        if confirming { "Back" } else { "Cancel" },
        COL_INSET_TOP,
        COL_BORDER,
        if confirming { COL_MUTED } else { COL_ROSE },
        Action::CancelRekey,
    );

    let box_rc = rect(m + 18, cy + 54, m + cw - 18, cy + 100);
    c.draw_glass_card(box_rc, 12.0, COL_CARD_TOP, COL_INSET_TOP, COL_BORDER_STRONG, false);
    let extra = if st.pin_len > 14 { "+" } else { "" };
    let dots = if st.pin_len == 0 {
        if confirming {
            "Re-enter new PIN...".into()
        } else {
            format!("Enter new PIN ({MIN_NEW_PIN_LEN}+ chars)...")
        }
    } else {
        format!("{}{extra}", "● ".repeat(st.pin_len.min(14)))
    };
    c.draw_text(if st.pin_len == 0 { st.fonts.f_ui } else { st.fonts.f_title }, if st.pin_len == 0 { COL_SUBTLE } else { COL_EMERALD }, rect(box_rc.left + 14, box_rc.top, box_rc.right - 92, box_rc.bottom), &dots, 0, 1, true);
    push_btn(st, c, rect(box_rc.right - 84, box_rc.top + 6, box_rc.right - 6, box_rc.bottom - 6), if st.pad_mode == PadMode::Pin { "Text" } else { "PIN" }, COL_CARD_TOP, COL_BORDER, COL_TEXT, Action::PadToggleMode);

    let pad_avail = (cy + ch - 68 - (cy + 112)).max(160);
    paint_mouse_pad(st, c, m + 18, cy + 112, cw - 36, pad_avail);
    let save_lbl = if st.busy {
        "Saving..."
    } else if confirming {
        "Save PIN"
    } else {
        "Next"
    };
    push_btn(st, c, rect(m + 18, cy + ch - 56, m + cw - 18, cy + ch - 14), save_lbl, COL_EMERALD_FILL_TOP, COL_EMERALD, COL_WHITE, Action::SubmitPin);
}

// ============================================================================
// Tray, Native Dialogs & Geometry Helpers
// ============================================================================
fn add_tray_icon(st: &mut AppState) {
    if st.hwnd.is_null() {
        return;
    }
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = st.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    nid.hIcon = st.app_icon;
    write_tip(&mut nid.szTip, &format!("Flock Notes v{APP_VERSION}"));
    if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 } {
        st.tray_added = true;
    }
}

const AUTOSTART_TASK_NAME: &str = "FLOCK Guard";

fn is_scheduled_task_present() -> bool {
    let mut cmd = Command::new(system_exe_path("schtasks.exe"));
    cmd.creation_flags(CREATE_NO_WINDOW)
        .args(["/Query", "/TN", AUTOSTART_TASK_NAME]);
    crate::shield::app_guard::run_cmd_timeout(cmd, 3000)
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn is_scheduled_task_enabled() -> bool {
    let mut cmd = Command::new(system_exe_path("schtasks.exe"));
    cmd.creation_flags(CREATE_NO_WINDOW)
        .args(["/Query", "/TN", AUTOSTART_TASK_NAME, "/XML"]);
    let Ok(out) = crate::shield::app_guard::run_cmd_timeout(cmd, 3000) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let raw = &out.stdout;
    let xml = if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if raw.len() >= 4 && raw[1] == 0 && raw[3] == 0 {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    let lc = xml.to_ascii_lowercase();
    let scope = lc
        .find("<settings")
        .map(|i| &lc[i..])
        .unwrap_or(&lc);
    let scope = scope
        .find("</settings>")
        .map(|e| &scope[..e])
        .unwrap_or(scope);
    if let Some(pos) = scope.find("<enabled>") {
        let after = &scope[pos + 9..];
        if let Some(end) = after.find("</enabled>") {
            return after[..end].trim() != "false";
        }
    }
    true
}

fn is_hkcu_run_enabled() -> bool {
    for val_name in ["FlockNotes", "FLOCKGuard"] {
        let mut cmd = Command::new(system_exe_path("reg.exe"));
        cmd.creation_flags(CREATE_NO_WINDOW).args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            val_name,
        ]);
        if let Ok(out) = crate::shield::app_guard::run_cmd_timeout(cmd, 2500) {
            if out.status.success() {
                return true;
            }
        }
    }
    false
}

fn delete_hkcu_run_keys() {
    for val_name in ["FlockNotes", "FLOCKGuard"] {
        let mut cmd = Command::new(system_exe_path("reg.exe"));
        cmd.creation_flags(CREATE_NO_WINDOW).args([
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            val_name,
            "/f",
        ]);
        let _ = crate::shield::app_guard::run_cmd_timeout(cmd, 2500);
    }
}

fn set_autostart_enabled(enable: bool) -> Result<String, String> {
    let protected = crate::shield::live_guard::is_installed_protected();
    let has_task = is_scheduled_task_present();

    if has_task && (protected || !enable) {
        let flag = if enable { "/ENABLE" } else { "/DISABLE" };
        let mut cmd = Command::new(system_exe_path("schtasks.exe"));
        cmd.creation_flags(CREATE_NO_WINDOW)
            .args(["/Change", "/TN", AUTOSTART_TASK_NAME, flag]);
        let out = crate::shield::app_guard::run_cmd_timeout(cmd, 4000)
            .map_err(|e| format!("schtasks: {e}"))?;
        if !out.status.success() {
            return Err("Run Install-Flock-AutoNoUAC.ps1 as Admin to manage the No-UAC task".into());
        }
        delete_hkcu_run_keys();
        return Ok(if enable {
            "Task Scheduler (Admin No-UAC) enabled at login".into()
        } else {
            "Task Scheduler (Admin No-UAC) disabled".into()
        });
    }

    if has_task && enable && !protected {
        let mut cmd = Command::new(system_exe_path("schtasks.exe"));
        cmd.creation_flags(CREATE_NO_WINDOW)
            .args(["/Change", "/TN", AUTOSTART_TASK_NAME, "/DISABLE"]);
        let out = crate::shield::app_guard::run_cmd_timeout(cmd, 4000);
        if !matches!(out, Ok(o) if o.status.success()) && is_scheduled_task_enabled() {
            return Err("FLOCK Guard task is already enabled — run Install-Flock-AutoNoUAC.ps1 as Admin to avoid double launch".into());
        }
    }

    delete_hkcu_run_keys();
    if enable {
        let exe = std::env::current_exe().map_err(|e| format!("resolve exe: {e}"))?;
        let val = format!("\"{}\" --tray", exe.display());
        let mut cmd = Command::new(system_exe_path("reg.exe"));
        cmd.creation_flags(CREATE_NO_WINDOW).args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "FlockNotes",
            "/t",
            "REG_SZ",
            "/d",
            &val,
            "/f",
        ]);
        let out = crate::shield::app_guard::run_cmd_timeout(cmd, 3000)
            .map_err(|e| format!("reg add: {e}"))?;
        if !out.status.success() {
            return Err("Failed to register startup entry".into());
        }
        Ok("Startup Run entry enabled (standard mode — UAC on Shield)".into())
    } else {
        Ok("Background guard removed from startup".into())
    }
}

fn update_tray_tooltip(st: &AppState) {
    if !st.tray_added || st.hwnd.is_null() {
        return;
    }
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = st.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_TIP;
    write_tip(&mut nid.szTip, &format!("Flock Notes v{APP_VERSION}"));
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

fn remove_tray_icon(st: &mut AppState) {
    if !st.tray_added || st.hwnd.is_null() {
        return;
    }
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = st.hwnd;
    nid.uID = 1;
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
    st.tray_added = false;
}

fn write_tip(dst: &mut [u16; 128], msg: &str) {
    for (i, u) in msg.encode_utf16().take(126).enumerate() {
        dst[i] = u;
    }
}

fn show_tray_menu(hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let open_w = wide("Open Flock Notes");
        let new_w = wide("New Quick Note...");
        let lock_w = wide("Sign Out");
        let quit_w = wide("Exit Flock Notes");
        AppendMenuW(menu, MF_STRING, TRAY_CMD_OPEN, open_w.as_ptr());
        AppendMenuW(menu, MF_STRING, TRAY_CMD_NEW_NOTE, new_w.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(menu, MF_STRING, TRAY_CMD_LOCK, lock_w.as_ptr());
        AppendMenuW(menu, MF_STRING, TRAY_CMD_QUIT, quit_w.as_ptr());
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, ptr::null());
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
    }
}

fn show_ad_dialog(hwnd: HWND) {
    let text = wide(
        "Windows cannot access the file.\n\nAccess is denied. (0x80070005)\n\nIf you do not have permission to open the file, contact the file owner or an administrator.",
    );
    let title = wide("Location is not available");
    unsafe {
        MessageBoxW(hwnd, text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

fn pick_open_file(hwnd: HWND, filter: &str) -> Option<PathBuf> {
    let mut file_buf = [0u16; 1024];
    let filter_w: Vec<u16> = filter.encode_utf16().collect();
    let title_w = wide("Select File");
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter_w.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if unsafe { GetOpenFileNameW(&mut ofn) == 0 } {
        return None;
    }
    let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])))
}

fn pick_save_file(hwnd: HWND, default_name: &str) -> Option<PathBuf> {
    let mut file_buf = [0u16; 1024];
    for (i, c) in default_name.encode_utf16().take(1020).enumerate() {
        file_buf[i] = c;
    }
    let filter_w: Vec<u16> = "All Files\0*.*\0\0".encode_utf16().collect();
    let title_w = wide("Export Item");
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter_w.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT;
    if unsafe { GetSaveFileNameW(&mut ofn) == 0 } {
        return None;
    }
    let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])))
}

struct ComGuard(bool);
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

struct ComObj(*mut core::ffi::c_void);
impl Drop for ComObj {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let vtbl = *(self.0 as *const *const *const core::ffi::c_void);
                let release: extern "system" fn(*mut core::ffi::c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(2));
                release(self.0);
            }
        }
    }
}

unsafe fn shell_item_path(raw_item: *mut core::ffi::c_void) -> Option<PathBuf> {
    let item_vtbl = *(raw_item as *const *const *const core::ffi::c_void);
    let get_display_name: extern "system" fn(*mut core::ffi::c_void, i32, *mut PWSTR) -> i32 =
        std::mem::transmute(*item_vtbl.add(5));
    let mut psz: PWSTR = ptr::null_mut();
    let hr_name = get_display_name(raw_item, SIGDN_FILESYSPATH, &mut psz);
    if hr_name < 0 || psz.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *psz.add(len) != 0 {
        len += 1;
    }
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(psz, len));
    CoTaskMemFree(psz as *const _);
    Some(PathBuf::from(s))
}

fn create_open_dialog(title: &str, extra_opts: u32) -> Result<(ComGuard, ComObj, i32), String> {
    const CLSID_FILE_OPEN_DIALOG: GUID = GUID::from_u128(0xdc1c5a9c_e88a_4dde_a5a1_60f82a20aef7);
    const IID_IFILE_OPEN_DIALOG: GUID = GUID::from_u128(0xd57c7288_d4ad_4768_be02_9d969532d960);

    let hr_init = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) };
    let com = ComGuard(hr_init == 0 || hr_init == 1);

    let mut raw_dlg: *mut core::ffi::c_void = ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_FILE_OPEN_DIALOG,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IFILE_OPEN_DIALOG,
            &mut raw_dlg,
        )
    };
    if hr < 0 || raw_dlg.is_null() {
        return Err(format!("Picker dialog failed to open (0x{:08x})", hr as u32));
    }
    let dlg = ComObj(raw_dlg);
    unsafe {
        let vtbl = *(dlg.0 as *const *const *const core::ffi::c_void);
        let set_options: extern "system" fn(*mut core::ffi::c_void, u32) -> i32 =
            std::mem::transmute(*vtbl.add(9));
        let get_options: extern "system" fn(*mut core::ffi::c_void, *mut u32) -> i32 =
            std::mem::transmute(*vtbl.add(10));
        let set_title: extern "system" fn(*mut core::ffi::c_void, *const u16) -> i32 =
            std::mem::transmute(*vtbl.add(17));
        let mut opts = 0u32;
        if get_options(dlg.0, &mut opts) >= 0 {
            let _ = set_options(dlg.0, opts | extra_opts | FOS_NOCHANGEDIR);
        }
        let title_w = wide(title);
        let _ = set_title(dlg.0, title_w.as_ptr());
    }
    Ok((com, dlg, hr))
}

fn pick_folder(hwnd: HWND, title: &str) -> Result<Option<PathBuf>, String> {
    const HR_CANCELLED: i32 = 0x800704C7u32 as i32;
    let (_com, dlg, _) = create_open_dialog(title, FOS_PICKFOLDERS)?;
    unsafe {
        let vtbl = *(dlg.0 as *const *const *const core::ffi::c_void);
        let show: extern "system" fn(*mut core::ffi::c_void, HWND) -> i32 =
            std::mem::transmute(*vtbl.add(3));
        let get_result: extern "system" fn(*mut core::ffi::c_void, *mut *mut core::ffi::c_void) -> i32 =
            std::mem::transmute(*vtbl.add(20));

        let hr_show = show(dlg.0, hwnd);
        if hr_show == HR_CANCELLED {
            return Ok(None);
        }
        if hr_show < 0 {
            return Err(format!("Folder picker error (0x{:08x})", hr_show as u32));
        }

        let mut raw_item: *mut core::ffi::c_void = ptr::null_mut();
        if get_result(dlg.0, &mut raw_item) < 0 || raw_item.is_null() {
            return Ok(None);
        }
        let item = ComObj(raw_item);
        let p = shell_item_path(item.0).ok_or_else(|| {
            "Virtual view (like Gallery) has no direct folder path — pick Pictures inside it.".to_string()
        })?;
        if !p.is_dir() {
            return Err("Selected item is not a real folder on disk.".into());
        }
        Ok(Some(p))
    }
}

fn pick_files(hwnd: HWND, title: &str) -> Result<Vec<PathBuf>, String> {
    const HR_CANCELLED: i32 = 0x800704C7u32 as i32;
    let (_com, dlg, _) = create_open_dialog(title, FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST)?;
    unsafe {
        let vtbl = *(dlg.0 as *const *const *const core::ffi::c_void);
        let show: extern "system" fn(*mut core::ffi::c_void, HWND) -> i32 =
            std::mem::transmute(*vtbl.add(3));
        let get_results: extern "system" fn(*mut core::ffi::c_void, *mut *mut core::ffi::c_void) -> i32 =
            std::mem::transmute(*vtbl.add(27));

        let hr_show = show(dlg.0, hwnd);
        if hr_show == HR_CANCELLED {
            return Ok(Vec::new());
        }
        if hr_show < 0 {
            return Err(format!("File picker error (0x{:08x})", hr_show as u32));
        }

        let mut raw_arr: *mut core::ffi::c_void = ptr::null_mut();
        if get_results(dlg.0, &mut raw_arr) < 0 || raw_arr.is_null() {
            return Ok(Vec::new());
        }
        let arr = ComObj(raw_arr);
        let arr_vtbl = *(arr.0 as *const *const *const core::ffi::c_void);
        let get_count: extern "system" fn(*mut core::ffi::c_void, *mut u32) -> i32 =
            std::mem::transmute(*arr_vtbl.add(7));
        let get_item_at: extern "system" fn(*mut core::ffi::c_void, u32, *mut *mut core::ffi::c_void) -> i32 =
            std::mem::transmute(*arr_vtbl.add(8));

        let mut cnt = 0u32;
        if get_count(arr.0, &mut cnt) < 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(cnt as usize);
        for i in 0..cnt {
            let mut raw_item: *mut core::ffi::c_void = ptr::null_mut();
            if get_item_at(arr.0, i, &mut raw_item) >= 0 && !raw_item.is_null() {
                let item = ComObj(raw_item);
                if let Some(p) = shell_item_path(item.0) {
                    if p.is_file() {
                        out.push(p);
                    }
                }
            }
        }
        Ok(out)
    }
}

fn fmt_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", (bytes as f64) / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", (bytes as f64) / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", (bytes as f64) / (1024.0 * 1024.0 * 1024.0))
    }
}

fn push_btn(
    st: &mut AppState,
    c: &Canvas,
    rc: RECT,
    label: &str,
    top_bg: u32,
    border: u32,
    fg: u32,
    action: Action,
) {
    let idx = st.hits.len();
    let hovered = st.hover_idx == Some(idx);
    let is_emerald = top_bg == COL_EMERALD_FILL_TOP;
    let is_cobalt = top_bg == COL_SKY;
    let is_amber = top_bg == COL_AMBER;
    let (t, b, brd) = if hovered {
        if is_emerald {
            (argb(255, 16, 185, 129), COL_EMERALD_FILL_TOP, COL_EMERALD)
        } else if is_cobalt {
            (argb(255, 14, 165, 233), COL_SKY, COL_SEALED_INK)
        } else if is_amber {
            (argb(255, 245, 158, 11), COL_AMBER_BORDER, COL_AMBER)
        } else if fg == COL_ROSE {
            (COL_ROSE_GLOW, COL_ROSE_GLOW, COL_ROSE_BORDER)
        } else {
            (COL_HOVER_TOP, COL_HOVER_BOT, COL_EMERALD)
        }
    } else if is_emerald {
        (COL_EMERALD_FILL_TOP, COL_EMERALD_FILL_BOT, border)
    } else if is_cobalt {
        (COL_SKY, COL_SEALED_INK, border)
    } else if is_amber {
        (COL_AMBER_BORDER, COL_AMBER, border)
    } else if top_bg == COL_CARD_TOP {
        (COL_CARD_TOP, COL_CARD_BOT, border)
    } else if top_bg == COL_AMBER_GLOW || top_bg == COL_ROSE_GLOW || top_bg == COL_EMERALD_GLOW || top_bg == COL_SEALED_GLOW {
        (top_bg, top_bg, border)
    } else {
        (top_bg, COL_INSET_BOT, border)
    };
    c.draw_glass_card(rc, 10.0, t, b, brd, true);
    c.draw_text(st.fonts.f_bold, fg, rect(rc.left + 6, rc.top, rc.right - 6, rc.bottom), label, 1, 1, true);
    st.hits.push(HitTarget { rect: rc, action });
}

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT { left, top, right, bottom }
}

fn hit_find(hits: &[HitTarget], x: i32, y: i32) -> Option<usize> {
    hits.iter()
        .enumerate()
        .rev()
        .find(|(_, t)| x >= t.rect.left && x <= t.rect.right && y >= t.rect.top && y <= t.rect.bottom)
        .map(|(i, _)| i)
}

fn unpack_xy(lp: LPARAM) -> (i32, i32) {
    let x = (lp & 0xFFFF) as i16 as i32;
    let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
    (x, y)
}

fn invalidate(hwnd: HWND) {
    if !hwnd.is_null() {
        unsafe { InvalidateRect(hwnd, ptr::null(), 0) };
    }
}

fn short_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| p.to_string_lossy().to_string())
}

fn compact_path(p: &Path, max_chars: usize) -> String {
    let s = p.to_string_lossy().to_string();
    if s.chars().count() <= max_chars {
        return s;
    }
    let tail: String = s.chars().rev().take(max_chars.saturating_sub(3)).collect::<Vec<_>>().into_iter().rev().collect();
    format!("...{tail}")
}

fn is_text_ext(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".txt", ".md", ".json", ".csv", ".log", ".ini", ".toml", ".rs", ".ps1"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_image_ext(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".bmp", ".gif"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn looks_like_image(b: &[u8]) -> bool {
    b.starts_with(b"\x89PNG\r\n\x1a\n") || b.starts_with(b"\xff\xd8\xff") || b.starts_with(b"BM")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfx::save_hbitmap_png;
    use crate::overlay::paint_overlay_preview;
    use windows_sys::Win32::Graphics::Gdi::{GetDC, ReleaseDC};

    #[test]
    fn render_light_ui_and_overlay_snapshots() {
        let _gdip = GdipSession::start().unwrap();
        let mits = MitigationReport {
            extension_point_disabled: true,
            dynamic_code_prohibited: true,
            strict_handles: true,
        };
        let keep_dir = std::env::var_os("FLOCK_SNAP_DIR").map(PathBuf::from);
        let dir = keep_dir
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("flock-light-snap-test"));
        let _ = std::fs::create_dir_all(&dir);
        let tmp_vault = dir.join("light-snap-vault.dat");
        create_container(&tmp_vault, b"test-main-pin", b"test-alt-pin", 128 * 1024, 8192).unwrap();

        let mut st = AppState::new(Some([0u8; 32]), mits, Some(tmp_vault.clone())).unwrap();
        st.wda_mode = 17;
        st.screen = Screen::Locked;
        st.pin_len = 4;

        let render_fn = |paint: &mut dyn FnMut(&Canvas, i32, i32), w: i32, h: i32, out_path: &Path| unsafe {
            let hdc = GetDC(ptr::null_mut());
            let mem = CreateCompatibleDC(hdc);
            let bmp = CreateCompatibleBitmap(hdc, w, h);
            let old = SelectObject(mem, bmp as _);
            if let Some(c) = Canvas::from_hdc(mem) {
                paint(&c, w, h);
            }
            SelectObject(mem, old);
            assert!(save_hbitmap_png(bmp, out_path));
            DeleteObject(bmp as _);
            DeleteDC(mem);
            ReleaseDC(ptr::null_mut(), hdc);
        };

        render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-locked.png"));
        render_fn(
            &mut |c, w, h| paint_overlay_preview(c, &st.fonts, w, h, "test flock", 4),
            760,
            520,
            &dir.join("explorer-overlay.png"),
        );
        for (fname, phase, w, h) in [
            ("hud-prompt.png", "prompt", 352 + 32, 152 + 32),
            ("hud-locking.png", "locking", 314 + 32, 66 + 32),
            ("hud-unlocking.png", "unlocking", 314 + 32, 66 + 32),
            ("hud-locked.png", "locked", 278 + 32, 58 + 32),
            ("hud-unlocked-green.png", "unlocked", 294 + 32, 58 + 32),
        ] {
            let surf = crate::gfx::LayeredCanvas::new(w, h).expect("layered canvas");
            crate::hud::paint_hud_preview(&surf.canvas, &st.fonts, w, h, phase);
            assert!(surf.composite_onto_png(&dir.join(fname), argb(255, 226, 232, 240)));
        }

        if let Ok(UnlockOutcome::Opened(mut sess)) = unlock_container(&tmp_vault, b"test-main-pin", 8192, false) {
            sess.sealed_folders.push(crate::container::SealedFolderEntry {
                id: 1,
                folder_path: r"C:\Users\Alice\Downloads".into(),
                blob_path: r"C:\tmp\blob.dat".into(),
                folder_key: [7u8; 32],
                file_count: 14,
                total_bytes: 18_420_000,
                is_sealed: true,
            });
            sess.sealed_folders.push(crate::container::SealedFolderEntry {
                id: 2,
                folder_path: r"C:\Users\Alice\Desktop\test flock".into(),
                blob_path: r"C:\tmp\blob2.dat".into(),
                folder_key: [8u8; 32],
                file_count: 7,
                total_bytes: 235,
                is_sealed: false,
            });
            let snap_open_file = dir.join("Secret_Note.txt");
            let _ = std::fs::write(&snap_open_file, b"snap sample");
            sess.sealed_files.push(crate::container::SealedFileEntry {
                id: 10,
                file_path: r"C:\Users\Alice\Downloads\Tax_Return_2026.pdf".into(),
                blob_path: r"C:\tmp\f1.fdat".into(),
                file_key: [3u8; 32],
                file_bytes: 2_450_000,
                is_sealed: true,
            });
            sess.sealed_files.push(crate::container::SealedFileEntry {
                id: 11,
                file_path: snap_open_file.to_string_lossy().to_string(),
                blob_path: r"C:\tmp\f2.fdat".into(),
                file_key: [4u8; 32],
                file_bytes: 4096,
                is_sealed: false,
            });
            st.session = Some(sess);
            st.screen = Screen::Unlocked;
            st.app_unlocked = true;
            st.status_msg = "Workspace unlocked".into();
            st.tab = Tab::Folders;
            st.folder_mode_cache.insert(1, "Fast ACL");
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-private.png"));
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, 560, &dir.join("compact-private.png"));
            st.confirm_unlock_dirs = true;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-private-confirm.png"));
            st.confirm_unlock_dirs = false;
            st.show_about = true;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-about.png"));
            st.show_about = false;
            st.tab = Tab::Shield;
            st.shield.subtab = crate::shield_ui::ShieldSubTab::Apps;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-blocked-apps.png"));
            st.shield.subtab = crate::shield_ui::ShieldSubTab::Websites;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-blocked-sites.png"));
            st.shield.subtab = crate::shield_ui::ShieldSubTab::Safety;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-blocked-options.png"));
            st.tab = Tab::Settings;
            let orig_sync = st.shield_sync_with_vault;
            st.settings_subtab = SettingsSubTab::General;
            let orig_task = st.task_enabled_cached;
            let orig_auto = st.autostart_enabled;
            st.task_enabled_cached = true;
            st.autostart_enabled = true;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-settings-general.png"));
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, 560, &dir.join("compact-settings-general.png"));
            st.task_enabled_cached = orig_task;
            st.autostart_enabled = orig_auto;
            st.settings_subtab = SettingsSubTab::Security;
            st.capture_block = false;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-settings-advanced.png"));
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, 560, &dir.join("compact-settings-advanced.png"));
            st.capture_block = true;
            st.shield_sync_with_vault = orig_sync;
            st.hotkey_modal = true;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-settings-hotkey.png"));
            st.hotkey_modal = false;
            st.settings_subtab = SettingsSubTab::General;
            let _ = std::fs::remove_file(&snap_open_file);
        }

        if let Ok(UnlockOutcome::Opened(decoy)) = unlock_container(&tmp_vault, b"test-alt-pin", 8192, false) {
            st.session = Some(decoy);
            st.screen = Screen::Unlocked;
            st.tab = Tab::Files;
            st.status_msg = "Local notes synced".into();
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-decoy-files.png"));
            st.tab = Tab::Folders;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-decoy-snippets.png"));
            st.tab = Tab::Settings;
            render_fn(&mut |c, w, h| paint_app(&mut st, c, w, h), WIN_W, WIN_H, &dir.join("light-decoy-prefs.png"));
        }

        let _ = std::fs::remove_file(&tmp_vault);
        if keep_dir.is_none() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn init_and_rekey_validation_and_rollback_invariants() {
        let _gdip = GdipSession::start().unwrap();
        let mits = MitigationReport {
            extension_point_disabled: true,
            dynamic_code_prohibited: true,
            strict_handles: true,
        };
        let dir = std::env::temp_dir().join(format!("flock-ui-rekey-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let missing_vault = dir.join("fresh-vault.dat");

        let mut st = AppState::new(Some([0u8; 32]), mits, Some(missing_vault.clone())).unwrap();
        assert!(st.screen == Screen::InitVault);
        assert!(st.purpose == PinPurpose::InitMain);

        // Short Main PIN rejected
        for b in b"123" {
            st.push_pin_byte(*b);
        }
        submit_pin(&mut st);
        assert!(st.purpose == PinPurpose::InitMain);
        assert!(st.status_is_err);
        assert!(st.init_main_buf.is_none());

        // Valid Main PIN advances to InitDecoy
        st.clear_pin();
        for b in b"1234" {
            st.push_pin_byte(*b);
        }
        submit_pin(&mut st);
        assert!(st.purpose == PinPurpose::InitDecoy);
        assert!(st.init_main_buf.is_some());

        // Short Decoy PIN rejected while preserving Step 1 buffer
        for b in b"99" {
            st.push_pin_byte(*b);
        }
        submit_pin(&mut st);
        assert!(st.purpose == PinPurpose::InitDecoy);
        assert!(st.status_is_err);
        assert!(st.init_main_buf.is_some());

        // Back on fresh-PC InitDecoy returns cleanly to Step 1
        handle_action(&mut st, Action::CancelInit);
        assert!(st.screen == Screen::InitVault);
        assert!(st.purpose == PinPurpose::InitMain);
        assert!(st.init_main_buf.is_none());

        // Rekey without session fails gracefully instead of silently dropping
        st.screen = Screen::Unlocked;
        st.purpose = PinPurpose::RekeyActive;
        for b in b"5678" {
            st.push_pin_byte(*b);
        }
        submit_pin(&mut st);
        assert!(st.purpose == PinPurpose::Unlock);
        assert!(st.status_is_err);
        assert!(st.rekey_new_buf.is_none());

        // Create real vault for confirm-mismatch + failed-save rollback check
        create_container(&missing_vault, b"orig-main", b"orig-decoy", 128 * 1024, 8192).unwrap();
        let UnlockOutcome::Opened(sess) = unlock_container(&missing_vault, b"orig-main", 8192, false).unwrap() else {
            panic!("expected main unlock");
        };
        st.session = Some(sess);
        st.app_unlocked = true;
        handle_action(&mut st, Action::StartRekey);
        assert!(st.purpose == PinPurpose::RekeyActive);

        // Short new PIN rejected
        for b in b"12" {
            st.push_pin_byte(*b);
        }
        submit_pin(&mut st);
        assert!(st.purpose == PinPurpose::RekeyActive);
        assert!(st.status_is_err);

        // Valid Step 1 -> mismatch on Step 2 resets cleanly & wipes buffer
        st.clear_pin();
        for b in b"new-pass-1" {
            st.push_pin_byte(*b);
        }
        submit_pin(&mut st);
        assert!(st.purpose == PinPurpose::RekeyConfirm);
        assert!(st.rekey_new_buf.is_some());
        for b in b"new-pass-2" {
            st.push_pin_byte(*b);
        }
        submit_pin(&mut st);
        assert!(st.purpose == PinPurpose::RekeyActive);
        assert!(st.status_is_err);
        assert!(st.rekey_new_buf.is_none());

        // Failed save_container restores previous slot_key in RAM
        let prev_fp = st.session.as_ref().unwrap().slot_key.with_reassembled(|k| *k).unwrap();
        let fake_split = SplitKey::from_pinned(&PinnedBuffer::from_slice(&[0x5Au8; 32]).unwrap()).unwrap();
        let blocker = dir.join("no-such-dir");
        std::fs::write(&blocker, b"x").unwrap();
        st.session.as_mut().unwrap().container_path = blocker.join("blocked").join("vault.dat");
        let epoch = st.job_epoch;
        finish_background_job(&mut st, epoch, JobOutcome::Rekey { res: Ok(fake_split) });
        assert!(st.status_is_err);
        let after_fp = st.session.as_ref().unwrap().slot_key.with_reassembled(|k| *k).unwrap();
        assert_eq!(prev_fp, after_fp);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
