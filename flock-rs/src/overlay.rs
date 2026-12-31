use crate::container::{unlock_container, OpenVaultSession, UnlockOutcome, DEFAULT_ARGON_KIB};
use crate::defense::{detect_instrumentation, set_capture_exclusion};
use crate::gfx::{
    argb, format_eta_compact, wide, Canvas, FontPack, COL_AMBER, COL_AMBER_BORDER,
    COL_AMBER_GLOW, COL_BORDER, COL_BORDER_STRONG, COL_CARD_BOT, COL_CARD_TOP, COL_EMERALD,
    COL_EMERALD_FILL_BOT, COL_EMERALD_FILL_TOP, COL_HOVER_BOT, COL_HOVER_TOP, COL_INSET_BOT,
    COL_INSET_TOP, COL_MUTED, COL_ROSE, COL_ROSE_BORDER, COL_ROSE_GLOW, COL_SEALED_GLOW,
    COL_SEALED_INK, COL_SKY, COL_SUBTLE, COL_TEXT, COL_WHITE,
};
use crate::legacy::{
    capture_block_config_enabled, clear_auth_fail_persistent, collect_folder_tree_name_hashes, default_vault_container_path,
    estimate_session_workload, harder_encryption_config_enabled, name_sha256, path_sha256,
    persistent_lockout_secs_remaining, record_auth_fail_persistent,
    unlock_all_guarded_combined_with_prog, GuardEntry, ProgressTracker,
};
use crate::mem::{csprng_shuffle, PinnedBuffer};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, ClientToScreen, CreateCompatibleBitmap, CreateCompatibleDC,
    CreateSolidBrush, DeleteDC, DeleteObject, EndPaint, FillRect, InvalidateRect, SelectObject,
    UpdateWindow, PAINTSTRUCT, SRCCOPY,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_LOCAL_SERVER,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, EnumChildWindows, EnumWindows, FindWindowW,
    GetClassNameW, GetClientRect, GetForegroundWindow, GetWindow, GetWindowRect, GetWindowTextW,
    IsIconic, IsWindow, IsWindowVisible, KillTimer, LoadCursorW, MessageBoxW, PostMessageW,
    RegisterClassExW, SetCursor, SetForegroundWindow, SetTimer, SetWindowPos, ShowWindow,
    GW_HWNDPREV, HWND_TOP, IDC_ARROW, IDC_HAND, MB_ICONERROR, MB_OK, SWP_HIDEWINDOW,
    SWP_NOACTIVATE, SWP_NOZORDER, SWP_SHOWWINDOW, SW_HIDE, WM_APP, WM_CHAR, WM_CLOSE,
    WM_CREATE, WM_DESTROY, WM_ERASEBKGND,
    WM_KEYDOWN, WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_PAINT, WM_SETCURSOR, WM_TIMER, WNDCLASSEXW,
    WS_EX_TOOLWINDOW, WS_POPUP,
};

#[link(name = "oleaut32")]
extern "system" {
    fn SysFreeString(bstr: *const u16);
    fn SysStringLen(bstr: *const u16) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount() -> u32;
}

const MAX_PIN_LEN: usize = 96;
const TIMER_ANIM_ID: usize = 11;
const WM_APP_OV_JOB_DONE: u32 = WM_APP + 211;
pub const WM_APP_EXPLORER_UNLOCK: u32 = WM_APP + 212;
pub const WM_APP_EXPLORER_SYNC: u32 = WM_APP + 213;

static HOOK_MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
static LAST_LOC_POST_MS: AtomicU32 = AtomicU32::new(0);

unsafe extern "system" fn explorer_win_event_proc(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    _id_child: i32,
    _thread: u32,
    _time: u32,
) {
    let target = HOOK_MAIN_HWND.load(Ordering::Relaxed);
    if target == 0 || hwnd.is_null() {
        return;
    }
    // Filter strictly to top-level / Explorer tab window objects; ignore child controls from other apps.
    if id_object != 0 {
        return;
    }
    if event != 0x0003 {
        let mut cls = [0u16; 32];
        let n = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32) as usize;
        if n == 0 {
            return;
        }
        let cname = String::from_utf16_lossy(&cls[..n]);
        if cname != "CabinetWClass"
            && cname != "ShellTabWindowClass"
            && cname != "SHELLDLL_DefView"
        {
            return;
        }
    }
    if event == 0x800B {
        let now = GetTickCount();
        let prev = LAST_LOC_POST_MS.load(Ordering::Relaxed);
        if now.wrapping_sub(prev) < 40 {
            return;
        }
        LAST_LOC_POST_MS.store(now, Ordering::Relaxed);
    }
    PostMessageW(target as HWND, WM_APP_EXPLORER_SYNC, 0, 0);
}

pub fn install_explorer_hooks(main_hwnd: HWND) -> Vec<HWINEVENTHOOK> {
    HOOK_MAIN_HWND.store(main_hwnd as isize, Ordering::Relaxed);
    let mut out = Vec::new();
    unsafe {
        // WINEVENT_OUTOFCONTEXT = 0x0000, WINEVENT_SKIPOWNPROCESS = 0x0002
        let h1 = SetWinEventHook(0x0003, 0x0003, ptr::null_mut(), Some(explorer_win_event_proc), 0, 0, 0x0002);
        if !h1.is_null() {
            out.push(h1);
        }
        // Only SHOW/HIDE (0x8002..=0x8003) and LOCATIONCHANGE/NAMECHANGE (0x800B..=0x800C), never CREATE/DESTROY flood.
        let h2 = SetWinEventHook(0x8002, 0x8003, ptr::null_mut(), Some(explorer_win_event_proc), 0, 0, 0x0002);
        if !h2.is_null() {
            out.push(h2);
        }
        let h3 = SetWinEventHook(0x800B, 0x800C, ptr::null_mut(), Some(explorer_win_event_proc), 0, 0, 0x0002);
        if !h3.is_null() {
            out.push(h3);
        }
    }
    out
}

pub fn uninstall_explorer_hooks(hooks: &[HWINEVENTHOOK]) {
    HOOK_MAIN_HWND.store(0, Ordering::Relaxed);
    unsafe {
        for &h in hooks {
            if !h.is_null() {
                UnhookWinEvent(h);
            }
        }
    }
}

const CLSID_SHELL_WINDOWS: GUID = GUID::from_u128(0x9BA05972_F6A8_11CF_A442_00A0C90A8F39);
const IID_ISHELL_WINDOWS: GUID = GUID::from_u128(0x85CB6900_4D95_11CF_960C_0080C7F4EE85);
const IID_IWEB_BROWSER_APP: GUID = GUID::from_u128(0x0002DF05_0000_0000_C000_000000000046);
const IID_ISERVICE_PROVIDER: GUID = GUID::from_u128(0x6D5140C1_7436_11CE_8034_00AA006009FA);
const SID_STOP_LEVEL_BROWSER: GUID = GUID::from_u128(0x4C96BE40_915C_11CF_99D3_00AA004AE837);
const IID_ISHELL_BROWSER: GUID = GUID::from_u128(0x000214E2_0000_0000_C000_000000000046);

#[repr(C)]
#[derive(Clone, Copy)]
struct RawVariant {
    vt: u16,
    r1: u16,
    r2: u16,
    r3: u16,
    val: u64,
    extra: u64,
}

#[derive(Clone)]
pub struct ExplorerTarget {
    pub root_hwnd: HWND,
    pub view_hwnd: HWND,
    pub view_rect: RECT,
    pub folder_path: String,
    pub folder_name: String,
    pub folder_hash: [u8; 32],
}

#[derive(Clone)]
pub struct ExplorerScanResult {
    pub locked_target: Option<ExplorerTarget>,
    pub open_folder_visible: bool,
}

pub enum OverlayUnlockEvent {
    MainReady {
        folder_path: String,
        root_hwnd: isize,
        session: OpenVaultSession,
        unsealed_dirs: Vec<PathBuf>,
        sub_entries: Vec<GuardEntry>,
        unseal_res: Result<(usize, u32, usize, u64), String>,
    },
}

#[derive(Clone, PartialEq, Eq)]
enum OvAction {
    Char(u8),
    Backspace,
    Clear,
    ToggleMode,
    ToggleShift,
    ToggleScramble,
    Submit,
}

#[derive(Clone)]
struct OvHit {
    rect: RECT,
    action: OvAction,
}

struct OvJobResult {
    res: Result<UnlockOutcome, String>,
    instrumented: bool,
    target_path: String,
    root_hwnd: isize,
    unsealed_dirs: Vec<PathBuf>,
    sub_entries: Vec<GuardEntry>,
    unseal_res: Option<Result<(usize, u32, usize, u64), String>>,
}

struct OverlayState {
    hwnd: HWND,
    main_hwnd: HWND,
    baseline_text_sha: Option<[u8; 32]>,
    shared_event: Arc<Mutex<Option<OverlayUnlockEvent>>>,
    target: Option<ExplorerTarget>,
    visible: bool,
    miss_streak: u8,
    anim_tick: u32,
    shake_ticks: u32,
    fail_count: u32,
    cooldown_ticks: u32,
    busy: bool,
    busy_started: Option<Instant>,
    busy_last_anim: Option<Instant>,
    disp_frac: f32,
    prog: Arc<ProgressTracker>,
    passphrase_mode: bool,
    pad_shift: bool,
    scramble_pad: bool,
    digits: [u8; 10],
    pass_chars: Vec<u8>,
    pin_buf: PinnedBuffer,
    pin_len: usize,
    status_msg: String,
    status_err: bool,
    job_slot: Arc<Mutex<Option<OvJobResult>>>,
    hits: Vec<OvHit>,
    hover_idx: Option<usize>,
    fonts: FontPack,
}

impl OverlayState {
    fn new(
        main_hwnd: HWND,
        baseline_text_sha: Option<[u8; 32]>,
        shared_event: Arc<Mutex<Option<OverlayUnlockEvent>>>,
    ) -> Result<Self, String> {
        let mut s = Self {
            hwnd: ptr::null_mut(),
            main_hwnd,
            baseline_text_sha,
            shared_event,
            target: None,
            visible: false,
            miss_streak: 0,
            anim_tick: 0,
            shake_ticks: 0,
            fail_count: 0,
            cooldown_ticks: 0,
            busy: false,
            busy_started: None,
            busy_last_anim: None,
            disp_frac: 0.0,
            prog: Arc::new(ProgressTracker::new()),
            passphrase_mode: false,
            pad_shift: false,
            scramble_pad: false,
            digits: *b"1234567890",
            pass_chars: b"abcdefghijklmnopqrstuvwxyz0123456789-_!@#.".to_vec(),
            pin_buf: PinnedBuffer::new(MAX_PIN_LEN)?,
            pin_len: 0,
            status_msg: "Enter passcode to access folder".into(),
            status_err: false,
            job_slot: Arc::new(Mutex::new(None)),
            hits: Vec::new(),
            hover_idx: None,
            fonts: FontPack::new(),
        };
        let _ = csprng_shuffle(&mut s.pass_chars);
        Ok(s)
    }

    fn apply_digits_order(&mut self) {
        self.digits = *b"1234567890";
        if self.scramble_pad {
            let _ = csprng_shuffle(&mut self.digits);
        }
    }

    fn clear_pin(&mut self) {
        self.pin_buf.wipe_now();
        self.pin_len = 0;
    }

    fn push_byte(&mut self, b: u8) {
        if self.pin_len < MAX_PIN_LEN && !self.busy && self.cooldown_ticks == 0 {
            self.pin_buf.as_mut_slice()[self.pin_len] = b;
            self.pin_len += 1;
            self.status_err = false;
            self.status_msg = "Enter passcode to access folder".into();
        }
    }

    fn pop_byte(&mut self) {
        if self.pin_len > 0 && !self.busy {
            self.pin_len -= 1;
            self.pin_buf.as_mut_slice()[self.pin_len] = 0;
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct CachedComShell {
    root_hwnd: isize,
    view_hwnd: isize,
    folder_path: String,
    folder_hash: [u8; 32],
}

struct ComPoller {
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    cache: Arc<Mutex<Vec<CachedComShell>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ComPoller {
    fn start(main_hwnd: HWND) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(true), Condvar::new()));
        let cache = Arc::new(Mutex::new(Vec::<CachedComShell>::new()));

        let s_bg = stop.clone();
        let w_bg = wake.clone();
        let c_bg = cache.clone();
        let hwnd_val = main_hwnd as isize;

        let handle = std::thread::spawn(move || {
            let co_hr = unsafe { CoInitializeEx(ptr::null(), 2 /* COINIT_APARTMENTTHREADED */) };
            let cab_cls = wide("CabinetWClass");
            while !s_bg.load(Ordering::Relaxed) {
                {
                    let (ref lock, ref cvar) = *w_bg;
                    if let Ok(mut pending) = lock.lock() {
                        if !*pending {
                            let res = cvar.wait_timeout(pending, Duration::from_millis(500));
                            pending = res.map(|(g, _)| g).unwrap_or_else(|e| e.into_inner().0);
                        }
                        *pending = false;
                    }
                }
                if s_bg.load(Ordering::Relaxed) {
                    break;
                }
                let explorer_open = unsafe { !FindWindowW(cab_cls.as_ptr(), ptr::null()).is_null() };
                let fresh = if explorer_open {
                    poll_shell_windows_offthread()
                } else {
                    Vec::new()
                };
                let mut changed = false;
                if let Ok(mut g) = c_bg.lock() {
                    if *g != fresh {
                        *g = fresh;
                        changed = true;
                    }
                }
                if changed && hwnd_val != 0 {
                    unsafe { PostMessageW(hwnd_val as HWND, WM_APP_EXPLORER_SYNC, 0, 0) };
                }
            }
            if co_hr == 0 || co_hr == 1 {
                unsafe { CoUninitialize() };
            }
        });

        Self {
            stop,
            wake,
            cache,
            thread: Mutex::new(Some(handle)),
        }
    }

    fn trigger(&self) {
        let (ref lock, ref cvar) = *self.wake;
        if let Ok(mut pending) = lock.try_lock() {
            *pending = true;
            cvar.notify_one();
        }
    }

    fn snapshot(&self) -> Vec<CachedComShell> {
        self.cache
            .try_lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let (ref lock, ref cvar) = *self.wake;
        if let Ok(mut pending) = lock.lock() {
            *pending = true;
            cvar.notify_all();
        }
        if let Ok(mut th) = self.thread.lock() {
            if let Some(h) = th.take() {
                let _ = h.join();
            }
        }
    }
}

pub struct OverlayController {
    hwnd: HWND,
    co_inited: bool,
    pub shared_event: Arc<Mutex<Option<OverlayUnlockEvent>>>,
    com_poller: ComPoller,
}

impl OverlayController {
    pub fn create(main_hwnd: HWND, baseline_text_sha: Option<[u8; 32]>) -> Option<Self> {
        let co_hr = unsafe { CoInitializeEx(ptr::null(), 2 /* COINIT_APARTMENTTHREADED */) };
        let co_inited = co_hr == 0 || co_hr == 1;
        let shared_event = Arc::new(Mutex::new(None));
        let st = match OverlayState::new(main_hwnd, baseline_text_sha, shared_event.clone()) {
            Ok(s) => Box::new(s),
            Err(_) => {
                if co_inited {
                    unsafe { CoUninitialize() };
                }
                return None;
            }
        };
        let st_ptr = Box::into_raw(st);
        let cls = wide("FlockNotesPaneW5");
        let title = wide("notes-pane");
        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: Some(overlay_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: ptr::null_mut(),
                hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
                hbrBackground: ptr::null_mut(),
                lpszMenuName: ptr::null(),
                lpszClassName: cls.as_ptr(),
                hIconSm: ptr::null_mut(),
            };
            RegisterClassExW(&wc);
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                cls.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                -32000,
                -32000,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                st_ptr as *const _,
            );
            if hwnd.is_null() {
                drop(Box::from_raw(st_ptr));
                if co_inited {
                    CoUninitialize();
                }
                return None;
            }
            set_capture_exclusion(hwnd, capture_block_config_enabled());
            Some(Self {
                hwnd,
                co_inited,
                shared_event,
                com_poller: ComPoller::start(main_hwnd),
            })
        }
    }

    pub fn set_capture_block(&self, enabled: bool) {
        let _ = set_capture_exclusion(self.hwnd, enabled);
    }

    pub fn sync_explorer(
        &self,
        enabled: bool,
        sealed_entries: &[GuardEntry],
        open_entries: &[GuardEntry],
    ) -> ExplorerScanResult {
        self.com_poller.trigger();
        let cached_com = self.com_poller.snapshot();
        let scan = scan_explorer_targets_nonblocking(&cached_com, sealed_entries, open_entries);
        if self.hwnd.is_null() {
            return scan;
        }
        unsafe {
            let ptr = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
                self.hwnd,
                windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            ) as *mut OverlayState;
            if ptr.is_null() {
                return scan;
            }
            if !enabled {
                let need_hide = {
                    let st = &mut *ptr;
                    if st.visible {
                        st.visible = false;
                        st.target = None;
                        st.clear_pin();
                        true
                    } else {
                        false
                    }
                };
                if need_hide {
                    KillTimer(self.hwnd, TIMER_ANIM_ID);
                    park_overlay_hidden(self.hwnd);
                }
                return scan;
            }

            if let Some(ref tgt) = scan.locked_target {
                let (w, h, need_pos, need_show) = {
                    let st = &mut *ptr;
                    st.miss_streak = 0;
                    let changed_folder = st
                        .target
                        .as_ref()
                        .map(|prev| prev.folder_hash != tgt.folder_hash || prev.view_hwnd != tgt.view_hwnd)
                        .unwrap_or(true);
                    if changed_folder && !st.busy {
                        st.clear_pin();
                        st.status_msg = "Enter passcode to access folder".into();
                        st.status_err = false;
                        st.apply_digits_order();
                    }
                    st.target = Some(tgt.clone());
                    let w = (tgt.view_rect.right - tgt.view_rect.left).max(1);
                    let h = (tgt.view_rect.bottom - tgt.view_rect.top).max(1);
                    let was_visible = st.visible;
                    if !was_visible {
                        st.visible = true;
                    }
                    (w, h, !was_visible, !was_visible)
                };
                // End &mut OverlayState before Win32 calls that can synchronously trigger WM_PAINT.
                let prev = GetWindow(tgt.root_hwnd, GW_HWNDPREV);
                let insert_after = if prev.is_null() || prev == self.hwnd {
                    HWND_TOP
                } else {
                    prev
                };
                if prev != self.hwnd || need_pos || cur_rect_differs(self.hwnd, tgt.view_rect) {
                    SetWindowPos(
                        self.hwnd,
                        insert_after,
                        tgt.view_rect.left,
                        tgt.view_rect.top,
                        w,
                        h,
                        SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                }
                if need_show {
                    SetTimer(self.hwnd, TIMER_ANIM_ID, 33, None);
                    InvalidateRect(self.hwnd, ptr::null(), 0);
                    UpdateWindow(self.hwnd);
                }
            } else {
                let need_hide = {
                    let st = &mut *ptr;
                    if st.visible {
                        // During Explorer F5 refresh, SHELLDLL_DefView briefly flickers while active tab stays locked.
                        let hold_for_refresh = !st.busy
                            && st
                                .target
                                .as_ref()
                                .map(|t| still_on_same_tab(t) && st.miss_streak < 5)
                                .unwrap_or(false);
                        if hold_for_refresh || st.busy {
                            st.miss_streak = st.miss_streak.saturating_add(1);
                            false
                        } else {
                            st.miss_streak = 0;
                            st.visible = false;
                            st.target = None;
                            st.clear_pin();
                            true
                        }
                    } else {
                        false
                    }
                };
                if need_hide {
                    KillTimer(self.hwnd, TIMER_ANIM_ID);
                    park_overlay_hidden(self.hwnd);
                }
            }
        }
        scan
    }

    pub fn hide_immediately(&self) {
        if self.hwnd.is_null() {
            return;
        }
        unsafe {
            let ptr = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
                self.hwnd,
                windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            ) as *mut OverlayState;
            if !ptr.is_null() {
                let st = &mut *ptr;
                st.visible = false;
                st.target = None;
                st.clear_pin();
            }
            KillTimer(self.hwnd, TIMER_ANIM_ID);
            park_overlay_hidden(self.hwnd);
        }
    }

    pub fn is_visible(&self) -> bool {
        !self.hwnd.is_null() && unsafe { IsWindowVisible(self.hwnd) != 0 }
    }

    pub fn destroy(&self) {
        self.com_poller.shutdown();
        if !self.hwnd.is_null() {
            unsafe {
                DestroyWindow(self.hwnd);
            }
        }
        if self.co_inited {
            unsafe { CoUninitialize() };
        }
    }
}

unsafe fn park_overlay_hidden(hwnd: HWND) {
    ShowWindow(hwnd, SW_HIDE);
    SetWindowPos(
        hwnd,
        ptr::null_mut(),
        -32000,
        -32000,
        0,
        0,
        SWP_HIDEWINDOW | SWP_NOACTIVATE | SWP_NOZORDER,
    );
}

fn cur_rect_differs(hwnd: HWND, expected: RECT) -> bool {
    let mut cur: RECT = unsafe { std::mem::zeroed() };
    if unsafe { GetWindowRect(hwnd, &mut cur) == 0 } {
        return true;
    }
    cur.left != expected.left
        || cur.top != expected.top
        || cur.right != expected.right
        || cur.bottom != expected.bottom
}

unsafe extern "system" fn overlay_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongPtrW, SetWindowLongPtrW, CREATESTRUCTW, GWLP_USERDATA,
    };

    if msg == WM_CREATE {
        let cs = &*(lparam as *const CREATESTRUCTW);
        let ptr = cs.lpCreateParams as *mut OverlayState;
        (*ptr).hwnd = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);
        return 0;
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut OverlayState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let st = &mut *ptr;

    match msg {
        WM_ERASEBKGND => 1,
        WM_TIMER => {
            if wparam == TIMER_ANIM_ID {
                if let Some(ref mut tgt) = st.target {
                    if IsWindow(tgt.root_hwnd) == 0 || IsIconic(tgt.root_hwnd) != 0 {
                        st.visible = false;
                        st.target = None;
                        st.clear_pin();
                        KillTimer(hwnd, TIMER_ANIM_ID);
                        park_overlay_hidden(hwnd);
                        return 0;
                    }
                    if let Some(live_rc) = valid_view_client_rect(tgt.view_hwnd, tgt.root_hwnd) {
                        tgt.view_rect = live_rc;
                    }
                    let prev = GetWindow(tgt.root_hwnd, GW_HWNDPREV);
                    let insert_after = if prev.is_null() || prev == hwnd { HWND_TOP } else { prev };
                    if prev != hwnd || cur_rect_differs(hwnd, tgt.view_rect) {
                        SetWindowPos(
                            hwnd,
                            insert_after,
                            tgt.view_rect.left,
                            tgt.view_rect.top,
                            (tgt.view_rect.right - tgt.view_rect.left).max(1),
                            (tgt.view_rect.bottom - tgt.view_rect.top).max(1),
                            SWP_NOACTIVATE,
                        );
                    }
                }
                st.anim_tick = st.anim_tick.wrapping_add(1);
                if st.busy {
                    let now = Instant::now();
                    let dt = st
                        .busy_last_anim
                        .map(|p| now.saturating_duration_since(p).as_secs_f32().clamp(0.005, 0.2))
                        .unwrap_or(0.033);
                    st.busy_last_anim = Some(now);
                    let target = st.prog.live_status().frac;
                    let alpha = 1.0 - (-dt * 15.0).exp();
                    let next = st.disp_frac + (target - st.disp_frac) * alpha;
                    st.disp_frac = next.max(st.disp_frac).clamp(0.02, 1.0);
                }
                if st.shake_ticks > 0 {
                    st.shake_ticks -= 1;
                }
                if st.cooldown_ticks > 0 {
                    st.cooldown_ticks -= 1;
                    if st.cooldown_ticks == 0 {
                        st.status_err = false;
                        st.status_msg = "Enter passcode to access folder".into();
                    }
                }
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rc);
            let w = (rc.right - rc.left).max(1);
            let h = (rc.bottom - rc.top).max(1);
            let mem = CreateCompatibleDC(hdc);
            let bmp = if !mem.is_null() {
                CreateCompatibleBitmap(hdc, w, h)
            } else {
                ptr::null_mut()
            };
            let mut painted = false;
            if !mem.is_null() && !bmp.is_null() {
                let old = SelectObject(mem, bmp as _);
                if let Some(canvas) = Canvas::from_hdc(mem) {
                    paint_overlay(st, &canvas, w, h);
                    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
                    painted = true;
                }
                SelectObject(mem, old);
            }
            if !bmp.is_null() {
                DeleteObject(bmp as _);
            }
            if !mem.is_null() {
                DeleteDC(mem);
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
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let hit = hit_find(&st.hits, x, y);
            if hit != st.hover_idx {
                st.hover_idx = hit;
                InvalidateRect(hwnd, ptr::null(), 0);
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
            // Focus overlay cleanly on click so typing doesn't go behind it into Explorer!
            SetForegroundWindow(hwnd);
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            if let Some(idx) = hit_find(&st.hits, x, y) {
                let act = st.hits[idx].action.clone();
                handle_overlay_action(st, act);
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }
        WM_CHAR => {
            if !st.busy && st.cooldown_ticks == 0 {
                let ch = (wparam & 0xFFFF) as u16;
                if ch >= 32 && ch <= 126 {
                    st.push_byte(ch as u8);
                    InvalidateRect(hwnd, ptr::null(), 0);
                }
            }
            0
        }
        WM_KEYDOWN => {
            let vk = wparam as u32;
            if vk == 0x0D {
                submit_overlay_pin(st);
                InvalidateRect(hwnd, ptr::null(), 0);
            } else if vk == 0x08 {
                st.pop_byte();
                InvalidateRect(hwnd, ptr::null(), 0);
            } else if vk == 0x1B {
                st.clear_pin();
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }
        WM_APP_OV_JOB_DONE => {
            let done = st.job_slot.lock().ok().and_then(|mut g| g.take());
            if let Some(job) = done {
                finish_overlay_job(st, job);
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_ANIM_ID);
            st.clear_pin();
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            drop(Box::from_raw(ptr));
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn handle_overlay_action(st: &mut OverlayState, act: OvAction) {
    match act {
        OvAction::Char(b) => {
            let ch = if st.passphrase_mode && st.pad_shift && b.is_ascii_lowercase() {
                b.to_ascii_uppercase()
            } else {
                b
            };
            st.push_byte(ch);
        }
        OvAction::Backspace => st.pop_byte(),
        OvAction::Clear => {
            st.clear_pin();
            st.hover_idx = None;
            st.status_err = false;
            st.status_msg = "Enter passcode to access folder".into();
        }
        OvAction::ToggleMode => {
            st.passphrase_mode = !st.passphrase_mode;
            st.pad_shift = false;
            st.hover_idx = None;
            st.clear_pin();
        }
        OvAction::ToggleShift => {
            st.pad_shift = !st.pad_shift;
        }
        OvAction::ToggleScramble => {
            st.scramble_pad = !st.scramble_pad;
            st.apply_digits_order();
            let _ = csprng_shuffle(&mut st.pass_chars);
            st.status_err = false;
            st.status_msg = if st.scramble_pad {
                "Keypad randomized".into()
            } else {
                "Standard keypad layout".into()
            };
        }
        OvAction::Submit => submit_overlay_pin(st),
    }
}

fn submit_overlay_pin(st: &mut OverlayState) {
    if st.pin_len == 0 || st.busy {
        return;
    }
    let rem_lock = persistent_lockout_secs_remaining();
    if rem_lock > 0 {
        st.cooldown_ticks = rem_lock.saturating_mul(30);
        st.status_err = true;
        st.status_msg = format!("Wait {rem_lock}s before retrying");
        st.clear_pin();
        return;
    }
    if st.cooldown_ticks > 0 {
        return;
    }
    let Some(ref tgt) = st.target else {
        return;
    };
    let target_path = tgt.folder_path.clone();
    let target_root = tgt.root_hwnd as isize;
    let vault_path = default_vault_container_path();
    if !vault_path.exists() {
        st.status_err = true;
        st.status_msg = "Initialize workspace in Flock Notes first".into();
        return;
    }
    let Ok(mut copy) = PinnedBuffer::new(st.pin_len) else {
        return;
    };
    copy.as_mut_slice().copy_from_slice(&st.pin_buf.as_slice()[..st.pin_len]);
    st.clear_pin();
    let now = Instant::now();
    st.busy = true;
    st.busy_started = Some(now);
    st.busy_last_anim = Some(now);
    st.disp_frac = 0.03;
    st.prog.begin_prep_smart(3, 1, 0, harder_encryption_config_enabled(), true);
    st.status_err = false;
    st.status_msg = "Verifying...".into();

    let instrumented = detect_instrumentation(st.baseline_text_sha.as_ref());
    let hwnd_val = st.hwnd as isize;
    let slot = st.job_slot.clone();
    let p_prog = st.prog.clone();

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

        let mut resolved_target = target_path.clone();
        let mut unsealed_dirs = Vec::new();
        let mut sub_entries = Vec::new();
        let mut unseal_res = None;

        if let Ok(UnlockOutcome::Opened(ref mut sess)) = res {
            if sess.has_audit_priv {
                clear_auth_fail_persistent();
                let (eb, ef, hd) = estimate_session_workload(sess, false);
                p_prog.seed_workload(eb, ef, hd);
                p_prog.advance_prep(12);
                resolved_target = sess
                    .sealed_folders
                    .iter()
                    .find(|sf| {
                        sf.folder_path.eq_ignore_ascii_case(&target_path)
                            || Path::new(&sf.folder_path)
                                .file_name()
                                .map(|n| n.to_string_lossy().eq_ignore_ascii_case(&target_path))
                                .unwrap_or(false)
                    })
                    .map(|sf| sf.folder_path.clone())
                    .unwrap_or_else(|| target_path.clone());

                let r = unlock_all_guarded_combined_with_prog(
                    sess,
                    !crate::legacy::auto_lock_config_enabled(),
                    Some(&p_prog),
                );
                if r.is_ok() {
                    for sf in &sess.sealed_folders {
                        let dir_p = PathBuf::from(&sf.folder_path);
                        sub_entries.extend(collect_folder_tree_name_hashes(&dir_p));
                        unsealed_dirs.push(dir_p);
                    }
                }
                unseal_res = Some(r);
            } else {
                // Explorer folder overlay is strictly for unlocking the folder; never redirect into app/decoy UI.
                res = Ok(UnlockOutcome::Denied);
            }
        }

        if let Ok(mut g) = slot.lock() {
            *g = Some(OvJobResult {
                res,
                instrumented,
                target_path: resolved_target,
                root_hwnd: target_root,
                unsealed_dirs,
                sub_entries,
                unseal_res,
            });
        }
        unsafe {
            PostMessageW(hwnd_val as HWND, WM_APP_OV_JOB_DONE, 0, 0);
        }
    });
}

fn finish_overlay_job(st: &mut OverlayState, job: OvJobResult) {
    st.busy = false;
    st.busy_started = None;
    st.busy_last_anim = None;
    st.disp_frac = 0.0;
    if job.instrumented {
        show_ad_popup(st.hwnd);
        return;
    }
    match job.res {
        Ok(UnlockOutcome::Opened(sess)) => {
            st.fail_count = 0;
            st.cooldown_ticks = 0;
            if sess.has_audit_priv {
                st.status_err = false;
                st.status_msg = "Unlocked".into();
                if let Ok(mut g) = st.shared_event.lock() {
                    *g = Some(OverlayUnlockEvent::MainReady {
                        folder_path: job.target_path,
                        root_hwnd: job.root_hwnd,
                        session: sess,
                        unsealed_dirs: job.unsealed_dirs,
                        sub_entries: job.sub_entries,
                        unseal_res: job.unseal_res.unwrap_or(Err("unseal error".into())),
                    });
                }
                unsafe {
                    PostMessageW(st.main_hwnd, WM_APP_EXPLORER_UNLOCK, 0, 0);
                }
            } else {
                st.shake_ticks = 14;
                st.status_err = true;
                st.status_msg = "Incorrect folder passcode".into();
            }
        }
        Ok(UnlockOutcome::Denied) => {
            let (fails, penalty_secs) = record_auth_fail_persistent();
            st.fail_count = fails;
            st.shake_ticks = 14;
            st.status_err = true;
            st.cooldown_ticks = penalty_secs.saturating_mul(30);
            if fails >= 4 {
                st.status_msg = format!("Access denied. Wait {penalty_secs}s...");
                show_ad_popup(st.hwnd);
            } else {
                st.status_msg = "Incorrect folder passcode".into();
            }
        }
        Err(e) => {
            st.shake_ticks = 12;
            st.status_err = true;
            st.status_msg = e;
        }
    }
}

unsafe fn still_on_same_tab(tgt: &ExplorerTarget) -> bool {
    if IsWindow(tgt.root_hwnd) == 0 || IsWindowVisible(tgt.root_hwnd) == 0 || IsIconic(tgt.root_hwnd) != 0 {
        return false;
    }
    struct TabProbe {
        expected: String,
        matched: bool,
    }
    unsafe extern "system" fn cb(h: HWND, lp: LPARAM) -> i32 {
        if IsWindowVisible(h) == 0 {
            return 1;
        }
        let tp = &mut *(lp as *mut TabProbe);
        let mut cls = [0u16; 64];
        let n = GetClassNameW(h, cls.as_mut_ptr(), cls.len() as i32) as usize;
        if n > 0 && String::from_utf16_lossy(&cls[..n]) == "ShellTabWindowClass" {
            let mut txt = [0u16; 260];
            let tn = GetWindowTextW(h, txt.as_mut_ptr(), txt.len() as i32) as usize;
            if tn > 0 && String::from_utf16_lossy(&txt[..tn]).eq_ignore_ascii_case(&tp.expected) {
                tp.matched = true;
                return 0;
            }
        }
        1
    }
    let mut probe = TabProbe {
        expected: tgt.folder_name.clone(),
        matched: false,
    };
    EnumChildWindows(tgt.root_hwnd, Some(cb), &mut probe as *mut _ as LPARAM);
    probe.matched
}

fn show_ad_popup(hwnd: HWND) {
    let text = wide("Location is not available.\n\nAccess is denied. (0x80070005)");
    let title = wide("File Explorer");
    unsafe {
        MessageBoxW(hwnd, text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(test)]
pub fn paint_overlay_preview(
    c: &Canvas,
    fonts: &FontPack,
    w: i32,
    h: i32,
    folder_name: &str,
    pin_len: usize,
) {
    let Ok(mut st) = OverlayState::new(ptr::null_mut(), None, Arc::new(Mutex::new(None))) else {
        return;
    };
    st.pin_len = pin_len;
    st.target = Some(ExplorerTarget {
        root_hwnd: ptr::null_mut(),
        view_hwnd: ptr::null_mut(),
        view_rect: RECT { left: 0, top: 0, right: w, bottom: h },
        folder_path: folder_name.to_string(),
        folder_name: folder_name.to_string(),
        folder_hash: [0u8; 32],
    });
    let _ = fonts;
    paint_overlay(&mut st, c, w, h);
}

fn paint_overlay(st: &mut OverlayState, c: &Canvas, w: i32, h: i32) {
    st.hits.clear();
    let phase = (st.anim_tick as f32) * 0.06;
    let pulse = (phase * 1.4).sin() * 0.5 + 0.5;
    c.draw_liquid_background_phase(w, h, phase);

    let shake = if st.shake_ticks > 0 {
        let damp = (st.shake_ticks as f32) / 14.0;
        (((st.shake_ticks as f32) * 1.9).sin() * 9.0 * damp) as i32
    } else {
        0
    };

    let compact = h < 440 || w < 380;
    let card_w = (w - 32).clamp(240, 368).min((w - 12).max(200));
    let raw_card_h = if st.passphrase_mode {
        (h - 24).clamp(300, 466)
    } else if compact {
        (h - 20).clamp(270, 410)
    } else {
        (h - 28).clamp(340, 444)
    };
    let card_h = raw_card_h.min((h - 12).max(210));
    let cx = ((w - card_w) / 2) + shake;
    let cy = (h - card_h) / 2;

    let ov_card_rc = RECT {
        left: cx,
        top: cy,
        right: cx + card_w,
        bottom: cy + card_h,
    };
    c.draw_soft_shadow(ov_card_rc, 16.0, 10, 26);
    c.draw_glass_card(
        ov_card_rc,
        16.0,
        COL_CARD_TOP,
        COL_CARD_BOT,
        COL_BORDER,
        true,
    );

    let folder_title = st
        .target
        .as_ref()
        .map(|t| t.folder_name.clone())
        .unwrap_or_else(|| "Protected Folder".into());

    // Top row: Sealed Cobalt status badge + keypad order toggle
    c.draw_pill_badge(
        RECT {
            left: cx + 18,
            top: cy + 16,
            right: cx + 128,
            bottom: cy + 39,
        },
        st.fonts.f_small,
        "View Locked",
        if st.status_err { COL_ROSE } else { COL_SEALED_INK },
        if st.status_err { COL_ROSE_GLOW } else { COL_SEALED_GLOW },
        if st.status_err { COL_ROSE_BORDER } else { COL_SKY },
    );
    push_ov_btn(
        st,
        c,
        RECT {
            left: cx + card_w - 94,
            top: cy + 15,
            right: cx + card_w - 18,
            bottom: cy + 40,
        },
        if st.scramble_pad { "Random" } else { "Standard" },
        if st.scramble_pad { COL_AMBER_GLOW } else { COL_INSET_TOP },
        if st.scramble_pad { COL_AMBER_BORDER } else { COL_BORDER },
        if st.scramble_pad { COL_AMBER } else { COL_MUTED },
        OvAction::ToggleScramble,
    );

    // Unified Cobalt locked padlock + Emerald busy halo
    let lock_y = cy + if compact { 60 } else { 70 };
    c.draw_padlock_pulse((cx + card_w / 2) as f32, lock_y as f32, if compact { 0.88 } else { 1.02 }, st.busy, pulse);
    if st.busy {
        let spin_rc = (lock_y as f32) + 2.0;
        let _ = spin_rc;
        c.draw_ring(
            (cx + card_w / 2) as f32,
            lock_y as f32,
            26.0,
            2.5,
            0.35 + 0.5 * pulse,
            COL_EMERALD,
            COL_BORDER,
        );
    }

    let title_y = lock_y + if compact { 24 } else { 30 };
    c.draw_text(
        st.fonts.f_title,
        COL_TEXT,
        RECT {
            left: cx + 18,
            top: title_y,
            right: cx + card_w - 18,
            bottom: title_y + 26,
        },
        &folder_title,
        1,
        1,
        true,
    );

    let st_col = if st.busy {
        COL_AMBER
    } else if st.status_err {
        COL_ROSE
    } else {
        COL_MUTED
    };
    let sub_text = if st.cooldown_ticks > 0 {
        format!("Wait {}s...", (st.cooldown_ticks + 29) / 30)
    } else {
        st.status_msg.clone()
    };
    c.draw_text(
        st.fonts.f_small,
        st_col,
        RECT {
            left: cx + 18,
            top: title_y + 25,
            right: cx + card_w - 18,
            bottom: title_y + 44,
        },
        &sub_text,
        1,
        1,
        true,
    );

    // Password field + PIN/Text mode button
    let box_y = title_y + 48;
    let box_rc = RECT {
        left: cx + 18,
        top: box_y,
        right: cx + card_w - 18,
        bottom: box_y + 42,
    };
    c.draw_glass_card(
        box_rc,
        10.0,
        COL_CARD_TOP,
        COL_INSET_TOP,
        if st.status_err {
            COL_ROSE_BORDER
        } else if st.pin_len > 0 {
            COL_EMERALD
        } else {
            COL_BORDER_STRONG
        },
        false,
    );
    let max_dots = if compact { 10 } else { 14 };
    let dots = if st.pin_len == 0 {
        if st.busy { "Checking...".to_string() } else { "Tap or type passcode...".to_string() }
    } else {
        let blink = if (st.anim_tick / 14) % 2 == 0 && !st.busy { "|" } else { "" };
        let extra = if st.pin_len > max_dots { "+" } else { "" };
        format!("{}{extra}{blink}", "● ".repeat(st.pin_len.min(max_dots)))
    };
    c.draw_text(
        if st.pin_len == 0 { st.fonts.f_ui } else { st.fonts.f_bold },
        if st.pin_len == 0 {
            COL_SUBTLE
        } else if st.status_err {
            COL_ROSE
        } else {
            COL_EMERALD
        },
        RECT {
            left: box_rc.left + 12,
            top: box_rc.top,
            right: box_rc.right - 78,
            bottom: box_rc.bottom,
        },
        &dots,
        0,
        1,
        true,
    );
    push_ov_btn(
        st,
        c,
        RECT {
            left: box_rc.right - 72,
            top: box_rc.top + 5,
            right: box_rc.right - 5,
            bottom: box_rc.bottom - 5,
        },
        if st.passphrase_mode { "PIN" } else { "Text" },
        COL_CARD_TOP,
        COL_BORDER,
        COL_TEXT,
        OvAction::ToggleMode,
    );

    // Keypad area dynamically sized inside remaining card height
    let pad_top = box_y + 52;
    let btn_h = 40;
    let pad_bottom = cy + card_h - btn_h - 16;
    let avail_h = (pad_bottom - pad_top - 8).max(120);
    let px = cx + 18;
    let pw = card_w - 36;

    if !st.passphrase_mode {
        let gap = 7;
        let cols = 3;
        let bw = (pw - gap * (cols - 1)) / cols;
        let bh = ((avail_h - gap * 3) / 4).clamp(28, 44);
        for r in 0..4 {
            for col in 0..3 {
                let bx = px + col * (bw + gap);
                let by = pad_top + r * (bh + gap);
                let rc = RECT { left: bx, top: by, right: bx + bw, bottom: by + bh };
                match (r, col) {
                    (3, 0) => push_ov_btn(st, c, rc, "Clear", COL_INSET_TOP, COL_BORDER, COL_AMBER, OvAction::Clear),
                    (3, 1) => {
                        let lbl = String::from(st.digits[9] as char);
                        push_ov_btn(st, c, rc, &lbl, COL_CARD_TOP, COL_BORDER, COL_TEXT, OvAction::Char(st.digits[9]));
                    }
                    (3, 2) => {
                        push_ov_btn(st, c, rc, "", COL_INSET_TOP, COL_BORDER, COL_ROSE, OvAction::Backspace);
                        c.draw_backspace_icon(rc, COL_ROSE);
                    }
                    _ => {
                        let idx = (r * 3 + col) as usize;
                        let lbl = String::from(st.digits[idx] as char);
                        push_ov_btn(st, c, rc, &lbl, COL_CARD_TOP, COL_BORDER, COL_TEXT, OvAction::Char(st.digits[idx]));
                    }
                }
            }
        }
    } else {
        let cols = 7;
        let gap = 5;
        let bw = (pw - gap * (cols - 1)) / cols;
        let bh = ((avail_h - gap * 6) / 7).clamp(22, 30);
        for idx in 0..st.pass_chars.len().min(42) {
            let r = (idx / 7) as i32;
            let col = (idx % 7) as i32;
            let bx = px + col * (bw + gap);
            let by = pad_top + r * (bh + gap);
            let raw = st.pass_chars[idx];
            let shown = if st.pad_shift && raw.is_ascii_lowercase() {
                raw.to_ascii_uppercase()
            } else {
                raw
            };
            let lbl = String::from(shown as char);
            push_ov_btn(st, c, RECT { left: bx, top: by, right: bx + bw, bottom: by + bh }, &lbl, COL_CARD_TOP, COL_BORDER, COL_TEXT, OvAction::Char(raw));
        }
        let ry = pad_top + 6 * (bh + gap);
        let q = (pw - gap * 3) / 4;
        push_ov_btn(st, c, RECT { left: px, top: ry, right: px + q, bottom: ry + bh }, if st.pad_shift { "SHIFT" } else { "Shift" }, if st.pad_shift { COL_EMERALD_FILL_TOP } else { COL_INSET_TOP }, COL_BORDER, if st.pad_shift { COL_WHITE } else { COL_TEXT }, OvAction::ToggleShift);
        push_ov_btn(st, c, RECT { left: px + q + gap, top: ry, right: px + 2 * q + gap, bottom: ry + bh }, "Space", COL_INSET_TOP, COL_BORDER, COL_TEXT, OvAction::Char(b' '));
        let bs_rc = RECT { left: px + 2 * (q + gap), top: ry, right: px + 3 * q + 2 * gap, bottom: ry + bh };
        push_ov_btn(st, c, bs_rc, "", COL_INSET_TOP, COL_BORDER, COL_ROSE, OvAction::Backspace);
        c.draw_backspace_icon(bs_rc, COL_ROSE);
        push_ov_btn(st, c, RECT { left: px + 3 * (q + gap), top: ry, right: px + pw, bottom: ry + bh }, "Clear", COL_INSET_TOP, COL_BORDER, COL_AMBER, OvAction::Clear);
    }

    // Unlock CTA pill (renders live byte streaming progress bar on chunky folders)
    let cta_rc = RECT {
        left: px,
        top: cy + card_h - btn_h - 14,
        right: px + pw,
        bottom: cy + card_h - 14,
    };
    if st.busy {
        let live = st.prog.live_status();
        let disp = st.disp_frac.max(live.frac).clamp(0.02, 1.0);
        let pct = if live.finished { 100 } else { ((disp * 100.0).floor() as u32).min(99) };
        let tf = live.files_total;
        let df = live.files_done.min(tf);
        let eta_s = if pct < 99 {
            live.eta_secs.map(|e| format!(" · ~{}", format_eta_compact(e))).unwrap_or_default()
        } else {
            String::new()
        };
        let open_txt = if !live.work_committed {
            format!("Unlocking {pct}%{eta_s}")
        } else if tf > 1 {
            format!("Opening {df}/{tf} ({pct}%){eta_s}")
        } else {
            format!("Opening {pct}%{eta_s}")
        };
        let el_ms = st
            .busy_started
            .map(|s| s.elapsed().as_millis().min(u32::MAX as u128) as u32)
            .unwrap_or_else(|| st.anim_tick.wrapping_mul(33));
        let label_rc = RECT {
            left: cta_rc.left,
            top: cta_rc.top,
            right: cta_rc.right,
            bottom: cta_rc.bottom - 9,
        };
        c.draw_glass_card(label_rc, 9.0, COL_AMBER_BORDER, COL_AMBER, COL_AMBER, false);
        c.draw_text(st.fonts.f_bold, COL_WHITE, label_rc, &open_txt, 1, 1, true);
        let bar_rc = RECT {
            left: cta_rc.left,
            top: cta_rc.bottom - 6,
            right: cta_rc.right,
            bottom: cta_rc.bottom,
        };
        c.draw_progress_bar(bar_rc, 3.0, disp, el_ms, COL_SKY, COL_EMERALD_FILL_TOP, COL_EMERALD);
    } else {
        push_ov_btn(
            st,
            c,
            cta_rc,
            if st.busy { "Unlocking All..." } else { "Unlock All" },
            if st.busy { COL_INSET_TOP } else { COL_EMERALD_FILL_TOP },
            if st.busy { COL_AMBER } else { COL_EMERALD },
            if st.busy { COL_MUTED } else { COL_WHITE },
            OvAction::Submit,
        );
    }
}

fn push_ov_btn(
    st: &mut OverlayState,
    c: &Canvas,
    rc: RECT,
    label: &str,
    top_bg: u32,
    border: u32,
    fg: u32,
    action: OvAction,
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
    } else if top_bg == COL_AMBER_GLOW || top_bg == COL_ROSE_GLOW || top_bg == COL_SEALED_GLOW {
        (top_bg, top_bg, border)
    } else {
        (top_bg, COL_INSET_BOT, border)
    };
    c.draw_glass_card(rc, 10.0, t, b, brd, true);
    c.draw_text(
        st.fonts.f_bold,
        fg,
        RECT { left: rc.left + 4, top: rc.top, right: rc.right - 4, bottom: rc.bottom },
        label,
        1,
        1,
        true,
    );
    st.hits.push(OvHit { rect: rc, action });
}

fn hit_find(hits: &[OvHit], x: i32, y: i32) -> Option<usize> {
    hits.iter()
        .enumerate()
        .rev()
        .find(|(_, h)| x >= h.rect.left && x <= h.rect.right && y >= h.rect.top && y <= h.rect.bottom)
        .map(|(i, _)| i)
}

// ============================================================================
// Hybrid Non-Blocking COM IShellWindows + Win32 CabinetWClass/ShellTabWindowClass Locator
// ============================================================================
fn poll_shell_windows_offthread() -> Vec<CachedComShell> {
    let mut out = Vec::new();
    unsafe {
        for_each_shell_window(|wb, root_hwnd, folder_path| {
            let mut view_hwnd: HWND = ptr::null_mut();
            if let Some(sp) = com_qi(wb, &IID_ISERVICE_PROVIDER) {
                let sp_vt = *(sp as *const *const usize);
                let query_service: extern "system" fn(
                    *mut c_void,
                    *const GUID,
                    *const GUID,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(*sp_vt.add(3));
                let mut sb: *mut c_void = ptr::null_mut();
                if query_service(sp, &SID_STOP_LEVEL_BROWSER, &IID_ISHELL_BROWSER, &mut sb) == 0 && !sb.is_null() {
                    let sb_vt = *(sb as *const *const usize);
                    let query_sv: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                        std::mem::transmute(*sb_vt.add(15));
                    let mut sv: *mut c_void = ptr::null_mut();
                    if query_sv(sb, &mut sv) == 0 && !sv.is_null() {
                        let sv_vt = *(sv as *const *const usize);
                        let get_win: extern "system" fn(*mut c_void, *mut HWND) -> i32 =
                            std::mem::transmute(*sv_vt.add(3));
                        let _ = get_win(sv, &mut view_hwnd);
                        com_release(sv);
                    }
                    com_release(sb);
                }
                com_release(sp);
            }
            let folder_hash = path_sha256(&folder_path);
            out.push(CachedComShell {
                root_hwnd: root_hwnd as isize,
                view_hwnd: view_hwnd as isize,
                folder_path,
                folder_hash,
            });
        });
    }
    out
}

fn scan_explorer_targets_nonblocking(
    cached_com: &[CachedComShell],
    sealed_entries: &[GuardEntry],
    open_entries: &[GuardEntry],
) -> ExplorerScanResult {
    let mut candidates: Vec<(bool, ExplorerTarget)> = Vec::new();
    let mut open_folder_visible = false;
    if sealed_entries.is_empty() && open_entries.is_empty() {
        return ExplorerScanResult {
            locked_target: None,
            open_folder_visible: false,
        };
    }

    unsafe {
        let fg = GetForegroundWindow();
        let mut com_roots: Vec<HWND> = Vec::new();

        for item in cached_com {
            let root_hwnd = item.root_hwnd as HWND;
            let view_hwnd = item.view_hwnd as HWND;
            if root_hwnd.is_null()
                || IsWindow(root_hwnd) == 0
                || IsWindowVisible(root_hwnd) == 0
                || IsIconic(root_hwnd) != 0
            {
                continue;
            }
            com_roots.push(root_hwnd);

            let is_open_match = open_entries.iter().any(|e| e.path_hash == item.folder_hash)
                || path_within_entries(&item.folder_path, open_entries);
            if is_open_match {
                open_folder_visible = true;
            }

            if sealed_entries.iter().any(|e| e.path_hash == item.folder_hash) {
                if let Some(rc) = valid_view_client_rect(view_hwnd, root_hwnd) {
                    let folder_name = Path::new(&item.folder_path)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| item.folder_path.clone());
                    candidates.push((
                        root_hwnd == fg,
                        ExplorerTarget {
                            root_hwnd,
                            view_hwnd,
                            view_rect: rc,
                            folder_path: item.folder_path.clone(),
                            folder_name,
                            folder_hash: item.folder_hash,
                        },
                    ));
                }
            }
        }

        win32_scan_explorer_fallback(
            fg,
            &com_roots,
            sealed_entries,
            open_entries,
            &mut candidates,
            &mut open_folder_visible,
        );
    }

    let mut out = ExplorerScanResult {
        locked_target: None,
        open_folder_visible,
    };
    if let Some((_, best)) = candidates.iter().find(|(is_fg, _)| *is_fg) {
        out.locked_target = Some(best.clone());
    } else if let Some((_, first)) = candidates.into_iter().next() {
        out.locked_target = Some(first);
    }
    out
}

pub fn scan_explorer_targets(
    sealed_entries: &[GuardEntry],
    open_entries: &[GuardEntry],
) -> ExplorerScanResult {
    // Pure fast Win32 scan (used as non-blocking fallback when no OverlayController poller is attached).
    scan_explorer_targets_nonblocking(&[], sealed_entries, open_entries)
}

unsafe fn for_each_shell_window(mut visitor: impl FnMut(*mut c_void, HWND, String)) {
    let mut sw: *mut c_void = ptr::null_mut();
    if CoCreateInstance(
        &CLSID_SHELL_WINDOWS,
        ptr::null_mut(),
        CLSCTX_LOCAL_SERVER,
        &IID_ISHELL_WINDOWS,
        &mut sw,
    ) != 0
        || sw.is_null()
    {
        return;
    }
    let sw_vt = *(sw as *const *const usize);
    let get_count: extern "system" fn(*mut c_void, *mut i32) -> i32 =
        std::mem::transmute(*sw_vt.add(7));
    let item_fn: extern "system" fn(*mut c_void, RawVariant, *mut *mut c_void) -> i32 =
        std::mem::transmute(*sw_vt.add(8));
    let mut count: i32 = 0;
    if get_count(sw, &mut count) == 0 && count > 0 {
        for i in 0..count.min(64) {
            let var = RawVariant { vt: 3, r1: 0, r2: 0, r3: 0, val: (i as u32) as u64, extra: 0 };
            let mut disp: *mut c_void = ptr::null_mut();
            if item_fn(sw, var, &mut disp) != 0 || disp.is_null() {
                continue;
            }
            if let Some(wb) = com_qi(disp, &IID_IWEB_BROWSER_APP) {
                let wb_vt = *(wb as *const *const usize);
                let get_url: extern "system" fn(*mut c_void, *mut *const u16) -> i32 =
                    std::mem::transmute(*wb_vt.add(30));
                let get_hwnd: extern "system" fn(*mut c_void, *mut isize) -> i32 =
                    std::mem::transmute(*wb_vt.add(37));
                let mut root_val: isize = 0;
                let mut url_bstr: *const u16 = ptr::null();
                let ok_h = get_hwnd(wb, &mut root_val) == 0 && root_val != 0;
                let ok_u = get_url(wb, &mut url_bstr) == 0 && !url_bstr.is_null();
                let url_str = if ok_u {
                    let len = SysStringLen(url_bstr) as usize;
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(url_bstr, len));
                    SysFreeString(url_bstr);
                    s
                } else {
                    String::new()
                };
                if ok_h {
                    if let Some(fp) = decode_file_url(&url_str) {
                        visitor(wb, root_val as HWND, fp);
                    }
                }
                com_release(wb);
            }
            com_release(disp);
        }
    }
    com_release(sw);
}

/// Immediately closes ALL open or minimized Windows File Explorer windows (including background
/// tabs and subfolders) viewing any folder in `entries` when Strict No-Access mode engages.
pub fn close_explorer_windows_for_entries(entries: &[GuardEntry]) {
    if entries.is_empty() {
        return;
    }
    let mut roots: Vec<HWND> = Vec::new();
    let push_root = |roots: &mut Vec<HWND>, r: HWND| {
        if !r.is_null() && !roots.contains(&r) {
            roots.push(r);
        }
    };

    unsafe {
        for_each_shell_window(|_wb, root_hwnd, fp| {
            let fh = path_sha256(&fp);
            if entries.iter().any(|e| e.path_hash == fh) || path_within_entries(&fp, entries) {
                push_root(&mut roots, root_hwnd);
            }
        });

        struct CabinetAcc<'a> {
            entries: &'a [GuardEntry],
            matched: bool,
        }
        unsafe extern "system" fn enum_cab_proc(h: HWND, lp: LPARAM) -> i32 {
            let v = &mut *(lp as *mut Vec<HWND>);
            let mut cls = [0u16; 64];
            let n = GetClassNameW(h, cls.as_mut_ptr(), cls.len() as i32) as usize;
            if n > 0 && String::from_utf16_lossy(&cls[..n]) == "CabinetWClass" {
                v.push(h);
            }
            1
        }
        unsafe extern "system" fn enum_tab_proc(h: HWND, lp: LPARAM) -> i32 {
            let acc = &mut *(lp as *mut CabinetAcc);
            let mut cls = [0u16; 64];
            let n = GetClassNameW(h, cls.as_mut_ptr(), cls.len() as i32) as usize;
            if n > 0 && String::from_utf16_lossy(&cls[..n]) == "ShellTabWindowClass" {
                let mut txt = [0u16; 260];
                let tn = GetWindowTextW(h, txt.as_mut_ptr(), txt.len() as i32) as usize;
                if tn > 0 {
                    let nh = name_sha256(&String::from_utf16_lossy(&txt[..tn]));
                    if acc.entries.iter().any(|e| e.name_hash == nh) {
                        acc.matched = true;
                        return 0;
                    }
                }
            }
            1
        }
        let mut cabs = Vec::new();
        EnumWindows(Some(enum_cab_proc), &mut cabs as *mut _ as LPARAM);
        for root_h in cabs {
            let mut acc = CabinetAcc { entries, matched: false };
            EnumChildWindows(root_h, Some(enum_tab_proc), &mut acc as *mut _ as LPARAM);
            if acc.matched {
                push_root(&mut roots, root_h);
            }
        }

        for r in roots {
            PostMessageW(r, WM_CLOSE, 0, 0);
        }
    }
}

/// Forces an active Explorer window currently inside `folder_path` to refresh via `IWebBrowser::Refresh`
/// and restores keyboard focus after the overlay hides so unlocked files are immediately ready.
pub fn refresh_explorer_window_for_path(folder_path: &str, preferred_root: isize) {
    let target_hash = path_sha256(folder_path);
    unsafe {
        for_each_shell_window(|wb, root_hwnd, fp| {
            if path_sha256(&fp) == target_hash {
                let wb_vt = *(wb as *const *const usize);
                let refresh_fn: extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(*wb_vt.add(12));
                let _ = refresh_fn(wb);
                if (preferred_root == 0 || root_hwnd as isize == preferred_root)
                    && IsWindow(root_hwnd) != 0
                    && IsWindowVisible(root_hwnd) != 0
                    && IsIconic(root_hwnd) == 0
                {
                    SetForegroundWindow(root_hwnd);
                }
            }
        });
        let pref = preferred_root as HWND;
        if !pref.is_null() && IsWindow(pref) != 0 && IsWindowVisible(pref) != 0 && IsIconic(pref) == 0 {
            SetForegroundWindow(pref);
        }
    }
}

unsafe fn valid_view_client_rect(view_hwnd: HWND, root_hwnd: HWND) -> Option<RECT> {
    if view_hwnd.is_null() || IsWindowVisible(view_hwnd) == 0 {
        return None;
    }
    let mut rc: RECT = std::mem::zeroed();
    if GetClientRect(view_hwnd, &mut rc) == 0 {
        return None;
    }
    let mut origin = POINT { x: 0, y: 0 };
    if ClientToScreen(view_hwnd, &mut origin) == 0 {
        GetWindowRect(view_hwnd, &mut rc);
    } else {
        rc = RECT {
            left: origin.x,
            top: origin.y,
            right: origin.x + (rc.right - rc.left),
            bottom: origin.y + (rc.bottom - rc.top),
        };
    }
    // Wait until Explorer has laid out its titlebar/tabs/address bar above SHELLDLL_DefView.
    let mut root_rc: RECT = std::mem::zeroed();
    if !root_hwnd.is_null() && GetWindowRect(root_hwnd, &mut root_rc) != 0 && rc.top <= root_rc.top + 48 {
        return None;
    }
    if (rc.right - rc.left) < 120 || (rc.bottom - rc.top) < 120 {
        None
    } else {
        Some(rc)
    }
}

struct ChildScanAcc {
    active_tab_name: Option<String>,
    active_view_hwnd: HWND,
}

unsafe fn win32_scan_explorer_fallback(
    fg: HWND,
    skip_roots: &[HWND],
    sealed_entries: &[GuardEntry],
    open_entries: &[GuardEntry],
    candidates: &mut Vec<(bool, ExplorerTarget)>,
    open_folder_visible: &mut bool,
) {
    struct RootList {
        roots: Vec<HWND>,
    }
    unsafe extern "system" fn enum_root_proc(h: HWND, lp: LPARAM) -> i32 {
        let state = &mut *(lp as *mut RootList);
        if IsWindowVisible(h) != 0 && IsIconic(h) == 0 {
            let mut cls = [0u16; 64];
            let n = GetClassNameW(h, cls.as_mut_ptr(), cls.len() as i32) as usize;
            if n > 0 && String::from_utf16_lossy(&cls[..n]) == "CabinetWClass" {
                state.roots.push(h);
            }
        }
        1
    }
    unsafe extern "system" fn enum_child_proc(h: HWND, lp: LPARAM) -> i32 {
        if IsWindowVisible(h) == 0 {
            return 1;
        }
        let acc = &mut *(lp as *mut ChildScanAcc);
        let mut cls = [0u16; 64];
        let n = GetClassNameW(h, cls.as_mut_ptr(), cls.len() as i32) as usize;
        if n == 0 {
            return 1;
        }
        let cname = String::from_utf16_lossy(&cls[..n]);
        if cname == "ShellTabWindowClass" && acc.active_tab_name.is_none() {
            let mut txt = [0u16; 260];
            let tn = GetWindowTextW(h, txt.as_mut_ptr(), txt.len() as i32) as usize;
            if tn > 0 {
                acc.active_tab_name = Some(String::from_utf16_lossy(&txt[..tn]));
            }
        } else if cname == "SHELLDLL_DefView" && acc.active_view_hwnd.is_null() {
            acc.active_view_hwnd = h;
        }
        1
    }

    let mut list = RootList { roots: Vec::new() };
    EnumWindows(Some(enum_root_proc), &mut list as *mut _ as LPARAM);

    for root_hwnd in list.roots {
        if skip_roots.contains(&root_hwnd) {
            continue;
        }
        let mut acc = ChildScanAcc {
            active_tab_name: None,
            active_view_hwnd: ptr::null_mut(),
        };
        EnumChildWindows(root_hwnd, Some(enum_child_proc), &mut acc as *mut _ as LPARAM);
        let Some(tab_name) = acc.active_tab_name else {
            continue;
        };
        let nh = name_sha256(&tab_name);
        if open_entries.iter().any(|e| e.name_hash == nh) {
            *open_folder_visible = true;
        }
        if sealed_entries.iter().any(|e| e.name_hash == nh) {
            if let Some(rc) = valid_view_client_rect(acc.active_view_hwnd, root_hwnd) {
                candidates.push((
                    root_hwnd == fg,
                    ExplorerTarget {
                        root_hwnd,
                        view_hwnd: acc.active_view_hwnd,
                        view_rect: rc,
                        folder_path: tab_name.clone(),
                        folder_name: tab_name,
                        folder_hash: nh,
                    },
                ));
            }
        }
    }
}

fn path_within_entries(cur_path: &str, open_entries: &[GuardEntry]) -> bool {
    let mut p = Path::new(cur_path);
    while let Some(parent) = p.parent() {
        let ps = parent.to_string_lossy();
        let h = path_sha256(&ps);
        if open_entries.iter().any(|oe| oe.path_hash == h) {
            return true;
        }
        p = parent;
    }
    false
}

unsafe fn com_qi(obj: *mut c_void, iid: *const GUID) -> Option<*mut c_void> {
    if obj.is_null() {
        return None;
    }
    let vt = *(obj as *const *const usize);
    let qi: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 =
        std::mem::transmute(*vt.add(0));
    let mut out: *mut c_void = ptr::null_mut();
    if qi(obj, iid, &mut out) == 0 && !out.is_null() {
        Some(out)
    } else {
        None
    }
}

unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let vt = *(obj as *const *const usize);
        let rel: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vt.add(2));
        rel(obj);
    }
}

pub fn decode_file_url(url: &str) -> Option<String> {
    let stripped = url
        .strip_prefix("file:///")
        .or_else(|| url.strip_prefix("FILE:///"))?;
    let bytes = stripped.as_bytes();
    let mut raw = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    raw.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        raw.push(if bytes[i] == b'/' { b'\\' } else { bytes[i] });
        i += 1;
    }
    let s = String::from_utf8(raw).ok()?;
    let trimmed = s.trim_end_matches('\\').to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_file_url_handles_spaces_and_slashes() {
        let u = "file:///C:/Users/Alice/Desktop/test%20flock";
        assert_eq!(
            decode_file_url(u).as_deref(),
            Some(r"C:\Users\Alice\Desktop\test flock")
        );
    }
}
