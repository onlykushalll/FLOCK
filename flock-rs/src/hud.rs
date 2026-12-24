use crate::defense::set_capture_exclusion;
use crate::gfx::{
    argb, format_eta_compact, wide, Canvas, FontPack, LayeredCanvas, COL_AMBER, COL_AMBER_BORDER,
    COL_BORDER, COL_BORDER_STRONG, COL_DIM, COL_EMERALD, COL_EMERALD_FILL_BOT,
    COL_EMERALD_FILL_TOP, COL_EMERALD_GLOW, COL_INSET_BOT, COL_INSET_TOP, COL_MUTED, COL_ROSE,
    COL_ROSE_BORDER, COL_ROSE_GLOW, COL_SEALED_GLOW, COL_SEALED_INK, COL_SKY, COL_SUBTLE, COL_TEXT,
    COL_WHITE,
};
use crate::legacy::{capture_block_config_enabled, HotkeyConfig, ProgressTracker};
use crate::mem::PinnedBuffer;
use std::cell::RefCell;
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::GdiPlus::{GdipCreatePen1, GdipDeletePen, GdipDrawArc, GdipDrawLine};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SetFocus, VK_BACK, VK_CONTROL, VK_ESCAPE, VK_LCONTROL, VK_LMENU, VK_LSHIFT,
    VK_MENU, VK_RCONTROL, VK_RETURN, VK_RMENU, VK_RSHIFT, VK_SHIFT, VK_SPACE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow,
    GetForegroundWindow, GetWindowThreadProcessId, KillTimer, LoadCursorW, PostMessageW,
    RegisterClassExW, SetCursor, SetForegroundWindow, SetTimer, SetWindowPos, SetWindowsHookExW,
    ShowWindow, SystemParametersInfoW, UnhookWindowsHookEx, HHOOK, HWND_TOPMOST, IDC_ARROW,
    IDC_HAND, KBDLLHOOKSTRUCT, MA_NOACTIVATE, SPI_GETWORKAREA, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SWP_SHOWWINDOW, SW_HIDE, SW_SHOWNOACTIVATE, WH_KEYBOARD_LL, WM_APP, WM_CHAR,
    WM_ERASEBKGND, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_MOUSEACTIVATE, WM_MOUSEMOVE,
    WM_SETCURSOR, WM_SYSKEYDOWN, WM_SYSKEYUP, WM_TIMER, WNDCLASSEXW, WS_EX_LAYERED,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};
use zeroize::Zeroize;

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount() -> u32;
}

pub const WM_APP_HOTKEY_TOGGLE: u32 = WM_APP + 214;
pub const WM_APP_HUD_UNLOCK: u32 = WM_APP + 215;
pub const WM_APP_SHIELD_HOTKEY_TOGGLE: u32 = WM_APP + 216;

const HUD_CLASS: &str = "FlockNotesHudW5";
const HUD_TIMER_ID: usize = 31;
const HUD_TICK_MS: u32 = 33; // 30 FPS max while animating; steady phases skip redraws to save CPU
const SHADOW_PAD: i32 = 16;
const HUD_W_DEFAULT: i32 = 352;
const HUD_H_DEFAULT: i32 = 152;
const PILL_LOCKED_MS: u32 = 2600;
const PILL_UNLOCKED_MS: u32 = 3600;
const MAX_HUD_PIN: usize = 96;

pub struct HudPinPacket {
    pub buf: PinnedBuffer,
    pub shield_only: bool,
}

// ============================================================================
// Global Low-Level Configurable Hotkey Hook (default: Ctrl + Space ×5)
// ============================================================================
static HOOK_TARGET_HWND: AtomicIsize = AtomicIsize::new(0);
static HOOK_MOD_MASK: AtomicU32 = AtomicU32::new(1); // 1=Ctrl, 2=Shift, 4=Alt
static HOOK_VK: AtomicU32 = AtomicU32::new(VK_SPACE as u32);
static HOOK_TAPS: AtomicU32 = AtomicU32::new(5);
static HOOK_PAUSED: AtomicBool = AtomicBool::new(false);
static ALTGR_LCTRL_DOWN: AtomicBool = AtomicBool::new(false);
static TRIGGER_DOWN: AtomicBool = AtomicBool::new(false);
static TAP_COUNT: AtomicU32 = AtomicU32::new(0);
static FIRST_TAP_MS: AtomicU32 = AtomicU32::new(0);
static SHIELD_HOOK_ENABLED: AtomicBool = AtomicBool::new(false);
static SHIELD_HOOK_MOD_MASK: AtomicU32 = AtomicU32::new(3); // Ctrl+Shift
static SHIELD_HOOK_VK: AtomicU32 = AtomicU32::new(VK_SPACE as u32);
static SHIELD_HOOK_TAPS: AtomicU32 = AtomicU32::new(2);
static SHIELD_TRIGGER_DOWN: AtomicBool = AtomicBool::new(false);
static SHIELD_TAP_COUNT: AtomicU32 = AtomicU32::new(0);
static SHIELD_FIRST_TAP_MS: AtomicU32 = AtomicU32::new(0);
static HOTKEY_OP_BUSY: AtomicBool = AtomicBool::new(false);
static HOTKEY_COOLDOWN_START_MS: AtomicU32 = AtomicU32::new(0);
static HOTKEY_COOLDOWN_LEN_MS: AtomicU32 = AtomicU32::new(0);

pub fn set_hotkey_config_live(cfg: HotkeyConfig) {
    HOOK_MOD_MASK.store(cfg.mod_mask(), Ordering::SeqCst);
    HOOK_VK.store(cfg.vk as u32, Ordering::SeqCst);
    HOOK_TAPS.store(cfg.taps.clamp(1, 5) as u32, Ordering::SeqCst);
    TRIGGER_DOWN.store(false, Ordering::SeqCst);
    TAP_COUNT.store(0, Ordering::Relaxed);
    FIRST_TAP_MS.store(0, Ordering::Relaxed);
}

pub fn set_shield_hotkey_config_live(enabled: bool, cfg: HotkeyConfig) {
    SHIELD_HOOK_ENABLED.store(enabled, Ordering::SeqCst);
    SHIELD_HOOK_MOD_MASK.store(cfg.mod_mask(), Ordering::SeqCst);
    SHIELD_HOOK_VK.store(cfg.vk as u32, Ordering::SeqCst);
    SHIELD_HOOK_TAPS.store(cfg.taps.clamp(1, 5) as u32, Ordering::SeqCst);
    SHIELD_TRIGGER_DOWN.store(false, Ordering::SeqCst);
    SHIELD_TAP_COUNT.store(0, Ordering::Relaxed);
    SHIELD_FIRST_TAP_MS.store(0, Ordering::Relaxed);
}

pub fn set_hotkey_recording_paused(paused: bool) {
    HOOK_PAUSED.store(paused, Ordering::SeqCst);
    TRIGGER_DOWN.store(false, Ordering::SeqCst);
    TAP_COUNT.store(0, Ordering::Relaxed);
    FIRST_TAP_MS.store(0, Ordering::Relaxed);
    SHIELD_TRIGGER_DOWN.store(false, Ordering::SeqCst);
    SHIELD_TAP_COUNT.store(0, Ordering::Relaxed);
    SHIELD_FIRST_TAP_MS.store(0, Ordering::Relaxed);
}

#[inline]
pub(crate) fn hotkey_blocked_at(busy: bool, start_ms: u32, len_ms: u32, now_ms: u32) -> bool {
    if busy {
        return true;
    }
    len_ms > 0 && now_ms.wrapping_sub(start_ms) < len_ms
}

pub fn set_hotkey_busy(busy: bool, cooldown_ms: u32) {
    TAP_COUNT.store(0, Ordering::Relaxed);
    FIRST_TAP_MS.store(0, Ordering::Relaxed);
    SHIELD_TAP_COUNT.store(0, Ordering::Relaxed);
    SHIELD_FIRST_TAP_MS.store(0, Ordering::Relaxed);
    if busy {
        HOTKEY_COOLDOWN_LEN_MS.store(0, Ordering::Relaxed);
        HOTKEY_OP_BUSY.store(true, Ordering::SeqCst);
    } else {
        if cooldown_ms > 0 {
            HOTKEY_COOLDOWN_START_MS.store(unsafe { GetTickCount() }, Ordering::Relaxed);
            HOTKEY_COOLDOWN_LEN_MS.store(cooldown_ms, Ordering::SeqCst);
        } else {
            HOTKEY_COOLDOWN_LEN_MS.store(0, Ordering::SeqCst);
        }
        HOTKEY_OP_BUSY.store(false, Ordering::SeqCst);
    }
}

pub fn is_hotkey_blocked() -> bool {
    let busy = HOTKEY_OP_BUSY.load(Ordering::SeqCst);
    let len_ms = HOTKEY_COOLDOWN_LEN_MS.load(Ordering::Relaxed);
    let start_ms = HOTKEY_COOLDOWN_START_MS.load(Ordering::Relaxed);
    hotkey_blocked_at(busy, start_ms, len_ms, unsafe { GetTickCount() })
}

pub fn is_altgr_active() -> bool {
    let ralt_held = unsafe { (GetAsyncKeyState(VK_RMENU as i32) as u16 & 0x8000) != 0 };
    ALTGR_LCTRL_DOWN.load(Ordering::Relaxed) && ralt_held
}

unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && lparam != 0 {
        let kb = &*(lparam as *const KBDLLHOOKSTRUCT);
        let msg = wparam as u32;
        let vk = kb.vkCode as u16;
        let is_up = msg == WM_KEYUP || msg == WM_SYSKEYUP;
        let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;

        if vk == VK_LCONTROL {
            // Windows synthesizes AltGr on intl layouts as VK_LCONTROL with scanCode 0x21D.
            ALTGR_LCTRL_DOWN.store(!is_up && kb.scanCode == 0x21D, Ordering::SeqCst);
            if is_up {
                TRIGGER_DOWN.store(false, Ordering::SeqCst);
                SHIELD_TRIGGER_DOWN.store(false, Ordering::SeqCst);
            }
        } else if vk == VK_CONTROL || vk == VK_RCONTROL {
            if is_up {
                TRIGGER_DOWN.store(false, Ordering::SeqCst);
                SHIELD_TRIGGER_DOWN.store(false, Ordering::SeqCst);
            }
        } else if vk == VK_RMENU && is_up {
            ALTGR_LCTRL_DOWN.store(false, Ordering::SeqCst);
        } else if vk == VK_SHIFT || vk == VK_LSHIFT || vk == VK_RSHIFT || vk == VK_MENU || vk == VK_LMENU {
            // Rely strictly on live GetAsyncKeyState below so focus/UAC changes never latch modifiers.
        } else if HOOK_PAUSED.load(Ordering::Relaxed) {
            TRIGGER_DOWN.store(false, Ordering::SeqCst);
            TAP_COUNT.store(0, Ordering::Relaxed);
            FIRST_TAP_MS.store(0, Ordering::Relaxed);
            SHIELD_TRIGGER_DOWN.store(false, Ordering::SeqCst);
            SHIELD_TAP_COUNT.store(0, Ordering::Relaxed);
            SHIELD_FIRST_TAP_MS.store(0, Ordering::Relaxed);
        } else {
            let ralt_held = (GetAsyncKeyState(VK_RMENU as i32) as u16 & 0x8000) != 0;
            let rctrl_held = (GetAsyncKeyState(VK_RCONTROL as i32) as u16 & 0x8000) != 0;
            let lctrl_held = (GetAsyncKeyState(VK_LCONTROL as i32) as u16 & 0x8000) != 0;
            let is_altgr = ALTGR_LCTRL_DOWN.load(Ordering::Relaxed) && ralt_held;
            let ctrl_held = (lctrl_held && !is_altgr)
                || rctrl_held
                || ((GetAsyncKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0 && !is_altgr);
            let shift_held = (GetAsyncKeyState(VK_SHIFT as i32) as u16 & 0x8000) != 0
                || (GetAsyncKeyState(VK_LSHIFT as i32) as u16 & 0x8000) != 0
                || (GetAsyncKeyState(VK_RSHIFT as i32) as u16 & 0x8000) != 0;
            let alt_held = ralt_held
                || (GetAsyncKeyState(VK_MENU as i32) as u16 & 0x8000) != 0
                || (GetAsyncKeyState(VK_LMENU as i32) as u16 & 0x8000) != 0;
            let cur_mods = (if ctrl_held { 1u32 } else { 0 })
                | (if shift_held { 2u32 } else { 0 })
                | (if alt_held { 4u32 } else { 0 });

            let mut matched_any = false;
            let main_vk = HOOK_VK.load(Ordering::Relaxed) as u16;
            let shield_on = SHIELD_HOOK_ENABLED.load(Ordering::Relaxed);
            let shield_vk = SHIELD_HOOK_VK.load(Ordering::Relaxed) as u16;

            if vk == main_vk {
                matched_any = true;
                handle_hook_match(
                    is_up,
                    is_down,
                    cur_mods,
                    HOOK_MOD_MASK.load(Ordering::Relaxed),
                    HOOK_TAPS.load(Ordering::Relaxed),
                    &TRIGGER_DOWN,
                    &TAP_COUNT,
                    &FIRST_TAP_MS,
                    WM_APP_HOTKEY_TOGGLE,
                );
            }
            if shield_on && vk == shield_vk {
                matched_any = true;
                handle_hook_match(
                    is_up,
                    is_down,
                    cur_mods,
                    SHIELD_HOOK_MOD_MASK.load(Ordering::Relaxed),
                    SHIELD_HOOK_TAPS.load(Ordering::Relaxed),
                    &SHIELD_TRIGGER_DOWN,
                    &SHIELD_TAP_COUNT,
                    &SHIELD_FIRST_TAP_MS,
                    WM_APP_SHIELD_HOTKEY_TOGGLE,
                );
            }
            if !matched_any && is_down {
                TAP_COUNT.store(0, Ordering::Relaxed);
                FIRST_TAP_MS.store(0, Ordering::Relaxed);
                SHIELD_TAP_COUNT.store(0, Ordering::Relaxed);
                SHIELD_FIRST_TAP_MS.store(0, Ordering::Relaxed);
            }
        }
    }
    CallNextHookEx(ptr::null_mut(), code, wparam, lparam)
}

#[allow(clippy::too_many_arguments)]
unsafe fn handle_hook_match(
    is_up: bool,
    is_down: bool,
    cur_mods: u32,
    want_mods: u32,
    raw_taps: u32,
    trigger_down: &AtomicBool,
    tap_count: &AtomicU32,
    first_tap_ms: &AtomicU32,
    post_msg: u32,
) {
    if is_up {
        trigger_down.store(false, Ordering::SeqCst);
        return;
    }
    if !is_down {
        return;
    }
    if cur_mods == want_mods {
        if !trigger_down.swap(true, Ordering::SeqCst) {
            if is_hotkey_blocked() {
                tap_count.store(0, Ordering::Relaxed);
                first_tap_ms.store(0, Ordering::Relaxed);
            } else {
                let need_taps = raw_taps.clamp(1, 5);
                let now = GetTickCount();
                let prev = first_tap_ms.load(Ordering::Relaxed);
                let mut count = if need_taps == 1 || prev == 0 || now.wrapping_sub(prev) > 2500 {
                    first_tap_ms.store(now, Ordering::Relaxed);
                    0
                } else {
                    tap_count.load(Ordering::Relaxed)
                };
                count += 1;
                if count >= need_taps {
                    tap_count.store(0, Ordering::Relaxed);
                    first_tap_ms.store(0, Ordering::Relaxed);
                    HOTKEY_COOLDOWN_START_MS.store(now, Ordering::Relaxed);
                    HOTKEY_COOLDOWN_LEN_MS.store(750, Ordering::SeqCst);
                    let target = HOOK_TARGET_HWND.load(Ordering::Relaxed);
                    if target != 0 {
                        PostMessageW(target as HWND, post_msg, 0, 0);
                    }
                } else {
                    tap_count.store(count, Ordering::Relaxed);
                }
            }
        }
    } else {
        tap_count.store(0, Ordering::Relaxed);
        first_tap_ms.store(0, Ordering::Relaxed);
    }
}

pub fn install_hotkey_hook(main_hwnd: HWND) -> HHOOK {
    HOOK_TARGET_HWND.store(main_hwnd as isize, Ordering::SeqCst);
    ALTGR_LCTRL_DOWN.store(false, Ordering::SeqCst);
    TRIGGER_DOWN.store(false, Ordering::SeqCst);
    TAP_COUNT.store(0, Ordering::Relaxed);
    FIRST_TAP_MS.store(0, Ordering::Relaxed);
    unsafe {
        let hmod = GetModuleHandleW(ptr::null());
        SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), hmod, 0)
    }
}

pub fn uninstall_hotkey_hook(hook: HHOOK) {
    HOOK_TARGET_HWND.store(0, Ordering::SeqCst);
    if !hook.is_null() {
        unsafe {
            UnhookWindowsHookEx(hook);
        }
    }
}

// ============================================================================
// Side-Transit Animated Glass HUD
// ============================================================================
#[derive(Clone)]
pub enum HudPhase {
    Hidden,
    Locking {
        label: String,
        prog: Arc<ProgressTracker>,
    },
    Locked {
        folder_count: usize,
    },
    UnlockPrompt {
        locked_count: usize,
        error: Option<String>,
        shield_only: bool,
    },
    Unlocking {
        prog: Arc<ProgressTracker>,
    },
    Unlocked {
        folder_count: usize,
    },
}

struct HudState {
    main_hwnd: HWND,
    hwnd: HWND,
    fonts: Option<FontPack>,
    phase: HudPhase,
    visible: bool,
    exiting: bool,
    anim_t: f32,
    cur_w: f32,
    cur_h: f32,
    cur_c: f32,
    vel_w: f32,
    vel_h: f32,
    vel_c: f32,
    shake_ticks: u32,
    phase_start_ms: u32,
    frame_tick: u32,
    last_step_ms: u32,
    disp_frac: f32,
    pending_complete: Option<(bool, usize, u32)>,
    pin: [u8; MAX_HUD_PIN],
    pin_len: usize,
    hover_unlock: bool,
    hover_close: bool,
    unlock_rect: RECT,
    close_rect: RECT,
    vault_hk_label: String,
    shield_hk_label: String,
    is_shield_op: bool,
}

impl HudState {
    fn new(main_hwnd: HWND, fonts: Option<FontPack>) -> Self {
        Self {
            main_hwnd,
            hwnd: ptr::null_mut(),
            fonts,
            phase: HudPhase::Hidden,
            visible: false,
            exiting: false,
            anim_t: 0.0,
            cur_w: 156.0,
            cur_h: 36.0,
            cur_c: 36.0,
            vel_w: 0.0,
            vel_h: 0.0,
            vel_c: 0.0,
            shake_ticks: 0,
            phase_start_ms: 0,
            frame_tick: 0,
            last_step_ms: 0,
            disp_frac: 0.0,
            pending_complete: None,
            pin: [0u8; MAX_HUD_PIN],
            pin_len: 0,
            hover_unlock: false,
            hover_close: false,
            unlock_rect: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            close_rect: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            vault_hk_label: "Ctrl+Space ×5".into(),
            shield_hk_label: "Ctrl+Shift+Space ×2".into(),
            is_shield_op: false,
        }
    }

    fn clear_pin(&mut self) {
        self.pin.zeroize();
        self.pin_len = 0;
    }

    fn target_spec(&self) -> (i32, i32, i32) {
        if self.exiting {
            return (152, 34, 34);
        }
        match self.phase {
            HudPhase::UnlockPrompt { .. } => (352, 152, 42),
            HudPhase::Locking { .. } | HudPhase::Unlocking { .. } => (334, 66, 66),
            HudPhase::Locked { .. } => (278, 58, 58),
            HudPhase::Unlocked { .. } => (294, 58, 58),
            HudPhase::Hidden => (152, 34, 34),
        }
    }
}

impl Drop for HudState {
    fn drop(&mut self) {
        self.clear_pin();
    }
}

pub struct HudController {
    hwnd: HWND,
    state: Rc<RefCell<HudState>>,
}

impl HudController {
    pub fn create(main_hwnd: HWND) -> Option<Self> {
        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let cls = wide(HUD_CLASS);
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: Some(hud_wnd_proc),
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

            let state = Rc::new(RefCell::new(HudState::new(main_hwnd, Some(FontPack::new()))));
            let raw = Rc::into_raw(state.clone());
            let hwnd = CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                cls.as_ptr(),
                wide("Flock Notes Quick").as_ptr(),
                WS_POPUP,
                0,
                0,
                HUD_W_DEFAULT + SHADOW_PAD * 2,
                HUD_H_DEFAULT + SHADOW_PAD * 2,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                raw as *const _,
            );
            if hwnd.is_null() {
                drop(Rc::from_raw(raw));
                return None;
            }
            let _ = set_capture_exclusion(hwnd, capture_block_config_enabled());
            state.borrow_mut().hwnd = hwnd;
            Some(Self { hwnd, state })
        }
    }

    pub fn set_capture_block(&self, enabled: bool) {
        let _ = set_capture_exclusion(self.hwnd, enabled);
    }

    pub fn is_prompt_open(&self) -> bool {
        let st = self.state.borrow();
        matches!(st.phase, HudPhase::UnlockPrompt { .. }) && st.visible && !st.exiting
    }

    pub fn show_locking(&self, label: &str, prog: Arc<ProgressTracker>) {
        set_hotkey_busy(true, 0);
        self.activate_phase(
            HudPhase::Locking {
                label: label.to_string(),
                prog,
            },
            false,
            false,
        );
    }

    pub fn set_hotkey_labels(&self, vault_lbl: &str, shield_lbl: &str) {
        let mut st = self.state.borrow_mut();
        st.vault_hk_label = vault_lbl.to_string();
        st.shield_hk_label = shield_lbl.to_string();
    }

    pub fn set_shield_op(&self, is_shield: bool) {
        self.state.borrow_mut().is_shield_op = is_shield;
    }

    pub fn is_shield_op(&self) -> bool {
        self.state.borrow().is_shield_op
    }

    pub fn show_locked(&self, folder_count: usize) {
        self.activate_phase(HudPhase::Locked { folder_count }, false, false);
    }

    pub fn complete_locking(&self, folder_count: usize) {
        let now = unsafe { GetTickCount() };
        let should_glide = {
            let mut st = self.state.borrow_mut();
            if st.visible && !st.exiting && matches!(st.phase, HudPhase::Locking { .. }) && st.disp_frac < 0.985 {
                st.pending_complete = Some((false, folder_count, now));
                true
            } else {
                false
            }
        };
        if !should_glide {
            self.show_locked(folder_count);
        }
    }

    pub fn show_prompt(&self, locked_count: usize, error: Option<&str>, shield_only: bool) {
        let has_err = error.is_some();
        {
            let mut st = self.state.borrow_mut();
            st.clear_pin();
            st.is_shield_op = shield_only;
        }
        self.activate_phase(
            HudPhase::UnlockPrompt {
                locked_count,
                error: error.map(|s| s.to_string()),
                shield_only,
            },
            true,
            has_err,
        );
    }

    pub fn show_unlocking(&self, prog: Arc<ProgressTracker>) {
        set_hotkey_busy(true, 0);
        self.activate_phase(HudPhase::Unlocking { prog }, false, false);
    }

    pub fn show_unlocked(&self, folder_count: usize) {
        self.activate_phase(HudPhase::Unlocked { folder_count }, false, false);
    }

    pub fn complete_unlocking(&self, folder_count: usize) {
        let now = unsafe { GetTickCount() };
        let should_glide = {
            let mut st = self.state.borrow_mut();
            if st.visible && !st.exiting && matches!(st.phase, HudPhase::Unlocking { .. }) && st.disp_frac < 0.985 {
                st.pending_complete = Some((true, folder_count, now));
                true
            } else {
                false
            }
        };
        if !should_glide {
            self.show_unlocked(folder_count);
        }
    }

    pub fn hide_now(&self) {
        let mut st = self.state.borrow_mut();
        st.clear_pin();
        st.pending_complete = None;
        st.exiting = true;
    }

    /// Dismisses stale Locking/Unlocking progress spinners if a background folder op aborted/errored.
    pub fn hide_if_busy(&self) {
        let mut st = self.state.borrow_mut();
        if matches!(st.phase, HudPhase::Locking { .. } | HudPhase::Unlocking { .. }) {
            st.clear_pin();
            st.pending_complete = None;
            st.exiting = true;
        }
    }

    fn activate_phase(&self, phase: HudPhase, focus: bool, shake: bool) {
        let now = unsafe { GetTickCount() };
        let was_visible;
        {
            let mut st = self.state.borrow_mut();
            was_visible = st.visible && !st.exiting;
            st.phase = phase;
            st.exiting = false;
            st.pending_complete = None;
            st.phase_start_ms = now;
            st.last_step_ms = now;
            st.frame_tick = 0;
            st.disp_frac = match &st.phase {
                HudPhase::Locking { prog, .. } | HudPhase::Unlocking { prog } => {
                    prog.live_status().frac.clamp(0.02, 0.99)
                }
                _ => 0.0,
            };
            if shake {
                st.shake_ticks = 14;
            }
            if !st.visible {
                st.visible = true;
                st.anim_t = 0.04;
                let (tw, th, tc) = st.target_spec();
                st.cur_w = (tw as f32 * 0.56).max(132.0);
                st.cur_h = (th as f32 * 0.52).max(32.0);
                st.cur_c = (tc as f32).min(st.cur_h);
                st.vel_w = 0.0;
                st.vel_h = 0.0;
                st.vel_c = 0.0;
            }
        }
        if !render_layered_hud(&self.state, now) {
            return;
        }
        unsafe {
            if !was_visible {
                ShowWindow(self.hwnd, SW_SHOWNOACTIVATE);
            }
            let flags = if focus {
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW
            } else {
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW
            };
            SetWindowPos(self.hwnd, HWND_TOPMOST, 0, 0, 0, 0, flags);
            if focus {
                force_focus_window(self.hwnd);
            }
            SetTimer(self.hwnd, HUD_TIMER_ID, HUD_TICK_MS, None);
        }
    }

    pub fn destroy(&self) {
        if !self.hwnd.is_null() {
            unsafe {
                KillTimer(self.hwnd, HUD_TIMER_ID);
                DestroyWindow(self.hwnd);
            }
        }
    }
}

fn force_focus_window(hwnd: HWND) {
    unsafe {
        let fg = GetForegroundWindow();
        let cur_tid = GetCurrentThreadId();
        let fg_tid = if !fg.is_null() {
            GetWindowThreadProcessId(fg, ptr::null_mut())
        } else {
            0
        };
        let attached = fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(hwnd);
        if attached {
            let _ = AttachThreadInput(cur_tid, fg_tid, 0);
        }
    }
}

fn work_area() -> RECT {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1040,
    };
    unsafe {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rc as *mut RECT as *mut _, 0);
    }
    rc
}

fn ease_out_cubic(t: f32) -> f32 {
    let u = 1.0 - t.clamp(0.0, 1.0);
    1.0 - u * u * u
}

fn render_layered_hud(rc_state: &Rc<RefCell<HudState>>, now_ms: u32) -> bool {
    let mut st = rc_state.borrow_mut();
    if st.hwnd.is_null() || !st.visible {
        return false;
    }
    let hwnd = st.hwnd;
    let inner_w = (st.cur_w.round() as i32).max(96);
    let inner_h = (st.cur_h.round() as i32).max(28);
    let total_w = inner_w + SHADOW_PAD * 2;
    let total_h = inner_h + SHADOW_PAD * 2;

    let wa = work_area();
    let e = ease_out_cubic(st.anim_t);
    let shake_dx = if st.shake_ticks > 0 {
        let damp = (st.shake_ticks as f32) / 14.0;
        (((st.shake_ticks as f32) * 2.1).sin() * 8.0 * damp).round() as i32
    } else {
        0
    };
    let x = wa.left + ((wa.right - wa.left - total_w) / 2) + shake_dx;
    let pill_top = (wa.top - 16) + (30.0 * e).round() as i32;
    let y = pill_top - SHADOW_PAD;
    let alpha_byte = (e * 255.0).clamp(0.0, 255.0) as u8;

    let Some(surf) = LayeredCanvas::new(total_w, total_h) else {
        st.visible = false;
        st.exiting = false;
        st.pending_complete = None;
        drop(st);
        unsafe {
            KillTimer(hwnd, HUD_TIMER_ID);
            ShowWindow(hwnd, SW_HIDE);
        }
        return false;
    };
    let fonts = st.fonts.take();
    if let Some(ref f) = fonts {
        paint_hud_card(&mut st, f, &surf.canvas, total_w, total_h, SHADOW_PAD, now_ms);
    }
    st.fonts = fonts;
    drop(st);

    if !surf.present_to_window(hwnd, x, y, alpha_byte) {
        {
            let mut st = rc_state.borrow_mut();
            st.visible = false;
            st.exiting = false;
            st.pending_complete = None;
        }
        unsafe {
            KillTimer(hwnd, HUD_TIMER_ID);
            ShowWindow(hwnd, SW_HIDE);
        }
        return false;
    }
    true
}

unsafe extern "system" fn hud_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == windows_sys::Win32::UI::WindowsAndMessaging::WM_NCCREATE {
        let cs = &*(lparam as *const windows_sys::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
        windows_sys::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW(
            hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            cs.lpCreateParams as isize,
        );
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let ptr_val = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
        hwnd,
        windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
    );
    if ptr_val == 0 {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let rc_state = Rc::from_raw(ptr_val as *const RefCell<HudState>);
    let res = hud_dispatch(&rc_state, hwnd, msg, wparam, lparam);
    if msg == windows_sys::Win32::UI::WindowsAndMessaging::WM_NCDESTROY {
        windows_sys::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW(
            hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            0,
        );
        drop(rc_state);
    } else {
        let _ = Rc::into_raw(rc_state);
    }
    res
}

fn hud_dispatch(
    rc_state: &Rc<RefCell<HudState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_MOUSEACTIVATE => {
            if matches!(rc_state.borrow().phase, HudPhase::UnlockPrompt { .. }) {
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            } else {
                MA_NOACTIVATE as isize
            }
        }
        WM_SETCURSOR => {
            let st = rc_state.borrow();
            if st.hover_unlock || st.hover_close {
                unsafe { SetCursor(LoadCursorW(ptr::null_mut(), IDC_HAND)) };
                return 1;
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_MOUSEMOVE => {
            let px = (lparam as u32 & 0xFFFF) as i16 as i32;
            let py = ((lparam as u32 >> 16) & 0xFFFF) as i16 as i32;
            let mut st = rc_state.borrow_mut();
            let hu = pt_in(st.unlock_rect, px, py);
            let hc = pt_in(st.close_rect, px, py);
            let changed = hu != st.hover_unlock || hc != st.hover_close;
            st.hover_unlock = hu;
            st.hover_close = hc;
            drop(st);
            if changed {
                let now = unsafe { GetTickCount() };
                render_layered_hud(rc_state, now);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let px = (lparam as u32 & 0xFFFF) as i16 as i32;
            let py = ((lparam as u32 >> 16) & 0xFFFF) as i16 as i32;
            let hit_unlock;
            let hit_close;
            {
                let st = rc_state.borrow();
                hit_unlock = pt_in(st.unlock_rect, px, py);
                hit_close = pt_in(st.close_rect, px, py);
            }
            if hit_close {
                let mut st = rc_state.borrow_mut();
                st.clear_pin();
                st.exiting = true;
            } else if hit_unlock {
                submit_hud_pin(rc_state);
            } else {
                let focus_prompt = {
                    let mut st = rc_state.borrow_mut();
                    match st.phase {
                        HudPhase::UnlockPrompt { .. } => true,
                        HudPhase::Locked { .. } | HudPhase::Unlocked { .. } => {
                            st.exiting = true;
                            false
                        }
                        _ => false,
                    }
                };
                if focus_prompt {
                    unsafe { SetForegroundWindow(hwnd); }
                }
            }
            0
        }
        WM_KEYDOWN => {
            let vk = wparam as u16;
            if vk == VK_ESCAPE {
                let mut st = rc_state.borrow_mut();
                if matches!(st.phase, HudPhase::UnlockPrompt { .. }) {
                    st.clear_pin();
                    st.exiting = true;
                }
                return 0;
            }
            if vk == VK_RETURN {
                submit_hud_pin(rc_state);
                return 0;
            }
            if vk == VK_BACK {
                let changed = {
                    let mut st = rc_state.borrow_mut();
                    if matches!(st.phase, HudPhase::UnlockPrompt { .. }) && st.pin_len > 0 {
                        st.pin_len -= 1;
                        let idx = st.pin_len;
                        st.pin[idx] = 0;
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    let now = unsafe { GetTickCount() };
                    render_layered_hud(rc_state, now);
                }
                return 0;
            }
            0
        }
        WM_CHAR => {
            let ch = wparam as u32;
            if (32..=126).contains(&ch) {
                let changed = {
                    let mut st = rc_state.borrow_mut();
                    if matches!(st.phase, HudPhase::UnlockPrompt { .. }) && st.pin_len < MAX_HUD_PIN {
                        let i = st.pin_len;
                        st.pin[i] = ch as u8;
                        st.pin_len += 1;
                        if let HudPhase::UnlockPrompt { ref mut error, .. } = st.phase {
                            *error = None;
                        }
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    let now = unsafe { GetTickCount() };
                    render_layered_hud(rc_state, now);
                }
            }
            0
        }
        WM_TIMER => {
            let now = unsafe { GetTickCount() };
            let mut finish_to: Option<HudPhase> = None;
            let (should_hide, should_render) = {
                let mut st = rc_state.borrow_mut();
                if !st.visible {
                    unsafe { KillTimer(hwnd, HUD_TIMER_ID) };
                    return 0;
                }
                if st.shake_ticks > 0 {
                    st.shake_ticks -= 1;
                }
                let dt_s = (now.wrapping_sub(st.last_step_ms).clamp(1, 200) as f32) / 1000.0;
                st.last_step_ms = now;

                let (tw, th, tc) = st.target_spec();
                st.vel_w = (st.vel_w + (tw as f32 - st.cur_w) * 0.28) * 0.62;
                st.vel_h = (st.vel_h + (th as f32 - st.cur_h) * 0.30) * 0.60;
                st.vel_c = (st.vel_c + (tc as f32 - st.cur_c) * 0.30) * 0.62;
                st.cur_w = (st.cur_w + st.vel_w).clamp(64.0, 420.0);
                st.cur_h = (st.cur_h + st.vel_h).clamp(30.0, 220.0);
                st.cur_c = (st.cur_c + st.vel_c).clamp(24.0, 96.0);
                st.frame_tick = st.frame_tick.wrapping_add(1);

                // Smooth 30 FPS bar interpolation & brief 160ms completion glide to 100%
                if matches!(st.phase, HudPhase::Locking { .. } | HudPhase::Unlocking { .. }) {
                    let target = if st.pending_complete.is_some() {
                        1.0
                    } else {
                        match &st.phase {
                            HudPhase::Locking { prog, .. } | HudPhase::Unlocking { prog } => {
                                prog.live_status().frac
                            }
                            _ => 1.0,
                        }
                    };
                    let rate = if st.pending_complete.is_some() { 26.0 } else { 15.0 };
                    let alpha = 1.0 - (-dt_s * rate).exp();
                    let next = st.disp_frac + (target - st.disp_frac) * alpha;
                    st.disp_frac = next.max(st.disp_frac).clamp(0.02, 1.0);
                    if let Some((is_unlock, fc, start_ms)) = st.pending_complete {
                        if st.disp_frac >= 0.994 || now.wrapping_sub(start_ms) >= 180 {
                            st.pending_complete = None;
                            st.disp_frac = 1.0;
                            finish_to = Some(if is_unlock {
                                HudPhase::Unlocked { folder_count: fc }
                            } else {
                                HudPhase::Locked { folder_count: fc }
                            });
                        }
                    }
                }

                let spring_active = st.exiting
                    || st.shake_ticks > 0
                    || st.anim_t < 1.0
                    || st.vel_w.abs() > 0.12
                    || st.vel_h.abs() > 0.12
                    || st.vel_c.abs() > 0.12;

                let hide = if !st.exiting {
                    if st.anim_t < 1.0 {
                        st.anim_t = (st.anim_t + 0.16).min(1.0);
                    }
                    let elapsed = now.wrapping_sub(st.phase_start_ms);
                    let auto_dismiss_ms = match st.phase {
                        HudPhase::Locked { .. } => Some(PILL_LOCKED_MS),
                        HudPhase::Unlocked { .. } => Some(PILL_UNLOCKED_MS),
                        _ => None,
                    };
                    if let Some(lim) = auto_dismiss_ms {
                        if elapsed >= lim {
                            st.exiting = true;
                        }
                    }
                    false
                } else {
                    st.anim_t = (st.anim_t - 0.16).max(0.0);
                    if st.anim_t <= 0.0 {
                        st.visible = false;
                        st.exiting = false;
                        st.phase = HudPhase::Hidden;
                        true
                    } else {
                        false
                    }
                };

                let render = if hide {
                    false
                } else if spring_active || finish_to.is_some() {
                    true
                } else {
                    match &st.phase {
                        HudPhase::UnlockPrompt { .. } | HudPhase::Hidden => false,
                        HudPhase::Locking { .. } | HudPhase::Unlocking { .. } => true,
                        HudPhase::Locked { .. } | HudPhase::Unlocked { .. } => st.frame_tick % 2 == 0,
                    }
                };
                (hide, render)
            };
            if let Some(next_phase) = finish_to {
                let mut st = rc_state.borrow_mut();
                st.phase = next_phase;
                st.phase_start_ms = now;
                st.frame_tick = 0;
            }
            if should_hide {
                unsafe {
                    KillTimer(hwnd, HUD_TIMER_ID);
                    ShowWindow(hwnd, SW_HIDE);
                }
            } else if should_render {
                render_layered_hud(rc_state, now);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn submit_hud_pin(rc_state: &Rc<RefCell<HudState>>) {
    let res = {
        let mut st = rc_state.borrow_mut();
        let shield_only = match st.phase {
            HudPhase::UnlockPrompt { shield_only, .. } => shield_only,
            _ => return,
        };
        if st.pin_len == 0 {
            return;
        }
        let p = PinnedBuffer::from_slice(&st.pin[..st.pin_len]).ok();
        st.clear_pin();
        p.map(|buf| (st.main_hwnd, buf, shield_only))
    };
    let now = unsafe { GetTickCount() };
    let _ = render_layered_hud(rc_state, now);
    let Some((target, pinned, shield_only)) = res else {
        return;
    };
    if !target.is_null() {
        let pkt = Box::into_raw(Box::new(HudPinPacket {
            buf: pinned,
            shield_only,
        }));
        if unsafe { PostMessageW(target, WM_APP_HUD_UNLOCK, 0, pkt as LPARAM) } == 0 {
            unsafe { drop(Box::from_raw(pkt)) };
        }
    }
}

fn pt_in(r: RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT {
        left,
        top,
        right,
        bottom,
    }
}

fn paint_hud_card(st: &mut HudState, fonts: &FontPack, c: &Canvas, canvas_w: i32, canvas_h: i32, pad: i32, now_ms: u32) {
    let elapsed = now_ms.wrapping_sub(st.phase_start_ms) as f32;
    let pulse = 0.5 + 0.5 * (elapsed * 0.0085).sin();
    let is_unlocked = matches!(st.phase, HudPhase::Unlocked { .. });
    let is_locked = matches!(st.phase, HudPhase::Locked { .. });
    let has_prompt_err = matches!(st.phase, HudPhase::UnlockPrompt { error: Some(_), .. });

    let pill_rc = rect(pad, pad, (canvas_w - pad).max(pad + 20), (canvas_h - pad).max(pad + 20));
    let pw = (pill_rc.right - pill_rc.left).max(1);
    let ph = (pill_rc.bottom - pill_rc.top).max(1);
    let ox = pill_rc.left;
    let oy = pill_rc.top;
    let radius = (st.cur_c * 0.5).min(ph as f32 * 0.5).max(16.0);

    let (bg_top, bg_bot, border_col) = if is_unlocked {
        (COL_EMERALD_GLOW, argb(252, 220, 249, 234), COL_EMERALD_FILL_TOP)
    } else if is_locked {
        (COL_SEALED_GLOW, argb(252, 224, 238, 255), COL_SKY)
    } else if has_prompt_err {
        (COL_ROSE_GLOW, argb(252, 255, 228, 233), COL_ROSE_BORDER)
    } else {
        (argb(252, 255, 255, 255), argb(250, 244, 247, 250), COL_BORDER_STRONG)
    };

    if pad > 0 {
        c.draw_soft_shadow(pill_rc, radius, 12, 46);
    }
    c.draw_glass_card(pill_rc, radius, bg_top, bg_bot, border_col, true);
    st.unlock_rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    st.close_rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };

    if ph < 44 || pw < 140 {
        // Mid-exit shrink state: crisp compact padlock seed while contracting into top edge.
        draw_vector_padlock(c, ox as f32 + pw as f32 * 0.5, oy as f32 + ph as f32 * 0.5, 0.52, if is_unlocked { -3.5 } else { 0.0 }, argb(255, 16, 185, 129), argb(255, 5, 150, 105), argb(255, 51, 65, 85));
        return;
    }

    match st.phase.clone() {
        HudPhase::Hidden => {}
        HudPhase::Locking { label, prog } => {
            let live = prog.live_status();
            let disp = if st.pending_complete.is_some() || st.last_step_ms != 0 {
                st.disp_frac.max(live.frac).clamp(0.02, 1.0)
            } else {
                live.frac.clamp(0.02, 1.0)
            };
            let cx = ox as f32 + 34.0;
            let cy = oy as f32 + ph as f32 * 0.5;
            let bloom_a = (46.0 + pulse * 30.0) as u8;
            c.fill_radial_bloom(cx - 27.0, cy - 27.0, 54.0, 54.0, argb(bloom_a, 217, 119, 6), argb(0, 2, 132, 199));
            let spin_sweep = (disp.clamp(0.04, 1.0)) * 360.0;
            c.draw_arc_sweep(cx, cy, 19.5, 2.3, -90.0, spin_sweep, COL_AMBER_BORDER, argb(46, 2, 132, 199));
            let shackle_close = -2.2 * (1.0 - disp.clamp(0.0, 1.0));
            draw_vector_padlock(c, cx, cy + 1.0, 0.68, shackle_close, COL_AMBER_BORDER, COL_AMBER, COL_MUTED);

            let show_100 = live.finished || (st.pending_complete.is_some() && disp >= 0.992);
            let pct = if show_100 { 100 } else { ((disp * 100.0).floor() as u32).min(99) };
            let clean_lbl = label.trim_end_matches('.');
            let tf = live.files_total;
            let df = live.files_done.min(tf);
            let eta_s = if pct < 99 {
                live.eta_secs.map(|e| format!(" · ~{}", format_eta_compact(e))).unwrap_or_default()
            } else {
                String::new()
            };
            let pct_str = if tf > 1 {
                format!("{clean_lbl} {pct}% ({df}/{tf}){eta_s}")
            } else {
                format!("{clean_lbl} {pct}%{eta_s}")
            };
            c.draw_text(fonts.f_bold, COL_TEXT, rect(ox + 66, oy + 11, ox + pw - 20, oy + 34), &pct_str, 0, 1, true);
            c.draw_progress_bar(
                rect(ox + 66, oy + 40, ox + pw - 22, oy + 47),
                3.5,
                disp,
                elapsed as u32,
                COL_AMBER_BORDER,
                COL_EMERALD_FILL_TOP,
                COL_AMBER,
            );
        }
        HudPhase::Locked { folder_count } => {
            let snap_t = ease_out_cubic((elapsed / 280.0).min(1.0));
            let lift = -3.8 * (1.0 - snap_t);
            let cx = ox as f32 + 31.0;
            let cy = oy as f32 + ph as f32 * 0.5;
            let glow_a = (44.0 + pulse * 26.0) as u8;
            c.fill_radial_bloom(cx - 26.0, cy - 26.0, 52.0, 52.0, argb(glow_a, 2, 132, 199), argb(0, 2, 132, 199));
            c.draw_ring(cx, cy, 19.5, 1.8, 1.0, COL_SKY, argb(50, 148, 163, 184));
            draw_vector_padlock(c, cx, cy + 1.0, 0.68, lift, COL_SKY, COL_SEALED_INK, COL_MUTED);

            c.draw_text(fonts.f_bold, COL_TEXT, rect(ox + 62, oy + 10, ox + pw - 50, oy + 31), "Locked", 0, 1, true);
            let sub = if st.is_shield_op {
                "Shield active · Protected".to_string()
            } else {
                format!("{folder_count} item(s) sealed · Protected")
            };
            c.draw_text(fonts.f_small, COL_MUTED, rect(ox + 62, oy + 30, ox + pw - 50, oy + 48), &sub, 0, 1, true);

            let rem_frac = (1.0 - elapsed / PILL_LOCKED_MS as f32).clamp(0.0, 1.0);
            c.draw_ring(ox as f32 + pw as f32 - 26.0, cy, 9.5, 2.0, rem_frac, COL_SEALED_INK, argb(40, 2, 132, 199));
            c.draw_dot(ox as f32 + pw as f32 - 26.0, cy, 2.5, COL_SEALED_INK);
        }
        HudPhase::UnlockPrompt { locked_count, error, shield_only } => {
            if ph < 116 {
                // Morphing up to full card height: draw centered header glow smoothly without clipping buttons.
                let cx = ox as f32 + pw as f32 * 0.5;
                let cy = oy as f32 + ph as f32 * 0.5;
                draw_vector_padlock(c, cx, cy, 0.72, 0.0, COL_SKY, COL_SEALED_INK, COL_MUTED);
                return;
            }
            let alpha = (34.0 + pulse * 24.0) as u8;
            let icon_col = if error.is_some() { COL_ROSE_BORDER } else { COL_SKY };
            let icon_bot = if error.is_some() { COL_ROSE } else { COL_SEALED_INK };
            c.fill_radial_bloom(ox as f32 + 6.0, oy as f32 + 4.0, 74.0, 74.0, argb(alpha, if error.is_some() { 225 } else { 2 }, if error.is_some() { 29 } else { 132 }, if error.is_some() { 72 } else { 199 }), argb(0, 2, 132, 199));
            c.draw_ring(ox as f32 + 44.0, oy as f32 + 40.0, 23.0, 1.8, 1.0, icon_col, argb(45, 148, 163, 184));
            draw_vector_padlock(c, ox as f32 + 44.0, oy as f32 + 41.0, 0.84, 0.0, icon_col, icon_bot, COL_MUTED);
            c.draw_text(
                fonts.f_bold,
                COL_TEXT,
                rect(ox + 80, oy + 12, ox + pw - 46, oy + 36),
                "Passcode to Unlock",
                0,
                1,
                true,
            );
            let sub = if let Some(ref e) = error {
                e.clone()
            } else if shield_only {
                "Shield is locked".to_string()
            } else {
                format!("{locked_count} sealed item(s) locked")
            };
            let sub_col = if error.is_some() { COL_ROSE } else { COL_MUTED };
            c.draw_text(fonts.f_small, sub_col, rect(ox + 80, oy + 34, ox + pw - 46, oy + 55), &sub, 0, 1, true);

            let cls_rc = rect(ox + pw - 36, oy + 12, ox + pw - 12, oy + 36);
            st.close_rect = cls_rc;
            c.draw_glass_card(
                cls_rc,
                12.0,
                if st.hover_close { COL_ROSE_GLOW } else { COL_INSET_TOP },
                COL_INSET_BOT,
                COL_BORDER,
                false,
            );
            c.draw_text(fonts.f_bold, COL_MUTED, cls_rc, "×", 1, 1, true);

            let input_rc = rect(ox + 16, oy + 70, ox + pw - 110, oy + 112);
            c.draw_glass_card(
                input_rc,
                10.0,
                COL_WHITE,
                COL_INSET_TOP,
                if error.is_some() { COL_ROSE_BORDER } else { COL_SKY },
                false,
            );
            let blink = if ((now_ms / 480) % 2) == 0 { "|" } else { "" };
            let pin_txt = if st.pin_len == 0 {
                format!("Passcode... {blink}")
            } else {
                format!("{}{blink}", "● ".repeat(st.pin_len.min(16)))
            };
            c.draw_text(
                if st.pin_len == 0 { fonts.f_ui } else { fonts.f_title },
                if st.pin_len == 0 { COL_SUBTLE } else { COL_SEALED_INK },
                rect(input_rc.left + 12, input_rc.top, input_rc.right - 8, input_rc.bottom),
                &pin_txt,
                0,
                1,
                true,
            );

            let btn_rc = rect(ox + pw - 102, oy + 70, ox + pw - 16, oy + 112);
            st.unlock_rect = btn_rc;
            let (bt, bb, b_brd) = if st.hover_unlock {
                (COL_EMERALD_FILL_TOP, COL_EMERALD_FILL_BOT, COL_EMERALD)
            } else {
                (COL_SKY, COL_SEALED_INK, COL_SEALED_INK)
            };
            c.draw_glass_card(btn_rc, 10.0, bt, bb, b_brd, false);
            c.draw_text(fonts.f_bold, COL_WHITE, btn_rc, "Unlock", 1, 1, true);

            c.draw_text(
                fonts.f_small,
                COL_DIM,
                rect(ox + 16, oy + 118, ox + pw - 16, oy + 140),
                "Enter submits · Esc cancels",
                1,
                1,
                true,
            );
        }
        HudPhase::Unlocking { prog } => {
            let live = prog.live_status();
            let disp = if st.pending_complete.is_some() || st.last_step_ms != 0 {
                st.disp_frac.max(live.frac).clamp(0.02, 1.0)
            } else {
                live.frac.clamp(0.02, 1.0)
            };
            let cx = ox as f32 + 34.0;
            let cy = oy as f32 + ph as f32 * 0.5;
            let bloom_a = (74.0 + pulse * 34.0) as u8;
            c.fill_radial_bloom(cx - 27.0, cy - 27.0, 54.0, 54.0, argb(bloom_a, 16, 185, 129), argb(0, 2, 132, 199));
            let spin_sweep = (disp.clamp(0.04, 1.0)) * 360.0;
            c.draw_arc_sweep(cx, cy, 19.5, 2.3, -90.0, spin_sweep, COL_EMERALD, argb(46, 2, 132, 199));
            let lift = -1.8 - 2.6 * disp.clamp(0.0, 1.0);
            draw_vector_padlock(c, cx, cy + 1.0, 0.68, lift, COL_SKY, COL_EMERALD_FILL_TOP, argb(255, 51, 65, 85));

            let show_100 = live.finished || (st.pending_complete.is_some() && disp >= 0.992);
            let pct = if show_100 { 100 } else { ((disp * 100.0).floor() as u32).min(99) };
            let tf = live.files_total;
            let df = live.files_done.min(tf);
            let eta_s = if pct < 99 {
                live.eta_secs.map(|e| format!(" · ~{}", format_eta_compact(e))).unwrap_or_default()
            } else {
                String::new()
            };
            let txt = if !live.work_committed {
                format!("Unlocking {pct}%{eta_s}")
            } else if tf > 1 {
                format!("Unlocking {pct}% ({df}/{tf}){eta_s}")
            } else {
                format!("Unlocking {pct}%{eta_s}")
            };
            c.draw_text(fonts.f_bold, COL_TEXT, rect(ox + 66, oy + 11, ox + pw - 20, oy + 34), &txt, 0, 1, true);
            c.draw_progress_bar(
                rect(ox + 66, oy + 40, ox + pw - 22, oy + 47),
                3.5,
                disp,
                elapsed as u32,
                COL_SKY,
                COL_EMERALD_FILL_TOP,
                COL_EMERALD,
            );
        }
        HudPhase::Unlocked { folder_count } => {
            let pop_t = ease_out_cubic((elapsed / 360.0).min(1.0));
            let lift = -4.8 * pop_t;
            let cx = ox as f32 + 31.0;
            let cy = oy as f32 + ph as f32 * 0.5;
            let outer_a = (100.0 + pulse * 65.0) as u8;
            c.fill_radial_bloom(cx - 29.0, cy - 29.0, 58.0, 58.0, argb(outer_a, 34, 197, 94), argb(0, 16, 185, 129));
            c.draw_dot(cx, cy, 20.5, argb(48, 16, 185, 129));
            c.draw_ring(cx, cy, 19.5, 2.2, 1.0, argb(245, 34, 197, 94), argb(80, 16, 185, 129));
            draw_vector_padlock(c, cx, cy + 1.0, 0.68, lift, COL_EMERALD_FILL_TOP, COL_EMERALD_FILL_BOT, argb(255, 6, 95, 70));

            c.draw_text(fonts.f_bold, COL_EMERALD, rect(ox + 62, oy + 10, ox + pw - 50, oy + 31), "Unlocked", 0, 1, true);
            let sub = if st.is_shield_op {
                format!("Shield ready · {}", st.shield_hk_label)
            } else {
                format!("{folder_count} item(s) ready · {}", st.vault_hk_label)
            };
            c.draw_text(fonts.f_small, COL_MUTED, rect(ox + 62, oy + 30, ox + pw - 50, oy + 48), &sub, 0, 1, true);

            let rem_frac = (1.0 - elapsed / PILL_UNLOCKED_MS as f32).clamp(0.0, 1.0);
            c.draw_ring(ox as f32 + pw as f32 - 26.0, cy, 9.5, 2.0, rem_frac, argb(235, 16, 185, 129), argb(55, 16, 185, 129));
            c.draw_dot(ox as f32 + pw as f32 - 26.0, cy, 2.7, COL_EMERALD);
        }
    }
}

fn draw_vector_padlock(
    c: &Canvas,
    cx: f32,
    cy: f32,
    scale: f32,
    shackle_lift: f32,
    body_top: u32,
    body_bot: u32,
    shackle_col: u32,
) {
    unsafe {
        let mut pen = ptr::null_mut();
        if GdipCreatePen1(shackle_col, 3.6 * scale, 2, &mut pen) == 0 {
            let left_x = cx - 8.5 * scale;
            let right_x = cx + 8.5 * scale;
            let arc_top = cy - 19.0 * scale + shackle_lift;
            GdipDrawArc(
                c.gfx_handle(),
                pen,
                left_x,
                arc_top,
                17.0 * scale,
                20.0 * scale,
                180.0,
                180.0,
            );
            GdipDrawLine(
                c.gfx_handle(),
                pen,
                left_x,
                cy - 9.0 * scale + shackle_lift,
                left_x,
                cy - 2.0 * scale,
            );
            GdipDrawLine(
                c.gfx_handle(),
                pen,
                right_x,
                cy - 9.0 * scale + shackle_lift,
                right_x,
                cy - 2.0 * scale + shackle_lift * 1.15,
            );
            GdipDeletePen(pen);
        }
    }
    let body_rc = rect(
        (cx - 14.0 * scale) as i32,
        (cy - 3.0 * scale) as i32,
        (cx + 14.0 * scale) as i32,
        (cy + 16.0 * scale) as i32,
    );
    c.draw_glass_card(body_rc, 6.0 * scale, body_top, body_bot, argb(215, 255, 255, 255), true);
    c.draw_dot(cx, cy + 4.5 * scale, 2.6 * scale, COL_WHITE);
    c.fill_rect_solid(
        cx - 1.15 * scale,
        cy + 5.5 * scale,
        2.3 * scale,
        5.5 * scale,
        COL_WHITE,
    );
}

#[cfg(test)]
pub fn paint_hud_preview(c: &Canvas, fonts: &FontPack, w: i32, h: i32, phase: &str) {
    let mut st = HudState::new(ptr::null_mut(), None);
    st.pin[..6].copy_from_slice(b"123456");
    st.pin_len = 6;
    st.visible = true;
    st.anim_t = 1.0;
    st.phase = match phase {
        "prompt" => HudPhase::UnlockPrompt {
            locked_count: 1,
            error: None,
            shield_only: false,
        },
        "locking" => {
            let p = Arc::new(ProgressTracker::new());
            p.commit_work(100, 1);
            p.add_work(65);
            HudPhase::Locking {
                label: "Locking 1 folder...".into(),
                prog: p,
            }
        }
        "unlocking" => {
            let p = Arc::new(ProgressTracker::new());
            p.commit_work(100, 1);
            p.add_work(72);
            HudPhase::Unlocking { prog: p }
        }
        "unlocked" => HudPhase::Unlocked { folder_count: 1 },
        _ => HudPhase::Locked { folder_count: 1 },
    };
    let (tw, th, tc) = st.target_spec();
    st.cur_w = tw as f32;
    st.cur_h = th as f32;
    st.cur_c = tc as f32;
    let sim_now = match phase {
        "unlocked" | "locked" => 520,
        "unlocking" | "locking" => 320,
        _ => 100,
    };
    paint_hud_card(&mut st, fonts, c, w, h, SHADOW_PAD, sim_now);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotkey_busy_and_wraparound_cooldown_gate() {
        assert!(hotkey_blocked_at(true, 0, 0, 100));
        assert!(!hotkey_blocked_at(false, 0, 0, 100));
        // Cooldown window active even near u32 GetTickCount wraparound
        assert!(hotkey_blocked_at(false, u32::MAX - 200, 900, 100));
        assert!(!hotkey_blocked_at(false, u32::MAX - 200, 900, 750));
    }
}
