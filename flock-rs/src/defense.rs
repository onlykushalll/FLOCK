use crate::crypto::constant_time_eq;
use crate::mem::scram_all_pinned_memory;
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::ptr;
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{HANDLE, HWND};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CheckRemoteDebuggerPresent, GetThreadContext, IsDebuggerPresent, SetErrorMode,
    SetUnhandledExceptionFilter, CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64,
    EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS, SEM_FAILCRITICALERRORS,
    SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessStrictHandleCheckPolicy,
    SetProcessMitigationPolicy,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WDA_NONE,
};

#[repr(C)]
struct MitigationFlags {
    flags: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct MitigationReport {
    pub extension_point_disabled: bool,
    pub dynamic_code_prohibited: bool,
    pub strict_handles: bool,
}

pub fn apply_process_mitigations() -> MitigationReport {
    let ep = MitigationFlags { flags: 1 };
    let dc = MitigationFlags { flags: 1 };
    let sh = MitigationFlags { flags: 3 };
    let extension_point_disabled = unsafe {
        SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            &ep as *const _ as *const c_void,
            std::mem::size_of::<MitigationFlags>(),
        ) != 0
    };
    let dynamic_code_prohibited = unsafe {
        SetProcessMitigationPolicy(
            ProcessDynamicCodePolicy,
            &dc as *const _ as *const c_void,
            std::mem::size_of::<MitigationFlags>(),
        ) != 0
    };
    let strict_handles = unsafe {
        SetProcessMitigationPolicy(
            ProcessStrictHandleCheckPolicy,
            &sh as *const _ as *const c_void,
            std::mem::size_of::<MitigationFlags>(),
        ) != 0
    };
    MitigationReport {
        extension_point_disabled,
        dynamic_code_prohibited,
        strict_handles,
    }
}

unsafe extern "system" fn scram_exception_filter(_info: *const EXCEPTION_POINTERS) -> i32 {
    scram_all_pinned_memory();
    EXCEPTION_CONTINUE_SEARCH
}

pub fn install_crash_wipe_filter() {
    unsafe {
        let cur = SetErrorMode(0);
        SetErrorMode(cur | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        SetUnhandledExceptionFilter(Some(scram_exception_filter));
    }
}

pub fn enable_capture_exclusion(hwnd: HWND) -> u32 {
    unsafe {
        if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != 0 {
            WDA_EXCLUDEFROMCAPTURE
        } else if SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != 0 {
            WDA_MONITOR
        } else {
            0
        }
    }
}

pub fn set_capture_exclusion(hwnd: HWND, enabled: bool) -> u32 {
    if enabled {
        enable_capture_exclusion(hwnd)
    } else {
        unsafe {
            let _ = SetWindowDisplayAffinity(hwnd, WDA_NONE);
        }
        0
    }
}

pub fn enable_light_titlebar(hwnd: HWND) {
    let dark: i32 = 0;
    let round_pref: i32 = 2; // DWMWCP_ROUND
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &dark as *const _ as *const c_void,
            std::mem::size_of::<i32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &round_pref as *const _ as *const c_void,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

/// Computes SHA-256 over the running PE image's `.text` section in memory.
pub fn snapshot_text_section_sha256() -> Option<[u8; 32]> {
    unsafe {
        let base = GetModuleHandleW(ptr::null()) as *const u8;
        if base.is_null() {
            return None;
        }
        let mz = ptr::read_unaligned(base as *const u16);
        if mz != 0x5A4D {
            return None;
        }
        let e_lfanew = ptr::read_unaligned(base.add(0x3C) as *const u32) as usize;
        let nt = base.add(e_lfanew);
        let sig = ptr::read_unaligned(nt as *const u32);
        if sig != 0x0000_4550 {
            return None;
        }
        let num_sec = ptr::read_unaligned(nt.add(6) as *const u16) as usize;
        let opt_size = ptr::read_unaligned(nt.add(20) as *const u16) as usize;
        let sec_table = nt.add(24 + opt_size);
        for i in 0..num_sec {
            let sec = sec_table.add(i * 40);
            let mut name = [0u8; 8];
            ptr::copy_nonoverlapping(sec, name.as_mut_ptr(), 8);
            if &name[..5] == b".text" {
                let vsize = ptr::read_unaligned(sec.add(8) as *const u32) as usize;
                let rva = ptr::read_unaligned(sec.add(12) as *const u32) as usize;
                let bytes = std::slice::from_raw_parts(base.add(rva), vsize);
                let mut h = Sha256::new();
                h.update(bytes);
                return Some(h.finalize().into());
            }
        }
        None
    }
}

pub fn verify_text_integrity(baseline: Option<&[u8; 32]>) -> bool {
    match (baseline, snapshot_text_section_sha256()) {
        (Some(expected), Some(actual)) => constant_time_eq(expected, &actual),
        _ => true,
    }
}

type NtQueryInfoFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_info_class: u32,
    process_info: *mut c_void,
    process_info_len: u32,
    return_length: *mut u32,
) -> i32;

/// Multi-rung user-mode instrumentation check. Returns true if attached or tampered.
/// Never logs or displays explanatory strings — caller routes silently to decoy or AD.
pub fn detect_instrumentation(baseline_text_sha: Option<&[u8; 32]>) -> bool {
    if !verify_text_integrity(baseline_text_sha) {
        return true;
    }
    unsafe {
        if IsDebuggerPresent() != 0 {
            return true;
        }
        let mut remote: BOOL = 0;
        if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) != 0 && remote != 0 {
            return true;
        }

        // Hardware debug registers (DR0..DR3)
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        if GetThreadContext(GetCurrentThread(), &mut ctx) != 0 {
            if (ctx.Dr0 | ctx.Dr1 | ctx.Dr2 | ctx.Dr3) != 0 {
                return true;
            }
        }

        // NtQueryInformationProcess checks (DebugPort=7, DebugObjectHandle=30, DebugFlags=31)
        let ntdll_name: [u16; 10] = [
            b'n' as u16, b't' as u16, b'd' as u16, b'l' as u16, b'l' as u16, b'.' as u16,
            b'd' as u16, b'l' as u16, b'l' as u16, 0,
        ];
        let h_nt = GetModuleHandleW(ntdll_name.as_ptr());
        if !h_nt.is_null() {
            if let Some(proc_ptr) = GetProcAddress(h_nt, b"NtQueryInformationProcess\0".as_ptr()) {
                let nt_query: NtQueryInfoFn = std::mem::transmute(proc_ptr);
                let mut debug_port: usize = 0;
                let mut ret_len: u32 = 0;
                if nt_query(
                    GetCurrentProcess(),
                    7,
                    &mut debug_port as *mut _ as *mut c_void,
                    std::mem::size_of::<usize>() as u32,
                    &mut ret_len,
                ) == 0
                    && debug_port != 0
                {
                    return true;
                }

                let mut dbg_obj: usize = 0;
                if nt_query(
                    GetCurrentProcess(),
                    30,
                    &mut dbg_obj as *mut _ as *mut c_void,
                    std::mem::size_of::<usize>() as u32,
                    &mut ret_len,
                ) == 0
                    && dbg_obj != 0
                {
                    return true;
                }

                let mut dbg_flags: u32 = 1;
                if nt_query(
                    GetCurrentProcess(),
                    31,
                    &mut dbg_flags as *mut _ as *mut c_void,
                    std::mem::size_of::<u32>() as u32,
                    &mut ret_len,
                ) == 0
                    && dbg_flags == 0
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) const PROCESS_MEMORY_PRIORITY_CLASS: i32 = 0;

/// Tells Windows to keep FLOCK's small guard/UI working set resident under RAM pressure
/// (`ProcessMemoryPriority = MEMORY_PRIORITY_VERY_HIGH (5)`) without starving OS CPU priority.
pub fn apply_responsive_memory_priority() -> bool {
    #[repr(C)]
    struct MemoryPriorityInfo {
        memory_priority: u32,
    }
    type SetProcInfoFn =
        unsafe extern "system" fn(HANDLE, i32, *const c_void, u32) -> BOOL;
    const MEMORY_PRIORITY_VERY_HIGH: u32 = 5;
    unsafe {
        let k32 = GetModuleHandleW(crate::gfx::wide("kernel32.dll").as_ptr());
        if k32.is_null() {
            return false;
        }
        let proc = GetProcAddress(k32, b"SetProcessInformation\0".as_ptr());
        let Some(p) = proc else { return false };
        let set_info: SetProcInfoFn = std::mem::transmute(p);
        let info = MemoryPriorityInfo {
            memory_priority: MEMORY_PRIORITY_VERY_HIGH,
        };
        set_info(
            GetCurrentProcess(),
            PROCESS_MEMORY_PRIORITY_CLASS,
            &info as *const _ as *const c_void,
            std::mem::size_of::<MemoryPriorityInfo>() as u32,
        ) != 0
    }
}

/// Keeps only the lightweight Win32 UI / hotkey message pump thread slightly above normal
/// so HUD painting and unlock prompts never starve during heavy encryption or low-RAM paging.
pub fn boost_ui_thread_priority() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetThreadPriority(h_thread: HANDLE, n_priority: i32) -> BOOL;
    }
    const THREAD_PRIORITY_ABOVE_NORMAL: i32 = 1;
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
}

/// Lowers a background polling/watchdog thread's scheduling priority slightly so UI & user apps stay snappy.
pub fn lower_worker_thread_priority() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetThreadPriority(h_thread: HANDLE, n_priority: i32) -> BOOL;
    }
    const THREAD_PRIORITY_BELOW_NORMAL: i32 = -1;
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

/// Queries the Windows kernel `LowMemoryResourceNotification` object directly (zero polling allocation).
pub fn is_system_low_memory() -> bool {
    use std::sync::OnceLock;
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMemoryResourceNotification(notification_type: i32) -> HANDLE;
        fn QueryMemoryResourceNotification(resource_handle: HANDLE, state: *mut BOOL) -> BOOL;
    }
    static LOW_MEM_HANDLE: OnceLock<isize> = OnceLock::new();
    let raw = *LOW_MEM_HANDLE.get_or_init(|| unsafe {
        let h = CreateMemoryResourceNotification(0); // LowMemoryResourceNotification
        h as isize
    });
    if raw == 0 {
        return false;
    }
    let mut signaled: BOOL = 0;
    unsafe {
        QueryMemoryResourceNotification(raw as HANDLE, &mut signaled) != 0 && signaled != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_memory_priority_class_matches_win32_enum() {
        assert_eq!(PROCESS_MEMORY_PRIORITY_CLASS, 0);
        assert!(apply_responsive_memory_priority());
    }
}
