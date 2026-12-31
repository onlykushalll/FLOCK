use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
#[cfg(test)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_NO_MORE_ITEMS, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo, DENY_ACCESS,
    EXPLICIT_ACCESS_W, SE_KERNEL_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, GetFileAttributesW, GetFileInformationByHandle,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_EXECUTE,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
    PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE,
    REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, PROCESS_VM_WRITE,
};
#[cfg(test)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, SW_SHOW, WM_CLOSE,
};

#[link(name = "kernel32")]
extern "system" {
    fn GetPackageFamilyName(
        hprocess: HANDLE,
        package_family_name_length: *mut u32,
        package_family_name: *mut u16,
    ) -> i32;
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    fn CreateJobObjectW(lp_job_attributes: *const core::ffi::c_void, lp_name: *const u16) -> HANDLE;
    fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: u32,
        lp_job_object_information: *const core::ffi::c_void,
        cb_job_object_information_length: u32,
    ) -> BOOL;
    fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
    fn TerminateJobObject(h_job: HANDLE, u_exit_code: u32) -> BOOL;
}

#[repr(C)]
struct IoCounters {
    read_op_count: u64,
    write_op_count: u64,
    other_op_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

pub(crate) struct JobObjectGuard(HANDLE);
unsafe impl Send for JobObjectGuard {}
unsafe impl Sync for JobObjectGuard {}

impl JobObjectGuard {
    pub(crate) fn new_kill_on_close() -> Option<Self> {
        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
        let h = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info: JobObjectExtendedLimitInformation = unsafe { std::mem::zeroed() };
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                h,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            unsafe { CloseHandle(h) };
            return None;
        }
        Some(Self(h))
    }

    pub(crate) fn assign(&self, proc_handle: HANDLE) -> bool {
        if !proc_handle.is_null() && proc_handle != INVALID_HANDLE_VALUE {
            return unsafe { AssignProcessToJobObject(self.0, proc_handle) != 0 };
        }
        false
    }

    pub(crate) fn terminate(&self) {
        unsafe {
            let _ = TerminateJobObject(self.0, 1);
        }
    }
}

impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = INVALID_HANDLE_VALUE;
        }
    }
}

/// Resolves the Windows System directory (`C:\Windows\System32`) via `GetSystemDirectoryW`
/// instead of trusting `CWD`, `PATH`, or environment variables.
pub(crate) fn system_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        return PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    }
    if len >= buf.len() {
        let mut big = vec![0u16; len + 1];
        let len2 = unsafe { GetSystemDirectoryW(big.as_mut_ptr(), big.len() as u32) } as usize;
        if len2 > 0 && len2 < big.len() {
            return PathBuf::from(String::from_utf16_lossy(&big[..len2]));
        }
    }
    PathBuf::from(r"C:\Windows\System32")
}

/// Returns the absolute path to a trusted binary inside `System32` (never unqualified).
pub(crate) fn system_exe_path(name: &str) -> PathBuf {
    system_dir().join(name)
}

/// Returns `true` if `path` exists and carries `FILE_ATTRIBUTE_REPARSE_POINT` (strict raw check
/// for Admin-protected system directories like `C:\ProgramData\FLOCK`).
pub(crate) fn is_reparse_point(path: &Path) -> bool {
    let wp = wide_path(path);
    let attrs = unsafe { GetFileAttributesW(wp.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Returns `true` if `path` is a symlink/junction/unknown reparse point, allowing only Windows
/// Cloud Files placeholder tags (`IO_REPARSE_TAG_CLOUD`..=`0x9000F01A`, e.g. OneDrive).
pub(crate) fn is_link_reparse_point(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
    const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0x0000_F000;

    if !is_reparse_point(path) {
        return false;
    }
    let s = path.as_os_str().to_string_lossy();
    let trimmed = s.trim_end_matches(['\\', '/']);
    let q = if trimmed.len() <= 2 {
        path.to_path_buf()
    } else {
        PathBuf::from(trimmed)
    };
    let wp = wide_path(&q);
    let mut fd: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let h = unsafe { FindFirstFileW(wp.as_ptr(), &mut fd) };
    if h == INVALID_HANDLE_VALUE {
        return true;
    }
    unsafe { FindClose(h) };
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        return false;
    }
    let tag = fd.dwReserved0;
    let is_cloud = (tag & !IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD;
    matches!(tag, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT) || !is_cloud
}

/// Returns `true` if `path` or any non-root ancestor component is a symlink/junction reparse point
/// (allowing OneDrive Cloud Files tags so custom user EXEs under OneDrive work safely).
pub(crate) fn any_component_is_reparse_point(path: &Path) -> bool {
    for anc in path.ancestors() {
        if anc.as_os_str().len() <= 3 {
            continue;
        }
        if is_link_reparse_point(anc) {
            return true;
        }
    }
    false
}

/// Strictly requires a local drive-letter absolute path (`X:\...`), rejecting UNC (`\\srv\...`),
/// device namespaces (`\\?\`, `\\.\`), traversal (`..`), and control characters.
pub(crate) fn is_local_drive_abs_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    b.len() >= 4
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
        && !s.contains("..")
        && !s.chars().any(|c| c.is_control())
}

pub(crate) struct DirPinHandle(HANDLE);

impl Drop for DirPinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = INVALID_HANDLE_VALUE;
        }
    }
}

/// Opens a directory without following reparse points and without `FILE_SHARE_DELETE`, verifying
/// via the opened handle that it is a real directory (not a symlink/junction) and pinning it
/// against rename/swap races while ACLs are updated.
pub(crate) fn pin_non_reparse_dir(dir: &Path) -> Result<DirPinHandle, String> {
    let wp = wide_path(dir);
    let h = unsafe {
        CreateFileW(
            wp.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(format!("open protected dir handle failed: {}", dir.display()));
    }
    let handle = DirPinHandle(h);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle.0, &mut info) };
    if ok == 0 {
        return Err(format!("GetFileInformationByHandle failed: {}", dir.display()));
    }
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!("refused reparse point directory: {}", dir.display()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(format!("protected path is not a directory: {}", dir.display()));
    }
    Ok(handle)
}

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

#[derive(Clone, Debug)]
pub struct AppRuleDisplay {
    pub label: String,
    pub exe_path: String,
    pub uwp_pfn: Option<String>,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub exe_name: String,
    pub full_path: String,
}

#[derive(Clone, Debug, Default)]
pub struct AppCloseReport {
    pub matched_pids: usize,
    pub closed_gracefully: usize,
    pub terminated: usize,
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

static ORIG_PROC_DACL_SD: Mutex<Option<(usize, usize)>> = Mutex::new(None);

/// Hardens a process handle's DACL against unprivileged/non-SYSTEM `PROCESS_TERMINATE` and
/// `PROCESS_VM_WRITE` by prepending an explicit `DENY_ACCESS` ACE for Everyone (`S-1-1-0`).
/// Returns the prior `(pDacl, pSecurityDescriptor)` pair so callers can restore bit-for-bit.
pub fn harden_process_handle_dacl(hproc: HANDLE) -> Result<(usize, usize), String> {
    unsafe {
        let mut old_dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = GetSecurityInfo(
            hproc,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(format!("GetSecurityInfo failed: {rc}"));
        }
        let mut sid: PSID = ptr::null_mut();
        let s_w = wide("S-1-1-0");
        if ConvertStringSidToSidW(s_w.as_ptr(), &mut sid) == 0 || sid.is_null() {
            if !sd.is_null() {
                let _ = LocalFree(sd as _);
            }
            return Err("ConvertStringSidToSidW failed".into());
        }
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: PROCESS_TERMINATE | PROCESS_VM_WRITE,
            grfAccessMode: DENY_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: sid as *mut u16,
            },
        };
        let mut new_dacl: *mut ACL = ptr::null_mut();
        let rc2 = SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl);
        let _ = LocalFree(sid as _);
        if rc2 != 0 || new_dacl.is_null() {
            if !sd.is_null() {
                let _ = LocalFree(sd as _);
            }
            return Err(format!("SetEntriesInAclW failed: {rc2}"));
        }
        let rc3 = SetSecurityInfo(
            hproc,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null_mut(),
        );
        let _ = LocalFree(new_dacl as _);
        if rc3 != 0 {
            if !sd.is_null() {
                let _ = LocalFree(sd as _);
            }
            return Err(format!("SetSecurityInfo failed: {rc3}"));
        }
        Ok((old_dacl as usize, sd as usize))
    }
}

pub fn set_process_dacl_hardened(enable: bool) -> Result<(), String> {
    let Ok(mut guard) = ORIG_PROC_DACL_SD.lock() else {
        return Err("DACL state mutex poisoned".into());
    };
    if enable {
        if guard.is_some() {
            return Ok(());
        }
        let pair = harden_process_handle_dacl(unsafe { GetCurrentProcess() })?;
        *guard = Some(pair);
        Ok(())
    } else if let Some((old_dacl, sd)) = guard.take() {
        unsafe {
            let rc = SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                old_dacl as *const ACL,
                ptr::null_mut(),
            );
            if sd != 0 {
                let _ = LocalFree(sd as _);
            }
            if rc != 0 {
                return Err(format!("restore SetSecurityInfo failed: {rc}"));
            }
        }
        Ok(())
    } else {
        Ok(())
    }
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut tok: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 || tok.is_null() {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut needed = 0u32;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut needed,
        );
        CloseHandle(tok);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn relaunch_elevated(hwnd: HWND, args: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let verb_w = wide("runas");
    let exe_w = wide_path(&exe);
    let args_w = wide(args);
    let res = unsafe {
        ShellExecuteW(
            hwnd,
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            args_w.as_ptr(),
            ptr::null(),
            SW_SHOW,
        ) as isize
    };
    if res <= 32 {
        return Err(format!("UAC elevation cancelled or failed (code {res})"));
    }
    Ok(())
}

pub fn process_package_family_name(pid: u32) -> Option<String> {
    unsafe {
        let hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hp.is_null() {
            return None;
        }
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let rc = GetPackageFamilyName(hp, &mut len, buf.as_mut_ptr());
        CloseHandle(hp);
        if rc != 0 || len <= 1 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1)]))
    }
}

pub fn unsafe_to_ifeo_basename(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    if lc.is_empty()
        || !lc.ends_with(".exe")
        || lc.contains('\\')
        || lc.contains('/')
        || lc.contains("..")
        || lc.chars().any(|c| c.is_control())
    {
        return true;
    }
    if lc.starts_with("securityhealth") {
        return true;
    }
    matches!(
        lc.as_str(),
        "svchost.exe"
            | "explorer.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "conhost.exe"
            | "msedgewebview2.exe"
            | "update.exe"
            | "flock.exe"
            | "flock-notes.exe"
            | "flock-shield-proto.exe"
            | "flock-shield-test.exe"
            | "dwm.exe"
            | "csrss.exe"
            | "lsass.exe"
            | "services.exe"
            | "smss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "logonui.exe"
            | "fontdrvhost.exe"
            | "consent.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "ctfmon.exe"
            | "smartscreen.exe"
            | "dllhost.exe"
            | "rundll32.exe"
            | "reg.exe"
            | "netsh.exe"
            | "schtasks.exe"
            | "icacls.exe"
            | "taskmgr.exe"
            | "runtimebroker.exe"
            | "sethc.exe"
            | "utilman.exe"
            | "osk.exe"
            | "magnify.exe"
            | "narrator.exe"
            | "atbroker.exe"
            | "regedit.exe"
            | "mmc.exe"
            | "bcdedit.exe"
            | "vssadmin.exe"
            | "sc.exe"
            | "secedit.exe"
            | "mshta.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "certutil.exe"
            | "notepad.exe"
            | "mpcmdrun.exe"
            | "msmpeng.exe"
            | "startmenuexperiencehost.exe"
            | "shellexperiencehost.exe"
            | "searchhost.exe"
            | "werfault.exe"
            | "userinit.exe"
    )
}

pub fn app_target_basenames(app: &AppRuleDisplay) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_bn = |name: &str| {
        if !unsafe_to_ifeo_basename(name) && !out.iter().any(|x| x.eq_ignore_ascii_case(name)) {
            out.push(name.to_string());
        }
    };
    if let Some(ref pfn) = app.uwp_pfn {
        let lc = pfn.to_ascii_lowercase();
        if lc.contains("whatsapp") {
            push_bn("WhatsApp.Root.exe");
            push_bn("WhatsApp.exe");
        }
        if lc.contains("instagram") {
            push_bn("Instagram.exe");
        }
        if lc.contains("snapchat") {
            push_bn("Snapchat.exe");
        }
        if lc.contains("tiktok") || lc.contains("bytedance") {
            push_bn("TikTok.exe");
        }
        if lc.contains("messenger") {
            push_bn("Messenger.exe");
        }
        if lc.contains("facebook") {
            push_bn("Facebook.exe");
        }
        if lc.contains("telegram") {
            push_bn("Telegram.exe");
        }
        if lc.contains("onedrive.photos") || lc.contains("windows.photos") {
            push_bn("Photos.exe");
            push_bn("OneDrive.App.exe");
            push_bn("OneDriveWidgetHost.exe");
        }
        if lc.contains("screensketch") || lc.contains("snipping") {
            push_bn("SnippingTool.exe");
        }
        if lc.contains("windowscamera") {
            push_bn("WindowsCamera.exe");
        }
        if lc.contains("microsoft.paint") {
            push_bn("mspaint.exe");
        }
    }
    if !app.exe_path.is_empty() && app.exe_path.contains('\\') {
        if let Some(name) = Path::new(&app.exe_path).file_name().and_then(|n| n.to_str()) {
            push_bn(name);
        }
    }
    out
}

const IFEO_BASE: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

pub fn set_ifeo_debugger(exe_basename: &str, debugger_cmd: &str) -> Result<Option<String>, String> {
    if unsafe_to_ifeo_basename(exe_basename) {
        return Err(format!("refused unsafe IFEO target: {exe_basename}"));
    }
    let sub = format!(r"{IFEO_BASE}\{exe_basename}");
    let sub_w = wide(&sub);
    let val_w = wide("Debugger");
    let prev = query_hklm_sz(&sub_w, &val_w);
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
            return Err(format!("IFEO RegCreateKeyExW({exe_basename}) err {rc}"));
        }
        let data_w = wide(debugger_cmd);
        let rc2 = RegSetValueExW(
            hk,
            val_w.as_ptr(),
            0,
            REG_SZ,
            data_w.as_ptr() as *const u8,
            (data_w.len() * 2) as u32,
        );
        RegCloseKey(hk);
        if rc2 != 0 {
            return Err(format!("IFEO RegSetValueExW({exe_basename}) err {rc2}"));
        }
    }
    Ok(prev)
}

pub fn restore_ifeo_debugger(exe_basename: &str, _prev: Option<&str>) -> Result<(), String> {
    if unsafe_to_ifeo_basename(exe_basename) {
        return Ok(());
    }
    let sub = format!(r"{IFEO_BASE}\{exe_basename}");
    let sub_w = wide(&sub);
    let val_w = wide("Debugger");
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        let rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_READ | KEY_WRITE,
            &mut hk,
        );
        if rc != 0 {
            return Ok(());
        }
        // Never restore arbitrary `Debugger` command strings from disk (eliminates HKLM IFEO EoP).
        let _ = RegDeleteValueW(hk, val_w.as_ptr());

        // Only remove the IFEO subkey if it has no remaining values or subkeys (preserves siblings
        // such as GlobalFlag / MitigationOptions).
        let mut nbuf = [0u16; 256];
        let mut nlen = nbuf.len() as u32;
        let has_values = RegEnumValueW(
            hk,
            0,
            nbuf.as_mut_ptr(),
            &mut nlen,
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != ERROR_NO_MORE_ITEMS;
        let mut kbuf = [0u16; 256];
        let mut klen = kbuf.len() as u32;
        let has_subkeys = RegEnumKeyExW(
            hk,
            0,
            kbuf.as_mut_ptr(),
            &mut klen,
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != ERROR_NO_MORE_ITEMS;
        RegCloseKey(hk);
        if !has_values && !has_subkeys {
            let _ = RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub_w.as_ptr());
        }
    }
    Ok(())
}

fn query_hklm_sz(sub_w: &[u16], val_w: &[u16]) -> Option<String> {
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return None;
        }
        let mut ty = 0u32;
        let mut bytes = 0u32;
        let rc = RegQueryValueExW(hk, val_w.as_ptr(), ptr::null(), &mut ty, ptr::null_mut(), &mut bytes);
        let out = if rc == 0 && ty == REG_SZ && bytes >= 2 && bytes <= 16384 && bytes % 2 == 0 {
            let mut buf = vec![0u16; (bytes as usize + 1) / 2];
            let mut cap = (buf.len() * 2) as u32;
            if RegQueryValueExW(
                hk,
                val_w.as_ptr(),
                ptr::null(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut cap,
            ) == 0
                && ty == REG_SZ
                && cap % 2 == 0
            {
                let units = (cap as usize / 2).min(buf.len());
                let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
                Some(String::from_utf16_lossy(&buf[..end]))
            } else {
                None
            }
        } else {
            None
        };
        RegCloseKey(hk);
        out
    }
}

/// Lists running processes via `CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW`.
pub fn list_running_processes() -> Vec<RunningProcessInfo> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                let mut full_path = String::new();
                let hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                if !hp.is_null() {
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(hp, 0, buf.as_mut_ptr(), &mut len) != 0 {
                        full_path = String::from_utf16_lossy(&buf[..len as usize]);
                    }
                    CloseHandle(hp);
                }
                out.push(RunningProcessInfo {
                    pid: entry.th32ProcessID,
                    exe_name,
                    full_path,
                });
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

fn close_and_terminate_pids(matched_pids: HashSet<u32>, grace_ms: u32) -> AppCloseReport {
    let mut report = AppCloseReport::default();
    if matched_pids.is_empty() {
        return report;
    }
    report.matched_pids = matched_pids.len();

    struct CloseCtx<'a> {
        pids: &'a HashSet<u32>,
    }
    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &*(lparam as *const CloseCtx);
        if IsWindowVisible(hwnd) != 0 {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if ctx.pids.contains(&pid) {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
        1
    }

    let ctx = CloseCtx {
        pids: &matched_pids,
    };
    unsafe {
        EnumWindows(Some(enum_cb), &ctx as *const _ as LPARAM);
    }

    // Open all matching handles first and wait `grace_ms` ONCE across the batch instead of serially per PID.
    let mut open_handles = Vec::with_capacity(matched_pids.len());
    for pid in matched_pids {
        unsafe {
            let hp = OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid);
            if !hp.is_null() {
                open_handles.push(hp);
            }
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(grace_ms as u64);
    let mut survivors = Vec::new();
    while !open_handles.is_empty() {
        let mut next = Vec::new();
        for hp in open_handles {
            let exited = unsafe { WaitForSingleObject(hp, 0) == WAIT_OBJECT_0 };
            if exited {
                report.closed_gracefully += 1;
                unsafe { CloseHandle(hp) };
            } else {
                next.push(hp);
            }
        }
        open_handles = next;
        if open_handles.is_empty() || std::time::Instant::now() >= deadline {
            survivors = open_handles;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    for hp in &survivors {
        unsafe {
            if TerminateProcess(*hp, 1) != 0 {
                report.terminated += 1;
            }
        }
    }
    let reap_deadline = std::time::Instant::now() + std::time::Duration::from_millis(400);
    for hp in survivors {
        let rem = reap_deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis() as u32;
        unsafe {
            let _ = WaitForSingleObject(hp, rem);
            CloseHandle(hp);
        }
    }
    report
}

/// Gracefully closes (`WM_CLOSE`) running windows for matching target executables, waiting `grace_ms`
/// before falling back to `TerminateProcess` so locked apps leave zero taskbar or Alt-Tab traces.
pub fn graceful_close_matching_apps(target_paths: &[PathBuf], grace_ms: u32) -> AppCloseReport {
    if target_paths.is_empty() {
        return AppCloseReport::default();
    }
    let normalized: Vec<String> = target_paths
        .iter()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .collect();
    let self_pid = std::process::id();

    let mut matched_pids = HashSet::new();
    for proc_info in list_running_processes() {
        if proc_info.pid == self_pid || proc_info.pid <= 4 {
            continue;
        }
        let fp = proc_info.full_path.to_ascii_lowercase();
        if !fp.is_empty() && normalized.iter().any(|t| *t == fp) {
            matched_pids.insert(proc_info.pid);
        }
    }
    close_and_terminate_pids(matched_pids, grace_ms)
}

/// Terminates ALL running apps matching enabled rules via exact path, safe executable basename,
/// OR Store `PackageFamilyName` (targeting Store hosts + WebView2 children without false-killing Widgets).
pub fn terminate_guarded_apps(apps: &[AppRuleDisplay], grace_ms: u32) -> AppCloseReport {
    let active: Vec<&AppRuleDisplay> = apps.iter().filter(|a| a.enabled).collect();
    if active.is_empty() {
        return AppCloseReport::default();
    }
    let self_pid = std::process::id();
    let mut target_paths = Vec::new();
    let mut target_basenames = Vec::new();
    let mut target_pfns = Vec::new();

    for app in active {
        if !app.exe_path.is_empty() && app.exe_path.contains('\\') {
            let bn_ok = Path::new(&app.exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !unsafe_to_ifeo_basename(n));
            if bn_ok {
                target_paths.push(app.exe_path.to_ascii_lowercase());
            }
        }
        for bn in app_target_basenames(app) {
            target_basenames.push(bn.to_ascii_lowercase());
        }
        if let Some(ref pfn) = app.uwp_pfn {
            target_pfns.push(pfn.to_ascii_lowercase());
        }
    }

    let mut matched_pids = HashSet::new();
    for p in list_running_processes() {
        if p.pid == self_pid || p.pid <= 4 {
            continue;
        }
        let fp_lc = p.full_path.to_ascii_lowercase();
        let bn_lc = p.exe_name.to_ascii_lowercase();
        let bn_safe = !unsafe_to_ifeo_basename(&bn_lc);
        let fp_bn_safe = Path::new(&p.full_path)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| !unsafe_to_ifeo_basename(n));
        if (!fp_lc.is_empty() && bn_safe && fp_bn_safe && target_paths.iter().any(|t| *t == fp_lc))
            || (bn_safe && target_basenames.iter().any(|b| *b == bn_lc))
        {
            matched_pids.insert(p.pid);
            continue;
        }
        if !target_pfns.is_empty() {
            if let Some(pfn) = process_package_family_name(p.pid) {
                let pfn_lc = pfn.to_ascii_lowercase();
                if target_pfns.iter().any(|t| *t == pfn_lc) {
                    matched_pids.insert(p.pid);
                }
            }
        }
    }
    close_and_terminate_pids(matched_pids, grace_ms)
}

/// Applies NTFS `DENY FILE_READ_DATA | FILE_EXECUTE` (`0x21`) to a Win32 executable in-process
/// via `advapi32.dll` (zero `icacls.exe` subprocess, locale-independent). Leaves `READ_CONTROL`
/// untouched so DACL reads/removal during unlock always succeed even on SYSTEM-owned binaries.
pub fn apply_deny_execute(exe_path: &Path) -> Result<(), String> {
    if !is_local_drive_abs_path(exe_path) || any_component_is_reparse_point(exe_path) {
        return Err(format!("refused unsafe or reparse executable path: {}", exe_path.display()));
    }
    let bn_ok = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| !unsafe_to_ifeo_basename(n));
    if !bn_ok {
        return Err(format!("refused protected executable basename: {}", exe_path.display()));
    }
    if !exe_path.exists() {
        return Err(format!("missing executable: {}", exe_path.display()));
    }
    crate::legacy::apply_ntfs_acl_deny(
        exe_path,
        FILE_READ_DATA | FILE_EXECUTE,
        NO_INHERITANCE,
    )
    .map_err(|e| format!("native acl deny: {e}"))
}

/// Removes `*S-1-1-0` (`Everyone`) explicit DENY ACEs from the target executable in-process.
pub fn remove_deny_execute(exe_path: &Path) -> Result<(), String> {
    if !is_local_drive_abs_path(exe_path) || any_component_is_reparse_point(exe_path) {
        return Err(format!("refused unsafe or reparse executable path: {}", exe_path.display()));
    }
    if !exe_path.exists() {
        return Ok(());
    }
    crate::legacy::remove_ntfs_acl_deny(exe_path).map_err(|e| format!("native acl restore: {e}"))
}

pub fn query_deny_execute(exe_path: &Path) -> bool {
    if !exe_path.exists() || any_component_is_reparse_point(exe_path) {
        return false;
    }
    crate::legacy::has_explicit_everyone_deny(
        exe_path,
        Some(FILE_READ_DATA | FILE_EXECUTE),
    )
}

/// Spawns `cmd` inside a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) with piped
/// stdout/stderr drained safely and kills+reaps the ENTIRE process tree (including grandchildren)
/// on timeout so pipe reader threads never leak or block indefinitely.
pub fn run_cmd_timeout(mut cmd: Command, timeout_ms: u64) -> std::io::Result<std::process::Output> {
    use std::os::windows::io::AsRawHandle;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let job = JobObjectGuard::new_kill_on_close();
    let mut child = cmd.spawn()?;
    let job_assigned = job
        .as_ref()
        .is_some_and(|j| j.assign(child.as_raw_handle() as HANDLE));
    let out_h = child.stdout.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = s.read_to_end(&mut v);
            v
        })
    });
    let err_h = child.stderr.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = s.read_to_end(&mut v);
            v
        })
    });
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(200));
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                if let Some(ref j) = job {
                    j.terminate();
                }
                let _ = child.kill();
                let _ = child.wait();
                // Closing job handle enforces KILL_ON_JOB_CLOSE across all descendants so pipes hit EOF cleanly.
                drop(job);
                if job_assigned {
                    if let Some(h) = out_h {
                        let _ = h.join();
                    }
                    if let Some(h) = err_h {
                        let _ = h.join();
                    }
                } else {
                    drop(out_h);
                    drop(err_h);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("subprocess timed out after {timeout_ms}ms"),
                ));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    drop(job);
    let stdout = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = err_h.and_then(|h| h.join().ok()).unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Builds a safe AppLocker `Appx` Packaged App XML policy.
/// Critically includes the baseline `*` Allow-All rule alongside explicit Deny PFN rules so
/// unrelated Windows Store / built-in UWP utilities never lock up.
pub fn build_packaged_applocker_xml(blocked_pfns: &[(&str, &str)]) -> String {
    let mut xml = String::from(
        "<AppLockerPolicy Version=\"1\">\n  <RuleCollection Type=\"Appx\" EnforcementMode=\"Enabled\">\n",
    );
    for (idx, (publisher, product_name)) in blocked_pfns.iter().enumerate() {
        let pub_esc = xml_escape(publisher);
        let prod_esc = xml_escape(product_name);
        let id_num = 1000 + idx;
        xml.push_str(&format!(
            "    <FilePublisherRule Id=\"90000000-0000-4000-8000-{id_num:012}\" Name=\"Restrict {prod_esc}\" Description=\"Locked packaged app\" UserOrGroupSid=\"S-1-1-0\" Action=\"Deny\">\n      <Conditions>\n        <FilePublisherCondition PublisherName=\"{pub_esc}\" ProductName=\"{prod_esc}\" BinaryName=\"*\">\n          <BinaryVersionRange LowSection=\"*\" HighSection=\"*\" />\n        </FilePublisherCondition>\n      </Conditions>\n    </FilePublisherRule>\n"
        ));
    }
    xml.push_str(
        "    <FilePublisherRule Id=\"a9e18c21-ff8f-44cf-b9bc-5b37e11f21a1\" Name=\"Allow all signed packaged apps\" Description=\"Mandatory baseline allow rule\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\">\n      <Conditions>\n        <FilePublisherCondition PublisherName=\"*\" ProductName=\"*\" BinaryName=\"*\">\n          <BinaryVersionRange LowSection=\"*\" HighSection=\"*\" />\n        </FilePublisherCondition>\n      </Conditions>\n    </FilePublisherRule>\n  </RuleCollection>\n</AppLockerPolicy>\n",
    );
    xml
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn compute_ipc_hmac(shared_secret: &[u8; 32], nonce: &[u8; 16], op: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"FLOCK-SHIELD-PIPE-AUTH-V1");
    h.update(shared_secret);
    h.update(nonce);
    h.update(op.as_bytes());
    h.finalize().into()
}

/// Verifies named-pipe challenge/response protocol simulating the `Flock Notes` tray <-> `SYSTEM`
/// helper trust boundary without accepting unauthenticated unlock commands.
pub fn run_pipe_auth_selfcheck(pipe_name: &str, shared_secret: &[u8; 32]) -> Result<(), String> {
    let pname_srv = wide(pipe_name);
    let h_pipe = unsafe {
        CreateNamedPipeW(
            pname_srv.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            512,
            512,
            1000,
            ptr::null(),
        )
    };
    if h_pipe == INVALID_HANDLE_VALUE || h_pipe.is_null() {
        return Err("CreateNamedPipeW failed".into());
    }

    let secret_srv = *shared_secret;
    let nonce_fixed: [u8; 16] = *b"SHIELDNONCE00001";
    let srv_handle_raw = h_pipe as isize;
    let srv_thread = std::thread::spawn(move || -> Result<(), String> {
        let hp = srv_handle_raw as HANDLE;
        let ok = unsafe { ConnectNamedPipe(hp, ptr::null_mut()) };
        if ok == 0 {
            let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            // ERROR_PIPE_CONNECTED (535) means client connected right before ConnectNamedPipe.
            if err != 535 {
                unsafe { CloseHandle(hp) };
                return Err(format!("ConnectNamedPipe err {err}"));
            }
        }
        let mut srv_file = unsafe { File::from_raw_handle(hp as _) };
        srv_file.write_all(&nonce_fixed).map_err(|e| e.to_string())?;
        srv_file.flush().map_err(|e| e.to_string())?;

        let mut req = [0u8; 40];
        srv_file.read_exact(&mut req).map_err(|e| e.to_string())?;
        let expected = compute_ipc_hmac(&secret_srv, &nonce_fixed, "UNLOCK_ALL");
        let reply = if bool::from(req[..32].ct_eq(&expected)) && &req[32..40] == b"UNLOCK_0" {
            b"OK_AUTH"
        } else {
            b"DENIED_"
        };
        srv_file.write_all(reply).map_err(|e| e.to_string())?;
        srv_file.flush().map_err(|e| e.to_string())?;
        // Wait for client to finish reading `reply` and close its handle before disconnecting pipe.
        let mut eof_buf = [0u8; 1];
        let _ = srv_file.read(&mut eof_buf);
        unsafe {
            DisconnectNamedPipe(hp);
        }
        // `srv_file` closes hp on Drop cleanly.
        Ok(())
    });

    let pname_cli = wide(pipe_name);
    let mut cli_handle = INVALID_HANDLE_VALUE;
    for _ in 0..20 {
        cli_handle = unsafe {
            CreateFileW(
                pname_cli.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_WRITE_THROUGH,
                ptr::null_mut(),
            )
        };
        if cli_handle != INVALID_HANDLE_VALUE && !cli_handle.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    if cli_handle == INVALID_HANDLE_VALUE || cli_handle.is_null() {
        let _ = srv_thread.join();
        return Err("client CreateFileW failed on named pipe".into());
    }

    let mut cli_file = unsafe { File::from_raw_handle(cli_handle as _) };
    let mut nonce_rx = [0u8; 16];
    cli_file
        .read_exact(&mut nonce_rx)
        .map_err(|e| format!("read nonce: {e}"))?;
    let mac = compute_ipc_hmac(shared_secret, &nonce_rx, "UNLOCK_ALL");
    let mut packet = [0u8; 40];
    packet[..32].copy_from_slice(&mac);
    packet[32..40].copy_from_slice(b"UNLOCK_0");
    cli_file.write_all(&packet).map_err(|e| e.to_string())?;
    cli_file.flush().map_err(|e| e.to_string())?;

    let mut ack = [0u8; 7];
    cli_file.read_exact(&mut ack).map_err(|e| e.to_string())?;
    drop(cli_file);

    let srv_res = srv_thread
        .join()
        .map_err(|_| "pipe server panicked".to_string())?;
    srv_res?;
    if &ack != b"OK_AUTH" {
        return Err("pipe HMAC auth mismatch".into());
    }
    Ok(())
}

/// Helper to securely delete temporary test binaries/artifacts using `FILE_FLAG_WRITE_THROUGH`
/// + zero overwrite + length truncation.
pub fn write_through_wipe_file(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let wp = wide_path(path);
    unsafe {
        let h = CreateFileW(
            wp.as_ptr(),
            GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_WRITE_THROUGH,
            ptr::null_mut(),
        );
        if h != INVALID_HANDLE_VALUE && !h.is_null() {
            let mut f = File::from_raw_handle(h as _);
            let _ = f.write_all(&[0u8; 4096]);
            let _ = FlushFileBuffers(h);
            let _ = f.set_len(0);
        }
    }
    let _ = OpenOptions::new().write(true).open(path);
    std::fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))
}

fn find_discord_exe(local: &str) -> Option<String> {
    let dir = Path::new(local).join("Discord");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with("app-") {
                let cand = ent.path().join("Discord.exe");
                if cand.is_file() {
                    return Some(cand.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

fn find_installed_store_pfn(local: &str, keyword: &str) -> Option<String> {
    let pkgs = Path::new(local).join("Packages");
    let rd = std::fs::read_dir(&pkgs).ok()?;
    let kw = keyword.to_ascii_lowercase();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.to_ascii_lowercase().contains(&kw) && name.contains('_') {
            return Some(name);
        }
    }
    None
}

pub fn sample_preset_apps() -> Vec<AppRuleDisplay> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
    let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| r"C:\Users\Default\AppData\Local".into());
    let roaming = std::env::var("APPDATA").unwrap_or_else(|_| r"C:\Users\Default\AppData\Roaming".into());

    let discord_exe = find_discord_exe(&local)
        .unwrap_or_else(|| format!(r"{local}\Discord\Discord.exe"));
    let telegram_exe = [
        format!(r"{local}\Telegram Desktop\Telegram.exe"),
        format!(r"{roaming}\Telegram Desktop\Telegram.exe"),
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .unwrap_or_else(|| format!(r"{local}\Telegram Desktop\Telegram.exe"));
    let chrome_exe = [
        format!(r"{pf}\Google\Chrome\Application\chrome.exe"),
        format!(r"{pf86}\Google\Chrome\Application\chrome.exe"),
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .unwrap_or_else(|| format!(r"{pf}\Google\Chrome\Application\chrome.exe"));
    let brave_exe = [
        format!(r"{pf}\BraveSoftware\Brave-Browser\Application\brave.exe"),
        format!(r"{local}\BraveSoftware\Brave-Browser\Application\brave.exe"),
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .unwrap_or_else(|| format!(r"{pf}\BraveSoftware\Brave-Browser\Application\brave.exe"));
    let firefox_exe = [
        format!(r"{pf}\Mozilla Firefox\firefox.exe"),
        format!(r"{pf86}\Mozilla Firefox\firefox.exe"),
        format!(r"{local}\Mozilla Firefox\firefox.exe"),
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .unwrap_or_else(|| format!(r"{pf}\Mozilla Firefox\firefox.exe"));

    let wa_pfn = find_installed_store_pfn(&local, "whatsapp")
        .unwrap_or_else(|| "5319275A.WhatsAppDesktop_cv1g1gvanyjgm".into());
    let ig_pfn = find_installed_store_pfn(&local, "instagram");
    let snap_pfn = find_installed_store_pfn(&local, "snapchat");
    let tt_pfn = find_installed_store_pfn(&local, "tiktok");
    let od_photos_pfn = find_installed_store_pfn(&local, "microsoft.onedrive.photos");
    let win_photos_pfn = find_installed_store_pfn(&local, "microsoft.windows.photos");
    let snip_pfn = find_installed_store_pfn(&local, "microsoft.screensketch");

    let mut list = vec![
        AppRuleDisplay {
            label: "WhatsApp (Microsoft Store)".into(),
            exe_path: "WhatsApp.Root.exe (Store WebView2)".into(),
            uwp_pfn: Some(wa_pfn),
            enabled: true,
        },
        AppRuleDisplay {
            label: "Instagram (Store / PWA App)".into(),
            exe_path: ig_pfn
                .as_ref()
                .map(|_| "Instagram.exe (Store / WebView2)".into())
                .unwrap_or_else(|| "Store App / Browser PWA Tab Guard".into()),
            uwp_pfn: Some(ig_pfn.clone().unwrap_or_else(|| "Facebook.InstagramBeta_8xx8rvfyw5nnt".into())),
            enabled: ig_pfn.is_some(),
        },
        AppRuleDisplay {
            label: "Snapchat (Store / PWA App)".into(),
            exe_path: snap_pfn
                .as_ref()
                .map(|_| "Snapchat.exe (Store / WebView2)".into())
                .unwrap_or_else(|| "Store App / Browser PWA Tab Guard".into()),
            uwp_pfn: Some(snap_pfn.clone().unwrap_or_else(|| "SnapInc.Snapchat_k1zn018256b8e".into())),
            enabled: snap_pfn.is_some(),
        },
        AppRuleDisplay {
            label: "Discord".into(),
            exe_path: discord_exe.clone(),
            uwp_pfn: None,
            enabled: Path::new(&discord_exe).is_file(),
        },
        AppRuleDisplay {
            label: "Telegram Desktop".into(),
            exe_path: telegram_exe.clone(),
            uwp_pfn: None,
            enabled: Path::new(&telegram_exe).is_file(),
        },
    ];
    if let Some(pfn) = tt_pfn {
        list.push(AppRuleDisplay {
            label: "TikTok (Microsoft Store)".into(),
            exe_path: "TikTok.exe (Store WebView2)".into(),
            uwp_pfn: Some(pfn),
            enabled: true,
        });
    }
    if od_photos_pfn.is_some() {
        list.push(AppRuleDisplay {
            label: "Microsoft Photos (OneDrive App)".into(),
            exe_path: "OneDrive.App.exe (sync stays active)".into(),
            uwp_pfn: od_photos_pfn.clone(),
            enabled: false,
        });
    }
    if win_photos_pfn.is_some() || od_photos_pfn.is_none() {
        list.push(AppRuleDisplay {
            label: "Microsoft Photos (Classic)".into(),
            exe_path: "Photos.exe (Store / Windows Photo)".into(),
            uwp_pfn: Some(win_photos_pfn.unwrap_or_else(|| "Microsoft.Windows.Photos_8wekyb3d8bbwe".into())),
            enabled: false,
        });
    }
    if let Some(pfn) = snip_pfn {
        list.push(AppRuleDisplay {
            label: "Snipping Tool".into(),
            exe_path: "SnippingTool.exe (Store App)".into(),
            uwp_pfn: Some(pfn),
            enabled: false,
        });
    }
    list.push(AppRuleDisplay {
        label: "Google Chrome (Full Browser Block)".into(),
        exe_path: chrome_exe,
        uwp_pfn: None,
        enabled: false,
    });
    list.push(AppRuleDisplay {
        label: "Brave Browser (Full Browser Block)".into(),
        exe_path: brave_exe,
        uwp_pfn: None,
        enabled: false,
    });
    list.push(AppRuleDisplay {
        label: "Mozilla Firefox (Full Browser Block)".into(),
        exe_path: firefox_exe,
        uwp_pfn: None,
        enabled: false,
    });
    list
}

fn is_unsafe_discovered_app(label: &str, id_or_pfn: &str) -> bool {
    let ll = label.trim().to_ascii_lowercase();
    let il = id_or_pfn.trim().to_ascii_lowercase();
    if ll.is_empty() || il.is_empty() {
        return true;
    }
    const BAD_LABELS: &[&str] = &[
        "flock",
        "chrome remote desktop",
        "remote desktop",
        "windows security",
        "settings",
        "microsoft store",
        "file explorer",
        "task manager",
        "control panel",
        "powershell",
        "command prompt",
        "terminal",
        "registry editor",
        "system information",
        "run",
        "get help",
        "feedback hub",
        "windows backup",
        "microsoft defender",
        "antigravity",
    ];
    if BAD_LABELS.iter().any(|b| ll.contains(b)) {
        return true;
    }
    const BAD_PFNS: &[&str] = &[
        "immersivecontrolpanel",
        "windowsstore",
        "desktopappinstaller",
        "windowssecurity",
        "sechealthui",
        "windowsterminal",
        "startmenuexperiencehost",
        "shellexperiencehost",
        "microsoft.windows.search",
        "cloudexperiencehost",
        "lockapp",
        "nvidia",
        "intel",
        "realtek",
        "dolby",
        "microsoft.edge.gameassist",
        "flock",
    ];
    BAD_PFNS.iter().any(|b| il.contains(b))
}

fn app_already_present(existing: &[AppRuleDisplay], cand: &AppRuleDisplay) -> bool {
    existing.iter().any(|e| {
        if let (Some(a), Some(b)) = (e.uwp_pfn.as_deref(), cand.uwp_pfn.as_deref()) {
            if !a.is_empty() && a.eq_ignore_ascii_case(b) {
                return true;
            }
        }
        if e.exe_path.contains('\\')
            && cand.exe_path.contains('\\')
            && e.exe_path.eq_ignore_ascii_case(&cand.exe_path)
        {
            return true;
        }
        e.label.eq_ignore_ascii_case(&cand.label)
    })
}

/// Discovers newly installed system apps (presets + Store/UWP StartApps) safely,
/// defaulting every newly discovered rule to `enabled: false` and skipping OS-critical
/// or remote-access tools (`Chrome Remote Desktop`, `Settings`, `Terminal`, `FLOCK`, etc.).
pub fn discover_system_apps(
    existing: &[AppRuleDisplay],
    start_apps: &[(String, String)],
) -> Vec<AppRuleDisplay> {
    let mut found: Vec<AppRuleDisplay> = Vec::new();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();

    for mut preset in sample_preset_apps() {
        let installed = if preset.exe_path.contains('\\') {
            Path::new(&preset.exe_path).is_file()
        } else if let Some(ref pfn) = preset.uwp_pfn {
            !local.is_empty() && Path::new(&local).join("Packages").join(pfn).is_dir()
        } else {
            false
        };
        if installed && !app_already_present(existing, &preset) && !app_already_present(&found, &preset) {
            preset.enabled = false;
            found.push(preset);
        }
    }

    for (app_id, disp_name) in start_apps {
        let id_t = app_id.trim();
        let name_t = disp_name.trim();
        if !id_t.contains('!') || id_t.contains('\\') || id_t.contains('/') || id_t.contains("..") {
            continue;
        }
        let Some((pfn, _)) = id_t.split_once('!') else {
            continue;
        };
        if pfn.is_empty() || is_unsafe_discovered_app(name_t, pfn) {
            continue;
        }
        // Only surface meaningful user-facing Store apps (photos, camera, snipping, chat, social, media).
        let nl = name_t.to_ascii_lowercase();
        let pl = pfn.to_ascii_lowercase();
        let interesting = [
            "photo", "gallery", "snip", "camera", "paint", "whatsapp", "instagram", "snapchat",
            "telegram", "discord", "tiktok", "facebook", "messenger", "reddit", "twitter",
            "netflix", "spotify", "clipchamp", "threads", "signal", "viber", "skype", "youtube",
            "twitch", "pinterest",
        ]
        .iter()
        .any(|kw| nl.contains(kw) || pl.contains(kw));
        if !interesting {
            continue;
        }
        let label = if pl.contains("onedrive.photos") {
            "Microsoft Photos (OneDrive App)".to_string()
        } else if pl.contains("windows.photos") {
            "Microsoft Photos (Classic)".to_string()
        } else {
            format!("{name_t} (Store App)")
        };
        let exe_hint = if pl.contains("onedrive.photos") {
            "OneDrive.App.exe (sync stays active)".to_string()
        } else if pl.contains("windows.photos") {
            "Photos.exe (Store / Windows Photo)".to_string()
        } else if pl.contains("screensketch") {
            "SnippingTool.exe (Store App)".to_string()
        } else if pl.contains("windowscamera") {
            "WindowsCamera.exe (Store App)".to_string()
        } else if pl.contains("microsoft.paint") {
            "mspaint.exe (Store App)".to_string()
        } else {
            format!("{pfn} (Store App)")
        };
        let cand = AppRuleDisplay {
            label,
            exe_path: exe_hint,
            uwp_pfn: Some(pfn.to_string()),
            enabled: false,
        };
        if !app_already_present(existing, &cand) && !app_already_present(&found, &cand) {
            found.push(cand);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn photos_basenames_and_smart_app_discovery_safety() {
        let od_photos = AppRuleDisplay {
            label: "Microsoft Photos (OneDrive App)".into(),
            exe_path: "OneDrive.App.exe (sync stays active)".into(),
            uwp_pfn: Some("Microsoft.OneDrive.Photos_8wekyb3d8bbwe".into()),
            enabled: true,
        };
        let bns = app_target_basenames(&od_photos);
        assert!(bns.iter().any(|b| b.eq_ignore_ascii_case("Photos.exe")));
        assert!(bns.iter().any(|b| b.eq_ignore_ascii_case("OneDrive.App.exe")));
        assert!(bns.iter().any(|b| b.eq_ignore_ascii_case("OneDriveWidgetHost.exe")));
        assert!(
            !bns.iter().any(|b| b.eq_ignore_ascii_case("OneDrive.exe")),
            "must never kill OneDrive sync client"
        );

        let existing = vec![AppRuleDisplay {
            label: "WhatsApp (Microsoft Store)".into(),
            exe_path: "WhatsApp.Root.exe".into(),
            uwp_pfn: Some("5319275A.WhatsAppDesktop_cv1g1gvanyjgm".into()),
            enabled: true,
        }];
        let start_apps = vec![
            ("Microsoft.OneDrive.Photos_8wekyb3d8bbwe!OneDrive.App".into(), "Photos".into()),
            ("Microsoft.Windows.Photos_8wekyb3d8bbwe!App".into(), "Photos".into()),
            ("Microsoft.ScreenSketch_8wekyb3d8bbwe!App".into(), "Snipping Tool".into()),
            ("5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App".into(), "WhatsApp".into()),
            ("Chrome._crx_cmkncbpllndjkfo.UserData.Profile1".into(), "Chrome Remote Desktop".into()),
            ("Microsoft.WindowsTerminal_8wekyb3d8bbwe!App".into(), "Terminal".into()),
            ("windows.immersivecontrolpanel_cw5n1h2txyewy!microsoft.windows.immersivecontrolpanel".into(), "Settings".into()),
            ("Microsoft.WindowsStore_8wekyb3d8bbwe!App".into(), "Microsoft Store".into()),
        ];
        let found = discover_system_apps(&existing, &start_apps);
        assert!(found.iter().any(|a| a.uwp_pfn.as_deref() == Some("Microsoft.OneDrive.Photos_8wekyb3d8bbwe") && !a.enabled));
        assert!(found.iter().any(|a| a.uwp_pfn.as_deref() == Some("Microsoft.Windows.Photos_8wekyb3d8bbwe") && !a.enabled));
        assert!(found.iter().any(|a| a.uwp_pfn.as_deref() == Some("Microsoft.ScreenSketch_8wekyb3d8bbwe") && !a.enabled));
        assert!(!found.iter().any(|a| a.label.to_ascii_lowercase().contains("whatsapp")), "duplicate skipped");
        assert!(!found.iter().any(|a| a.label.to_ascii_lowercase().contains("remote desktop")));
        assert!(!found.iter().any(|a| a.label.to_ascii_lowercase().contains("terminal")));
        assert!(!found.iter().any(|a| a.label.to_ascii_lowercase().contains("settings")));
        assert!(!found.iter().any(|a| a.label.to_ascii_lowercase().contains("store")));
    }

    #[test]
    fn run_cmd_timeout_completes_and_kills_hung_subprocess() {
        let mut ok_cmd = Command::new(system_exe_path("cmd.exe"));
        ok_cmd
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/C", "echo flock_ok"]);
        let out = run_cmd_timeout(ok_cmd, 3000).expect("quick cmd should succeed");
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("flock_ok"));

        let mut hang_cmd = Command::new(system_exe_path(r"WindowsPowerShell\v1.0\powershell.exe"));
        hang_cmd
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 5"]);
        let start = std::time::Instant::now();
        let err = run_cmd_timeout(hang_cmd, 350).expect_err("hung cmd must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < std::time::Duration::from_millis(3000));

        // Grandchild inheriting stdout must ALSO be killed immediately by the Win32 Job Object.
        let mut tree_cmd = Command::new(system_exe_path("cmd.exe"));
        tree_cmd
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/C", "ping -n 8 127.0.0.1"]);
        let t0 = std::time::Instant::now();
        let err2 = run_cmd_timeout(tree_cmd, 300).expect_err("tree cmd must time out");
        assert_eq!(err2.kind(), std::io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < std::time::Duration::from_millis(2500));
    }

    #[test]
    fn native_deny_execute_roundtrip_without_icacls() {
        let tmp = std::env::temp_dir().join(format!("flock_deny_rx_{}.exe", std::process::id()));
        std::fs::write(&tmp, b"dummy").unwrap();
        assert!(!query_deny_execute(&tmp));
        apply_deny_execute(&tmp).expect("native deny rx");
        assert!(query_deny_execute(&tmp), "Everyone:(DENY)(RX) must be detected");
        assert!(std::fs::read(&tmp).is_err(), "denied dummy exe must fail to read");
        remove_deny_execute(&tmp).expect("native remove deny rx");
        assert!(!query_deny_execute(&tmp), "deny ACE must be cleanly removed");
        assert_eq!(std::fs::read(&tmp).unwrap(), b"dummy");
        let _ = std::fs::remove_file(&tmp);
    }
}
