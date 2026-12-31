use crate::container::{
    read_vault_audit_pubkey, unix_now, AuditRecord, ItemKind, OpenVaultSession, SealedFileEntry,
    SealedFolderEntry,
};
use crate::crypto::{
    aes_gcm_open_pinned, aes_gcm_seal, constant_time_eq, hmac_sha256, mask_audit_pubkey,
    pbkdf2_hmac_sha256, reconstruct_pepper, x25519, x25519_base, AesStreamCipher,
};
use crate::mem::{csprng_fill, volatile_zero, PinnedBuffer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
#[cfg(test)]
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Instant;
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_FILE_NOT_FOUND, ERROR_NOT_SAME_DEVICE, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS,
    EXPLICIT_ACCESS_W, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AllocateAndInitializeSid, DeleteAce, EqualSid, FreeSid, GetAce,
    GetAclInformation, ACCESS_DENIED_ACE, ACE_FLAGS, ACL, ACL_SIZE_INFORMATION,
    CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, INHERITED_ACE, NO_INHERITANCE,
    OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, PSID, SECURITY_WORLD_SID_AUTHORITY,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Storage::FileSystem::{
    DeleteFileW, FindClose, FindFirstFileW, FindNextFileW, GetFileAttributesW,
    GetFileInformationByHandle, MoveFileExW, SetFileAttributesW, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, MOVEFILE_WRITE_THROUGH, WIN32_FIND_DATAW,
};
#[cfg(test)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const STREAM_CHUNK_SIZE: usize = 2 * 1024 * 1024; // 2 MiB reusable buffer for fast streaming
const V4_HDR_LEN: usize = 65_536; // Backward-compatible V4 unseal header buffer size
const V5_THRESHOLD_FILES: usize = 450; // Atomic O(1) tree vault above 450 files avoids Defender/NTFS multi-file storms
const V5_THRESHOLD_BYTES: u64 = 128 * 1024 * 1024; // Atomic O(1) tree vault above 128 MiB avoids multi-GB copy/wipe stalls on same NTFS drive
const ATTR_ONEDRIVE_OFFLINE: u32 = 0x0000_1000 | 0x0040_0000 | 0x0004_0000;
const ATTR_REPARSE_POINT: u32 = 0x0000_0400;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0x0000_F000;
const DPAPI_ENTROPY: &[u8] = b"FLOCK-GUARD-DPAPI-V5";
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

#[derive(Clone, Debug)]
pub struct LegacyVaultRecord {
    pub folder_path: String,
    pub state: String,
    pub salt_hex: String,
    pub verifier_hex: String,
    pub iters: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GuardEntry {
    pub path_hash: [u8; 32],
    pub name_hash: [u8; 32],
}

static CUSTOM_APPDATA_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn configure_cli_vault_scope(vault: &Path) {
    let norm = |p: &Path| -> String {
        let abs = if p.exists() {
            fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
        } else if let (Some(par), Some(name)) = (p.parent(), p.file_name()) {
            let par_c = if par.as_os_str().is_empty() {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            } else {
                fs::canonicalize(par).unwrap_or_else(|_| par.to_path_buf())
            };
            par_c.join(name)
        } else {
            p.to_path_buf()
        };
        abs.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_uppercase()
    };
    if norm(vault) != norm(&default_vault_container_path()) {
        let parent = vault
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let stem = vault
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("custom");
        let _ = CUSTOM_APPDATA_DIR.set(parent.join(format!("{stem}.flock-state")));
    }
}

pub fn appdata_flock_dir() -> PathBuf {
    #[cfg(test)]
    {
        return std::env::temp_dir().join(format!("flock-test-appdata-{}", std::process::id()));
    }
    #[cfg(not(test))]
    {
        if let Some(custom) = CUSTOM_APPDATA_DIR.get() {
            return custom.clone();
        }
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("FLOCK")
    }
}

pub fn default_vault_container_path() -> PathBuf {
    appdata_flock_dir().join("vault.dat")
}

pub fn sealed_dir() -> PathBuf {
    appdata_flock_dir().join("sealed")
}

pub fn guard_index_path() -> PathBuf {
    appdata_flock_dir().join("guard.idx")
}

fn guard_dpapi_path() -> PathBuf {
    appdata_flock_dir().join("guard.dpapi")
}

fn fguard_dpapi_path() -> PathBuf {
    appdata_flock_dir().join("fguard.dpapi")
}

fn rate_limit_path() -> PathBuf {
    appdata_flock_dir().join("rl.dat")
}

fn wide_str(s: &Path) -> Vec<u16> {
    s.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
fn hidden_cmd(program: &str) -> Command {
    let mut c = Command::new(program);
    c.creation_flags(CREATE_NO_WINDOW);
    c
}

/// `canonicalize` is refused on a strict-locked folder, so resolve its parent and re-attach the
/// name. Without this, 8.3 or relative input to a locked folder reads as "not registered".
fn canonical_folder(folder: &Path) -> PathBuf {
    fs::canonicalize(folder).unwrap_or_else(|_| match (folder.parent(), folder.file_name()) {
        (Some(par), Some(name)) => {
            let par = if par.as_os_str().is_empty() { Path::new(".") } else { par };
            fs::canonicalize(par)
                .unwrap_or_else(|_| par.to_path_buf())
                .join(name)
        }
        _ => folder.to_path_buf(),
    })
}

pub fn normalize_folder_path(folder: &Path) -> Result<String, String> {
    if !folder.exists() || !folder.is_dir() {
        return Err(format!("not an existing folder: {}", folder.display()));
    }
    let abs = canonical_folder(folder);
    let clean = abs.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    assert_safe_folder(&clean)?;
    Ok(clean)
}

fn assert_safe_folder(clean: &str) -> Result<(), String> {
    let up = clean.trim_end_matches('\\').to_uppercase();
    if up.len() <= 3 && up.ends_with(':') {
        return Err("refusing to lock a drive root".into());
    }
    for env_key in [
        "SystemRoot",
        "USERPROFILE",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let vup = val.trim_end_matches('\\').to_uppercase();
            if !vup.is_empty() && (up == vup || vup.starts_with(&(up.clone() + "\\"))) {
                return Err(format!("refusing to lock protected system/profile path: {clean}"));
            }
        }
    }
    let flock_up = appdata_flock_dir().to_string_lossy().trim_end_matches('\\').to_uppercase();
    if !flock_up.is_empty()
        && (up == flock_up
            || flock_up.starts_with(&(up.clone() + "\\"))
            || up.starts_with(&(flock_up.clone() + "\\")))
    {
        return Err(format!("refusing to lock FLOCK internal vault directory: {clean}"));
    }
    if up.ends_with("\\DESKTOP")
        || up.ends_with("\\DOCUMENTS")
        || up.ends_with("\\FLOCK")
        || up.ends_with("\\ONEDRIVE")
    {
        return Err(format!("refusing to lock protected root directory: {clean}"));
    }
    Ok(())
}

fn unique_tmp_path(target: &Path, suffix: &str) -> PathBuf {
    let rnd = crate::mem::csprng_u32().unwrap_or(0);
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("flock");
    target.with_file_name(format!("{fname}.{}.{rnd:08x}.{suffix}", std::process::id()))
}

fn prepare_clean_quarantine_dir(q_dir: &Path, blob_path: &Path) -> Result<(), String> {
    if !q_dir.exists() && !is_reparse_point(q_dir) {
        return Ok(());
    }
    if is_reparse_point(q_dir) {
        return Err(format!(
            "refusing to clean reparse-point quarantine folder {}",
            q_dir.display()
        ));
    }
    if blob_path.exists() {
        return Err("folder already has sealed vault data — unlock before re-sealing".into());
    }
    // Strip any leftover non-recursive DENY ACE BEFORE checking `read_dir`, so an empty
    // ACL-denied quarantine folder from an interrupted lock does not falsely report AccessDenied.
    strip_ntfs_deny_always(q_dir);
    // A lock that died before its first move leaves an empty tree and maybe a torn breadcrumb.
    // `remove_dir` only succeeds on an empty directory, so user data is never touched.
    let tree_dir = q_dir.join("tree");
    let _ = fs::remove_dir(&tree_dir);
    if !path_entry_exists_no_follow(&tree_dir) {
        remove_v5_origin(q_dir);
    }
    let has_entries = fs::read_dir(q_dir)
        .map(|mut rd| rd.next().is_some())
        .unwrap_or(true);
    if has_entries {
        apply_ntfs_deny_non_recursive(q_dir);
        return Err(format!(
            "quarantine folder {} contains unindexed recovery files — recover before re-locking",
            q_dir.display()
        ));
    }
    let _ = remove_empty_dirs_bottom_up(q_dir);
    Ok(())
}

pub fn path_sha256(path: &str) -> [u8; 32] {
    let clean = path.trim().trim_end_matches('\\').to_lowercase();
    let mut h = Sha256::new();
    h.update(clean.as_bytes());
    h.finalize().into()
}

pub fn name_sha256(name: &str) -> [u8; 32] {
    let clean = name.trim().to_lowercase();
    let mut h = Sha256::new();
    h.update(b"FLOCK-NAME:");
    h.update(clean.as_bytes());
    h.finalize().into()
}

fn is_verified_cache_dir(dir: &Path, name: &str) -> bool {
    if name.eq_ignore_ascii_case("node_modules")
        || name.eq_ignore_ascii_case("__pycache__")
        || name.eq_ignore_ascii_case(".pytest_cache")
        || name.eq_ignore_ascii_case(".parcel-cache")
        || name.eq_ignore_ascii_case(".turbo")
        || name.eq_ignore_ascii_case(".next")
        || name.eq_ignore_ascii_case(".nuxt")
        || name.eq_ignore_ascii_case(".venv")
    {
        return true;
    }
    if name.eq_ignore_ascii_case("target") {
        return dir.join("CACHEDIR.TAG").is_file()
            || dir.join(".rustc_info.json").is_file()
            || ((dir.join("debug").is_dir() || dir.join("release").is_dir())
                && dir
                    .parent()
                    .is_some_and(|p| p.join("Cargo.toml").is_file() || p.join("pom.xml").is_file()));
    }
    if name.eq_ignore_ascii_case("venv") {
        return dir.join("pyvenv.cfg").is_file()
            || dir.join("Scripts").join("python.exe").is_file()
            || dir.join("bin").join("python").is_file();
    }
    false
}

pub fn collect_folder_tree_name_hashes(root: &Path) -> Vec<GuardEntry> {
    let mut out = Vec::new();
    let root_name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let root_str = root.to_string_lossy().to_string();
    out.push(GuardEntry {
        path_hash: path_sha256(&root_str),
        name_hash: name_sha256(&root_name),
    });
    fn walk(dir: &Path, out: &mut Vec<GuardEntry>) {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let Ok(ft) = ent.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_dir() {
                    continue;
                }
                let p = ent.path();
                let fname = ent.file_name().to_string_lossy().to_string();
                out.push(GuardEntry {
                    path_hash: path_sha256(&p.to_string_lossy()),
                    name_hash: name_sha256(&fname),
                });
                if !is_verified_cache_dir(&p, &fname) {
                    walk(&p, out);
                }
            }
        }
    }
    walk(root, &mut out);
    out
}

pub fn load_guard_hashes() -> Vec<GuardEntry> {
    let Ok(bytes) = fs::read(guard_index_path()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for chunk in bytes.chunks_exact(64) {
        let mut path_hash = [0u8; 32];
        let mut name_hash = [0u8; 32];
        path_hash.copy_from_slice(&chunk[0..32]);
        name_hash.copy_from_slice(&chunk[32..64]);
        out.push(GuardEntry { path_hash, name_hash });
    }
    out
}

fn dpapi_protect(plain: &[u8]) -> Option<Vec<u8>> {
    if plain.is_empty() {
        return Some(Vec::new());
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        if CryptProtectData(
            &in_blob,
            ptr::null(),
            &ent_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        ) == 0
            || out_blob.pbData.is_null()
        {
            return None;
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
        LocalFree(out_blob.pbData as _);
        Some(slice)
    }
}

fn dpapi_unprotect(cipher: &[u8]) -> Option<Vec<u8>> {
    if cipher.is_empty() {
        return Some(Vec::new());
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        if CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &ent_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        ) == 0
            || out_blob.pbData.is_null()
        {
            return None;
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
        LocalFree(out_blob.pbData as _);
        Some(slice)
    }
}

/// Write and `sync_all`, so the rename that follows cannot publish an empty file after a crash.
fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn write_guard_idx_from_paths<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let dir = appdata_flock_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let p = guard_index_path();
    let mut buf = Vec::new();
    for path in paths {
        buf.extend_from_slice(&path_sha256(path));
        let fname = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.to_string());
        buf.extend_from_slice(&name_sha256(&fname));
    }
    let rnd = crate::mem::csprng_u32().unwrap_or(0);
    let tmp = p.with_file_name(format!("guard.idx.{}.{rnd:08x}.tmp", std::process::id()));
    fs::write(&tmp, &buf).map_err(|e| format!("write guard.idx: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &p) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("swap guard.idx: {e}"));
    }
    Ok(())
}

pub fn list_guard_dpapi_entries() -> Vec<(bool, String)> {
    let Ok(enc) = fs::read(guard_dpapi_path()) else {
        return Vec::new();
    };
    let Some(plain) = dpapi_unprotect(&enc) else {
        return Vec::new();
    };
    let txt = String::from_utf8_lossy(&plain);
    let mut out = Vec::new();
    for line in txt.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix("S|") {
            out.push((true, rest.to_string()));
        } else if let Some(rest) = t.strip_prefix("U|") {
            out.push((false, rest.to_string()));
        } else {
            out.push((true, t.to_string()));
        }
    }
    out
}

pub fn save_guard_dpapi_entries(entries: &[(bool, String)]) -> Result<(), String> {
    let dir = appdata_flock_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    if entries.is_empty() {
        write_guard_idx_from_paths(std::iter::empty())?;
        let _ = fs::remove_file(guard_dpapi_path());
    } else {
        let mut dpapi_lines = String::new();
        for (sealed, path) in entries {
            dpapi_lines.push_str(if *sealed { "S|" } else { "U|" });
            dpapi_lines.push_str(path);
            dpapi_lines.push('\n');
        }
        let enc = dpapi_protect(dpapi_lines.as_bytes())
            .ok_or_else(|| "dpapi_protect failed for guard.dpapi".to_string())?;
        let dp = guard_dpapi_path();
        let rnd = crate::mem::csprng_u32().unwrap_or(0);
        let dtmp = dp.with_file_name(format!("guard.dpapi.{}.{rnd:08x}.tmp", std::process::id()));
        write_synced(&dtmp, &enc).map_err(|e| format!("write guard.dpapi: {e}"))?;
        if let Err(e) = fs::rename(&dtmp, &dp) {
            let _ = fs::remove_file(&dtmp);
            return Err(format!("swap guard.dpapi: {e}"));
        }
        write_guard_idx_from_paths(
            entries
                .iter()
                .filter(|(sealed, _)| *sealed)
                .map(|(_, p)| p.as_str()),
        )?;
    }
    Ok(())
}

pub fn sync_guard_index_from_session(session: &OpenVaultSession) -> Result<(), String> {
    if !session.has_audit_priv {
        return Ok(());
    }
    let entries: Vec<(bool, String)> = session
        .sealed_folders
        .iter()
        .map(|s| (s.is_sealed, s.folder_path.clone()))
        .collect();
    save_guard_dpapi_entries(&entries)
}

pub fn list_fguard_dpapi_entries() -> Vec<(bool, u64, String)> {
    let Ok(enc) = fs::read(fguard_dpapi_path()) else {
        return Vec::new();
    };
    let Some(plain) = dpapi_unprotect(&enc) else {
        return Vec::new();
    };
    let txt = String::from_utf8_lossy(&plain);
    let mut out = Vec::new();
    for line in txt.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let mut parts = t.splitn(3, '|');
        let tag = parts.next().unwrap_or("");
        let sz_s = parts.next().unwrap_or("");
        let p_s = parts.next().unwrap_or("");
        if p_s.is_empty() {
            continue;
        }
        let sealed = tag == "S";
        let sz = sz_s.parse::<u64>().unwrap_or(0);
        out.push((sealed, sz, p_s.to_string()));
    }
    out
}

pub fn save_fguard_dpapi_entries(entries: &[(bool, u64, String)]) -> Result<(), String> {
    let dir = appdata_flock_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dp = fguard_dpapi_path();
    if entries.is_empty() {
        let _ = fs::remove_file(&dp);
        return Ok(());
    }
    let mut dpapi_lines = String::new();
    for (sealed, sz, path) in entries {
        dpapi_lines.push_str(if *sealed { "S|" } else { "U|" });
        dpapi_lines.push_str(&sz.to_string());
        dpapi_lines.push('|');
        dpapi_lines.push_str(path);
        dpapi_lines.push('\n');
    }
    let enc = dpapi_protect(dpapi_lines.as_bytes())
        .ok_or_else(|| "dpapi_protect failed for fguard.dpapi".to_string())?;
    let rnd = crate::mem::csprng_u32().unwrap_or(0);
    let dtmp = dp.with_file_name(format!("fguard.dpapi.{}.{rnd:08x}.tmp", std::process::id()));
    write_synced(&dtmp, &enc).map_err(|e| format!("write fguard.dpapi: {e}"))?;
    if let Err(e) = fs::rename(&dtmp, &dp) {
        let _ = fs::remove_file(&dtmp);
        return Err(format!("swap fguard.dpapi: {e}"));
    }
    Ok(())
}

pub fn sync_fguard_from_session(session: &OpenVaultSession) -> Result<(), String> {
    if !session.has_audit_priv {
        return Ok(());
    }
    let entries: Vec<(bool, u64, String)> = session
        .sealed_files
        .iter()
        .map(|s| (s.is_sealed, s.file_bytes, s.file_path.clone()))
        .collect();
    save_fguard_dpapi_entries(&entries)
}

fn overlay_cfg_path() -> PathBuf {
    appdata_flock_dir().join("guard.cfg")
}

fn read_hmac_bool_cfg_ex(
    path: &Path,
    magic: &[u8; 4],
    default_if_missing: bool,
    fail_value_on_tamper: bool,
) -> bool {
    let Ok(raw) = fs::read(path) else {
        return default_if_missing;
    };
    if raw.is_empty() {
        return default_if_missing;
    }
    if raw.len() != 37 || &raw[..4] != magic {
        return fail_value_on_tamper;
    }
    let Ok(key) = rl_hmac_key() else {
        return fail_value_on_tamper;
    };
    let tag = hmac_sha256(key.as_slice(), &raw[..5]);
    if !constant_time_eq(&tag, &raw[5..37]) {
        return fail_value_on_tamper;
    }
    raw[4] != 0
}

fn read_hmac_bool_cfg(path: &Path, magic: &[u8; 4], default_if_missing: bool) -> bool {
    read_hmac_bool_cfg_ex(path, magic, default_if_missing, false)
}

fn write_hmac_bool_cfg(
    path: &Path,
    magic: &[u8; 4],
    label: &str,
    enabled: bool,
) -> Result<(), String> {
    let dir = appdata_flock_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(37);
    buf.extend_from_slice(magic);
    buf.push(if enabled { 1 } else { 0 });
    let key = rl_hmac_key()?;
    let tag = hmac_sha256(key.as_slice(), &buf);
    buf.extend_from_slice(&tag);
    let rnd = crate::mem::csprng_u32().unwrap_or(0);
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or(label);
    let tmp = path.with_file_name(format!("{fname}.{}.{rnd:08x}.tmp", std::process::id()));
    fs::write(&tmp, &buf).map_err(|e| format!("write {label}: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("swap {label}: {e}"));
    }
    Ok(())
}

/// Persisted Explorer View Overlay toggle (`guard.cfg`, HMAC-authenticated).
/// Missing or legacy 0-byte `guard.cfg` defaults to `false` (Strict NTFS No-Access mode);
/// tampered/corrupted bytes fail closed (`false` = Strict NTFS No-Access mode).
pub fn overlay_config_enabled() -> bool {
    #[cfg(test)]
    if TEST_OVERLAY_MODE.with(|m| m.get()) {
        return true;
    }
    read_hmac_bool_cfg(&overlay_cfg_path(), b"FCFG", false)
}

// Per-thread, so tests that need Overlay mode cannot flip it for tests running in strict mode.
#[cfg(test)]
thread_local!(static TEST_OVERLAY_MODE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

pub fn set_overlay_config_enabled(enabled: bool) -> Result<(), String> {
    write_hmac_bool_cfg(&overlay_cfg_path(), b"FCFG", "guard.cfg", enabled)
}

fn autolock_cfg_path() -> PathBuf {
    appdata_flock_dir().join("autolock.cfg")
}

/// Persisted "Auto-Lock Everything (Idle / Close)" toggle (`autolock.cfg`, HMAC-authenticated).
/// Default when missing is `false` (Manual persistence: folders stay unlocked until explicitly locked).
pub fn auto_lock_config_enabled() -> bool {
    read_hmac_bool_cfg(&autolock_cfg_path(), b"FALC", false)
}

pub fn set_auto_lock_config_enabled(enabled: bool) -> Result<(), String> {
    write_hmac_bool_cfg(&autolock_cfg_path(), b"FALC", "autolock.cfg", enabled)
}

fn hardenc_cfg_path() -> PathBuf {
    appdata_flock_dir().join("hardenc.cfg")
}

/// Persisted "Harder Encryption" toggle (`hardenc.cfg`, HMAC-authenticated).
/// Default when missing is `false` (instant O(1) V5 on chunky/massive local dirs >128 MiB or >450 files);
/// when `true`, ALL folders force full chunked AES-256-GCM encryption regardless of size or file count.
pub fn harder_encryption_config_enabled() -> bool {
    read_hmac_bool_cfg(&hardenc_cfg_path(), b"FHEC", false)
}

pub fn set_harder_encryption_config_enabled(enabled: bool) -> Result<(), String> {
    write_hmac_bool_cfg(&hardenc_cfg_path(), b"FHEC", "hardenc.cfg", enabled)
}

fn shield_sync_cfg_path() -> PathBuf {
    appdata_flock_dir().join("shieldsync.cfg")
}

/// Persisted "Lock Shield with Files & Folders" toggle (`shieldsync.cfg`, HMAC-authenticated).
/// Defaults and fails closed to `true` (unified Lock All) when missing or tampered.
pub fn shield_sync_config_enabled() -> bool {
    read_hmac_bool_cfg_ex(&shield_sync_cfg_path(), b"FSSC", true, true)
}

pub fn set_shield_sync_config_enabled(enabled: bool) -> Result<(), String> {
    write_hmac_bool_cfg(&shield_sync_cfg_path(), b"FSSC", "shieldsync.cfg", enabled)
}

fn capture_block_cfg_path() -> PathBuf {
    appdata_flock_dir().join("captureblock.cfg")
}

/// Persisted "Block Screen Capture (Anti-RDP)" toggle (`captureblock.cfg`, HMAC-authenticated).
/// Defaults and fails closed to `true` (blocked) when missing, corrupted, or tampered.
pub fn capture_block_config_enabled() -> bool {
    read_hmac_bool_cfg_ex(&capture_block_cfg_path(), b"FCBK", true, true)
}

pub fn set_capture_block_config_enabled(enabled: bool) -> Result<(), String> {
    write_hmac_bool_cfg(&capture_block_cfg_path(), b"FCBK", "captureblock.cfg", enabled)
}

pub fn default_shield_hotkey() -> HotkeyConfig {
    HotkeyConfig {
        mod_ctrl: true,
        mod_shift: true,
        mod_alt: false,
        vk: 0x20, // VK_SPACE
        taps: 2,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotkeyConfig {
    pub mod_ctrl: bool,
    pub mod_shift: bool,
    pub mod_alt: bool,
    pub vk: u16,
    pub taps: u8,
}

impl Default for HotkeyConfig {
    fn default() -> Self {
        Self {
            mod_ctrl: true,
            mod_shift: false,
            mod_alt: false,
            vk: 0x20, // VK_SPACE
            taps: 5,
        }
    }
}

impl HotkeyConfig {
    pub fn mod_mask(self) -> u32 {
        (if self.mod_ctrl { 1 } else { 0 })
            | (if self.mod_shift { 2 } else { 0 })
            | (if self.mod_alt { 4 } else { 0 })
    }

    pub fn vk_label(vk: u16) -> String {
        match vk {
            0x20 => "Space".into(),
            0x30..=0x39 => ((vk as u8) as char).to_string(),
            0x41..=0x5A => ((vk as u8) as char).to_string(),
            0x70..=0x7B => format!("F{}", vk - 0x6F),
            _ => format!("0x{vk:02X}"),
        }
    }

    pub fn display_label(self) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(4);
        if self.mod_ctrl {
            parts.push("Ctrl".into());
        }
        if self.mod_shift {
            parts.push("Shift".into());
        }
        if self.mod_alt {
            parts.push("Alt".into());
        }
        parts.push(Self::vk_label(self.vk));
        let base = parts.join("+");
        if self.taps > 1 {
            format!("{base} ×{}", self.taps)
        } else {
            base
        }
    }

    pub fn is_supported_vk(vk: u16) -> bool {
        vk == 0x20 || (0x30..=0x39).contains(&vk) || (0x41..=0x5A).contains(&vk) || (0x70..=0x7B).contains(&vk)
    }

    pub fn validate(self) -> Result<(), &'static str> {
        if !(1..=5).contains(&self.taps) {
            return Err("Tap count must be 1 to 5");
        }
        if !Self::is_supported_vk(self.vk) {
            return Err("Use Space, A-Z, 0-9, or F1-F12");
        }
        if self.mod_alt && self.vk == 0x73 {
            return Err("Alt+F4 is reserved by Windows");
        }
        let is_high_fn = (0x77..=0x7B).contains(&self.vk); // F8-F12
        if !self.mod_ctrl && !self.mod_alt && !is_high_fn {
            return Err("Include Ctrl or Alt (or use F8-F12)");
        }
        if self.taps == 1 && self.mod_ctrl && !self.mod_shift && !self.mod_alt {
            let blocked_ctrl = self.vk == 0x20
                || b"ACF LNPQRSTVWXYZ".iter().any(|&b| b != b' ' && self.vk == b as u16);
            if blocked_ctrl {
                return Err("Single-tap Ctrl key conflicts with editing; add Shift/Alt or use 2×–5× taps");
            }
        }
        Ok(())
    }
}

fn hotkey_cfg_path() -> PathBuf {
    appdata_flock_dir().join("hotkey.cfg")
}

fn shield_hotkey_cfg_path() -> PathBuf {
    appdata_flock_dir().join("shieldhotkey.cfg")
}

/// Persisted global toggle shortcut (`hotkey.cfg`, HMAC-authenticated).
/// Defaults safely to `Ctrl+Space ×5` when missing, empty, or tampered.
pub fn hotkey_config() -> HotkeyConfig {
    read_hotkey_cfg_from_magic(&hotkey_cfg_path(), b"FHKC", HotkeyConfig::default())
}

pub fn shield_hotkey_config() -> HotkeyConfig {
    read_hotkey_cfg_from_magic(&shield_hotkey_cfg_path(), b"FSHK", default_shield_hotkey())
}

pub fn read_hotkey_cfg_from(path: &Path) -> HotkeyConfig {
    read_hotkey_cfg_from_magic(path, b"FHKC", HotkeyConfig::default())
}

fn read_hotkey_cfg_from_magic(path: &Path, magic: &[u8; 4], fallback: HotkeyConfig) -> HotkeyConfig {
    let Ok(raw) = fs::read(path) else {
        return fallback;
    };
    if raw.len() != 40 || &raw[..4] != magic {
        return fallback;
    }
    let Ok(key) = rl_hmac_key() else {
        return fallback;
    };
    let tag = hmac_sha256(key.as_slice(), &raw[..8]);
    if !constant_time_eq(&tag, &raw[8..40]) {
        return fallback;
    }
    let flags = raw[4];
    let vk = u16::from_le_bytes([raw[5], raw[6]]);
    let taps = raw[7];
    let cfg = HotkeyConfig {
        mod_ctrl: (flags & 1) != 0,
        mod_shift: (flags & 2) != 0,
        mod_alt: (flags & 4) != 0,
        vk,
        taps,
    };
    if cfg.validate().is_ok() {
        cfg
    } else {
        fallback
    }
}

pub fn set_hotkey_config(cfg: HotkeyConfig) -> Result<(), String> {
    write_hotkey_cfg_to_magic(&hotkey_cfg_path(), b"FHKC", "hotkey.cfg", cfg)
}

pub fn set_shield_hotkey_config(cfg: HotkeyConfig) -> Result<(), String> {
    write_hotkey_cfg_to_magic(&shield_hotkey_cfg_path(), b"FSHK", "shieldhotkey.cfg", cfg)
}

pub fn write_hotkey_cfg_to(path: &Path, cfg: HotkeyConfig) -> Result<(), String> {
    write_hotkey_cfg_to_magic(path, b"FHKC", "hotkey.cfg", cfg)
}

fn write_hotkey_cfg_to_magic(
    path: &Path,
    magic: &[u8; 4],
    label: &str,
    cfg: HotkeyConfig,
) -> Result<(), String> {
    cfg.validate().map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let mut buf = Vec::with_capacity(40);
    buf.extend_from_slice(magic);
    buf.push(cfg.mod_mask() as u8);
    buf.extend_from_slice(&cfg.vk.to_le_bytes());
    buf.push(cfg.taps);
    let key = rl_hmac_key()?;
    let tag = hmac_sha256(key.as_slice(), &buf);
    buf.extend_from_slice(&tag);
    let rnd = crate::mem::csprng_u32().unwrap_or(0);
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or(label);
    let tmp = path.with_file_name(format!("{fname}.{}.{rnd:08x}.tmp", std::process::id()));
    fs::write(&tmp, &buf).map_err(|e| format!("write {label}: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("swap {label}: {e}"));
    }
    Ok(())
}

/// Estimates lock duration in seconds for UI transparency based on live hardware throughput
/// (RAM-aware async AES-256-GCM pipeline + multi-thread wipe; <1s for O(1) V5 moves).
#[cfg_attr(not(test), allow(dead_code))]
pub fn estimate_folder_lock_secs(
    folder_p: &Path,
    file_count: u32,
    total_bytes: u64,
    harder_encryption: bool,
) -> (bool, u32) {
    let can_v5 = !harder_encryption
        && (file_count as usize > V5_THRESHOLD_FILES || total_bytes > V5_THRESHOLD_BYTES)
        && same_volume_root(folder_p, &sealed_dir());
    if can_v5 {
        return (false, 0);
    }
    let mib_per_sec = if available_phys_ram_bytes() >= 2 * 1024 * 1024 * 1024 {
        130
    } else {
        95
    };
    let io_secs = total_bytes / (mib_per_sec * 1024 * 1024);
    let per_file_secs = (file_count as u64) / 500;
    let total = io_secs.saturating_add(per_file_secs).max(1).min(86_400) as u32;
    (true, total)
}

const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;

struct SidGuard(PSID);
impl Drop for SidGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

struct LocalMemGuard(*mut core::ffi::c_void);
impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn everyone_sid() -> Result<SidGuard, String> {
    let mut sid: PSID = ptr::null_mut();
    let ok = unsafe {
        AllocateAndInitializeSid(
            &SECURITY_WORLD_SID_AUTHORITY,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut sid,
        )
    };
    if ok == 0 || sid.is_null() {
        return Err("AllocateAndInitializeSid(Everyone) failed".into());
    }
    Ok(SidGuard(sid))
}

unsafe fn dacl_has_everyone_deny(
    dacl: *const ACL,
    everyone: PSID,
    explicit_only: bool,
    required_mask: Option<u32>,
    required_flags: Option<u8>,
) -> bool {
    if dacl.is_null() {
        return false;
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    if GetAclInformation(
        dacl,
        (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    ) == 0
    {
        return false;
    }
    for i in 0..info.AceCount {
        let mut ace_ptr: *mut core::ffi::c_void = ptr::null_mut();
        if GetAce(dacl, i, &mut ace_ptr) == 0 || ace_ptr.is_null() {
            continue;
        }
        let ace = &*(ace_ptr as *const ACCESS_DENIED_ACE);
        if ace.Header.AceType != ACCESS_DENIED_ACE_TYPE_U8
            || (ace.Header.AceSize as usize) < std::mem::size_of::<ACCESS_DENIED_ACE>()
        {
            continue;
        }
        if explicit_only && (ace.Header.AceFlags & (INHERITED_ACE as u8)) != 0 {
            continue;
        }
        let sid_ptr: PSID = (&ace.SidStart as *const u32) as PSID;
        if EqualSid(sid_ptr, everyone) == 0 {
            continue;
        }
        if let Some(m) = required_mask {
            if (ace.Mask & m) != m {
                continue;
            }
        }
        if let Some(f) = required_flags {
            if (ace.Header.AceFlags & f) != f {
                continue;
            }
        }
        return true;
    }
    false
}

pub(crate) fn apply_ntfs_acl_deny(
    path: &Path,
    access_mask: u32,
    inheritance: ACE_FLAGS,
) -> Result<(), String> {
    if is_link_reparse_point(path) {
        return Err(format!(
            "refusing to modify ACL on reparse point: {}",
            path.display()
        ));
    }
    if !path.exists() {
        return Ok(());
    }
    let sid = everyone_sid()?;
    let w = wide_str(path);
    let mut p_dacl: *mut ACL = ptr::null_mut();
    let mut p_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut p_dacl,
            ptr::null_mut(),
            &mut p_sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("GetNamedSecurityInfoW failed (win32 {rc})"));
    }
    let _sd_guard = LocalMemGuard(p_sd);
    let req_flags = if inheritance == 0 { None } else { Some(inheritance as u8) };
    if unsafe { dacl_has_everyone_deny(p_dacl, sid.0, true, Some(access_mask), req_flags) } {
        return Ok(());
    }
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access_mask,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid.0 as *mut u16,
        },
    };
    let mut new_dacl: *mut ACL = ptr::null_mut();
    let rc2 = unsafe { SetEntriesInAclW(1, &ea, p_dacl, &mut new_dacl) };
    if rc2 != ERROR_SUCCESS || new_dacl.is_null() {
        return Err(format!("SetEntriesInAclW failed (win32 {rc2})"));
    }
    let _new_guard = LocalMemGuard(new_dacl.cast());
    let rc3 = unsafe {
        SetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null_mut(),
        )
    };
    if rc3 != ERROR_SUCCESS {
        return Err(format!("SetNamedSecurityInfoW failed (win32 {rc3})"));
    }
    Ok(())
}

pub(crate) fn remove_ntfs_acl_deny(path: &Path) -> Result<(), String> {
    if is_reparse_point(path) {
        return Err(format!(
            "refusing to modify ACL on reparse point: {}",
            path.display()
        ));
    }
    if !path.exists() {
        return Ok(());
    }
    let sid = everyone_sid()?;
    let w = wide_str(path);
    let mut p_dacl: *mut ACL = ptr::null_mut();
    let mut p_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut p_dacl,
            ptr::null_mut(),
            &mut p_sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("GetNamedSecurityInfoW failed (win32 {rc})"));
    }
    let _sd_guard = LocalMemGuard(p_sd);
    if p_dacl.is_null() {
        return Ok(());
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            p_dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err("GetAclInformation failed".into());
    }
    let mut removed = false;
    for i in (0..info.AceCount).rev() {
        let mut ace_ptr: *mut core::ffi::c_void = ptr::null_mut();
        if unsafe { GetAce(p_dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        let ace = unsafe { &*(ace_ptr as *const ACCESS_DENIED_ACE) };
        if ace.Header.AceType != ACCESS_DENIED_ACE_TYPE_U8
            || (ace.Header.AceSize as usize) < std::mem::size_of::<ACCESS_DENIED_ACE>()
            || (ace.Header.AceFlags & (INHERITED_ACE as u8)) != 0
        {
            continue;
        }
        let sid_ptr: PSID = (&ace.SidStart as *const u32) as PSID;
        if unsafe { EqualSid(sid_ptr, sid.0) } != 0 {
            if unsafe { DeleteAce(p_dacl, i) } != 0 {
                removed = true;
            }
        }
    }
    if removed {
        let rc2 = unsafe {
            SetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                p_dacl,
                ptr::null_mut(),
            )
        };
        if rc2 != ERROR_SUCCESS {
            return Err(format!("SetNamedSecurityInfoW remove failed (win32 {rc2})"));
        }
    }
    Ok(())
}

pub(crate) fn has_explicit_everyone_deny(path: &Path, required_mask: Option<u32>) -> bool {
    if !path.exists() || is_link_reparse_point(path) {
        return false;
    }
    let Ok(sid) = everyone_sid() else {
        return false;
    };
    let w = wide_str(path);
    let mut p_dacl: *mut ACL = ptr::null_mut();
    let mut p_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut p_dacl,
            ptr::null_mut(),
            &mut p_sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return false;
    }
    let _sd_guard = LocalMemGuard(p_sd);
    unsafe { dacl_has_everyone_deny(p_dacl, sid.0, true, required_mask, None) }
}

/// Applies inherited Windows NTFS Deny ACE (`Everyone:(OI)(CI)(F)`) in-process via `advapi32.dll`.
pub fn apply_ntfs_deny(folder: &Path) {
    let _ = apply_ntfs_acl_deny(
        folder,
        FILE_ALL_ACCESS,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
    );
}

/// Non-recursive O(1) NTFS Deny on a quarantine container dir itself (never walks 30k+ children).
fn apply_ntfs_deny_non_recursive(dir: &Path) {
    let _ = apply_ntfs_acl_deny(
        dir,
        FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | DELETE,
        NO_INHERITANCE,
    );
}

fn strip_ntfs_deny_always(dir: &Path) {
    let _ = remove_ntfs_acl_deny(dir);
}

/// Toggles OS-level strict NTFS access denial (`Everyone:(OI)(CI)(N)`) across all
/// currently locked (`S|`) folders when Explorer View Overlay is turned OFF/ON.
pub fn set_strict_deny_for_sealed_folders(strict: bool) {
    for (sealed, path) in list_guard_dpapi_entries() {
        if !sealed {
            continue;
        }
        let p = Path::new(&path);
        if !p.exists() {
            continue;
        }
        if strict {
            apply_ntfs_deny(p);
        } else {
            strip_ntfs_deny(p);
            install_padlock_icon(p);
        }
        notify_explorer_dir(p);
    }
}

/// Applies Windows NTFS Deny ACL (`Access Denied`) cleanly in-process via `advapi32.dll` when FLOCK exits
/// for currently sealed (`S|`) folders, leaving unlocked-by-default (`U|`) folders accessible.
pub fn lock_guard_paths_on_exit() {
    for (sealed, path) in list_guard_dpapi_entries() {
        if sealed {
            apply_ntfs_deny(Path::new(&path));
        }
    }
}

/// Synchronizes NTFS deny state on FLOCK startup: strips deny ACLs for openable View Overlay mode,
/// or enforces strict deny ACLs on all sealed (`S|`) folders when Explorer View Overlay is OFF.
pub fn unlock_guard_paths_for_overlay() {
    let ov_enabled = overlay_config_enabled();
    for (sealed, path) in list_guard_dpapi_entries() {
        let p = Path::new(&path);
        if !p.exists() {
            continue;
        }
        if sealed && !ov_enabled {
            apply_ntfs_deny(p);
            notify_explorer_dir(p);
        } else if fs::read_dir(p).is_err() {
            strip_ntfs_deny(p);
            notify_explorer_dir(p);
        }
    }
}

/// Removes explicit Windows NTFS `Everyone` Deny ACEs in-process via `advapi32.dll` (zero subprocesses).
pub fn strip_ntfs_deny(folder: &Path) {
    if fs::read_dir(folder).is_err() || query_ntfs_deny_state(folder) == "locked" {
        let _ = remove_ntfs_acl_deny(folder);
    }
}

pub fn notify_explorer_dir(folder: &Path) {
    // 0x2005 = SHCNF_PATHW | SHCNF_FLUSHNOWAIT (non-blocking so busy Explorer/OneDrive never freezes UI)
    let w = wide_str(folder);
    unsafe {
        windows_sys::Win32::UI::Shell::SHChangeNotify(
            0x0000_1000, // SHCNE_UPDATEDIR
            0x2005,      // SHCNF_PATHW | SHCNF_FLUSHNOWAIT
            w.as_ptr() as *const _,
            ptr::null(),
        );
    }
    if let Some(parent) = folder.parent() {
        let wp = wide_str(parent);
        unsafe {
            windows_sys::Win32::UI::Shell::SHChangeNotify(
                0x0000_1000,
                0x2005,
                wp.as_ptr() as *const _,
                ptr::null(),
            );
        }
    }
}

fn find_lock_icon() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p1) = exe.parent().and_then(|d| d.parent()).map(|r| r.join("assets").join("lock.ico")) {
            if p1.exists() {
                return Some(p1);
            }
        }
    }
    None
}

fn set_win32_attrs(path: &Path, attrs: u32) {
    let w = wide_str(path);
    unsafe {
        SetFileAttributesW(w.as_ptr(), attrs);
    }
}

#[cfg(test)]
fn mark_not_indexed(path: &Path) {
    let w = wide_str(path);
    unsafe {
        let cur = GetFileAttributesW(w.as_ptr());
        if cur != u32::MAX {
            SetFileAttributesW(w.as_ptr(), cur | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
        }
    }
}

pub fn install_padlock_icon(folder: &Path) {
    if is_link_reparse_point(folder) {
        return;
    }
    let Some(ico) = find_lock_icon() else {
        return;
    };
    let ini = folder.join("desktop.ini");
    if path_entry_exists_no_follow(&ini) && !is_flock_desktop_ini(&ini) {
        return;
    }
    let content = format!("[.ShellClassInfo]\r\nIconResource={},0\r\n", ico.display());
    let utf16: Vec<u8> = content
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    set_win32_attrs(&ini, FILE_ATTRIBUTE_NORMAL);
    if fs::write(&ini, &utf16).is_ok() {
        set_win32_attrs(
            &ini,
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        );
        let w = wide_str(folder);
        unsafe {
            let cur = GetFileAttributesW(w.as_ptr());
            if cur != u32::MAX {
                SetFileAttributesW(
                    w.as_ptr(),
                    cur | FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
                );
            }
        }
    }
}

struct FindHandleGuard(HANDLE);

impl Drop for FindHandleGuard {
    fn drop(&mut self) {
        unsafe {
            FindClose(self.0);
        }
    }
}

fn is_cloud_reparse_tag(tag: u32) -> bool {
    (tag & !IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD
}

/// Returns true for symlinks (`0xA000000C`), junctions/mount points (`0xA0000003`),
/// and any unknown non-Cloud reparse tag; returns false only for Windows Cloud Files
/// placeholder tags (`IO_REPARSE_TAG_CLOUD`..=`IO_REPARSE_TAG_CLOUD_F`, `0x9000x01A`).
fn is_unsafe_reparse_tag(tag: u32) -> bool {
    matches!(tag, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
        || !is_cloud_reparse_tag(tag)
}

fn trim_trailing_sep_for_find(path: &Path) -> PathBuf {
    let s = path.as_os_str().to_string_lossy();
    let trimmed = s.trim_end_matches(['\\', '/']);
    if trimmed.is_empty()
        || trimmed.ends_with(':')
        || (trimmed.len() == 2 && trimmed.as_bytes()[1] == b':')
    {
        path.to_path_buf()
    } else if trimmed.len() != s.len() {
        PathBuf::from(trimmed)
    } else {
        path.to_path_buf()
    }
}

/// Reads the actual reparse tag from `WIN32_FIND_DATAW.dwReserved0` via `FindFirstFileW`
/// (querying the parent directory entry, so `Everyone:(DENY)(F)` on the target itself
/// does not trigger `ERROR_ACCESS_DENIED`). Fails closed (`true`) on unexpected errors.
fn is_link_reparse_point(path: &Path) -> bool {
    let query_p = trim_trailing_sep_for_find(path);
    let w = wide_str(&query_p);
    let mut fd: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let h = unsafe { FindFirstFileW(w.as_ptr(), &mut fd) };
    if h != INVALID_HANDLE_VALUE {
        let _guard = FindHandleGuard(h);
        if (fd.dwFileAttributes & ATTR_REPARSE_POINT) == 0 {
            return false;
        }
        return is_unsafe_reparse_tag(fd.dwReserved0);
    }
    let find_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
    let w_orig = wide_str(path);
    let cur = unsafe { GetFileAttributesW(w_orig.as_ptr()) };
    if cur == u32::MAX {
        let attr_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        if matches!(attr_err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
            && matches!(find_err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
        {
            return false;
        }
        return true;
    }
    if (cur & ATTR_REPARSE_POINT) == 0 {
        return false;
    }
    true
}

fn is_link_reparse_point_with_attrs(path: &Path, attrs: u32) -> bool {
    if (attrs & ATTR_REPARSE_POINT) == 0 {
        return false;
    }
    is_link_reparse_point(path)
}

fn is_reparse_point(path: &Path) -> bool {
    is_link_reparse_point(path)
}

/// Iteratively checks `root` and all descendants for unsafe reparse points (symlinks,
/// junctions, or unknown non-Cloud reparse tags) using `FindFirstFileW`/`FindNextFileW`
/// so nested links are rejected upfront before any files are moved or removed.
fn ensure_no_unsafe_reparse_recursive(root: &Path) -> Result<(), String> {
    if is_link_reparse_point(root) {
        return Err(format!(
            "refusing to quarantine symlink or junction folder: {}",
            root.display()
        ));
    }
    let mut stack = vec![root.to_path_buf()];
    let mut fd: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    while let Some(dir) = stack.pop() {
        let s = dir.to_string_lossy();
        let trimmed = s.trim_end_matches(['\\', '/']).replace('/', "\\");
        let pattern: Vec<u16> = format!("{trimmed}\\*")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe { FindFirstFileW(pattern.as_ptr(), &mut fd) };
        if h == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if matches!(err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
                continue;
            }
            return Err(format!(
                "scan reparse points in {}: win32 {err}",
                dir.display()
            ));
        }
        let _guard = FindHandleGuard(h);
        loop {
            let name_len = fd
                .cFileName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(fd.cFileName.len());
            let name = String::from_utf16_lossy(&fd.cFileName[..name_len]);
            if name != "." && name != ".." {
                let child = dir.join(&name);
                if (fd.dwFileAttributes & ATTR_REPARSE_POINT) != 0
                    && is_unsafe_reparse_tag(fd.dwReserved0)
                {
                    return Err(format!(
                        "refusing to quarantine symlink or junction inside folder: {}",
                        child.display()
                    ));
                }
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    stack.push(child);
                }
            }
            if unsafe { FindNextFileW(h, &mut fd) } == 0 {
                break;
            }
        }
    }
    Ok(())
}

fn path_entry_exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn vault_suffixed_name(name: &std::ffi::OsStr, attempt: usize) -> String {
    let raw = name.to_string_lossy();
    let tag = if attempt == 0 {
        "from vault".to_string()
    } else {
        format!("from vault {}", attempt + 1)
    };
    // Preserve hidden dotfiles (e.g. `.gitignore` -> `.gitignore (from vault)`)
    // and split ordinary extensions cleanly (`shot1.png` -> `shot1 (from vault).png`).
    if let Some((stem, ext)) = raw.rsplit_once('.') {
        if !stem.is_empty() && !ext.is_empty() && !ext.contains(['\\', '/']) {
            return format!("{stem} ({tag}).{ext}");
        }
    }
    format!("{raw} ({tag})")
}

fn resolve_non_colliding_restore_path(dst: &Path) -> Result<(PathBuf, bool), String> {
    if !path_entry_exists_no_follow(dst) {
        return Ok((dst.to_path_buf(), false));
    }
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let fname = dst
        .file_name()
        .ok_or_else(|| format!("invalid restore target path: {}", dst.display()))?;
    for attempt in 0..10_000 {
        let cand = parent.join(vault_suffixed_name(fname, attempt));
        if !path_entry_exists_no_follow(&cand) {
            return Ok((cand, true));
        }
    }
    Err(format!(
        "too many conflicting copies for {}",
        dst.display()
    ))
}

#[derive(Default)]
struct RestoreCollisionLog {
    count: AtomicUsize,
    sample: Mutex<Option<String>>,
    created: Mutex<Vec<PathBuf>>,
}

impl RestoreCollisionLog {
    fn note_created(&self, path: &Path) {
        if let Ok(mut g) = self.created.lock() {
            g.push(path.to_path_buf());
        }
    }

    /// Must succeed before the sealed copy is deleted: `flush()` only reaches the OS cache.
    /// One pass at the end, because syncing inside each writer made restores far slower.
    fn sync_created(&self) -> Result<(), String> {
        let files = std::mem::take(
            &mut *self.created.lock().map_err(|_| "restore log poisoned".to_string())?,
        );
        let per_thread = files.len().div_ceil(4).max(1);
        std::thread::scope(|s| {
            let workers: Vec<_> = files
                .chunks(per_thread)
                .map(|chunk| {
                    s.spawn(move || {
                        for p in chunk {
                            OpenOptions::new()
                                .write(true)
                                .open(p)
                                .and_then(|f| f.sync_all())
                                .map_err(|e| format!("sync restored {}: {e}", p.display()))?;
                        }
                        Ok::<(), String>(())
                    })
                })
                .collect();
            workers.into_iter().try_for_each(|w| {
                w.join().map_err(|_| "restore sync thread panicked".to_string())?
            })
        })
    }

    fn record(&self, final_path: &Path) {
        self.count.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.sample.lock() {
            if g.is_none() {
                *g = final_path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string());
            }
        }
    }

    #[cfg(test)]
    fn take_note(&self) -> Option<String> {
        let cnt = self.count.load(Ordering::Relaxed);
        if cnt == 0 {
            return None;
        }
        let sample = self
            .sample
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_default();
        if cnt == 1 && !sample.is_empty() {
            Some(format!(
                "preserved 1 existing file — vault copy saved as '{sample}'"
            ))
        } else if !sample.is_empty() {
            Some(format!(
                "preserved {cnt} existing files — first vault copy saved as '{sample}'"
            ))
        } else {
            Some(format!("preserved {cnt} existing files with vault suffix"))
        }
    }
}

fn format_collision_note(cnt: usize, sample: Option<&str>) -> Option<String> {
    if cnt == 0 {
        return None;
    }
    let s = sample.unwrap_or("");
    if cnt == 1 && !s.is_empty() {
        Some(format!("preserved 1 existing file — vault copy saved as '{s}'"))
    } else if !s.is_empty() {
        Some(format!(
            "preserved {cnt} existing files — first vault copy saved as '{s}'"
        ))
    } else {
        Some(format!("preserved {cnt} existing files with vault suffix"))
    }
}

static LAST_RESTORE_COLLISION: Mutex<(usize, Option<String>)> = Mutex::new((0, None));

fn record_restore_collisions(log: &RestoreCollisionLog) {
    let cnt = log.count.load(Ordering::Relaxed);
    if cnt == 0 {
        return;
    }
    let sample = log.sample.lock().ok().and_then(|g| g.clone());
    if let Ok(mut g) = LAST_RESTORE_COLLISION.lock() {
        g.0 = g.0.saturating_add(cnt);
        if g.1.is_none() {
            g.1 = sample;
        }
    }
}

pub fn take_last_restore_collision_note() -> Option<String> {
    let (cnt, sample) = LAST_RESTORE_COLLISION.lock().ok().map(|mut g| {
        let prev = std::mem::take(&mut *g);
        prev
    })?;
    format_collision_note(cnt, sample.as_deref())
}

fn create_new_file_no_overwrite(
    dst: &Path,
    not_indexed: bool,
    io_buf_bytes: Option<usize>,
    collisions: Option<&RestoreCollisionLog>,
) -> Result<(File, PathBuf), String> {
    use std::os::windows::fs::OpenOptionsExt;
    let attr = if not_indexed {
        FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let fname = dst
        .file_name()
        .ok_or_else(|| format!("invalid restore target path: {}", dst.display()))?;
    for attempt in 0..=10_000usize {
        let cand = if attempt == 0 {
            dst.to_path_buf()
        } else {
            parent.join(vault_suffixed_name(fname, attempt - 1))
        };
        if path_entry_exists_no_follow(&cand) {
            continue;
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).attributes(attr);
        let _ = io_buf_bytes;
        match opts.open(&cand) {
            Ok(f) => {
                if let Some(log) = collisions {
                    log.note_created(&cand);
                    if attempt > 0 {
                        log.record(&cand);
                    }
                }
                return Ok((f, cand));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_e) if attempt == 0 && path_entry_exists_no_follow(&cand) => continue,
            Err(e) => return Err(format!("restore {}: {e}", cand.display())),
        }
    }
    Err(format!(
        "too many conflicting copies for {}",
        dst.display()
    ))
}

fn create_new_stream_writer_no_overwrite(
    dst: &Path,
    expected_bytes: u64,
    io_buf_bytes: usize,
    not_indexed: bool,
    collisions: Option<&RestoreCollisionLog>,
) -> Result<(BufWriter<File>, PathBuf), String> {
    let (f, final_path) =
        create_new_file_no_overwrite(dst, not_indexed, Some(io_buf_bytes), collisions)?;
    let cap = (expected_bytes as usize).clamp(4096, io_buf_bytes);
    Ok((BufWriter::with_capacity(cap, f), final_path))
}

fn copy_file_no_overwrite(src: &Path, dst: &Path) -> Result<(), String> {
    let mut in_f = open_sequential_read(src)
        .map_err(|e| format!("open source {}: {e}", src.display()))?;
    let mut out_opts = OpenOptions::new();
    out_opts.write(true).create_new(true);
    let mut out_f = out_opts
        .open(dst)
        .map_err(|e| format!("create destination {}: {e}", dst.display()))?;
    std::io::copy(&mut in_f, &mut out_f)
        .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    out_f
        .sync_all()
        .map_err(|e| format!("sync {}: {e}", dst.display()))?;
    drop(out_f);
    drop(in_f);
    if let Ok(meta) = fs::symlink_metadata(src) {
        if meta.permissions().readonly() {
            let mut perms = fs::metadata(dst).map(|m| m.permissions()).ok();
            if let Some(ref mut p) = perms {
                p.set_readonly(true);
                let _ = fs::set_permissions(dst, p.clone());
            }
        }
    }
    Ok(())
}

fn win32_move_no_replace(src: &Path, dst: &Path) -> Result<(), u32> {
    let ws = wide_str(src);
    let wd = wide_str(dst);
    let ok = unsafe { MoveFileExW(ws.as_ptr(), wd.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32)
    }
}

fn move_file_non_colliding(
    src: &Path,
    dst: &Path,
    collisions: Option<&RestoreCollisionLog>,
) -> Result<PathBuf, String> {
    if is_reparse_point(src) {
        return Err(format!(
            "refusing to restore reparse point from quarantine: {}",
            src.display()
        ));
    }
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let fname = dst
        .file_name()
        .ok_or_else(|| format!("invalid restore target path: {}", dst.display()))?;
    const ERROR_FILE_EXISTS_U32: u32 = 80;
    const ERROR_ALREADY_EXISTS_U32: u32 = 183;
    const ERROR_ACCESS_DENIED_U32: u32 = 5;

    for attempt in 0..=10_000usize {
        let cand = if attempt == 0 {
            dst.to_path_buf()
        } else {
            parent.join(vault_suffixed_name(fname, attempt - 1))
        };
        if path_entry_exists_no_follow(&cand) {
            continue;
        }
        match win32_move_no_replace(src, &cand) {
            Ok(()) => {
                if attempt > 0 {
                    if let Some(log) = collisions {
                        log.record(&cand);
                    }
                }
                return Ok(cand);
            }
            Err(ERROR_FILE_EXISTS_U32 | ERROR_ALREADY_EXISTS_U32) => continue,
            Err(ERROR_ACCESS_DENIED_U32) if path_entry_exists_no_follow(&cand) => continue,
            Err(code) if code == ERROR_NOT_SAME_DEVICE => {
                match copy_file_no_overwrite(src, &cand) {
                    Ok(()) => {
                        clear_readonly_attr(src);
                        fs::remove_file(src).map_err(|e| {
                            format!("remove moved source {}: {e}", src.display())
                        })?;
                        if attempt > 0 {
                            if let Some(log) = collisions {
                                log.record(&cand);
                            }
                        }
                        return Ok(cand);
                    }
                    Err(_) if path_entry_exists_no_follow(&cand) => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(code) => {
                return Err(format!(
                    "restore {} -> {} failed (win32 {code})",
                    src.display(),
                    cand.display()
                ));
            }
        }
    }
    Err(format!(
        "too many conflicting copies for {}",
        dst.display()
    ))
}

fn ensure_non_colliding_dir_target(
    dst: &Path,
    collisions: Option<&RestoreCollisionLog>,
) -> Result<PathBuf, String> {
    if !path_entry_exists_no_follow(dst) {
        return Ok(dst.to_path_buf());
    }
    let meta = fs::symlink_metadata(dst)
        .map_err(|e| format!("stat destination {}: {e}", dst.display()))?;
    if meta.is_dir() && !is_link_reparse_point_with_attrs(dst, meta.file_attributes()) {
        return Ok(dst.to_path_buf());
    }
    let (alt, _) = resolve_non_colliding_restore_path(dst)?;
    if let Some(log) = collisions {
        log.record(&alt);
    }
    Ok(alt)
}

fn remove_empty_dirs_bottom_up(dir: &Path) -> Result<(), String> {
    if !path_entry_exists_no_follow(dir) {
        return Ok(());
    }
    if is_reparse_point(dir) {
        return Err(format!(
            "refusing to remove reparse point directory: {}",
            dir.display()
        ));
    }
    let mut order: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if is_reparse_point(&cur) {
            return Err(format!(
                "refusing to traverse reparse point inside {}",
                cur.display()
            ));
        }
        let rd = fs::read_dir(&cur)
            .map_err(|e| format!("read_dir {}: {e}", cur.display()))?;
        for ent_res in rd {
            let ent = ent_res.map_err(|e| format!("dir entry in {}: {e}", cur.display()))?;
            let p = ent.path();
            if is_reparse_point(&p) {
                return Err(format!(
                    "quarantine still contains reparse point: {}",
                    p.display()
                ));
            }
            let ft = ent
                .file_type()
                .map_err(|e| format!("file_type {}: {e}", p.display()))?;
            if ft.is_dir() {
                stack.push(p);
            } else {
                return Err(format!(
                    "quarantine directory {} still contains file {}",
                    dir.display(),
                    p.display()
                ));
            }
        }
        order.push(cur);
    }
    for d in order.into_iter().rev() {
        clear_readonly_attr(&d);
        fs::remove_dir(&d)
            .map_err(|e| format!("remove empty directory {}: {e}", d.display()))?;
    }
    Ok(())
}

fn text_matches_flock_desktop_ini(text: &str) -> bool {
    let mut in_shell_section = false;
    let mut matched_flock_icon = false;
    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_shell_section = line.eq_ignore_ascii_case("[.ShellClassInfo]");
            continue;
        }
        if !in_shell_section {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("IconResource") {
            continue;
        }
        let val = v.trim();
        let path_part = match val.rsplit_once(',') {
            Some((p, idx))
                if !idx.trim().is_empty()
                    && idx.trim().chars().all(|c| c.is_ascii_digit() || c == '-') =>
            {
                p.trim()
            }
            _ => val,
        };
        let unquoted = path_part
            .trim_matches('"')
            .to_ascii_lowercase()
            .replace('/', "\\");
        if unquoted.ends_with("\\assets\\lock.ico") || unquoted.ends_with("\\flock-lock.ico") {
            matched_flock_icon = true;
        } else {
            return false;
        }
    }
    matched_flock_icon
}

fn is_flock_desktop_ini(ini: &Path) -> bool {
    if is_reparse_point(ini) {
        return false;
    }
    const MAX_INI_BYTES: u64 = 8 * 1024;
    let Ok(f) = File::open(ini) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_INI_BYTES {
        return false;
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_INI_BYTES as usize));
    if f.take(MAX_INI_BYTES + 1).read_to_end(&mut bytes).is_err()
        || bytes.len() > MAX_INI_BYTES as usize
    {
        return false;
    }
    let u8_txt = String::from_utf8_lossy(&bytes);
    if text_matches_flock_desktop_ini(&u8_txt) {
        return true;
    }
    if bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let u16_txt = String::from_utf16_lossy(&u16s);
        if text_matches_flock_desktop_ini(&u16_txt) {
            return true;
        }
    }
    false
}

fn try_clear_lock_attrs(path: &Path, preserve_readonly: bool) -> Result<(), String> {
    let w = wide_str(path);
    unsafe {
        let cur = GetFileAttributesW(w.as_ptr());
        if cur == u32::MAX {
            return Err(format!(
                "GetFileAttributesW failed for {} (win32 {})",
                path.display(),
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            ));
        }
        if (cur & ATTR_REPARSE_POINT) != 0 {
            return Ok(());
        }
        let mut lock_mask = FILE_ATTRIBUTE_HIDDEN
            | FILE_ATTRIBUTE_SYSTEM
            | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
        if !preserve_readonly {
            lock_mask |= FILE_ATTRIBUTE_READONLY;
        }
        let next = cur & !lock_mask;
        let final_attr = if next == 0 { FILE_ATTRIBUTE_NORMAL } else { next };
        if final_attr != cur && SetFileAttributesW(w.as_ptr(), final_attr) == 0 {
            return Err(format!(
                "SetFileAttributesW failed for {} (win32 {})",
                path.display(),
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            ));
        }
    }
    Ok(())
}

pub fn clear_lock_attrs(path: &Path) {
    let _ = try_clear_lock_attrs(path, false);
}

fn clear_not_indexed_attr(path: &Path) -> Result<(), String> {
    let w = wide_str(path);
    unsafe {
        let cur = GetFileAttributesW(w.as_ptr());
        if cur == u32::MAX {
            return Err(format!(
                "GetFileAttributesW failed for {} (win32 {})",
                path.display(),
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            ));
        }
        if (cur & ATTR_REPARSE_POINT) != 0 {
            return Ok(());
        }
        if (cur & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) != 0 {
            let next = cur & !FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
            let final_attr = if next == 0 { FILE_ATTRIBUTE_NORMAL } else { next };
            if SetFileAttributesW(w.as_ptr(), final_attr) == 0 {
                return Err(format!(
                    "SetFileAttributesW failed for {} (win32 {})",
                    path.display(),
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                ));
            }
        }
    }
    Ok(())
}

fn clear_not_indexed_recursive(dir: &Path, errs: &mut Vec<String>) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur_dir) = stack.pop() {
        if is_reparse_point(&cur_dir) {
            continue;
        }
        let rd = match fs::read_dir(&cur_dir) {
            Ok(rd) => rd,
            Err(e) => {
                errs.push(format!("read_dir {}: {e}", cur_dir.display()));
                continue;
            }
        };
        for ent_res in rd {
            let ent = match ent_res {
                Ok(ent) => ent,
                Err(e) => {
                    errs.push(format!("dir entry in {}: {e}", cur_dir.display()));
                    continue;
                }
            };
            let p = ent.path();
            if is_reparse_point(&p) {
                continue;
            }
            if let Err(e) = clear_not_indexed_attr(&p) {
                errs.push(e);
            }
            match ent.file_type() {
                Ok(ft) if ft.is_dir() && !ft.is_symlink() => stack.push(p),
                Ok(_) => {}
                Err(e) => errs.push(format!("file_type {}: {e}", p.display())),
            }
        }
    }
}

fn try_remove_padlock_icon(folder: &Path) -> Result<(), String> {
    if is_reparse_point(folder) {
        return Ok(());
    }
    let mut errs: Vec<String> = Vec::new();
    let ini = folder.join("desktop.ini");
    let mut removed_flock_ini = false;
    let mut custom_ini_remains = false;
    if ini.exists() || is_reparse_point(&ini) {
        if is_flock_desktop_ini(&ini) {
            let w = wide_str(&ini);
            if unsafe { SetFileAttributesW(w.as_ptr(), FILE_ATTRIBUTE_NORMAL) } == 0 {
                errs.push(format!(
                    "SetFileAttributesW failed for {} (win32 {})",
                    ini.display(),
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                ));
            }
            if unsafe { DeleteFileW(w.as_ptr()) } == 0 {
                errs.push(format!(
                    "DeleteFileW failed for {} (win32 {})",
                    ini.display(),
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                ));
                custom_ini_remains = true;
            } else {
                removed_flock_ini = true;
            }
        } else {
            custom_ini_remains = true;
        }
    }
    let preserve_readonly = custom_ini_remains && !removed_flock_ini;
    if let Err(e) = try_clear_lock_attrs(folder, preserve_readonly) {
        errs.push(e);
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

pub fn remove_padlock_icon(folder: &Path) {
    let _ = try_remove_padlock_icon(folder);
}

/// Fully reverts a folder back to clean normal OS state (strips explicit Everyone DENY ACLs,
/// removes FLOCK padlock desktop.ini while keeping custom user desktop.ini, clears leftover
/// H/S/R/I lock flags while preserving OneDrive Pinned bits and READONLY for custom desktop.ini,
/// recursively clears I while skipping reparse points, and refreshes Windows Explorer).
pub fn restore_folder_normal_state(folder: &Path) -> Result<(), String> {
    if !folder.exists() && !is_reparse_point(folder) {
        return Ok(());
    }
    if is_reparse_point(folder) {
        return Err(format!(
            "refusing to restore attributes/ACL on reparse point: {}",
            folder.display()
        ));
    }
    let mut errs: Vec<String> = Vec::new();
    if let Err(e) = remove_ntfs_acl_deny(folder) {
        errs.push(e);
    }
    if let Err(e) = try_remove_padlock_icon(folder) {
        errs.push(e);
    }
    clear_not_indexed_recursive(folder, &mut errs);
    notify_explorer_dir(folder);
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

// ============================================================================
// Persistent Auth Lockout (Resists Kill / Restart Brute-Force)
// ============================================================================
fn rl_hmac_key() -> Result<PinnedBuffer, String> {
    let pepper = reconstruct_pepper()?;
    let mut raw = hmac_sha256(pepper.as_slice(), b"FLOCK-RATE-LIMIT-KEY-V5");
    let key = PinnedBuffer::from_slice(&raw);
    volatile_zero(&mut raw);
    key
}

pub fn persistent_lockout_secs_remaining() -> u32 {
    let Ok(raw) = fs::read(rate_limit_path()) else {
        return 0;
    };
    if raw.len() != 44 {
        return 0;
    }
    let Ok(key) = rl_hmac_key() else {
        return 30;
    };
    let tag = hmac_sha256(key.as_slice(), &raw[..12]);
    if !constant_time_eq(&tag, &raw[12..44]) {
        return 0;
    }
    let unlock_after = u64::from_le_bytes(raw[4..12].try_into().unwrap());
    let now = unix_now();
    if unlock_after > now {
        (unlock_after - now).min(300) as u32
    } else {
        0
    }
}

pub fn record_auth_fail_persistent() -> (u32, u32) {
    let key_opt = rl_hmac_key().ok();
    let mut fails = 0u32;
    if let (Some(key), Ok(raw)) = (key_opt.as_ref(), fs::read(rate_limit_path())) {
        if raw.len() == 44 {
            let tag = hmac_sha256(key.as_slice(), &raw[..12]);
            if constant_time_eq(&tag, &raw[12..44]) {
                fails = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            }
        }
    }
    fails = fails.saturating_add(1);
    let penalty: u64 = match fails {
        1 => 1,
        2 => 2,
        3 => 5,
        4 => 15,
        _ => 30,
    };
    if let Some(key) = key_opt {
        let unlock_after = unix_now().saturating_add(penalty);
        let mut buf = Vec::with_capacity(44);
        buf.extend_from_slice(&fails.to_le_bytes());
        buf.extend_from_slice(&unlock_after.to_le_bytes());
        let tag = hmac_sha256(key.as_slice(), &buf);
        buf.extend_from_slice(&tag);
        let _ = fs::create_dir_all(appdata_flock_dir());
        let _ = fs::write(rate_limit_path(), &buf);
        (fails, penalty as u32)
    } else {
        (fails, 30)
    }
}

pub fn clear_auth_fail_persistent() {
    let _ = fs::remove_file(rate_limit_path());
}

// ============================================================================
// High-Speed Parallel V3 Streaming + V4 Instant Header Quarantine Vault
// ============================================================================
struct TmpFileGuard(Option<PathBuf>);
impl TmpFileGuard {
    fn new(p: PathBuf) -> Self {
        Self(Some(p))
    }
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TmpFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

struct TreeScan {
    dirs: Vec<String>,
    files: Vec<(String, PathBuf)>,
    sizes: Vec<u64>,
    total_bytes: u64,
    cache_dirs: Vec<(String, PathBuf)>,
}

fn should_skip_os_junk(name: &str) -> bool {
    name.eq_ignore_ascii_case("desktop.ini")
        || name.eq_ignore_ascii_case("thumbs.db")
        || name.eq_ignore_ascii_case("ehthumbs.db")
}

fn same_volume_root(a: &Path, b: &Path) -> bool {
    match (a.components().next(), b.components().next()) {
        (Some(Component::Prefix(pa)), Some(Component::Prefix(pb))) => {
            pa.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&pb.as_os_str().to_string_lossy())
        }
        _ => false,
    }
}

fn folder_matches_sealed_footprint(
    folder_p: &Path,
    expected_count: u32,
    expected_bytes: u64,
) -> bool {
    if !folder_p.is_dir() || is_reparse_point(folder_p) {
        return false;
    }
    // Caveat: cannot distinguish a lost blob if replacement files match the exact count and byte total.
    let mut count: u64 = 0;
    let mut bytes: u64 = 0;
    let mut stack = vec![folder_p.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            return false;
        };
        for ent_res in rd {
            let Ok(ent) = ent_res else {
                return false;
            };
            let p = ent.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                return false;
            };
            if (meta.file_attributes() & ATTR_REPARSE_POINT) != 0 {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if meta.is_dir() {
                if !is_verified_cache_dir(&p, &name) {
                    stack.push(p);
                }
                continue;
            }
            if should_skip_os_junk(&name)
                && (dir != folder_p || !name.eq_ignore_ascii_case("desktop.ini") || is_flock_desktop_ini(&p))
            {
                continue;
            }
            if name.eq_ignore_ascii_case("desktop.ini") && is_flock_desktop_ini(&p) {
                continue;
            }
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(meta.len());
            if count > expected_count as u64 || bytes > expected_bytes {
                return false;
            }
        }
    }
    count == expected_count as u64 && bytes == expected_bytes
}

fn folder_has_user_files(folder_p: &Path) -> bool {
    let Ok(rd) = fs::read_dir(folder_p) else {
        return false;
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if should_skip_os_junk(&name) {
            continue;
        }
        return true;
    }
    false
}

fn quarantine_dir_for_slug(slug: &str) -> PathBuf {
    sealed_dir().join(format!("{slug}.q"))
}

fn should_use_v5(folder_p: &Path, scan: &TreeScan) -> bool {
    if harder_encryption_config_enabled() {
        return false;
    }
    (scan.files.len() > V5_THRESHOLD_FILES
        || scan.total_bytes > V5_THRESHOLD_BYTES
        || !scan.cache_dirs.is_empty())
        && same_volume_root(folder_p, &sealed_dir())
}

pub const PROGRESS_UNITS_PER_FILE: u64 = 100;
pub const PROGRESS_BYTE_GRANULARITY: u64 = 16 * 1024;
pub const ADAPTIVE_BUFFER_SECS: f64 = 2.0;
const FILE_STREAM_BASE_UNITS: u64 = 78;

/// Estimates realistic NVMe + AES-GCM / FLKV5 execution seconds from file bytes, file count,
/// cipher tier (`harder_mode`), and initial KDF overhead (the +2.0s buffer is tracked alongside
/// as a soft asymptotic horizon so completion is never artificially stalled).
pub fn estimate_workload_duration_secs(
    total_bytes: u64,
    total_files: u64,
    harder_mode: bool,
    has_kdf: bool,
) -> f64 {
    let kdf_secs = if has_kdf { 0.48 } else { 0.0 };
    let io_secs = if !harder_mode
        && (total_files > V5_THRESHOLD_FILES as u64 || total_bytes > V5_THRESHOLD_BYTES)
    {
        // Standard atomic FLKV5 tree move scales nearly O(1) regardless of byte size.
        0.20 + (total_files.min(500) as f64) * 0.0005
    } else {
        // Multi-lane FLKV6 / V2 NVMe throughput (~180 MB/s encrypted pipeline + Defender per-file open).
        let throughput = 180.0 * 1024.0 * 1024.0;
        0.18 + (total_bytes as f64) / throughput + (total_files as f64) * 0.0014
    };
    (kdf_secs + io_secs).clamp(0.22, 86_400.0)
}

pub fn estimate_session_workload(session: &OpenVaultSession, for_lock: bool) -> (u64, u64, bool) {
    let (db, df, hd) = estimate_dirs_workload(session, for_lock);
    let (fb, ff, _) = estimate_files_workload(session, for_lock);
    (db.saturating_add(fb), df.saturating_add(ff), hd)
}

pub fn estimate_dirs_workload(session: &OpenVaultSession, for_lock: bool) -> (u64, u64, bool) {
    let mut tot_bytes = 0u64;
    let mut tot_files = 0u64;
    for sf in &session.sealed_folders {
        if for_lock != sf.is_sealed {
            tot_bytes = tot_bytes.saturating_add(sf.total_bytes);
            tot_files = tot_files.saturating_add(sf.file_count.max(1) as u64);
        }
    }
    (tot_bytes, tot_files, harder_encryption_config_enabled())
}

pub fn estimate_files_workload(session: &OpenVaultSession, for_lock: bool) -> (u64, u64, bool) {
    let mut tot_bytes = 0u64;
    let mut tot_files = 0u64;
    for sfi in &session.sealed_files {
        if for_lock != sfi.is_sealed {
            tot_bytes = tot_bytes.saturating_add(sfi.file_bytes);
            tot_files = tot_files.saturating_add(1);
        }
    }
    (tot_bytes, tot_files, harder_encryption_config_enabled())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgressSnapshot {
    pub work_done: u64,
    pub work_total: u64,
    pub files_done: u64,
    pub files_total: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ProgressLiveStatus {
    pub frac: f32,
    pub pct: u32,
    pub files_done: u64,
    pub files_total: u64,
    pub total_bytes: u64,
    pub est_total_secs: f64,
    pub eta_secs: Option<u32>,
    pub finished: bool,
    pub work_committed: bool,
}

struct ProgressInner {
    snap: ProgressSnapshot,
    persist_tail: u64,
    reserve_persist_tail: bool,
    started_at: Option<Instant>,
    committed_at: Option<Instant>,
    last_advance_at: Option<Instant>,
    committed_base_frac: f64,
    workload_bytes: u64,
    workload_files: u64,
    harder_mode: bool,
    has_kdf: bool,
    kdf_done: bool,
    est_work_secs: f64,
    buffer_secs: f64,
    work_committed: bool,
    finished: bool,
    high_water_frac: f64,
}

impl Default for ProgressInner {
    fn default() -> Self {
        Self {
            snap: ProgressSnapshot::default(),
            persist_tail: 0,
            reserve_persist_tail: false,
            started_at: None,
            committed_at: None,
            last_advance_at: None,
            committed_base_frac: 0.0,
            workload_bytes: 0,
            workload_files: 0,
            harder_mode: false,
            has_kdf: false,
            kdf_done: false,
            est_work_secs: 0.45,
            buffer_secs: ADAPTIVE_BUFFER_SECS,
            work_committed: false,
            finished: false,
            high_water_frac: 0.0,
        }
    }
}

/// Thread-safe, coherent progress tracker supporting workload duration estimation (+2.0s buffer
/// asymptotic creep across KDF/scan/persist stalls), real-byte rate ETA blending, and zero backward jumps.
pub struct ProgressTracker {
    state: std::sync::Mutex<ProgressInner>,
}

impl ProgressTracker {
    pub fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(ProgressInner::default()),
        }
    }

    #[cfg(test)]
    pub fn reset(&self) {
        if let Ok(mut g) = self.state.lock() {
            *g = ProgressInner::default();
        }
    }

    pub fn enable_persist_tail(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.reserve_persist_tail = true;
        }
    }

    #[cfg(test)]
    pub fn begin_prep(&self, pct: u64, approx_files: u64) {
        self.begin_prep_smart(
            pct,
            approx_files,
            0,
            harder_encryption_config_enabled(),
            false,
        );
    }

    pub fn begin_prep_smart(
        &self,
        pct: u64,
        approx_files: u64,
        est_bytes: u64,
        harder_mode: bool,
        has_kdf: bool,
    ) {
        let now = Instant::now();
        if let Ok(mut g) = self.state.lock() {
            *g = ProgressInner::default();
            let clamped_pct = pct.clamp(1, 20);
            g.snap.work_total = 100;
            g.snap.work_done = clamped_pct;
            g.snap.files_done = 0;
            g.snap.files_total = approx_files;
            g.started_at = Some(now);
            g.last_advance_at = Some(now);
            g.workload_bytes = est_bytes;
            g.workload_files = approx_files.max(1);
            g.harder_mode = harder_mode;
            g.has_kdf = has_kdf;
            g.est_work_secs =
                estimate_workload_duration_secs(est_bytes, g.workload_files, harder_mode, has_kdf);
            g.high_water_frac = (clamped_pct as f64) / 100.0;
        }
    }

    pub fn seed_workload(&self, total_bytes: u64, total_files: u64, harder_mode: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.workload_bytes = total_bytes;
            if total_files > 0 {
                g.workload_files = total_files;
            }
            g.harder_mode = harder_mode;
            g.est_work_secs = estimate_workload_duration_secs(
                g.workload_bytes,
                g.workload_files.max(1),
                g.harder_mode,
                g.has_kdf,
            );
        }
    }

    pub fn advance_prep(&self, pct: u64) {
        let now = Instant::now();
        if let Ok(mut g) = self.state.lock() {
            if g.has_kdf && pct >= 10 {
                g.kdf_done = true;
            }
            if g.snap.work_total > 0 {
                let target_pct = pct.clamp(1, 20);
                let target_done = (g.snap.work_total.saturating_mul(target_pct)) / 100;
                if target_done > g.snap.work_done {
                    g.snap.work_done = target_done.min(g.snap.work_total);
                    g.last_advance_at = Some(now);
                }
            }
        }
    }

    /// Transitions smoothly from a prep stage `[0, prep%]` into `[prep%, 100%]` backed
    /// by `real_work` units, preserving the exact percentage with zero backward jump.
    pub fn commit_work(&self, real_work: u64, real_files: u64) {
        let now = Instant::now();
        if let Ok(mut g) = self.state.lock() {
            if g.started_at.is_none() {
                g.started_at = Some(now);
            }
            g.kdf_done = true;
            g.work_committed = true;
            g.committed_at = Some(now);
            g.last_advance_at = Some(now);
            let base_w = real_work.max(PROGRESS_UNITS_PER_FILE);
            let tail = if g.reserve_persist_tail {
                (base_w / 20).clamp(50, 1500)
            } else {
                0
            };
            let w = base_w.saturating_add(tail);
            let cur_p = if g.snap.work_total > 0 && g.snap.work_done > 0 {
                ((g.snap.work_done.saturating_mul(100)) / g.snap.work_total).min(20)
            } else {
                0
            };
            let prefix = if cur_p > 0 {
                (w.saturating_mul(cur_p).saturating_add(99 - cur_p)) / (100 - cur_p)
            } else {
                0
            };
            g.persist_tail = tail;
            g.snap.work_done = prefix;
            g.snap.work_total = prefix.saturating_add(w);
            g.snap.files_done = 0;
            g.snap.files_total = real_files;
            if real_files > 0 {
                g.workload_files = real_files;
            }
            let base_f = if g.snap.work_total > 0 {
                (prefix as f64) / (g.snap.work_total as f64)
            } else {
                0.0
            };
            g.committed_base_frac = base_f;
            if base_f > g.high_water_frac {
                g.high_water_frac = base_f;
            }
        }
    }

    pub fn add_work(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        let now = Instant::now();
        if let Ok(mut g) = self.state.lock() {
            let prev = g.snap.work_done;
            let cap = g.snap.work_total.saturating_sub(g.persist_tail).max(prev);
            g.snap.work_done = prev.saturating_add(delta).min(cap);
            if g.snap.work_done > prev {
                g.last_advance_at = Some(now);
            }
        }
    }

    pub fn add_files(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        if let Ok(mut g) = self.state.lock() {
            let cap = g.snap.files_total.max(g.snap.files_done.saturating_add(delta));
            g.snap.files_done = g.snap.files_done.saturating_add(delta).min(cap);
        }
    }

    pub fn release_persist_tail(&self) {
        let now = Instant::now();
        if let Ok(mut g) = self.state.lock() {
            let tail = g.persist_tail;
            g.persist_tail = 0;
            if tail > 0 {
                g.snap.work_done = g.snap.work_done.saturating_add(tail).min(g.snap.work_total);
                g.last_advance_at = Some(now);
            }
        }
    }

    pub fn finish(&self) {
        let now = Instant::now();
        if let Ok(mut g) = self.state.lock() {
            g.persist_tail = 0;
            g.work_committed = true;
            g.finished = true;
            g.high_water_frac = 1.0;
            g.last_advance_at = Some(now);
            if g.snap.work_total == 0 {
                g.snap.work_total = PROGRESS_UNITS_PER_FILE;
            }
            g.snap.work_done = g.snap.work_total;
            if g.snap.files_total > 0 {
                g.snap.files_done = g.snap.files_total;
            }
        }
    }

    #[cfg(test)]
    pub fn snapshot(&self) -> ProgressSnapshot {
        self.state.lock().map(|g| g.snap).unwrap_or_default()
    }

    pub fn live_status(&self) -> ProgressLiveStatus {
        self.live_status_at(Instant::now())
    }

    pub fn live_status_at(&self, now: Instant) -> ProgressLiveStatus {
        let Ok(mut g) = self.state.lock() else {
            return ProgressLiveStatus::default();
        };
        let snap = g.snap;
        let est_total = g.est_work_secs + g.buffer_secs;
        if g.finished {
            return ProgressLiveStatus {
                frac: 1.0,
                pct: 100,
                files_done: snap.files_total.max(snap.files_done),
                files_total: snap.files_total,
                total_bytes: g.workload_bytes,
                est_total_secs: est_total,
                eta_secs: Some(0),
                finished: true,
                work_committed: true,
            };
        }

        let total_el = g
            .started_at
            .map(|s| now.saturating_duration_since(s).as_secs_f64())
            .unwrap_or(0.0);
        let stall_t = g
            .last_advance_at
            .map(|s| now.saturating_duration_since(s).as_secs_f64())
            .unwrap_or(total_el);

        let (target_frac, eta_rem_s) = if !g.work_committed {
            let raw_f = if snap.work_total > 0 {
                (snap.work_done as f64 / snap.work_total as f64).clamp(0.0, 0.20)
            } else {
                0.02
            };
            let ceiling = if g.has_kdf && !g.kdf_done {
                0.14
            } else {
                raw_f.max(0.14)
            };
            let tau = if g.has_kdf && !g.kdf_done {
                0.95
            } else {
                1.35 + (g.buffer_secs * 0.25)
            };
            let creep = raw_f + (ceiling - raw_f).max(0.0) * (1.0 - (-total_el / tau).exp());
            let f = creep.max(g.high_water_frac).clamp(0.01, 0.20);
            let rem = (g.est_work_secs - total_el).max(0.0);
            (f, rem)
        } else {
            let raw_f = if snap.work_total > 0 {
                (snap.work_done as f64 / snap.work_total as f64).clamp(0.0, 0.995)
            } else {
                0.0
            };
            let work_el = g
                .committed_at
                .map(|c| now.saturating_duration_since(c).as_secs_f64())
                .unwrap_or(total_el);
            let horizon = (g.est_work_secs + g.buffer_secs).max(2.0);
            let drift = if stall_t >= 0.08 && raw_f < 0.985 {
                let headroom = (0.985 - raw_f).clamp(0.0, 0.055);
                headroom * (1.0 - (-(stall_t - 0.08) / (horizon * 0.35)).exp())
            } else {
                0.0
            };
            let f = (raw_f + drift).max(g.high_water_frac).clamp(0.01, 0.985);
            let est_rem = (g.est_work_secs * (1.0 - f)).max(0.0);
            let prog_delta = raw_f - g.committed_base_frac;
            let rem = if prog_delta > 0.035 && work_el >= 0.18 {
                let measured_rem = work_el * ((1.0 - raw_f).max(0.0) / prog_delta);
                let w = (prog_delta * 3.0).clamp(0.25, 0.88);
                w * measured_rem + (1.0 - w) * est_rem
            } else {
                est_rem
            };
            (f, rem)
        };

        g.high_water_frac = target_frac;
        let eta_secs = if eta_rem_s >= 0.8 {
            Some(eta_rem_s.round().clamp(1.0, 86_400.0) as u32)
        } else {
            None
        };
        ProgressLiveStatus {
            frac: target_frac as f32,
            pct: (target_frac * 100.0).floor().clamp(0.0, 99.0) as u32,
            files_done: snap.files_done,
            files_total: snap.files_total,
            total_bytes: g.workload_bytes,
            est_total_secs: est_total,
            eta_secs,
            finished: false,
            work_committed: g.work_committed,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ProgressSink<'a> {
    pub done: Option<&'a AtomicU64>,
    pub total: Option<&'a AtomicU64>,
    pub tracker: Option<&'a ProgressTracker>,
}

impl<'a> ProgressSink<'a> {
    pub fn from_atomics(done: Option<&'a AtomicU64>, total: Option<&'a AtomicU64>) -> Self {
        Self {
            done,
            total,
            tracker: None,
        }
    }

    pub fn from_tracker(tracker: Option<&'a ProgressTracker>) -> Self {
        Self {
            done: None,
            total: None,
            tracker,
        }
    }

    pub fn enable_persist_tail(&self, persist: bool) {
        if persist {
            if let Some(t) = self.tracker {
                t.enable_persist_tail();
            }
        }
    }

    pub fn seed_workload(&self, total_bytes: u64, total_files: u64, harder_mode: bool) {
        if let Some(t) = self.tracker {
            t.seed_workload(total_bytes, total_files, harder_mode);
        }
    }

    pub fn advance_prep(&self, pct: u64) {
        if let Some(t) = self.tracker {
            t.advance_prep(pct);
        }
    }

    pub fn commit_work(&self, work_total: u64, files_total: u64) {
        let w = work_total.max(PROGRESS_UNITS_PER_FILE);
        if let Some(t) = self.tracker {
            t.commit_work(w, files_total);
        }
        if let Some(tot) = self.total {
            tot.store(w, Ordering::Relaxed);
        }
        if let Some(d) = self.done {
            d.store(0, Ordering::Relaxed);
        }
    }

    pub fn add_work(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        if let Some(d) = self.done {
            d.fetch_add(delta, Ordering::Relaxed);
        }
        if let Some(t) = self.tracker {
            t.add_work(delta);
        }
    }

    pub fn add_files(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        if let Some(t) = self.tracker {
            t.add_files(delta);
        }
    }

    pub fn release_persist_tail(&self) {
        if let Some(t) = self.tracker {
            t.release_persist_tail();
        }
    }

    pub fn finish(&self) {
        if let Some(t) = self.tracker {
            t.finish();
        }
    }
}

#[inline]
pub fn stream_file_work_units(file_bytes: u64) -> u64 {
    let byte_u = file_bytes / PROGRESS_BYTE_GRANULARITY;
    PROGRESS_UNITS_PER_FILE
        .saturating_add(byte_u)
        .saturating_add(byte_u / 8)
}

#[inline]
fn stream_file_pre_sync_units(file_bytes: u64) -> u64 {
    FILE_STREAM_BASE_UNITS.saturating_add(file_bytes / PROGRESS_BYTE_GRANULARITY)
}

fn stream_tree_work_units(sizes: &[u64], cache_dirs: usize) -> u64 {
    let f_sum: u64 = sizes.iter().map(|&s| stream_file_work_units(s)).sum();
    let c_sum = (cache_dirs as u64).saturating_mul(PROGRESS_UNITS_PER_FILE);
    f_sum.saturating_add(c_sum).max(PROGRESS_UNITS_PER_FILE)
}

fn stream_tree_work_units_est(file_count: usize, total_bytes: u64) -> u64 {
    let byte_u = total_bytes / PROGRESS_BYTE_GRANULARITY;
    (file_count as u64)
        .saturating_mul(PROGRESS_UNITS_PER_FILE)
        .saturating_add(byte_u)
        .saturating_add(byte_u / 8)
        .max(PROGRESS_UNITS_PER_FILE)
}

fn v5_tree_work_units(file_count: usize, cache_dirs: usize) -> u64 {
    let base = (file_count.min(40) as u64).saturating_mul(25);
    let c = (cache_dirs as u64).saturating_mul(PROGRESS_UNITS_PER_FILE);
    base.saturating_add(c).max(PROGRESS_UNITS_PER_FILE)
}

fn effective_work_units(folder_p: &Path, scan: &TreeScan) -> u64 {
    if should_use_v5(folder_p, scan) {
        v5_tree_work_units(scan.files.len(), scan.cache_dirs.len())
    } else {
        stream_tree_work_units(&scan.sizes, scan.cache_dirs.len())
    }
}

#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
}

fn query_phys_memory() -> (u64, u64) {
    let mut st: MemoryStatusEx = unsafe { std::mem::zeroed() };
    st.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
    if unsafe { GlobalMemoryStatusEx(&mut st) } != 0 && st.ull_total_phys > 0 {
        let avail = if st.ull_avail_page_file > 0 {
            st.ull_avail_phys.min(st.ull_avail_page_file)
        } else {
            st.ull_avail_phys
        };
        (avail, st.ull_total_phys)
    } else {
        (2 * 1024 * 1024 * 1024, 8 * 1024 * 1024 * 1024)
    }
}

pub fn available_phys_ram_bytes() -> u64 {
    query_phys_memory().0
}

pub fn cpu_thread_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 32)
}

static ACTIVE_HEAVY_STREAMS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct HeavyStreamGuard;
impl HeavyStreamGuard {
    fn acquire(is_heavy: bool) -> Option<Self> {
        if is_heavy {
            ACTIVE_HEAVY_STREAMS.fetch_add(1, Ordering::Relaxed);
            Some(Self)
        } else {
            None
        }
    }
}
impl Drop for HeavyStreamGuard {
    fn drop(&mut self) {
        ACTIVE_HEAVY_STREAMS.fetch_sub(1, Ordering::Relaxed);
    }
}

fn open_sequential_read(p: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(0x0800_0000) // FILE_FLAG_SEQUENTIAL_SCAN
        .open(p)
}

fn create_stream_writer(
    p: &Path,
    expected_bytes: u64,
    io_buf_bytes: usize,
    not_indexed: bool,
    write_through: bool,
) -> std::io::Result<BufWriter<File>> {
    use std::os::windows::fs::OpenOptionsExt;
    let attr = if not_indexed {
        FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true).attributes(attr);
    // Use FILE_FLAG_WRITE_THROUGH only on large sequential blob/shard writers (never on individual
    // restored user files where Defender + per-file FUA metadata flush slows restore ~2.7x).
    let cap = if write_through && expected_bytes >= 512 * 1024 {
        opts.custom_flags(0x8000_0000); // FILE_FLAG_WRITE_THROUGH
        io_buf_bytes.max(STREAM_CHUNK_SIZE + 1024)
    } else {
        (expected_bytes as usize).clamp(4096, io_buf_bytes)
    };
    let f = opts.open(p)?;
    Ok(BufWriter::with_capacity(cap, f))
}

pub fn system_perf_profile() -> (usize, u64, u64, &'static str) {
    let cores = cpu_thread_count();
    let (avail, tot) = query_phys_memory();
    let avail_mb = avail / (1024 * 1024);
    let tot_mb = tot / (1024 * 1024);
    let tier = if avail >= 1536 * 1024 * 1024 {
        "Adaptive High-RAM NVMe Pipeline (2x WriteThrough / 128 MB Cap)"
    } else if avail >= 900 * 1024 * 1024 {
        "Adaptive Balanced NVMe Pipeline (2x WriteThrough / 64 MB Cap)"
    } else if avail >= 512 * 1024 * 1024 {
        "Critical-RAM Guarded Pipeline (1x WriteThrough / 16 MB Cap)"
    } else {
        "Emergency-RAM Safe Mode (1 Worker / 8 MB Cap)"
    };
    (cores, avail_mb, tot_mb, tier)
}

#[derive(Clone, Copy)]
struct StreamPlan {
    slots: usize,
    crypto_workers: usize,
    io_buf_bytes: usize,
    use_async_writer: bool,
    max_heavy_concurrent: usize,
}

fn smart_stream_plan(total_bytes: u64) -> StreamPlan {
    let cores = cpu_thread_count();
    let avail = available_phys_ram_bytes();
    let max_heavy_concurrent = if avail >= 900 * 1024 * 1024 && cores >= 4 {
        2
    } else {
        1
    };
    if total_bytes <= STREAM_CHUNK_SIZE as u64 {
        return StreamPlan {
            slots: 1,
            crypto_workers: 1,
            io_buf_bytes: (total_bytes as usize).clamp(64 * 1024, STREAM_CHUNK_SIZE),
            use_async_writer: false,
            max_heavy_concurrent,
        };
    }
    if avail < 512 * 1024 * 1024 {
        return StreamPlan {
            slots: 2,
            crypto_workers: 1,
            io_buf_bytes: 512 * 1024,
            use_async_writer: false,
            max_heavy_concurrent: 1,
        };
    }
    let global_ram_cap: usize = if avail < 900 * 1024 * 1024 {
        16 * 1024 * 1024
    } else if avail < 1536 * 1024 * 1024 {
        64 * 1024 * 1024
    } else if avail < 3072 * 1024 * 1024 {
        128 * 1024 * 1024
    } else {
        192 * 1024 * 1024
    };
    let active_heavy = ACTIVE_HEAVY_STREAMS
        .load(Ordering::Relaxed)
        .clamp(1, max_heavy_concurrent);
    let per_stream_ram =
        (global_ram_cap / active_heavy).clamp(8 * 1024 * 1024, 96 * 1024 * 1024);
    let io_buf_bytes = if total_bytes >= 512 * 1024 {
        (4 * 1024 * 1024)
            .min(per_stream_ram / 4)
            .max(STREAM_CHUNK_SIZE + 1024)
    } else {
        (total_bytes as usize).clamp(64 * 1024, STREAM_CHUNK_SIZE)
    };
    let ring_budget = per_stream_ram.saturating_sub(io_buf_bytes);
    let max_slots = if avail < 900 * 1024 * 1024 {
        4
    } else if active_heavy > 1 {
        8
    } else {
        12
    };
    let slots = (ring_budget / (STREAM_CHUNK_SIZE + 28)).clamp(2, max_slots);
    let max_workers = if avail < 900 * 1024 * 1024 { 2 } else { 8 };
    let crypto_workers = ((cores.saturating_sub(1)) / active_heavy).clamp(1, max_workers);
    StreamPlan {
        slots,
        crypto_workers,
        io_buf_bytes,
        use_async_writer: true,
        max_heavy_concurrent,
    }
}

struct PipeChunk {
    chunk_idx: u64,
    nonce: [u8; 12],
    tag: [u8; 16],
    len: usize,
    buf: Vec<u8>,
}

#[derive(Clone, Copy)]
enum PipelineOp<'a> {
    Encrypt { cipher: &'a AesStreamCipher },
    Decrypt { cipher: &'a AesStreamCipher },
}

struct PipeHandle {
    alloc_cap: usize,
    free: Mutex<(Vec<Vec<u8>>, bool)>,
    free_cv: Condvar,
    work: Mutex<(VecDeque<PipeChunk>, bool)>,
    work_cv: Condvar,
    done: Mutex<(BTreeMap<u64, PipeChunk>, bool, Option<String>)>,
    done_cv: Condvar,
    aborted: AtomicBool,
}

impl PipeHandle {
    fn new(slots: usize, alloc_cap: usize) -> Self {
        let mut free_bufs = Vec::with_capacity(slots);
        for _ in 0..slots {
            free_bufs.push(vec![0u8; alloc_cap]);
        }
        Self {
            alloc_cap,
            free: Mutex::new((free_bufs, false)),
            free_cv: Condvar::new(),
            work: Mutex::new((VecDeque::with_capacity(slots), false)),
            work_cv: Condvar::new(),
            done: Mutex::new((BTreeMap::new(), false, None)),
            done_cv: Condvar::new(),
            aborted: AtomicBool::new(false),
        }
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    fn abort(&self, err: String) {
        self.aborted.store(true, Ordering::Release);
        if let Ok(mut d) = self.done.lock() {
            if d.2.is_none() {
                d.2 = Some(err);
            }
            d.1 = true;
            self.done_cv.notify_all();
        }
        if let Ok(mut w) = self.work.lock() {
            w.1 = true;
            self.work_cv.notify_all();
        }
        if let Ok(mut f) = self.free.lock() {
            f.1 = true;
            self.free_cv.notify_all();
        }
    }

    fn pop_free(&self) -> Option<Vec<u8>> {
        let mut g = self.free.lock().ok()?;
        loop {
            if self.is_aborted() || g.1 {
                return None;
            }
            if let Some(mut b) = g.0.pop() {
                if b.len() < self.alloc_cap {
                    b.resize(self.alloc_cap, 0);
                }
                return Some(b);
            }
            g = self.free_cv.wait(g).ok()?;
        }
    }

    fn push_free(&self, mut buf: Vec<u8>, used_bytes: usize) {
        let n = used_bytes.min(buf.len());
        if n > 0 {
            volatile_zero(&mut buf[..n]);
        }
        if let Ok(mut g) = self.free.lock() {
            if g.1 || self.is_aborted() {
                volatile_zero(&mut buf);
                return;
            }
            g.0.push(buf);
            self.free_cv.notify_one();
        } else {
            volatile_zero(&mut buf);
        }
    }

    fn push_work(&self, mut pkt: PipeChunk) -> bool {
        if self.is_aborted() {
            volatile_zero(&mut pkt.buf);
            return false;
        }
        if let Ok(mut g) = self.work.lock() {
            if g.1 || self.is_aborted() {
                volatile_zero(&mut pkt.buf);
                return false;
            }
            g.0.push_back(pkt);
            self.work_cv.notify_one();
            true
        } else {
            volatile_zero(&mut pkt.buf);
            false
        }
    }

    fn finish_producing(&self) {
        if let Ok(mut g) = self.work.lock() {
            g.1 = true;
            self.work_cv.notify_all();
        }
    }

    fn scrub_all(&self) {
        if let Ok(mut f) = self.free.lock() {
            f.1 = true;
            for mut b in f.0.drain(..) {
                volatile_zero(&mut b);
            }
        }
        if let Ok(mut w) = self.work.lock() {
            w.1 = true;
            for mut p in w.0.drain(..) {
                volatile_zero(&mut p.buf);
            }
        }
        if let Ok(mut d) = self.done.lock() {
            d.1 = true;
            for (_, mut p) in std::mem::take(&mut d.0) {
                volatile_zero(&mut p.buf);
            }
        }
    }
}

fn run_chunk_pipeline<P, C>(
    slot_stride: usize,
    slots: usize,
    crypto_workers: usize,
    op: PipelineOp<'_>,
    produce: P,
    mut consume: C,
) -> Result<(), String>
where
    P: FnOnce(&PipeHandle) -> Result<(), String> + Send,
    C: FnMut(&PipeChunk) -> Result<(), String>,
{
    let is_encrypt = matches!(op, PipelineOp::Encrypt { .. });
    let alloc_cap = slot_stride.saturating_add(if is_encrypt { 28 } else { 0 });
    let pipe = PipeHandle::new(slots.max(2), alloc_cap.max(32));
    let remaining_workers = AtomicUsize::new(crypto_workers.max(1));

    let res = std::thread::scope(|sc| {
        let mut workers = Vec::with_capacity(crypto_workers.max(1));
        for _ in 0..crypto_workers.max(1) {
            let p_ref = &pipe;
            let rem_ref = &remaining_workers;
            workers.push(sc.spawn(move || {
                loop {
                    let next_pkt = {
                        let Ok(mut g) = p_ref.work.lock() else {
                            break;
                        };
                        loop {
                            if p_ref.is_aborted() {
                                break None;
                            }
                            if let Some(item) = g.0.pop_front() {
                                break Some(item);
                            }
                            if g.1 {
                                break None;
                            }
                            let Ok(ng) = p_ref.work_cv.wait(g) else {
                                break None;
                            };
                            g = ng;
                        }
                    };
                    let Some(mut pkt) = next_pkt else {
                        break;
                    };
                    let aad = pkt.chunk_idx.to_le_bytes();
                    let crypto_res = match op {
                        PipelineOp::Encrypt { cipher } => {
                            cipher
                                .seal_in_place(&pkt.nonce, &aad, &mut pkt.buf[12..12 + pkt.len])
                                .map(|tag| {
                                    pkt.buf[..12].copy_from_slice(&pkt.nonce);
                                    pkt.buf[12 + pkt.len..12 + pkt.len + 16].copy_from_slice(&tag);
                                    pkt.tag = tag;
                                })
                        }
                        PipelineOp::Decrypt { cipher } => {
                            cipher.open_in_place(&pkt.nonce, &aad, &mut pkt.buf[..pkt.len], &pkt.tag)
                        }
                    };
                    if let Err(e) = crypto_res {
                        volatile_zero(&mut pkt.buf);
                        p_ref.abort(e);
                        break;
                    }
                    if let Ok(mut dg) = p_ref.done.lock() {
                        if p_ref.is_aborted() {
                            volatile_zero(&mut pkt.buf);
                            break;
                        }
                        dg.0.insert(pkt.chunk_idx, pkt);
                        p_ref.done_cv.notify_one();
                    } else {
                        volatile_zero(&mut pkt.buf);
                        break;
                    }
                }
                if rem_ref.fetch_sub(1, Ordering::AcqRel) == 1 {
                    if let Ok(mut dg) = p_ref.done.lock() {
                        dg.1 = true;
                        p_ref.done_cv.notify_all();
                    }
                }
            }));
        }

        let p_prod = &pipe;
        let prod_handle = sc.spawn(move || {
            if let Err(e) = produce(p_prod) {
                p_prod.abort(e);
            }
            p_prod.finish_producing();
        });

        let mut next_idx = 0u64;
        let mut cons_res: Result<(), String> = Ok(());
        loop {
            let pkt_opt = {
                let Ok(mut dg) = pipe.done.lock() else {
                    cons_res = Err("pipeline lock poisoned".into());
                    break;
                };
                loop {
                    if let Some(e) = dg.2.take() {
                        cons_res = Err(e);
                        break None;
                    }
                    if pipe.is_aborted() {
                        break None;
                    }
                    if let Some(pkt) = dg.0.remove(&next_idx) {
                        break Some(pkt);
                    }
                    if dg.1 {
                        break None;
                    }
                    let Ok(ng) = pipe.done_cv.wait(dg) else {
                        cons_res = Err("pipeline condvar failed".into());
                        break None;
                    };
                    dg = ng;
                }
            };
            let Some(pkt) = pkt_opt else {
                break;
            };
            let used = if is_encrypt { 12 + pkt.len + 16 } else { pkt.len };
            if let Err(e) = consume(&pkt) {
                pipe.push_free(pkt.buf, used);
                pipe.abort(e.clone());
                cons_res = Err(e);
                break;
            }
            pipe.push_free(pkt.buf, used);
            next_idx = next_idx.saturating_add(1);
        }

        let prod_join = prod_handle.join();
        for wh in workers {
            if wh.join().is_err() && cons_res.is_ok() {
                cons_res = Err("crypto worker panicked".into());
            }
        }
        if prod_join.is_err() && cons_res.is_ok() {
            cons_res = Err("reader thread panicked".into());
        }
        if cons_res.is_ok() {
            if let Ok(mut dg) = pipe.done.lock() {
                if let Some(e) = dg.2.take() {
                    cons_res = Err(e);
                }
            }
        }
        pipe.scrub_all();
        cons_res
    });
    res
}

enum PrefetchItem {
    Inline(Vec<u8>),
    Handle(File),
}

struct FileStreamMeter<'a> {
    sizes: &'a [u64],
    cum_pre_sync: Vec<u64>,
    sync_total: u64,
    cur_file: usize,
    cur_file_bytes: u64,
    units_reported: u64,
    files_reported: u64,
}

impl<'a> FileStreamMeter<'a> {
    fn new(sizes: &'a [u64]) -> Self {
        let mut cum_pre_sync = Vec::with_capacity(sizes.len());
        let mut acc = 0u64;
        let mut full_acc = 0u64;
        for &sz in sizes {
            acc = acc.saturating_add(stream_file_pre_sync_units(sz));
            full_acc = full_acc.saturating_add(stream_file_work_units(sz));
            cum_pre_sync.push(acc);
        }
        let sync_total = acc.saturating_add(full_acc.saturating_sub(acc) / 2);
        Self {
            sizes,
            cum_pre_sync,
            sync_total,
            cur_file: 0,
            cur_file_bytes: 0,
            units_reported: 0,
            files_reported: 0,
        }
    }

    fn emit_zero_files(&mut self, sink: ProgressSink<'_>) {
        while self.cur_file < self.sizes.len() && self.sizes[self.cur_file] == 0 {
            self.cur_file += 1;
            self.files_reported += 1;
            sink.add_files(1);
        }
    }

    fn advance_bytes(&mut self, mut bytes: u64, sink: ProgressSink<'_>) {
        self.emit_zero_files(sink);
        while bytes > 0 && self.cur_file < self.sizes.len() {
            let fsz = self.sizes[self.cur_file];
            let rem_in_file = fsz.saturating_sub(self.cur_file_bytes);
            let take = bytes.min(rem_in_file);
            self.cur_file_bytes = self.cur_file_bytes.saturating_add(take);
            bytes -= take;
            if self.cur_file_bytes >= fsz {
                self.cur_file += 1;
                self.cur_file_bytes = 0;
                self.files_reported += 1;
                sink.add_files(1);
                self.emit_zero_files(sink);
            }
        }
        let prev_cum = if self.cur_file == 0 {
            0
        } else {
            self.cum_pre_sync
                .get(self.cur_file - 1)
                .copied()
                .unwrap_or_else(|| *self.cum_pre_sync.last().unwrap_or(&0))
        };
        let mut target = prev_cum;
        if self.cur_file < self.sizes.len() {
            let fsz = self.sizes[self.cur_file].max(1);
            let file_units = stream_file_pre_sync_units(fsz);
            target = target.saturating_add(
                (self.cur_file_bytes.saturating_mul(file_units)) / fsz,
            );
        }
        let delta = target.saturating_sub(self.units_reported);
        if delta > 0 {
            self.units_reported = target;
            sink.add_work(delta);
        }
    }

    fn finish_with_sync(&mut self, sink: ProgressSink<'_>) -> u64 {
        let delta = self.sync_total.saturating_sub(self.units_reported);
        if delta > 0 {
            self.units_reported = self.sync_total;
            sink.add_work(delta);
        }
        let rem_files = (self.sizes.len() as u64).saturating_sub(self.files_reported);
        if rem_files > 0 {
            self.files_reported += rem_files;
            sink.add_files(rem_files);
        }
        self.units_reported
    }
}

/// Streams `[files]` sequentially into `[nonce || ct || tag]` frames using a RAM-budgeted
/// persistent multi-worker AES-GCM pipeline with coalesced continuous NVMe writes.
fn stream_files_encrypted_double_buffered(
    file_paths: &[&Path],
    file_sizes: &[u64],
    total_bytes: u64,
    mut out_w: BufWriter<File>,
    cipher: &AesStreamCipher,
    base_nonce: &[u8; 12],
    sink: ProgressSink<'_>,
) -> Result<u64, String> {
    if total_bytes == 0 {
        out_w.flush().map_err(|e| e.to_string())?;
        let inner = out_w.into_inner().map_err(|e| e.to_string())?;
        inner.sync_all().map_err(|e| format!("sync sealed blob: {e}"))?;
        let mut meter = FileStreamMeter::new(file_sizes);
        meter.emit_zero_files(sink);
        return Ok(meter.finish_with_sync(sink));
    }

    let _heavy_guard = HeavyStreamGuard::acquire(total_bytes >= 128 * 1024 * 1024);
    let plan = smart_stream_plan(total_bytes);
    let max_file_sz = file_sizes.iter().copied().max().unwrap_or(0);
    let slot_stride = (max_file_sz as usize).clamp(1, STREAM_CHUNK_SIZE);

    if !plan.use_async_writer || total_bytes <= STREAM_CHUNK_SIZE as u64 {
        let mut pkt = vec![0u8; slot_stride + 28];
        let mut chunk_idx = 0u64;
        let mut meter = FileStreamMeter::new(file_sizes);
        meter.emit_zero_files(sink);

        for (&full, &expected_sz) in file_paths.iter().zip(file_sizes.iter()) {
            let mut f = open_sequential_read(full).map_err(|e| format!("open {}: {e}", full.display()))?;
            let mut rem = expected_sz;
            while rem > 0 {
                let want = (rem as usize).min(slot_stride);
                f.read_exact(&mut pkt[12..12 + want])
                    .map_err(|e| format!("read {}: {e}", full.display()))?;
                let nonce = xor_chunk_nonce(base_nonce, chunk_idx);
                let aad = chunk_idx.to_le_bytes();
                let tag = cipher.seal_in_place(&nonce, &aad, &mut pkt[12..12 + want])?;
                pkt[..12].copy_from_slice(&nonce);
                pkt[12 + want..12 + want + 16].copy_from_slice(&tag);
                out_w.write_all(&pkt[..12 + want + 16]).map_err(|e| e.to_string())?;
                meter.advance_bytes(want as u64, sink);
                rem -= want as u64;
                chunk_idx = chunk_idx.saturating_add(1);
            }
        }
        volatile_zero(&mut pkt);
        out_w.flush().map_err(|e| e.to_string())?;
        let inner = out_w.into_inner().map_err(|e| e.to_string())?;
        inner.sync_all().map_err(|e| format!("sync sealed blob: {e}"))?;
        return Ok(meter.finish_with_sync(sink));
    }

    let mut meter = FileStreamMeter::new(file_sizes);
    meter.emit_zero_files(sink);
    let pipe_res = run_chunk_pipeline(
        slot_stride,
        plan.slots,
        plan.crypto_workers,
        PipelineOp::Encrypt { cipher },
        |pipe| {
            let mut chunk_idx = 0u64;
            let push_from_reader = |src: &mut dyn Read, sz: u64, path: &Path, c_idx: &mut u64| -> Result<(), String> {
                let mut rem = sz;
                while rem > 0 {
                    let want = (rem as usize).min(slot_stride);
                    let Some(mut buf) = pipe.pop_free() else {
                        return Ok(());
                    };
                    if let Err(e) = src.read_exact(&mut buf[12..12 + want]) {
                        volatile_zero(&mut buf[..12 + want]);
                        return Err(format!("read {}: {e}", path.display()));
                    }
                    let pkt = PipeChunk {
                        chunk_idx: *c_idx,
                        nonce: xor_chunk_nonce(base_nonce, *c_idx),
                        tag: [0u8; 16],
                        len: want,
                        buf,
                    };
                    if !pipe.push_work(pkt) {
                        return Ok(());
                    }
                    rem -= want as u64;
                    *c_idx = c_idx.saturating_add(1);
                }
                Ok(())
            };

            if file_paths.len() < 24 {
                for (&full, &expected_sz) in file_paths.iter().zip(file_sizes.iter()) {
                    if pipe.is_aborted() {
                        break;
                    }
                    if expected_sz == 0 {
                        continue;
                    }
                    let mut f = open_sequential_read(full)
                        .map_err(|e| format!("open {}: {e}", full.display()))?;
                    push_from_reader(&mut f, expected_sz, full, &mut chunk_idx)?;
                }
                return Ok(());
            }

            // Strictly bounded parallel pre-reader for small-file opens (`PREFETCH_WINDOW = 16`)
            const WIN: usize = 16;
            struct PrefetchState {
                claimed: usize,
                consumed: usize,
                ring: Vec<Option<Result<PrefetchItem, String>>>,
                aborted: bool,
            }
            let st = Mutex::new(PrefetchState {
                claimed: 0,
                consumed: 0,
                ring: (0..WIN).map(|_| None).collect(),
                aborted: false,
            });
            let cv_space = Condvar::new();
            let cv_ready = Condvar::new();
            let pf_workers = if file_paths.len() >= 64 { 3 } else { 2 };

            std::thread::scope(|pf_sc| {
                let mut pf_handles = Vec::with_capacity(pf_workers);
                for _ in 0..pf_workers {
                    let st_ref = &st;
                    let sp_ref = &cv_space;
                    let rd_ref = &cv_ready;
                    pf_handles.push(pf_sc.spawn(move || loop {
                        let idx = {
                            let Ok(mut g) = st_ref.lock() else { break };
                            loop {
                                if g.aborted || pipe.is_aborted() || g.claimed >= file_paths.len() {
                                    break None;
                                }
                                if g.claimed - g.consumed < WIN {
                                    let i = g.claimed;
                                    g.claimed += 1;
                                    break Some(i);
                                }
                                let Ok(ng) = sp_ref.wait(g) else { break None };
                                g = ng;
                            }
                        };
                        let Some(i) = idx else { break };
                        let sz = file_sizes[i];
                        let full = file_paths[i];
                        let item_res = if sz == 0 {
                            Ok(PrefetchItem::Inline(Vec::new()))
                        } else if sz <= 256 * 1024 {
                            open_sequential_read(full)
                                .and_then(|mut f| {
                                    let mut v = vec![0u8; sz as usize];
                                    f.read_exact(&mut v)?;
                                    Ok(PrefetchItem::Inline(v))
                                })
                                .map_err(|e| format!("read {}: {e}", full.display()))
                        } else {
                            open_sequential_read(full)
                                .map(PrefetchItem::Handle)
                                .map_err(|e| format!("open {}: {e}", full.display()))
                        };
                        if let Ok(mut g) = st_ref.lock() {
                            g.ring[i % WIN] = Some(item_res);
                            rd_ref.notify_one();
                        }
                    }));
                }

                let mut res: Result<(), String> = Ok(());
                for i in 0..file_paths.len() {
                    if pipe.is_aborted() {
                        break;
                    }
                    let item_res = {
                        let Ok(mut g) = st.lock() else {
                            res = Err("prefetch lock failed".into());
                            break;
                        };
                        loop {
                            if pipe.is_aborted() {
                                break Err(String::new());
                            }
                            if let Some(slot) = g.ring[i % WIN].take() {
                                g.consumed += 1;
                                cv_space.notify_all();
                                break slot;
                            }
                            let Ok(ng) = cv_ready.wait(g) else {
                                break Err("prefetch wait failed".into());
                            };
                            g = ng;
                        }
                    };
                    match item_res {
                        Ok(PrefetchItem::Inline(mut bytes)) => {
                            let sz = bytes.len();
                            if sz > 0 {
                                let mut slice: &[u8] = &bytes;
                                let r = push_from_reader(&mut slice, sz as u64, file_paths[i], &mut chunk_idx);
                                volatile_zero(&mut bytes);
                                if let Err(e) = r {
                                    res = Err(e);
                                    break;
                                }
                            }
                        }
                        Ok(PrefetchItem::Handle(mut f)) => {
                            if let Err(e) = push_from_reader(&mut f, file_sizes[i], file_paths[i], &mut chunk_idx) {
                                res = Err(e);
                                break;
                            }
                        }
                        Err(e) => {
                            if !e.is_empty() {
                                res = Err(e);
                            }
                            break;
                        }
                    }
                }
                if let Ok(mut g) = st.lock() {
                    g.aborted = true;
                    for slot in &mut g.ring {
                        if let Some(Ok(PrefetchItem::Inline(mut v))) = slot.take() {
                            volatile_zero(&mut v);
                        }
                    }
                    cv_space.notify_all();
                    cv_ready.notify_all();
                }
                for h in pf_handles {
                    let _ = h.join();
                }
                res
            })
        },
        |pkt| {
            out_w
                .write_all(&pkt.buf[..12 + pkt.len + 16])
                .map_err(|e| e.to_string())?;
            meter.advance_bytes(pkt.len as u64, sink);
            Ok(())
        },
    );
    pipe_res?;
    out_w.flush().map_err(|e| e.to_string())?;
    let inner = out_w.into_inner().map_err(|e| e.to_string())?;
    inner.sync_all().map_err(|e| format!("sync sealed blob: {e}"))?;
    Ok(meter.finish_with_sync(sink))
}

fn parallel_wipe_files_progress(
    files: &[&Path],
    sizes: &[u64],
    sink: ProgressSink<'_>,
    reported_so_far: u64,
    total_units: u64,
) -> Result<(), String> {
    let wipe_pool = total_units.saturating_sub(reported_so_far);
    if files.is_empty() {
        sink.add_work(wipe_pool);
        return Ok(());
    }
    let total_cnt = files.len() as u64;
    let workers = cpu_thread_count().min(8).min(files.len()).max(1);
    let wiped_cnt = AtomicU64::new(0);
    let wiped_rep = AtomicU64::new(0);

    let push_progress = || {
        if wipe_pool == 0 {
            return;
        }
        let prev = wiped_cnt.fetch_add(1, Ordering::Relaxed) + 1;
        let target = (prev.saturating_mul(wipe_pool)) / total_cnt;
        let mut cur = wiped_rep.load(Ordering::Relaxed);
        while target > cur {
            if wiped_rep
                .compare_exchange_weak(cur, target, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                sink.add_work(target - cur);
                break;
            }
            cur = wiped_rep.load(Ordering::Relaxed);
        }
    };

    if workers <= 1 || files.len() <= 2 {
        for (&full, &sz) in files.iter().zip(sizes.iter()) {
            fast_wipe_and_delete(full, sz)?;
            push_progress();
        }
    } else {
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
        std::thread::scope(|sc| {
            for _ in 0..workers {
                sc.spawn(|| loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(false) {
                        break;
                    }
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= files.len() {
                        break;
                    }
                    if let Err(e) = fast_wipe_and_delete(files[i], sizes[i]) {
                        if let Ok(mut g) = first_err.lock() {
                            if g.is_none() {
                                *g = Some(e);
                            }
                        }
                        break;
                    }
                    push_progress();
                });
            }
        });
        if let Some(err) = first_err.into_inner().ok().flatten() {
            return Err(err);
        }
    }

    let final_rem = wipe_pool.saturating_sub(wiped_rep.load(Ordering::Relaxed));
    sink.add_work(final_rem);
    Ok(())
}

/// Runs heterogeneous items concurrently with lightweight/V5 items unblocked across `2..=6`
/// workers and heavy NVMe AES streams gated cleanly to the hardware peak (`max_heavy_concurrent`).
fn smart_parallel_map<T, R, F>(items: Vec<(T, bool)>, f: &F) -> Vec<Result<R, String>>
where
    T: Send,
    R: Send,
    F: Fn(T) -> Result<R, String> + Sync,
{
    let n = items.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        let (item, _) = items.into_iter().next().unwrap();
        return vec![f(item)];
    }

    let mut ordered: Vec<(usize, bool, std::sync::Mutex<Option<T>>)> = Vec::with_capacity(n);
    let mut heavy_list: Vec<(usize, bool, std::sync::Mutex<Option<T>>)> = Vec::new();
    for (orig_i, (val, is_heavy)) in items.into_iter().enumerate() {
        if is_heavy {
            heavy_list.push((orig_i, true, std::sync::Mutex::new(Some(val))));
        } else {
            ordered.push((orig_i, false, std::sync::Mutex::new(Some(val))));
        }
    }
    ordered.extend(heavy_list);

    let out: Vec<std::sync::Mutex<Option<Result<R, String>>>> =
        (0..n).map(|_| std::sync::Mutex::new(None)).collect();

    let max_heavy = smart_stream_plan(V5_THRESHOLD_BYTES * 2).max_heavy_concurrent;
    let heavy_gate = (Mutex::new(0usize), Condvar::new());
    struct HeavyGateGuard<'a>(&'a (Mutex<usize>, Condvar));
    impl<'a> Drop for HeavyGateGuard<'a> {
        fn drop(&mut self) {
            if let Ok(mut g) = self.0 .0.lock() {
                *g = g.saturating_sub(1);
                self.0 .1.notify_one();
            }
        }
    }

    let workers = cpu_thread_count().clamp(2, 6).min(n).max(1);
    let next_k = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..workers {
            sc.spawn(|| loop {
                let k = next_k.fetch_add(1, Ordering::Relaxed);
                if k >= n {
                    break;
                }
                let (orig_i, is_heavy, ref slot_mtx) = ordered[k];
                if let Some(v) = slot_mtx.lock().unwrap().take() {
                    let _heavy_slot = if is_heavy {
                        let mut g = heavy_gate.0.lock().unwrap();
                        while *g >= max_heavy {
                            g = heavy_gate.1.wait(g).unwrap();
                        }
                        *g += 1;
                        drop(g);
                        Some(HeavyGateGuard(&heavy_gate))
                    } else {
                        None
                    };
                    let res = f(v);
                    *out[orig_i].lock().unwrap() = Some(res);
                }
            });
        }
    });

    out.into_iter()
        .map(|m| {
            m.into_inner()
                .ok()
                .flatten()
                .unwrap_or_else(|| Err("worker missing result".into()))
        })
        .collect()
}

fn xor_chunk_nonce(base: &[u8; 12], idx: u64) -> [u8; 12] {
    let mut n = *base;
    let ib = idx.wrapping_add(1).to_le_bytes();
    for i in 0..8 {
        n[4 + i] ^= ib[i];
    }
    n
}

fn clear_readonly_attr(p: &Path) {
    let w = wide_str(p);
    unsafe {
        let cur = GetFileAttributesW(w.as_ptr());
        if cur != u32::MAX && (cur & FILE_ATTRIBUTE_READONLY) != 0 {
            SetFileAttributesW(w.as_ptr(), (cur & !FILE_ATTRIBUTE_READONLY) | FILE_ATTRIBUTE_NORMAL);
        }
    }
}

fn v2_len_mask(folder_key: &[u8; 32], nonce0: &[u8; 12]) -> u32 {
    let mut h = Sha256::new();
    h.update(b"FLOCK-V2-LEN");
    h.update(folder_key);
    h.update(nonce0);
    let d = h.finalize();
    u32::from_le_bytes([d[0], d[1], d[2], d[3]])
}

fn v3_wrap_key(shared: &[u8; 32], eph_pub: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"FLOCK-V3-WRAP");
    h.update(shared);
    h.update(eph_pub);
    h.finalize().into()
}

fn create_subdirs_parallel(root: &Path, dirs: &[String]) -> Result<(), String> {
    if dirs.is_empty() {
        return Ok(());
    }
    let mut by_depth: BTreeMap<usize, Vec<PathBuf>> = BTreeMap::new();
    for d in dirs {
        let depth = d.bytes().filter(|&b| b == b'/' || b == b'\\').count();
        by_depth.entry(depth).or_default().push(root.join(d.replace('/', "\\")));
    }
    let max_workers = cpu_thread_count().clamp(2, 8);
    for (_, level) in by_depth {
        if level.len() < 16 {
            for dp in level {
                fs::create_dir_all(&dp).map_err(|e| e.to_string())?;
            }
        } else {
            let workers = max_workers.min(level.len());
            let idx = AtomicUsize::new(0);
            let first_err: Mutex<Option<String>> = Mutex::new(None);
            std::thread::scope(|sc| {
                for _ in 0..workers {
                    let iref = &idx;
                    let lref = &level;
                    let eref = &first_err;
                    sc.spawn(move || loop {
                        if eref.lock().map(|g| g.is_some()).unwrap_or(false) {
                            break;
                        }
                        let i = iref.fetch_add(1, Ordering::Relaxed);
                        if i >= lref.len() {
                            break;
                        }
                        let dp = &lref[i];
                        if let Err(e) = fs::create_dir_all(dp) {
                            if let Ok(mut g) = eref.lock() {
                                if g.is_none() {
                                    *g = Some(e.to_string());
                                }
                            }
                            break;
                        }
                    });
                }
            });
            if let Some(e) = first_err.into_inner().ok().flatten() {
                return Err(e);
            }
        }
    }
    Ok(())
}

fn cleanup_empty_subdirs(folder_p: &Path, dirs: &[String]) {
    let mut by_depth: BTreeMap<usize, Vec<PathBuf>> = BTreeMap::new();
    for d in dirs {
        let depth = d.bytes().filter(|&b| b == b'/' || b == b'\\').count();
        by_depth.entry(depth).or_default().push(folder_p.join(d.replace('/', "\\")));
    }
    let rm_one = |sub: &Path| {
        if let Ok(rd) = fs::read_dir(sub) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if should_skip_os_junk(&name) {
                    let jp = ent.path();
                    clear_readonly_attr(&jp);
                    let _ = fs::remove_file(&jp);
                }
            }
        }
        clear_readonly_attr(sub);
        let _ = fs::remove_dir(sub);
    };
    let max_workers = cpu_thread_count().clamp(2, 8);
    for (_, level) in by_depth.into_iter().rev() {
        if level.len() < 16 {
            for sub in level {
                rm_one(&sub);
            }
        } else {
            let workers = max_workers.min(level.len());
            let idx = AtomicUsize::new(0);
            std::thread::scope(|sc| {
                for _ in 0..workers {
                    let iref = &idx;
                    let lref = &level;
                    sc.spawn(move || loop {
                        let i = iref.fetch_add(1, Ordering::Relaxed);
                        if i >= lref.len() {
                            break;
                        }
                        rm_one(&lref[i]);
                    });
                }
            });
        }
    }
}

#[cfg(test)]
fn seal_v4_instant(
    folder_p: &Path,
    scan: &TreeScan,
    blob_path: &Path,
    q_dir: &Path,
    stream_key: &[u8; 32],
    prefix: &[u8],
    done_bytes: Option<&AtomicU64>,
) -> Result<(), String> {
    prepare_clean_quarantine_dir(q_dir, blob_path)?;
    fs::create_dir_all(q_dir).map_err(|e| format!("create quarantine dir: {e}"))?;
    set_win32_attrs(
        q_dir,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    );

    // Phase 1: Atomic MFT moves into hidden quarantine dir with complete rollback guarantee.
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(scan.files.len());
    for (idx, (_, src)) in scan.files.iter().enumerate() {
        clear_readonly_attr(src);
        let dst = q_dir.join(format!("{idx}.b"));
        if let Err(e) = fs::rename(src, &dst) {
            for (d_back, orig) in moved.into_iter().rev() {
                if let Some(p) = orig.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let _ = fs::rename(&d_back, &orig);
            }
            let _ = fs::remove_dir_all(q_dir);
            return Err(format!("close open app using {} before locking: {e}", src.display()));
        }
        moved.push((dst, src.clone()));
    }

    // Phase 2: Multi-core parallel 64 KiB header encryption inside quarantine dir.
    let mut base_nonce = [0u8; 12];
    if let Err(e) = csprng_fill(&mut base_nonce) {
        for (d_back, orig) in moved.into_iter().rev() {
            let _ = fs::rename(&d_back, &orig);
        }
        let _ = fs::remove_dir_all(q_dir);
        return Err(e);
    }

    let cipher = AesStreamCipher::new(stream_key)?;
    let n_files = moved.len();

    // Crash-safety pre-journal: record key-wrapped (base_nonce + dirs + id->rel/size) BEFORE mutating any file headers.
    let jrn_path = blob_path.with_extension("jrn");
    {
        let mut jrn_plain = Vec::with_capacity(256 + n_files * 36);
        jrn_plain.extend_from_slice(&base_nonce);
        jrn_plain.extend_from_slice(&(scan.dirs.len() as u32).to_le_bytes());
        for d in &scan.dirs {
            let db = d.as_bytes();
            let dl = u16::try_from(db.len()).map_err(|_| "directory path too long".to_string())?;
            jrn_plain.extend_from_slice(&dl.to_le_bytes());
            jrn_plain.extend_from_slice(db);
        }
        jrn_plain.extend_from_slice(&(n_files as u32).to_le_bytes());
        for (id, ((rel, _), &sz)) in scan.files.iter().zip(scan.sizes.iter()).enumerate() {
            let rb = rel.as_bytes();
            let rl = u16::try_from(rb.len()).map_err(|_| "file path too long".to_string())?;
            jrn_plain.extend_from_slice(&(id as u32).to_le_bytes());
            jrn_plain.extend_from_slice(&rl.to_le_bytes());
            jrn_plain.extend_from_slice(rb);
            jrn_plain.extend_from_slice(&sz.to_le_bytes());
        }
        let (jn, jct) = aes_gcm_seal(stream_key, b"FLKJ4", &jrn_plain)?;
        volatile_zero(&mut jrn_plain);
        let jlen = (jct.len() as u32) ^ v2_len_mask(stream_key, &jn);
        let mut jb = Vec::with_capacity(prefix.len() + 22 + jct.len());
        jb.extend_from_slice(prefix);
        jb.extend_from_slice(b"FLKJ4");
        jb.extend_from_slice(&jn);
        jb.extend_from_slice(&jlen.to_le_bytes());
        jb.extend_from_slice(&jct);
        let _ = fs::write(&jrn_path, &jb);
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(n_files.max(1));
    let chunk_size = (n_files + workers - 1) / workers;
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let mut encrypted_records: Vec<(usize, u32, [u8; 16])> = Vec::with_capacity(n_files);

    std::thread::scope(|sc| {
        let mut handles = Vec::with_capacity(workers);
        let q_ref = q_dir;
        let cipher_ref = &cipher;
        let sizes_ref = &scan.sizes;
        let err_ref = &first_err;

        for w in 0..workers {
            let start = w * chunk_size;
            if start >= n_files {
                break;
            }
            let end = ((w + 1) * chunk_size).min(n_files);
            handles.push(sc.spawn(move || -> Vec<(usize, u32, [u8; 16])> {
                let mut local = Vec::with_capacity(end - start);
                let mut hdr_buf = vec![0u8; V4_HDR_LEN];
                for id in start..end {
                    let sz = sizes_ref[id];
                    let hlen = sz.min(V4_HDR_LEN as u64) as usize;
                    if hlen > 0 {
                        let fp = q_ref.join(format!("{id}.b"));
                        let res = (|| -> Result<[u8; 16], String> {
                            let mut f = OpenOptions::new()
                                .read(true)
                                .write(true)
                                .open(&fp)
                                .map_err(|e| format!("header open {}: {e}", fp.display()))?;
                            f.read_exact(&mut hdr_buf[..hlen])
                                .map_err(|e| format!("header read: {e}"))?;
                            let nonce_i = xor_chunk_nonce(&base_nonce, id as u64);
                            let aad = (id as u32).to_le_bytes();
                            let tag = cipher_ref.seal_in_place(&nonce_i, &aad, &mut hdr_buf[..hlen])?;
                            f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                            f.write_all(&hdr_buf[..hlen]).map_err(|e| e.to_string())?;
                            Ok(tag)
                        })();
                        match res {
                            Ok(tag) => {
                                local.push((id, hlen as u32, tag));
                                if let Some(d) = done_bytes {
                                    d.fetch_add(85, Ordering::Relaxed);
                                }
                            }
                            Err(e) => {
                                if let Ok(mut g) = err_ref.lock() {
                                    if g.is_none() {
                                        *g = Some(e);
                                    }
                                }
                                break;
                            }
                        }
                    } else {
                        local.push((id, 0, [0u8; 16]));
                        if let Some(d) = done_bytes {
                            d.fetch_add(85, Ordering::Relaxed);
                        }
                    }
                }
                volatile_zero(&mut hdr_buf);
                local
            }));
        }
        for h in handles {
            if let Ok(mut part) = h.join() {
                encrypted_records.append(&mut part);
            }
        }
    });

    if let Some(err) = first_err.into_inner().ok().flatten() {
        // Safe rollback: decrypt any partial headers we sealed & move files back!
        let mut hbuf = vec![0u8; V4_HDR_LEN];
        for (id, hlen, tag) in encrypted_records {
            if hlen > 0 {
                let fp = q_dir.join(format!("{id}.b"));
                if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(&fp) {
                    let hl = hlen as usize;
                    if f.read_exact(&mut hbuf[..hl]).is_ok() {
                        let nonce_i = xor_chunk_nonce(&base_nonce, id as u64);
                        let aad = (id as u32).to_le_bytes();
                        if cipher.open_in_place(&nonce_i, &aad, &mut hbuf[..hl], &tag).is_ok()
                            && f.seek(SeekFrom::Start(0)).is_ok()
                        {
                            let _ = f.write_all(&hbuf[..hl]);
                        }
                    }
                }
            }
        }
        volatile_zero(&mut hbuf);
        for (d_back, orig) in moved.into_iter().rev() {
            let _ = fs::rename(&d_back, &orig);
        }
        let _ = fs::remove_file(&jrn_path);
        let _ = fs::remove_dir_all(q_dir);
        return Err(err);
    }

    encrypted_records.sort_unstable_by_key(|x| x.0);

    let mut manifest = Vec::with_capacity(256 + n_files * 48);
    manifest.extend_from_slice(&base_nonce);
    manifest.extend_from_slice(&(scan.dirs.len() as u32).to_le_bytes());
    for d in &scan.dirs {
        let db = d.as_bytes();
        let dl = u16::try_from(db.len()).map_err(|_| "directory path too long".to_string())?;
        manifest.extend_from_slice(&dl.to_le_bytes());
        manifest.extend_from_slice(db);
    }
    manifest.extend_from_slice(&(n_files as u32).to_le_bytes());
    for (id, hlen, tag) in &encrypted_records {
        let rb = scan.files[*id].0.as_bytes();
        let rl = u16::try_from(rb.len()).map_err(|_| "file path too long".to_string())?;
        manifest.extend_from_slice(&(*id as u32).to_le_bytes());
        manifest.extend_from_slice(&rl.to_le_bytes());
        manifest.extend_from_slice(rb);
        manifest.extend_from_slice(&scan.sizes[*id].to_le_bytes());
        manifest.extend_from_slice(&hlen.to_le_bytes());
        manifest.extend_from_slice(tag);
    }

    let (m_nonce, m_ct) = aes_gcm_seal(stream_key, b"FLKS4", &manifest)?;
    volatile_zero(&mut manifest);
    let masked_len = (m_ct.len() as u32) ^ v2_len_mask(stream_key, &m_nonce);

    let tmp_blob = unique_tmp_path(blob_path, "tmp");
    let mut tmp_guard = TmpFileGuard::new(tmp_blob.clone());
    {
        let out_f = File::create(&tmp_blob).map_err(|e| format!("create v4 blob: {e}"))?;
        let mut w = BufWriter::with_capacity(512 * 1024, out_f);
        if !prefix.is_empty() {
            w.write_all(prefix).map_err(|e| e.to_string())?;
        }
        w.write_all(b"FLKV4").map_err(|e| e.to_string())?;
        w.write_all(&m_nonce).map_err(|e| e.to_string())?;
        w.write_all(&masked_len.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&m_ct).map_err(|e| e.to_string())?;
        w.flush().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp_blob, blob_path).map_err(|e| format!("swap v4 blob: {e}"))?;
    tmp_guard.disarm();
    let _ = fs::remove_file(&jrn_path);

    cleanup_empty_subdirs(folder_p, &scan.dirs);
    purge_recent_folder_shortcut(folder_p);
    install_padlock_icon(folder_p);
    if !overlay_config_enabled() {
        apply_ntfs_deny(folder_p);
    }
    notify_explorer_dir(folder_p);
    if let Some(d) = done_bytes {
        let tail = if n_files == 0 { PROGRESS_UNITS_PER_FILE } else { (n_files as u64) * 15 };
        d.fetch_add(tail, Ordering::Relaxed);
    }
    Ok(())
}

fn rollback_hybrid_caches(moved: Vec<(PathBuf, PathBuf)>, q_dir: &Path, wipe_q_dir: bool) -> Option<String> {
    strip_ntfs_deny_always(q_dir);
    let mut failed: Vec<String> = Vec::new();
    for (d_back, orig) in moved.into_iter().rev() {
        if let Err(e) = fs::rename(&d_back, &orig) {
            failed.push(format!("{} -> {} ({e})", d_back.display(), orig.display()));
        }
    }
    if failed.is_empty() {
        let _ = remove_empty_dirs_bottom_up(&q_dir.join("hc"));
        if wipe_q_dir {
            let _ = remove_empty_dirs_bottom_up(q_dir);
        }
        None
    } else {
        Some(format!("cache rollback failed for {}", failed.join(", ")))
    }
}

fn seal_hybrid_caches(
    q_dir: &Path,
    blob_path: &Path,
    cache_dirs: &[(String, PathBuf)],
    stream_key: &[u8; 32],
    wipe_q_dir: bool,
    sink: ProgressSink<'_>,
) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    if wipe_q_dir {
        prepare_clean_quarantine_dir(q_dir, blob_path)?;
    }
    let hc_dir = q_dir.join("hc");
    fs::create_dir_all(&hc_dir).map_err(|e| format!("create hybrid cache vault: {e}"))?;
    set_win32_attrs(
        q_dir,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    );
    set_win32_attrs(
        &hc_dir,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    );

    let mut plain = Vec::with_capacity(16 + cache_dirs.len() * 48);
    plain.extend_from_slice(&(cache_dirs.len() as u32).to_le_bytes());
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(cache_dirs.len());
    for (idx, (rel, src)) in cache_dirs.iter().enumerate() {
        let rb = rel.as_bytes();
        let rl = match u16::try_from(rb.len()) {
            Ok(v) => v,
            Err(_) => {
                let mut msg = "cache directory path too long".to_string();
                if let Some(rb_err) = rollback_hybrid_caches(moved, q_dir, wipe_q_dir) {
                    msg = format!("{msg}; {rb_err}");
                }
                return Err(msg);
            }
        };
        plain.extend_from_slice(&rl.to_le_bytes());
        plain.extend_from_slice(rb);
        let dst = hc_dir.join(idx.to_string());
        if let Err(e) = fs::rename(src, &dst) {
            let mut msg = format!("close open app using {} before locking: {e}", src.display());
            if let Some(rb_err) = rollback_hybrid_caches(moved, q_dir, wipe_q_dir) {
                msg = format!("{msg}; {rb_err}");
            }
            return Err(msg);
        }
        moved.push((dst, src.clone()));
        sink.add_work(75);
    }

    let seal_res = aes_gcm_seal(stream_key, b"FLKHC1", &plain);
    volatile_zero(&mut plain);
    let (nonce, ct) = match seal_res {
        Ok(v) => v,
        Err(e) => {
            let mut msg = e;
            if let Some(rb_err) = rollback_hybrid_caches(moved, q_dir, wipe_q_dir) {
                msg = format!("{msg}; {rb_err}");
            }
            return Err(msg);
        }
    };
    let manifest_path = q_dir.join("caches.hc");
    let manifest_tmp = unique_tmp_path(&manifest_path, "tmp");
    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&manifest_tmp).map_err(|e| format!("create cache manifest: {e}"))?;
        f.write_all(b"HC01").map_err(|e| e.to_string())?;
        f.write_all(&nonce).map_err(|e| e.to_string())?;
        f.write_all(&ct).map_err(|e| e.to_string())?;
        f.flush().map_err(|e| e.to_string())?;
        drop(f);
        fs::rename(&manifest_tmp, &manifest_path).map_err(|e| format!("commit cache manifest: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&manifest_tmp);
        let mut msg = e;
        if let Some(rb_err) = rollback_hybrid_caches(moved, q_dir, wipe_q_dir) {
            msg = format!("{msg}; {rb_err}");
        }
        return Err(msg);
    }
    apply_ntfs_deny_non_recursive(q_dir);
    sink.add_work((cache_dirs.len() as u64).saturating_mul(25));
    Ok(moved)
}

fn hybrid_cache_reserved_units(q_dir: &Path) -> u64 {
    if !q_dir.join("caches.hc").is_file() {
        return 0;
    }
    let hc_dir = q_dir.join("hc");
    let cnt = (0usize..256)
        .take_while(|i| hc_dir.join(i.to_string()).exists())
        .count();
    (cnt.max(1) as u64).saturating_mul(PROGRESS_UNITS_PER_FILE)
}

fn restore_hybrid_caches(
    folder_p: &Path,
    q_dir: &Path,
    stream_key: &[u8; 32],
    reserved_budget: u64,
    sink: ProgressSink<'_>,
    collisions: &RestoreCollisionLog,
) -> Result<usize, String> {
    let manifest_path = q_dir.join("caches.hc");
    if !manifest_path.is_file() {
        return Ok(0);
    }
    strip_ntfs_deny_always(q_dir);
    let raw = fs::read(&manifest_path).map_err(|e| format!("read cache manifest: {e}"))?;
    if raw.len() < 32 || &raw[..4] != b"HC01" {
        return Err("corrupted hybrid cache manifest".into());
    }
    let nonce: [u8; 12] = raw[4..16].try_into().unwrap();
    let plain = aes_gcm_open_pinned(stream_key, &nonce, b"FLKHC1", &raw[16..])?;
    let buf = plain.as_slice();
    if buf.len() < 4 {
        return Err("truncated hybrid cache manifest".into());
    }
    let count = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let hc_dir = q_dir.join("hc");
    let mut rels = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 2 > buf.len() {
            return Err("corrupted hybrid cache entry header".into());
        }
        let rl = u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + rl > buf.len() {
            return Err("corrupted hybrid cache entry path".into());
        }
        let rel = std::str::from_utf8(&buf[pos..pos + rl])
            .map_err(|_| "bad utf8 cache rel")?
            .to_string();
        pos += rl;
        if rel.is_empty() || rel.contains("..") || rel.starts_with('/') || rel.starts_with('\\') || rel.contains(':') {
            return Err("unsafe path inside hybrid cache manifest".into());
        }
        rels.push(rel);
    }
    let n_c = rels.len().max(1) as u64;
    let budget = if reserved_budget > 0 {
        reserved_budget
    } else {
        n_c.saturating_mul(PROGRESS_UNITS_PER_FILE)
    };
    let mut rep = 0u64;
    for (idx, rel) in rels.iter().enumerate() {
        let src = hc_dir.join(idx.to_string());
        if path_entry_exists_no_follow(&src) {
            if is_reparse_point(&src) {
                return Err(format!(
                    "refusing to restore reparse-point hybrid cache {}",
                    src.display()
                ));
            }
            let dst = folder_p.join(rel.replace('/', "\\"));
            if let Some(par) = dst.parent() {
                fs::create_dir_all(par).map_err(|e| format!("create cache parent {}: {e}", par.display()))?;
            }
            merge_dir_back(&src, &dst, collisions)?;
        }
        let target_u = (((idx as u64) + 1).saturating_mul(budget)) / n_c;
        let delta = target_u.saturating_sub(rep);
        if delta > 0 {
            rep = target_u;
            sink.add_work(delta);
        }
    }
    let rem = budget.saturating_sub(rep);
    sink.add_work(rem);
    let _ = fs::remove_file(&manifest_path);
    remove_empty_dirs_bottom_up(q_dir)?;
    Ok(count)
}

fn preflight_write_check(files: &[(String, PathBuf)]) -> Result<(), String> {
    if files.len() >= 16 {
        let workers = cpu_thread_count().clamp(2, 8).min(files.len());
        let chunk_sz = (files.len() + workers - 1) / workers;
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|sc| {
            for chunk in files.chunks(chunk_sz.max(1)) {
                let err_ref = &first_err;
                sc.spawn(move || {
                    for (_, full) in chunk {
                        if err_ref.lock().map(|g| g.is_some()).unwrap_or(false) {
                            return;
                        }
                        clear_readonly_attr(full);
                        if let Err(e) = OpenOptions::new().write(true).open(full) {
                            if let Ok(mut g) = err_ref.lock() {
                                if g.is_none() {
                                    *g = Some(format!(
                                        "close open app using {} before locking: {e}",
                                        full.display()
                                    ));
                                }
                            }
                            return;
                        }
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().unwrap_or(None) {
            return Err(e);
        }
    } else {
        for (_, full) in files {
            clear_readonly_attr(full);
            OpenOptions::new()
                .write(true)
                .open(full)
                .map_err(|e| format!("close open app using {} before locking: {e}", full.display()))?;
        }
    }
    Ok(())
}

struct AtomicPoolProgress {
    done: AtomicU64,
    rep: AtomicU64,
    target: u64,
    pool_units: u64,
}

impl AtomicPoolProgress {
    fn new(target: u64, pool_units: u64) -> Self {
        Self {
            done: AtomicU64::new(0),
            rep: AtomicU64::new(0),
            target: target.max(1),
            pool_units,
        }
    }

    fn advance(&self, delta_done: u64, sink: ProgressSink<'_>) {
        if delta_done == 0 || self.pool_units == 0 {
            return;
        }
        let now = self.done.fetch_add(delta_done, Ordering::Relaxed) + delta_done;
        let target_u = (now.min(self.target).saturating_mul(self.pool_units)) / self.target;
        let mut cur = self.rep.load(Ordering::Relaxed);
        while target_u > cur {
            if self
                .rep
                .compare_exchange_weak(cur, target_u, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                sink.add_work(target_u - cur);
                break;
            }
            cur = self.rep.load(Ordering::Relaxed);
        }
    }

    fn finish(&self, sink: ProgressSink<'_>) -> u64 {
        let cur = self.rep.swap(self.pool_units, Ordering::Relaxed);
        let rem = self.pool_units.saturating_sub(cur);
        sink.add_work(rem);
        self.pool_units
    }
}

fn stream_seal_folder_tree_fast(
    folder_p: &Path,
    scan: &TreeScan,
    blob_path: &Path,
    q_dir: &Path,
    stream_key: &[u8; 32],
    prefix: &[u8],
    sink: ProgressSink<'_>,
) -> Result<(), String> {
    let file_count = scan.files.len() as u32;
    let mut meta = Vec::with_capacity(128 + scan.files.len() * 32);
    meta.extend_from_slice(&(scan.dirs.len() as u32).to_le_bytes());
    for d in &scan.dirs {
        let b = d.as_bytes();
        let len = u16::try_from(b.len()).map_err(|_| "directory path too long".to_string())?;
        meta.extend_from_slice(&len.to_le_bytes());
        meta.extend_from_slice(b);
    }
    meta.extend_from_slice(&file_count.to_le_bytes());
    for ((rel, _), &sz) in scan.files.iter().zip(scan.sizes.iter()) {
        let rb = rel.as_bytes();
        let rlen = u16::try_from(rb.len()).map_err(|_| "file path too long".to_string())?;
        meta.extend_from_slice(&rlen.to_le_bytes());
        meta.extend_from_slice(rb);
        meta.extend_from_slice(&sz.to_le_bytes());
    }

    let (nonce0, meta_ct) = aes_gcm_seal(stream_key, b"FLKS2", &meta)?;
    volatile_zero(&mut meta);
    let masked_len = (meta_ct.len() as u32) ^ v2_len_mask(stream_key, &nonce0);

    preflight_write_check(&scan.files)?;

    let mut base_nonce = [0u8; 12];
    csprng_fill(&mut base_nonce)?;

    let tmp_blob = unique_tmp_path(blob_path, "tmp");
    let mut tmp_guard = TmpFileGuard::new(tmp_blob.clone());
    {
        let plan = smart_stream_plan(scan.total_bytes);
        let mut w = create_stream_writer(&tmp_blob, scan.total_bytes, plan.io_buf_bytes, true, true)
            .map_err(|e| format!("create sealed blob: {e}"))?;
        if !prefix.is_empty() {
            w.write_all(prefix).map_err(|e| e.to_string())?;
        }
        w.write_all(&nonce0).map_err(|e| e.to_string())?;
        w.write_all(&masked_len.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&meta_ct).map_err(|e| e.to_string())?;

        let stream_cipher = AesStreamCipher::new(stream_key)?;
        let file_refs: Vec<&Path> = scan.files.iter().map(|(_, full)| full.as_path()).collect();
        let file_units: u64 = scan.sizes.iter().map(|&s| stream_file_work_units(s)).sum();
        let reported = if file_refs.is_empty() {
            w.flush().map_err(|e| e.to_string())?;
            drop(w);
            0
        } else {
            stream_files_encrypted_double_buffered(
                &file_refs,
                &scan.sizes,
                scan.total_bytes,
                w,
                &stream_cipher,
                &base_nonce,
                sink,
            )?
        };

        let moved_caches = if !scan.cache_dirs.is_empty() {
            seal_hybrid_caches(q_dir, blob_path, &scan.cache_dirs, stream_key, true, sink)?
        } else {
            Vec::new()
        };

        if let Err(e) = fs::rename(&tmp_blob, blob_path) {
            let mut msg = format!("swap sealed blob: {e}");
            if !moved_caches.is_empty() {
                if let Some(rb_err) = rollback_hybrid_caches(moved_caches, q_dir, true) {
                    msg = format!("{msg}; {rb_err}");
                }
            }
            return Err(msg);
        }
        tmp_guard.disarm();

        if !file_refs.is_empty() {
            parallel_wipe_files_progress(&file_refs, &scan.sizes, sink, reported, file_units)?;
        } else if scan.cache_dirs.is_empty() {
            sink.add_work(PROGRESS_UNITS_PER_FILE);
        }
    }
    cleanup_empty_subdirs(folder_p, &scan.dirs);

    purge_recent_folder_shortcut(folder_p);
    install_padlock_icon(folder_p);
    if !overlay_config_enabled() {
        apply_ntfs_deny(folder_p);
    }
    notify_explorer_dir(folder_p);
    Ok(())
}

fn merge_dir_back(
    src: &Path,
    dst: &Path,
    collisions: &RestoreCollisionLog,
) -> Result<(), String> {
    if is_reparse_point(src) {
        return Err(format!(
            "refusing to merge reparse point from quarantine: {}",
            src.display()
        ));
    }
    let target_dir = ensure_non_colliding_dir_target(dst, Some(collisions))?;
    if !path_entry_exists_no_follow(&target_dir) {
        if win32_move_no_replace(src, &target_dir).is_ok() {
            return Ok(());
        }
    }
    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("create dir {}: {e}", target_dir.display()))?;
    let rd = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    let mut entries = Vec::new();
    for ent_res in rd {
        entries.push(ent_res.map_err(|e| format!("dir entry in {}: {e}", src.display()))?);
    }
    let move_one = |ent: &fs::DirEntry| -> Result<(), String> {
        let sp = ent.path();
        if is_reparse_point(&sp) {
            return Err(format!(
                "refusing to move reparse point from quarantine: {}",
                sp.display()
            ));
        }
        let dp = target_dir.join(ent.file_name());
        let meta = fs::symlink_metadata(&sp)
            .map_err(|e| format!("stat {}: {e}", sp.display()))?;
        if is_link_reparse_point_with_attrs(&sp, meta.file_attributes()) {
            return Err(format!(
                "refusing to move reparse point from quarantine: {}",
                sp.display()
            ));
        }
        if meta.is_dir() {
            merge_dir_back(&sp, &dp, collisions)?;
        } else {
            move_file_non_colliding(&sp, &dp, Some(collisions))?;
        }
        Ok(())
    };
    if entries.len() < 16 {
        for ent in &entries {
            move_one(ent)?;
        }
    } else {
        let workers = cpu_thread_count().clamp(2, 8).min(entries.len());
        let idx = AtomicUsize::new(0);
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|sc| {
            for _ in 0..workers {
                let iref = &idx;
                let eref = &entries;
                let err_m = &first_err;
                sc.spawn(move || loop {
                    if err_m.lock().map(|g| g.is_some()).unwrap_or(false) {
                        break;
                    }
                    let i = iref.fetch_add(1, Ordering::Relaxed);
                    if i >= eref.len() {
                        break;
                    }
                    if let Err(e) = move_one(&eref[i]) {
                        if let Ok(mut g) = err_m.lock() {
                            if g.is_none() {
                                *g = Some(e);
                            }
                        }
                        break;
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().ok().flatten() {
            return Err(e);
        }
    }
    clear_readonly_attr(src);
    fs::remove_dir(src).map_err(|e| format!("remove empty dir {}: {e}", src.display()))?;
    Ok(())
}


/// DPAPI breadcrumb naming the source folder while a V5 lock is in flight.
const V5_ORIGIN_FILE: &str = "origin.bin";

fn write_v5_origin(q_dir: &Path, folder: &Path) -> Result<(), String> {
    let enc = dpapi_protect(folder.to_string_lossy().as_bytes())
        .ok_or_else(|| "dpapi_protect failed for v5 origin".to_string())?;
    write_synced(&q_dir.join(V5_ORIGIN_FILE), &enc).map_err(|e| format!("write v5 origin: {e}"))
}

fn remove_v5_origin(q_dir: &Path) {
    let _ = fs::remove_file(q_dir.join(V5_ORIGIN_FILE));
}

fn read_v5_origin(q_dir: &Path) -> Option<String> {
    let enc = fs::read(q_dir.join(V5_ORIGIN_FILE)).ok()?;
    let plain = dpapi_unprotect(&enc)?;
    Some(String::from_utf8_lossy(&plain).into_owned())
}

/// Undo a V5 lock that died between moving files and committing `<slug>.dat`.
/// Never overwrites: if a name reappeared in the folder, both copies are kept.
fn recover_v5_quarantine(folder_p: &Path, q_dir: &Path, blob_path: &Path) -> Result<bool, String> {
    let tree_dir = q_dir.join("tree");
    if blob_path.exists()
        || is_reparse_point(q_dir)
        || is_reparse_point(&tree_dir)
        || !tree_dir.is_dir()
        || q_dir.join("caches.hc").exists()
    {
        return Ok(false);
    }
    if is_reparse_point(folder_p) {
        return Err(format!("refusing to recover into reparse point {}", folder_p.display()));
    }
    strip_ntfs_deny_always(q_dir);
    strip_ntfs_deny(folder_p);
    fs::create_dir_all(folder_p).map_err(|e| format!("create {}: {e}", folder_p.display()))?;
    let collisions = RestoreCollisionLog::default();
    for ent_res in fs::read_dir(&tree_dir).map_err(|e| format!("read v5 vault tree: {e}"))? {
        let ent = ent_res.map_err(|e| format!("read v5 vault tree entry: {e}"))?;
        let sp = ent.path();
        let dp = folder_p.join(ent.file_name());
        let meta = fs::symlink_metadata(&sp).map_err(|e| format!("stat {}: {e}", sp.display()))?;
        if meta.is_dir() {
            merge_dir_back(&sp, &dp, &collisions)?;
        } else {
            move_file_non_colliding(&sp, &dp, Some(&collisions))?;
        }
    }
    record_restore_collisions(&collisions);
    remove_v5_origin(q_dir);
    remove_empty_dirs_bottom_up(q_dir)?;
    notify_explorer_dir(folder_p);
    Ok(true)
}

/// Startup sweep for interrupted V5 locks. Call only while holding the single-instance mutex.
/// A sealed (`S|`) entry is touched only when the breadcrumb proves its lock never committed.
pub fn recover_interrupted_v5_locks() -> usize {
    let mut folders: Vec<String> = list_guard_dpapi_entries()
        .into_iter()
        .filter(|(sealed, _)| !*sealed)
        .map(|(_, p)| p)
        .collect();
    // A first-ever lock is not in guard.dpapi yet; only the breadcrumb names its folder.
    if let Ok(rd) = fs::read_dir(sealed_dir()) {
        for ent in rd.flatten() {
            let q = ent.path();
            if let Some(p) = read_v5_origin(&q) {
                if quarantine_dir_for_slug(&folder_slug(&p)) == q {
                    folders.push(p);
                }
            }
        }
    }
    let mut recovered = 0;
    for p in folders {
        let slug = folder_slug(&p);
        let blob = sealed_dir().join(format!("{slug}.dat"));
        // On error the files stay in quarantine and the next lock attempt reports it.
        if let Ok(true) = recover_v5_quarantine(Path::new(&p), &quarantine_dir_for_slug(&slug), &blob) {
            recovered += 1;
        }
    }
    recovered
}

fn rollback_v5_move(moved: Vec<(PathBuf, PathBuf)>, q_dir: &Path) -> Option<String> {
    let mut failed: Vec<String> = Vec::new();
    for (d_back, orig) in moved.into_iter().rev() {
        if let Err(e) = fs::rename(&d_back, &orig) {
            failed.push(format!("{} -> {} ({e})", d_back.display(), orig.display()));
        }
    }
    if failed.is_empty() {
        remove_v5_origin(q_dir);
    }
    let _ = remove_empty_dirs_bottom_up(q_dir);
    if failed.is_empty() {
        None
    } else {
        Some(format!("rollback failed for {}", failed.join(", ")))
    }
}

/// O(1) Tree Vault (`FLKV5`) for very large folders: renames top-level entries into a hidden,
/// non-indexed quarantine tree without opening each file.
fn seal_v5_instant(
    folder_p: &Path,
    scan: &TreeScan,
    blob_path: &Path,
    q_dir: &Path,
    stream_key: &[u8; 32],
    prefix: &[u8],
    sink: ProgressSink<'_>,
) -> Result<(), String> {
    ensure_no_unsafe_reparse_recursive(folder_p)?;
    prepare_clean_quarantine_dir(q_dir, blob_path)?;

    remove_padlock_icon(folder_p);
    let rd = fs::read_dir(folder_p).map_err(|e| format!("read folder root: {e}"))?;
    let mut top_items = Vec::new();
    for ent_res in rd {
        let ent = ent_res.map_err(|e| format!("read folder root entry: {e}"))?;
        let name = ent.file_name().to_string_lossy().to_string();
        let p = ent.path();
        if is_reparse_point(&p) {
            return Err(format!(
                "refusing to quarantine symlink or junction inside folder: {}",
                p.display()
            ));
        }
        if should_skip_os_junk(&name) {
            clear_readonly_attr(&p);
            let _ = fs::remove_file(&p);
            continue;
        }
        top_items.push((name, p));
    }

    let tree_dir = q_dir.join("tree");
    fs::create_dir_all(&tree_dir).map_err(|e| format!("create v5 vault dir: {e}"))?;
    set_win32_attrs(
        q_dir,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    );
    set_win32_attrs(
        &tree_dir,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    );

    // Durable before the first rename, so a crash mid-move can be undone at next start.
    if let Err(e) = write_v5_origin(q_dir, folder_p) {
        let _ = remove_empty_dirs_bottom_up(q_dir);
        return Err(e);
    }

    let total_budget = v5_tree_work_units(scan.files.len(), scan.cache_dirs.len());
    let move_budget = (total_budget.saturating_mul(85)) / 100;
    let total_top = top_items.len().max(1) as u64;
    let mut work_rep = 0u64;

    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(top_items.len());
    for (idx, (name, src)) in top_items.into_iter().enumerate() {
        if is_reparse_point(&src) {
            let mut msg = format!(
                "refusing to quarantine symlink or junction inside folder: {}",
                src.display()
            );
            if let Some(rb_err) = rollback_v5_move(moved, q_dir) {
                msg = format!("{msg}; {rb_err}");
            }
            return Err(msg);
        }
        let dst = tree_dir.join(&name);
        if let Err(e) = fs::rename(&src, &dst) {
            let mut msg = format!("close open app using {} before locking: {e}", src.display());
            if let Some(rb_err) = rollback_v5_move(moved, q_dir) {
                msg = format!("{msg}; {rb_err}");
            }
            return Err(msg);
        }
        moved.push((dst, src));
        let target_u = (((idx as u64) + 1).saturating_mul(move_budget)) / total_top;
        let delta = target_u.saturating_sub(work_rep);
        if delta > 0 {
            work_rep = target_u;
            sink.add_work(delta);
        }
    }

    let commit_res: Result<(), String> = (|| {
        let clean_path = folder_p.to_string_lossy().trim_start_matches(r"\\?\").to_string();
        let pb = clean_path.as_bytes();
        let pl = u16::try_from(pb.len()).map_err(|_| "folder path too long".to_string())?;
        let mut manifest = Vec::with_capacity(64 + pb.len());
        manifest.extend_from_slice(&pl.to_le_bytes());
        manifest.extend_from_slice(pb);
        manifest.extend_from_slice(&(scan.files.len() as u32).to_le_bytes());
        manifest.extend_from_slice(&scan.total_bytes.to_le_bytes());
        manifest.extend_from_slice(&unix_now().to_le_bytes());

        let (m_nonce, m_ct) = aes_gcm_seal(stream_key, b"FLKS5", &manifest)?;
        volatile_zero(&mut manifest);
        let masked_len = (m_ct.len() as u32) ^ v2_len_mask(stream_key, &m_nonce);

        let tmp_blob = unique_tmp_path(blob_path, "tmp");
        let mut tmp_guard = TmpFileGuard::new(tmp_blob.clone());
        {
            let out_f = File::create(&tmp_blob).map_err(|e| format!("create v5 blob: {e}"))?;
            let mut w = BufWriter::with_capacity(64 * 1024, out_f);
            if !prefix.is_empty() {
                w.write_all(prefix).map_err(|e| e.to_string())?;
            }
            w.write_all(b"FLKV5").map_err(|e| e.to_string())?;
            w.write_all(&m_nonce).map_err(|e| e.to_string())?;
            w.write_all(&masked_len.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&m_ct).map_err(|e| e.to_string())?;
            w.flush().map_err(|e| e.to_string())?;
            w.get_ref().sync_all().map_err(|e| format!("sync v5 blob: {e}"))?;
        }
        fs::rename(&tmp_blob, blob_path).map_err(|e| format!("swap v5 blob: {e}"))?;
        tmp_guard.disarm();
        Ok(())
    })();
    if let Err(e) = commit_res {
        let mut msg = e;
        if let Some(rb_err) = rollback_v5_move(moved, q_dir) {
            msg = format!("{msg}; {rb_err}");
        }
        return Err(msg);
    }

    remove_v5_origin(q_dir);

    let blob_step = (total_budget.saturating_mul(8)) / 100;
    if blob_step > 0 {
        let add = blob_step.min(total_budget.saturating_sub(work_rep));
        work_rep = work_rep.saturating_add(add);
        sink.add_work(add);
    }

    apply_ntfs_deny_non_recursive(q_dir);
    let tail = total_budget.saturating_sub(work_rep);
    sink.add_work(tail);
    sink.add_files(scan.files.len() as u64);

    purge_recent_folder_shortcut(folder_p);
    install_padlock_icon(folder_p);
    if !overlay_config_enabled() {
        apply_ntfs_deny(folder_p);
    }
    notify_explorer_dir(folder_p);
    Ok(())
}

/// Multi-Lane Parallel AES-256-GCM Encrypted Vault (`FLKV6`):
/// Shards `< 16 MiB` files across `4..=8` balanced independent lanes (`WRITE_THROUGH` coalesced)
/// so Open + Read + AES-GCM + Write + Wipe + Restore run in parallel across cores and Defender hooks,
/// while streaming `>= 16 MiB` files through the persistent multi-worker `run_chunk_pipeline`.
fn seal_v6_parallel(
    folder_p: &Path,
    scan: &TreeScan,
    blob_path: &Path,
    q_dir: &Path,
    stream_key: &[u8; 32],
    prefix: &[u8],
    sink: ProgressSink<'_>,
) -> Result<(), String> {
    preflight_write_check(&scan.files)?;
    prepare_clean_quarantine_dir(q_dir, blob_path)?;
    let sh_dir = q_dir.join("sh");
    fs::create_dir_all(&sh_dir).map_err(|e| format!("create v6 shard dir: {e}"))?;
    set_win32_attrs(
        q_dir,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    );
    set_win32_attrs(
        &sh_dir,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    );

    let avail = available_phys_ram_bytes();
    let cores = cpu_thread_count();
    let max_lanes = if avail < 768 * 1024 * 1024 {
        4
    } else if avail < 1536 * 1024 * 1024 {
        6
    } else {
        8
    };

    const BIG_FILE_THRESHOLD: u64 = 16 * 1024 * 1024;
    const LPT_FILE_IO_COST: u64 = 1024 * 1024;
    const V6_FILE_WEIGHT: u64 = PROGRESS_UNITS_PER_FILE * PROGRESS_BYTE_GRANULARITY;
    let mut small_indices: Vec<usize> = Vec::new();
    let mut big_indices: Vec<usize> = Vec::new();
    for (idx, &sz) in scan.sizes.iter().enumerate() {
        if sz >= BIG_FILE_THRESHOLD {
            big_indices.push(idx);
        } else {
            small_indices.push(idx);
        }
    }

    let small_shards: usize = if small_indices.is_empty() {
        0
    } else {
        cores.clamp(4, max_lanes).min(small_indices.len())
    };

    // Assign each file its deterministic unique global chunk base + shard_id via IOPS+size balanced LPT
    let mut shard_files: Vec<Vec<usize>> = vec![Vec::new(); small_shards];
    let mut shard_bytes: Vec<u64> = vec![0u64; small_shards];
    let mut shard_cost: Vec<u64> = vec![0u64; small_shards];
    let mut shard_ids: Vec<u16> = vec![0u16; scan.files.len()];

    if small_shards > 0 {
        small_indices.sort_by(|&a, &b| scan.sizes[b].cmp(&scan.sizes[a]));
        for &idx in &small_indices {
            let mut best_s = 0usize;
            for s in 1..small_shards {
                if shard_cost[s] < shard_cost[best_s] {
                    best_s = s;
                }
            }
            shard_files[best_s].push(idx);
            let sz = scan.sizes[idx];
            shard_bytes[best_s] = shard_bytes[best_s].saturating_add(sz);
            shard_cost[best_s] = shard_cost[best_s].saturating_add(sz).saturating_add(LPT_FILE_IO_COST);
            shard_ids[idx] = best_s as u16;
        }
        // Interleave head/tail inside each shard so big & small file I/O spreads smoothly across time
        for list in &mut shard_files {
            if list.len() > 2 {
                let mut interleaved = Vec::with_capacity(list.len());
                let (mut l, mut r) = (0usize, list.len() - 1);
                while l <= r {
                    interleaved.push(list[l]);
                    if l < r {
                        interleaved.push(list[r]);
                    }
                    l += 1;
                    if r == 0 {
                        break;
                    }
                    r -= 1;
                }
                *list = interleaved;
            }
        }
    }
    for &idx in &big_indices {
        shard_ids[idx] = u16::MAX;
    }

    let mut chunk_bases: Vec<u64> = vec![0u64; scan.files.len()];
    let mut next_chunk = 0u64;
    for s in 0..small_shards {
        for &idx in &shard_files[s] {
            chunk_bases[idx] = next_chunk;
            let sz = scan.sizes[idx];
            let chunks = if sz == 0 {
                0
            } else {
                (sz + STREAM_CHUNK_SIZE as u64 - 1) / STREAM_CHUNK_SIZE as u64
            };
            next_chunk = next_chunk.saturating_add(chunks);
        }
    }
    for &idx in &big_indices {
        chunk_bases[idx] = next_chunk;
        let sz = scan.sizes[idx];
        let chunks = (sz + STREAM_CHUNK_SIZE as u64 - 1) / STREAM_CHUNK_SIZE as u64;
        next_chunk = next_chunk.saturating_add(chunks);
    }

    let mut base_nonce = [0u8; 12];
    if let Err(e) = csprng_fill(&mut base_nonce) {
        let _ = fs::remove_dir_all(q_dir);
        return Err(e);
    }
    let cipher = match AesStreamCipher::new(stream_key) {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_dir_all(q_dir);
            return Err(e);
        }
    };

    let file_units: u64 = scan.sizes.iter().map(|&s| stream_file_work_units(s)).sum();
    let encrypt_pool = (file_units.saturating_mul(54)) / 100;
    let total_data_target = scan
        .total_bytes
        .saturating_add((scan.files.len() as u64).saturating_mul(V6_FILE_WEIGHT));
    let enc_prog = AtomicPoolProgress::new(total_data_target, encrypt_pool);

    // Phase 1: Multi-lane parallel encryption of small/medium shards
    let small_res: Result<(), String> = if small_shards > 0 {
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|sc| {
            for s in 0..small_shards {
                let s_files = &shard_files[s];
                let s_bytes = shard_bytes[s];
                let sh_ref = &sh_dir;
                let bases_ref = &chunk_bases;
                let cipher_ref = &cipher;
                let enc_ref = &enc_prog;
                let err_ref = &first_err;
                let bn = base_nonce;
                sc.spawn(move || {
                    let work_fn = || -> Result<(), String> {
                        let tmp_p = sh_ref.join(format!("{s}.s.tmp"));
                        let dst_p = sh_ref.join(format!("{s}.s"));
                        let max_sz = s_files
                            .iter()
                            .map(|&i| scan.sizes[i])
                            .max()
                            .unwrap_or(0)
                            .min(STREAM_CHUNK_SIZE as u64) as usize;
                        let mut pkt = vec![0u8; max_sz.max(1) + 28];
                        let buf_cap = (s_bytes as usize).clamp(64 * 1024, 2 * 1024 * 1024);
                        let mut w = create_stream_writer(&tmp_p, s_bytes, buf_cap, true, true)
                            .map_err(|e| format!("create v6 shard {s}: {e}"))?;

                        for &idx in s_files {
                            if err_ref.lock().map(|g| g.is_some()).unwrap_or(false) {
                                volatile_zero(&mut pkt);
                                return Ok(());
                            }
                            let sz = scan.sizes[idx];
                            if sz == 0 {
                                enc_ref.advance(V6_FILE_WEIGHT, sink);
                                continue;
                            }
                            let full = &scan.files[idx].1;
                            let mut f = open_sequential_read(full)
                                .map_err(|e| format!("open {}: {e}", full.display()))?;
                            let mut rem = sz;
                            let mut c_idx = bases_ref[idx];
                            while rem > 0 {
                                let want = (rem as usize).min(STREAM_CHUNK_SIZE);
                                f.read_exact(&mut pkt[12..12 + want])
                                    .map_err(|e| format!("read {}: {e}", full.display()))?;
                                let nonce = xor_chunk_nonce(&bn, c_idx);
                                let aad = c_idx.to_le_bytes();
                                let tag = cipher_ref.seal_in_place(&nonce, &aad, &mut pkt[12..12 + want])?;
                                pkt[..12].copy_from_slice(&nonce);
                                pkt[12 + want..12 + want + 16].copy_from_slice(&tag);
                                w.write_all(&pkt[..12 + want + 16]).map_err(|e| e.to_string())?;
                                enc_ref.advance(want as u64, sink);
                                rem -= want as u64;
                                c_idx = c_idx.saturating_add(1);
                            }
                            enc_ref.advance(V6_FILE_WEIGHT, sink);
                        }
                        volatile_zero(&mut pkt);
                        w.flush().map_err(|e| e.to_string())?;
                        w.into_inner()
                            .map_err(|e| e.to_string())?
                            .sync_all()
                            .map_err(|e| format!("sync v6 shard {s}: {e}"))?;
                        fs::rename(&tmp_p, &dst_p).map_err(|e| format!("commit v6 shard {s}: {e}"))?;
                        Ok(())
                    };
                    if let Err(e) = work_fn() {
                        if let Ok(mut g) = err_ref.lock() {
                            if g.is_none() {
                                *g = Some(e);
                            }
                        }
                    }
                });
            }
        });
        match first_err.into_inner().unwrap_or(None) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    } else {
        Ok(())
    };
    if let Err(e) = small_res {
        let _ = fs::remove_dir_all(q_dir);
        return Err(e);
    }

    // Phase 2: Any >= 16 MiB files stream through persistent multi-worker run_chunk_pipeline
    // (chunk_idx uses seq_i for pipeline ordering/AAD; nonce derives from unique chunk_bases).
    let has_big = !big_indices.is_empty();
    if has_big {
        let big_bytes: u64 = big_indices.iter().map(|&i| scan.sizes[i]).sum();
        let res_big = (|| -> Result<(), String> {
            let _heavy_guard = HeavyStreamGuard::acquire(big_bytes >= 128 * 1024 * 1024);
            let plan = smart_stream_plan(big_bytes);
            let tmp_p = sh_dir.join("big.s.tmp");
            let dst_p = sh_dir.join("big.s");
            let mut w = create_stream_writer(&tmp_p, big_bytes, plan.io_buf_bytes, true, true)
                .map_err(|e| format!("create v6 big shard: {e}"))?;

            let mut seq_to_chunk: Vec<u64> = Vec::new();
            for &idx in &big_indices {
                let sz = scan.sizes[idx];
                let chunks = (sz + STREAM_CHUNK_SIZE as u64 - 1) / STREAM_CHUNK_SIZE as u64;
                for loc in 0..chunks {
                    seq_to_chunk.push(chunk_bases[idx].saturating_add(loc));
                }
            }
            let seq_ref = &seq_to_chunk;
            let big_ref = &big_indices;
            run_chunk_pipeline(
                STREAM_CHUNK_SIZE,
                plan.slots,
                plan.crypto_workers,
                PipelineOp::Encrypt { cipher: &cipher },
                |pipe| {
                    let mut seq_i = 0usize;
                    for &idx in big_ref {
                        let full = &scan.files[idx].1;
                        let mut f = open_sequential_read(full)
                            .map_err(|e| format!("open {}: {e}", full.display()))?;
                        let mut rem = scan.sizes[idx];
                        while rem > 0 {
                            let want = (rem as usize).min(STREAM_CHUNK_SIZE);
                            let Some(mut buf) = pipe.pop_free() else {
                                return Ok(());
                            };
                            if let Err(e) = f.read_exact(&mut buf[12..12 + want]) {
                                volatile_zero(&mut buf[..12 + want]);
                                return Err(format!("read {}: {e}", full.display()));
                            }
                            let actual_cidx = seq_ref[seq_i];
                            let pkt = PipeChunk {
                                chunk_idx: seq_i as u64,
                                nonce: xor_chunk_nonce(&base_nonce, actual_cidx),
                                tag: [0u8; 16],
                                len: want,
                                buf,
                            };
                            if !pipe.push_work(pkt) {
                                return Ok(());
                            }
                            rem -= want as u64;
                            seq_i += 1;
                        }
                    }
                    Ok(())
                },
                |pkt| {
                    w.write_all(&pkt.buf[..12 + pkt.len + 16])
                        .map_err(|e| e.to_string())?;
                    enc_prog.advance(pkt.len as u64, sink);
                    Ok(())
                },
            )?;
            enc_prog.advance((big_indices.len() as u64).saturating_mul(V6_FILE_WEIGHT), sink);
            w.flush().map_err(|e| e.to_string())?;
            w.into_inner()
                .map_err(|e| e.to_string())?
                .sync_all()
                .map_err(|e| format!("sync v6 big shard: {e}"))?;
            fs::rename(&tmp_p, &dst_p).map_err(|e| format!("commit v6 big shard: {e}"))?;
            Ok(())
        })();
        if let Err(e) = res_big {
            let _ = fs::remove_dir_all(q_dir);
            return Err(e);
        }
    }
    let reported = enc_prog.finish(sink);

    // Phase 3: Write encrypted FLKV6 manifest + hybrid caches, commit atomically BEFORE wiping plaintext
    let mut moved_caches: Vec<(PathBuf, PathBuf)> = Vec::new();
    let commit_res: Result<(), String> = (|| {
        let mut manifest = Vec::with_capacity(128 + scan.files.len() * 44);
        manifest.extend_from_slice(&base_nonce);
        manifest.extend_from_slice(&(small_shards as u16).to_le_bytes());
        manifest.push(if has_big { 1 } else { 0 });
        manifest.extend_from_slice(&(scan.dirs.len() as u32).to_le_bytes());
        for d in &scan.dirs {
            let b = d.as_bytes();
            let len = u16::try_from(b.len()).map_err(|_| "directory path too long".to_string())?;
            manifest.extend_from_slice(&len.to_le_bytes());
            manifest.extend_from_slice(b);
        }
        manifest.extend_from_slice(&(scan.files.len() as u32).to_le_bytes());
        let ordered_indices: Vec<usize> = (0..small_shards)
            .flat_map(|s| shard_files[s].iter().copied())
            .chain(big_indices.iter().copied())
            .collect();
        for idx in ordered_indices {
            let rb = scan.files[idx].0.as_bytes();
            let rlen = u16::try_from(rb.len()).map_err(|_| "file path too long".to_string())?;
            manifest.extend_from_slice(&shard_ids[idx].to_le_bytes());
            manifest.extend_from_slice(&scan.sizes[idx].to_le_bytes());
            manifest.extend_from_slice(&chunk_bases[idx].to_le_bytes());
            manifest.extend_from_slice(&rlen.to_le_bytes());
            manifest.extend_from_slice(rb);
        }

        let (m_nonce, m_ct) = aes_gcm_seal(stream_key, b"FLKS6", &manifest)?;
        volatile_zero(&mut manifest);
        let masked_len = (m_ct.len() as u32) ^ v2_len_mask(stream_key, &m_nonce);

        if !scan.cache_dirs.is_empty() {
            moved_caches = seal_hybrid_caches(q_dir, blob_path, &scan.cache_dirs, stream_key, false, sink)?;
        }

        let tmp_blob = unique_tmp_path(blob_path, "tmp");
        let mut tmp_guard = TmpFileGuard::new(tmp_blob.clone());
        {
            let out_f = File::create(&tmp_blob).map_err(|e| format!("create v6 blob: {e}"))?;
            let mut w = BufWriter::with_capacity(256 * 1024, out_f);
            if !prefix.is_empty() {
                w.write_all(prefix).map_err(|e| e.to_string())?;
            }
            w.write_all(b"FLKV6").map_err(|e| e.to_string())?;
            w.write_all(&m_nonce).map_err(|e| e.to_string())?;
            w.write_all(&masked_len.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&m_ct).map_err(|e| e.to_string())?;
            w.flush().map_err(|e| e.to_string())?;
            w.into_inner()
                .map_err(|e| e.to_string())?
                .sync_all()
                .map_err(|e| format!("sync v6 blob: {e}"))?;
        }
        fs::rename(&tmp_blob, blob_path).map_err(|e| format!("swap v6 blob: {e}"))?;
        tmp_guard.disarm();
        Ok(())
    })();
    if let Err(e) = commit_res {
        let mut failed_rb: Vec<String> = Vec::new();
        if !moved_caches.is_empty() {
            strip_ntfs_deny_always(q_dir);
            for (d_back, orig) in moved_caches.into_iter().rev() {
                if let Err(re) = fs::rename(&d_back, &orig) {
                    failed_rb.push(format!("{} -> {} ({re})", d_back.display(), orig.display()));
                }
            }
        }
        if failed_rb.is_empty() {
            let _ = fs::remove_dir_all(q_dir);
            return Err(e);
        }
        return Err(format!("{e}; cache rollback failed for {}", failed_rb.join(", ")));
    }
    apply_ntfs_deny_non_recursive(q_dir);

    // Phase 4: Safe parallel wipe of plaintext originals + parallel dir cleanup
    let file_refs: Vec<&Path> = scan.files.iter().map(|(_, full)| full.as_path()).collect();
    if !file_refs.is_empty() {
        parallel_wipe_files_progress(&file_refs, &scan.sizes, sink, reported, file_units)?;
        sink.add_files(file_refs.len() as u64);
    } else if scan.cache_dirs.is_empty() {
        sink.add_work(PROGRESS_UNITS_PER_FILE);
    }
    cleanup_empty_subdirs(folder_p, &scan.dirs);
    purge_recent_folder_shortcut(folder_p);
    install_padlock_icon(folder_p);
    if !overlay_config_enabled() {
        apply_ntfs_deny(folder_p);
    }
    notify_explorer_dir(folder_p);
    Ok(())
}

fn try_open_v6_from_reader<R: Read>(
    folder_p: &Path,
    q_dir: &Path,
    key: &[u8; 32],
    reader: &mut R,
    remaining_len: usize,
    init_total: bool,
    extra_cache_work: u64,
    sink: ProgressSink<'_>,
    collisions: &RestoreCollisionLog,
) -> Result<(u32, u64), String> {
    if remaining_len < 16 {
        return Err("v6 manifest truncated".into());
    }
    let mut head = [0u8; 16];
    reader.read_exact(&mut head).map_err(|e| format!("read v6 head: {e}"))?;
    let m_nonce: [u8; 12] = head[..12].try_into().unwrap();
    let masked_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
    let m_ct_len = (masked_len ^ v2_len_mask(key, &m_nonce)) as usize;
    if m_ct_len < 16 || 16 + m_ct_len > remaining_len || m_ct_len > 64 * 1024 * 1024 {
        return Err("v6 header mismatch".into());
    }
    let mut m_ct = vec![0u8; m_ct_len];
    reader.read_exact(&mut m_ct).map_err(|e| e.to_string())?;
    let m_plain = aes_gcm_open_pinned(key, &m_nonce, b"FLKS6", &m_ct)?;
    let mb = m_plain.as_slice();

    let mut cur = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        if *pos + n > mb.len() {
            return Err("corrupted v6 manifest".into());
        }
        let s = &mb[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };

    let base_nonce: [u8; 12] = take(&mut cur, 12)?.try_into().unwrap();
    let small_shards = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
    let has_big = take(&mut cur, 1)?[0] != 0;
    let dir_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut dirs = Vec::with_capacity(dir_count);
    for _ in 0..dir_count {
        let dl = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, dl)?).map_err(|_| "bad utf8 dir")?;
        if rel.contains("..") || rel.starts_with('/') || rel.starts_with('\\') || rel.contains(':') {
            return Err("unsafe dir path inside v6 manifest".into());
        }
        dirs.push(rel.to_string());
    }

    let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    struct V6Entry {
        target: PathBuf,
        size: u64,
        chunk_base: u64,
    }
    let mut shard_lists: Vec<Vec<V6Entry>> = (0..small_shards).map(|_| Vec::new()).collect();
    let mut big_list: Vec<V6Entry> = Vec::new();
    let mut tot = 0u64;
    let mut work_total = 0u64;
    for _ in 0..file_count {
        let shard_id = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap());
        let size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let chunk_base = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let rl = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, rl)?).map_err(|_| "bad utf8 file")?;
        if rel.contains("..") || rel.starts_with('/') || rel.starts_with('\\') || rel.contains(':') {
            return Err("unsafe file path inside v6 manifest".into());
        }
        let target = folder_p.join(rel.replace('/', "\\"));
        tot = tot.saturating_add(size);
        work_total = work_total.saturating_add(stream_file_work_units(size));
        let ent = V6Entry {
            target,
            size,
            chunk_base,
        };
        if shard_id == u16::MAX {
            big_list.push(ent);
        } else if (shard_id as usize) < small_shards {
            shard_lists[shard_id as usize].push(ent);
        } else {
            return Err("invalid v6 shard reference".into());
        }
    }

    let exact_est = stream_tree_work_units_est(file_count, tot);
    let target_budget = exact_est.max(work_total);
    if init_total {
        sink.commit_work(target_budget.saturating_add(extra_cache_work), file_count.max(1) as u64);
    }
    if file_count == 0 {
        create_subdirs_parallel(folder_p, &dirs)?;
        remove_empty_dirs_bottom_up(&q_dir.join("sh"))?;
        if !q_dir.join("caches.hc").is_file() {
            remove_empty_dirs_bottom_up(q_dir)?;
        }
        sink.add_work(target_budget);
        return Ok((0, 0));
    }

    strip_ntfs_deny_always(q_dir);
    let sh_dir = q_dir.join("sh");
    let dir_units = (target_budget.saturating_mul(4)) / 100;
    create_subdirs_parallel(folder_p, &dirs)?;
    sink.add_work(dir_units);

    const V6_FILE_WEIGHT: u64 = PROGRESS_UNITS_PER_FILE * PROGRESS_BYTE_GRANULARITY;
    let restore_units = target_budget.saturating_sub(dir_units);
    let total_data_target = tot.saturating_add((file_count as u64).saturating_mul(V6_FILE_WEIGHT));
    let dec_prog = AtomicPoolProgress::new(total_data_target, restore_units);
    let cipher = AesStreamCipher::new(key)?;

    // Restore all small shards in parallel across K workers (buffered NOT_CONTENT_INDEXED!)
    if small_shards > 0 {
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|sc| {
            for s in 0..small_shards {
                let s_list = &shard_lists[s];
                let sh_ref = &sh_dir;
                let c_ref = &cipher;
                let p_ref = &dec_prog;
                let err_m = &first_err;
                let bn = base_nonce;
                sc.spawn(move || {
                    let run_fn = || -> Result<(), String> {
                        let s_path = sh_ref.join(format!("{s}.s"));
                        let s_len = fs::metadata(&s_path)
                            .map_err(|e| format!("stat v6 shard {s}: {e}"))?
                            .len();
                        let sf = open_sequential_read(&s_path)
                            .map_err(|e| format!("open v6 shard {s}: {e}"))?;
                        let mut sr = BufReader::with_capacity((s_len as usize).clamp(64 * 1024, 2 * 1024 * 1024), sf);
                        let max_sz = s_list
                            .iter()
                            .map(|e| e.size)
                            .max()
                            .unwrap_or(0)
                            .min(STREAM_CHUNK_SIZE as u64) as usize;
                        let mut pkt = vec![0u8; max_sz.max(1)];

                        for ent in s_list {
                            if err_m.lock().map(|g| g.is_some()).unwrap_or(false) {
                                volatile_zero(&mut pkt);
                                return Ok(());
                            }
                            if let Some(par) = ent.target.parent() {
                                if !par.exists() {
                                    fs::create_dir_all(par).map_err(|e| e.to_string())?;
                                }
                            }
                            if ent.size == 0 {
                                drop(create_new_file_no_overwrite(&ent.target, true, None, Some(collisions))?.0);
                                p_ref.advance(V6_FILE_WEIGHT, sink);
                                sink.add_files(1);
                                continue;
                            }
                            if ent.size <= STREAM_CHUNK_SIZE as u64 {
                                let want = ent.size as usize;
                                let mut nonce_i = [0u8; 12];
                                let mut tag_i = [0u8; 16];
                                sr.read_exact(&mut nonce_i).map_err(|e| format!("read v6 nonce: {e}"))?;
                                sr.read_exact(&mut pkt[..want]).map_err(|e| format!("read v6 data: {e}"))?;
                                sr.read_exact(&mut tag_i).map_err(|e| format!("read v6 tag: {e}"))?;
                                let expected_n = xor_chunk_nonce(&bn, ent.chunk_base);
                                if !constant_time_eq(&nonce_i, &expected_n) {
                                    volatile_zero(&mut pkt);
                                    return Err("v6 chunk sequence tamper detected".into());
                                }
                                let aad = ent.chunk_base.to_le_bytes();
                                c_ref.open_in_place(&nonce_i, &aad, &mut pkt[..want], &tag_i)?;
                                let (mut out_f, _) = create_new_file_no_overwrite(&ent.target, true, None, Some(collisions))?;
                                out_f.write_all(&pkt[..want]).map_err(|e| e.to_string())?;
                                drop(out_f);
                                p_ref.advance(want as u64 + V6_FILE_WEIGHT, sink);
                                sink.add_files(1);
                            } else {
                                let (mut w, _) = create_new_stream_writer_no_overwrite(
                                    &ent.target,
                                    ent.size,
                                    2 * 1024 * 1024,
                                    true,
                                    Some(collisions),
                                )?;
                                let mut rem = ent.size;
                                let mut c_idx = ent.chunk_base;
                                while rem > 0 {
                                    let want = (rem as usize).min(STREAM_CHUNK_SIZE);
                                    let mut nonce_i = [0u8; 12];
                                    let mut tag_i = [0u8; 16];
                                    sr.read_exact(&mut nonce_i).map_err(|e| format!("read v6 nonce: {e}"))?;
                                    sr.read_exact(&mut pkt[..want]).map_err(|e| format!("read v6 data: {e}"))?;
                                    sr.read_exact(&mut tag_i).map_err(|e| format!("read v6 tag: {e}"))?;
                                    let expected_n = xor_chunk_nonce(&bn, c_idx);
                                    if !constant_time_eq(&nonce_i, &expected_n) {
                                        volatile_zero(&mut pkt);
                                        return Err("v6 chunk sequence tamper detected".into());
                                    }
                                    let aad = c_idx.to_le_bytes();
                                    c_ref.open_in_place(&nonce_i, &aad, &mut pkt[..want], &tag_i)?;
                                    w.write_all(&pkt[..want]).map_err(|e| e.to_string())?;
                                    p_ref.advance(want as u64, sink);
                                    rem -= want as u64;
                                    c_idx = c_idx.saturating_add(1);
                                }
                                w.flush().map_err(|e| e.to_string())?;
                                drop(w);
                                p_ref.advance(V6_FILE_WEIGHT, sink);
                                sink.add_files(1);
                            }
                        }
                        volatile_zero(&mut pkt);
                        Ok(())
                    };
                    if let Err(e) = run_fn() {
                        if let Ok(mut g) = err_m.lock() {
                            if g.is_none() {
                                *g = Some(e);
                            }
                        }
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().unwrap_or(None) {
            return Err(e);
        }
    }

    // Restore >= 16 MiB files via multi-worker continuous decrypt pipeline (buffered output!)
    if has_big && !big_list.is_empty() {
        let big_p = sh_dir.join("big.s");
        let big_tot: u64 = big_list.iter().map(|e| e.size).sum();
        let _heavy_guard = HeavyStreamGuard::acquire(big_tot >= 128 * 1024 * 1024);
        let plan = smart_stream_plan(big_tot);
        let bf = open_sequential_read(&big_p).map_err(|e| format!("open v6 big shard: {e}"))?;
        let mut br = BufReader::with_capacity(plan.io_buf_bytes, bf);

        let mut cur_f = 0usize;
        let mut active_w: Option<(BufWriter<File>, u64, u64)> = None;
        let big_ref = &big_list;
        run_chunk_pipeline(
            STREAM_CHUNK_SIZE,
            plan.slots,
            plan.crypto_workers,
            PipelineOp::Decrypt { cipher: &cipher },
            |pipe| {
                let mut seq_i = 0u64;
                for ent in big_ref {
                    let mut rem = ent.size;
                    let mut c_idx = ent.chunk_base;
                    while rem > 0 {
                        let want = (rem as usize).min(STREAM_CHUNK_SIZE);
                        let Some(mut buf) = pipe.pop_free() else {
                            return Ok(());
                        };
                        let mut nonce_i = [0u8; 12];
                        let mut tag_i = [0u8; 16];
                        if let Err(e) = br.read_exact(&mut nonce_i) {
                            volatile_zero(&mut buf[..want]);
                            return Err(format!("read v6 big nonce: {e}"));
                        }
                        if let Err(e) = br.read_exact(&mut buf[..want]) {
                            volatile_zero(&mut buf[..want]);
                            return Err(format!("read v6 big data: {e}"));
                        }
                        if let Err(e) = br.read_exact(&mut tag_i) {
                            volatile_zero(&mut buf[..want]);
                            return Err(format!("read v6 big tag: {e}"));
                        }
                        let expected_n = xor_chunk_nonce(&base_nonce, c_idx);
                        if !constant_time_eq(&nonce_i, &expected_n) {
                            volatile_zero(&mut buf[..want]);
                            return Err("v6 big chunk tamper detected".into());
                        }
                        let pkt = PipeChunk {
                            chunk_idx: seq_i,
                            nonce: nonce_i,
                            tag: tag_i,
                            len: want,
                            buf,
                        };
                        if !pipe.push_work(pkt) {
                            return Ok(());
                        }
                        rem -= want as u64;
                        c_idx = c_idx.saturating_add(1);
                        seq_i += 1;
                    }
                }
                Ok(())
            },
            |pkt| {
                let mut rem_slice = &pkt.buf[..pkt.len];
                while !rem_slice.is_empty() {
                    if active_w.is_none() {
                        if cur_f >= big_ref.len() {
                            return Err("unexpected trailing v6 big bytes".into());
                        }
                        let ent = &big_ref[cur_f];
                        let (w, _) = create_new_stream_writer_no_overwrite(
                            &ent.target,
                            ent.size,
                            plan.io_buf_bytes,
                            true,
                            Some(collisions),
                        )?;
                        active_w = Some((w, ent.size, 0));
                    }
                    let (ref mut w, f_sz, ref mut written) = active_w.as_mut().unwrap();
                    let need = (*f_sz - *written) as usize;
                    let take = rem_slice.len().min(need);
                    w.write_all(&rem_slice[..take]).map_err(|e| e.to_string())?;
                    rem_slice = &rem_slice[take..];
                    *written += take as u64;
                    dec_prog.advance(take as u64, sink);
                    if *written >= *f_sz {
                        let (mut finished_w, _, _) = active_w.take().unwrap();
                        finished_w.flush().map_err(|e| e.to_string())?;
                        drop(finished_w);
                        dec_prog.advance(V6_FILE_WEIGHT, sink);
                        sink.add_files(1);
                        cur_f += 1;
                    }
                }
                Ok(())
            },
        )?;
    }

    dec_prog.finish(sink);
    collisions.sync_created()?;
    for s in 0..small_shards {
        let _ = fs::remove_file(sh_dir.join(format!("{s}.s")));
    }
    if has_big {
        let _ = fs::remove_file(sh_dir.join("big.s"));
    }
    remove_empty_dirs_bottom_up(&sh_dir)?;
    if !q_dir.join("caches.hc").is_file() {
        remove_empty_dirs_bottom_up(q_dir)?;
    }
    Ok((file_count as u32, tot))
}

fn seal_tree_dispatch(
    folder_p: &Path,
    scan: &TreeScan,
    blob_path: &Path,
    q_dir: &Path,
    stream_key: &[u8; 32],
    prefix: &[u8],
    sink: ProgressSink<'_>,
) -> Result<(), String> {
    if should_use_v5(folder_p, scan) {
        seal_v5_instant(folder_p, scan, blob_path, q_dir, stream_key, prefix, sink)
    } else if scan.files.len() >= 12 && same_volume_root(folder_p, &sealed_dir()) {
        seal_v6_parallel(folder_p, scan, blob_path, q_dir, stream_key, prefix, sink)
    } else {
        stream_seal_folder_tree_fast(folder_p, scan, blob_path, q_dir, stream_key, prefix, sink)
    }
}

fn read_lnk_cstr_ansi(bytes: &[u8], start: usize) -> Option<String> {
    if start >= bytes.len() {
        return None;
    }
    let rel_end = bytes[start..].iter().position(|&b| b == 0)?;
    let slice = &bytes[start..start + rel_end];
    if slice.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn read_lnk_cstr_utf16(bytes: &[u8], start: usize) -> Option<String> {
    if start + 1 >= bytes.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut i = start;
    while i + 1 < bytes.len() {
        let u = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn lnk_target_local_path(bytes: &[u8]) -> Option<String> {
    const SHLLINK_CLSID: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ];
    if bytes.len() < 76 || u32::from_le_bytes(bytes[0..4].try_into().ok()?) != 0x4C {
        return None;
    }
    if bytes[4..20] != SHLLINK_CLSID {
        return None;
    }
    let flags = u32::from_le_bytes(bytes[0x14..0x18].try_into().ok()?);
    let mut off = 76usize;
    if (flags & 0x01) != 0 {
        if off + 2 > bytes.len() {
            return None;
        }
        let id_len = u16::from_le_bytes([bytes[off], bytes[off + 1]]) as usize;
        off = off.checked_add(2)?.checked_add(id_len)?;
    }
    if (flags & 0x02) == 0 || off + 28 > bytes.len() {
        return None;
    }
    let li_size = u32::from_le_bytes(bytes[off..off + 4].try_into().ok()?) as usize;
    let li_hdr_size = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().ok()?) as usize;
    let li_flags = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().ok()?);
    if (li_flags & 0x01) == 0 || li_size < 28 || off.checked_add(li_size)? > bytes.len() {
        return None;
    }
    let li = &bytes[off..off + li_size];
    let (base, suffix) = if li_hdr_size >= 0x24 && li.len() >= 0x24 {
        let base_u = u32::from_le_bytes(li[0x1C..0x20].try_into().ok()?) as usize;
        let suf_u = u32::from_le_bytes(li[0x20..0x24].try_into().ok()?) as usize;
        let b = if base_u > 0 {
            read_lnk_cstr_utf16(li, base_u)
        } else {
            None
        }
        .or_else(|| {
            let base_a = u32::from_le_bytes(li[0x10..0x14].try_into().ok()?) as usize;
            if base_a > 0 {
                read_lnk_cstr_ansi(li, base_a)
            } else {
                None
            }
        });
        let s = if suf_u > 0 {
            read_lnk_cstr_utf16(li, suf_u)
        } else {
            None
        }
        .or_else(|| {
            let suf_a = u32::from_le_bytes(li[0x18..0x1C].try_into().ok()?) as usize;
            if suf_a > 0 {
                read_lnk_cstr_ansi(li, suf_a)
            } else {
                None
            }
        });
        (b, s)
    } else {
        let base_a = u32::from_le_bytes(li[0x10..0x14].try_into().ok()?) as usize;
        let suf_a = u32::from_le_bytes(li[0x18..0x1C].try_into().ok()?) as usize;
        let b = if base_a > 0 {
            read_lnk_cstr_ansi(li, base_a)
        } else {
            None
        };
        let s = if suf_a > 0 {
            read_lnk_cstr_ansi(li, suf_a)
        } else {
            None
        };
        (b, s)
    };
    let mut full = base?;
    if let Some(suf) = suffix {
        if !suf.is_empty() {
            if !full.ends_with('\\') && !suf.starts_with('\\') {
                full.push('\\');
            }
            full.push_str(&suf);
        }
    }
    Some(full)
}

fn norm_win_cmp_path(p: &str) -> String {
    p.trim()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn paths_strictly_nest(a: &str, b: &str) -> bool {
    let na = norm_win_cmp_path(a);
    let nb = norm_win_cmp_path(b);
    if na.is_empty() || nb.is_empty() || na == nb {
        return false;
    }
    let pa = format!("{na}\\");
    let pb = format!("{nb}\\");
    na.starts_with(&pb) || nb.starts_with(&pa)
}

fn find_nested_overlap<'a>(folders: &'a [SealedFolderEntry], target: &str) -> Option<&'a str> {
    folders
        .iter()
        .find(|s| paths_strictly_nest(&s.folder_path, target))
        .map(|s| s.folder_path.as_str())
}

fn find_any_nested_pair(folders: &[SealedFolderEntry]) -> Option<(&str, &str)> {
    for i in 0..folders.len() {
        for j in (i + 1)..folders.len() {
            if paths_strictly_nest(&folders[i].folder_path, &folders[j].folder_path) {
                return Some((
                    folders[i].folder_path.as_str(),
                    folders[j].folder_path.as_str(),
                ));
            }
        }
    }
    None
}

fn nested_overlap_err(a: &str, b: &str) -> String {
    format!(
        "Overlapping folders: '{}' and '{}' — remove one first (locking a parent folder already protects its subfolders)",
        short_leaf_name(a),
        short_leaf_name(b)
    )
}

fn short_leaf_name(p: &str) -> &str {
    let t = p.trim_end_matches('\\');
    t.rsplit(['\\', '/']).next().unwrap_or(t)
}

fn purge_recent_in_dir(recent_dir: &Path, folder_p: &Path) {
    let folder_norm = norm_win_cmp_path(&folder_p.to_string_lossy());
    if folder_norm.is_empty() {
        return;
    }
    let folder_prefix = format!("{folder_norm}\\");
    let Ok(rd) = fs::read_dir(recent_dir) else {
        return;
    };
    const MAX_LNK_BYTES: usize = 256 * 1024;
    for ent in rd.flatten() {
        let p = ent.path();
        let is_lnk = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false);
        if !is_lnk || !p.is_file() || is_reparse_point(&p) {
            continue;
        }
        let Ok(f) = fs::File::open(&p) else {
            continue;
        };
        let mut buf = Vec::new();
        if f.take((MAX_LNK_BYTES as u64) + 1).read_to_end(&mut buf).is_err()
            || buf.len() > MAX_LNK_BYTES
        {
            continue;
        }
        if let Some(target) = lnk_target_local_path(&buf) {
            let t_norm = norm_win_cmp_path(&target);
            if t_norm == folder_norm || t_norm.starts_with(&folder_prefix) {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

fn purge_recent_file_in_dir(recent_dir: &Path, file_p: &Path) {
    let file_norm = norm_win_cmp_path(&file_p.to_string_lossy());
    if file_norm.is_empty() {
        return;
    }
    let Ok(rd) = fs::read_dir(recent_dir) else {
        return;
    };
    const MAX_LNK_BYTES: usize = 256 * 1024;
    for ent in rd.flatten() {
        let p = ent.path();
        let is_lnk = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false);
        if !is_lnk || !p.is_file() || is_reparse_point(&p) {
            continue;
        }
        let Ok(f) = fs::File::open(&p) else {
            continue;
        };
        let mut buf = Vec::new();
        if f.take((MAX_LNK_BYTES as u64) + 1).read_to_end(&mut buf).is_err()
            || buf.len() > MAX_LNK_BYTES
        {
            continue;
        }
        if let Some(target) = lnk_target_local_path(&buf) {
            if norm_win_cmp_path(&target) == file_norm {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

fn purge_recent_file_shortcut(file_p: &Path) {
    let Some(appdata) = std::env::var_os("APPDATA") else {
        return;
    };
    let recent_dir = PathBuf::from(appdata).join(r"Microsoft\Windows\Recent");
    purge_recent_file_in_dir(&recent_dir, file_p);
}

fn purge_recent_folder_shortcut(folder_p: &Path) {
    let Some(appdata) = std::env::var_os("APPDATA") else {
        return;
    };
    let recent_dir = PathBuf::from(appdata).join(r"Microsoft\Windows\Recent");
    purge_recent_in_dir(&recent_dir, folder_p);
}

/// Registers a folder into the Main session as **Unlocked by Default** (`is_sealed = false`,
/// `U|<path>` in `guard.dpapi`) so plaintext stays open until locked via `Ctrl + Space` x5 or Lock button.
pub fn register_folder_unlocked_into_session(
    session: &mut OpenVaultSession,
    folder: &Path,
) -> Result<(u32, u64), String> {
    register_folder_unlocked_ex(session, folder, true)
}

pub fn register_folder_unlocked_ex(
    session: &mut OpenVaultSession,
    folder: &Path,
    sync_guard: bool,
) -> Result<(u32, u64), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let clean_path = normalize_folder_path(folder)?;
    if let Some(other) = find_nested_overlap(&session.sealed_folders, &clean_path) {
        return Err(nested_overlap_err(&clean_path, other));
    }
    let folder_p = Path::new(&clean_path);
    if fs::read_dir(folder_p).is_err() {
        strip_ntfs_deny(folder_p);
    }
    if let Some(idx) = session
        .sealed_folders
        .iter()
        .position(|s| s.folder_path.eq_ignore_ascii_case(&clean_path))
    {
        if session.sealed_folders[idx].is_sealed {
            return Ok((
                session.sealed_folders[idx].file_count,
                session.sealed_folders[idx].total_bytes,
            ));
        }
    }

    let scan = collect_tree_and_sizes(folder_p)?;
    let total_bytes = scan.total_bytes;
    let file_count = scan.files.len() as u32;
    let slug = folder_slug(&clean_path);
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;
    let blob_path = sealed_dir().join(format!("{slug}.dat"));

    if let Some(idx) = session
        .sealed_folders
        .iter()
        .position(|s| s.folder_path.eq_ignore_ascii_case(&clean_path))
    {
        session.sealed_folders[idx].file_count = file_count;
        session.sealed_folders[idx].total_bytes = total_bytes;
    } else {
        let mut folder_key = [0u8; 32];
        csprng_fill(&mut folder_key)?;
        let mut b = [0u8; 8];
        let _ = csprng_fill(&mut b);
        session.sealed_folders.push(SealedFolderEntry {
            id: u64::from_le_bytes(b) | 1,
            folder_path: clean_path.clone(),
            blob_path: blob_path.to_string_lossy().to_string(),
            folder_key,
            file_count,
            total_bytes,
            is_sealed: false,
        });
    }
    remove_padlock_icon(folder_p);
    session.audit_log.push(AuditRecord {
        ts_unix: unix_now(),
        code: "folder-guard".into(),
        detail: format!("{clean_path} (unlocked default, {file_count} files)"),
    });
    session.save_container()?;
    if sync_guard {
        let _ = sync_guard_index_from_session(session);
    }
    notify_explorer_dir(folder_p);
    Ok((file_count, total_bytes))
}

fn seal_folder_asymmetric_v3_with_scan(
    vault_path: &Path,
    folder_p: &Path,
    clean_path: &str,
    scan: &TreeScan,
    sink: ProgressSink<'_>,
) -> Result<(u32, u64), String> {
    let slug = folder_slug(clean_path);
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;
    let blob_path = sealed_dir().join(format!("{slug}.dat"));
    let q_dir = quarantine_dir_for_slug(&slug);

    if scan.files.is_empty() && scan.cache_dirs.is_empty() && (blob_path.exists() || q_dir.exists()) {
        install_padlock_icon(folder_p);
        if !overlay_config_enabled() {
            apply_ntfs_deny(folder_p);
        }
        notify_explorer_dir(folder_p);
        return Ok((0, scan.total_bytes));
    }

    let (salt, audit_pub) = read_vault_audit_pubkey(vault_path)?;
    let mut eph_priv = [0u8; 32];
    csprng_fill(&mut eph_priv)?;
    let eph_pub = x25519_base(&eph_priv);
    let mut shared = x25519(&eph_priv, &audit_pub);
    volatile_zero(&mut eph_priv);
    let mut wrap_key = v3_wrap_key(&shared, &eph_pub);
    volatile_zero(&mut shared);

    let mut eph_folder_key = [0u8; 32];
    csprng_fill(&mut eph_folder_key)?;
    let (wrap_nonce, wrap_ct) = aes_gcm_seal(&wrap_key, b"FLKV3KEY", &eph_folder_key)?;
    volatile_zero(&mut wrap_key);

    let mut v3_hdr = Vec::with_capacity(92);
    v3_hdr.extend_from_slice(&mask_audit_pubkey(&eph_pub, &salt));
    v3_hdr.extend_from_slice(&wrap_nonce);
    v3_hdr.extend_from_slice(&wrap_ct);

    let seal_res = seal_tree_dispatch(
        folder_p,
        scan,
        &blob_path,
        &q_dir,
        &eph_folder_key,
        &v3_hdr,
        sink,
    );
    volatile_zero(&mut eph_folder_key);
    seal_res?;
    Ok((scan.files.len() as u32, scan.total_bytes))
}

/// Passwordless X25519 V3/V4 asymmetric lock: locks a folder rapidly using ONLY
/// the vault header's `audit_pub` (`salt || masked_audit_pub`), requiring ZERO password in RAM.
#[cfg(test)]
pub fn seal_folder_asymmetric_v3(
    vault_path: &Path,
    folder: &Path,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(u32, u64), String> {
    let clean_path = normalize_folder_path(folder)?;
    let folder_p = Path::new(&clean_path);
    if fs::read_dir(folder_p).is_err() {
        strip_ntfs_deny(folder_p);
    }

    let sink = ProgressSink::from_atomics(done_bytes, total_bytes_out);
    let scan = collect_tree_and_sizes(folder_p)?;
    sink.commit_work(effective_work_units(folder_p, &scan), scan.files.len().max(1) as u64);
    seal_folder_asymmetric_v3_with_scan(vault_path, folder_p, &clean_path, &scan, sink)
}

/// Locks ALL currently unlocked guarded folders (`U|` in `guard.dpapi`) rapidly without
/// prompting for any password (`Ctrl + Space` x5 trigger), using parallel scanning and
/// smart light/heavy scheduling, then checkpoints `guard.dpapi`.
pub fn seal_all_unlocked_guarded_v3(
    vault_path: &Path,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(usize, u32, u64), String> {
    let mut entries = list_guard_dpapi_entries();
    let cand: Vec<(usize, String)> = entries
        .iter()
        .enumerate()
        .filter(|(_, (sealed, p))| !*sealed && Path::new(p).is_dir())
        .map(|(idx, (_, p))| (idx, p.clone()))
        .collect();

    let scan_workers = cpu_thread_count().min(8).min(cand.len()).max(1);
    let scan_slots: Vec<std::sync::Mutex<Option<Result<(usize, String, TreeScan, u64, bool), String>>>> =
        (0..cand.len()).map(|_| std::sync::Mutex::new(None)).collect();
    if scan_workers == 1 {
        for (k, (idx, path_str)) in cand.iter().enumerate() {
            let p = Path::new(path_str);
            if fs::read_dir(p).is_err() {
                strip_ntfs_deny(p);
            }
            let r = normalize_folder_path(p).and_then(|cp| {
                let fp = Path::new(&cp);
                let sc = collect_tree_and_sizes(fp)?;
                let work = effective_work_units(fp, &sc);
                let heavy = !should_use_v5(fp, &sc) && sc.total_bytes > V5_THRESHOLD_BYTES;
                Ok((*idx, cp, sc, work, heavy))
            });
            *scan_slots[k].lock().unwrap() = Some(r);
        }
    } else {
        let next_k = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|sc_scope| {
            for _ in 0..scan_workers {
                sc_scope.spawn(|| loop {
                    let k = next_k.fetch_add(1, Ordering::Relaxed);
                    if k >= cand.len() {
                        break;
                    }
                    let (idx, ref path_str) = cand[k];
                    let p = Path::new(path_str);
                    if fs::read_dir(p).is_err() {
                        strip_ntfs_deny(p);
                    }
                    let r = normalize_folder_path(p).and_then(|cp| {
                        let fp = Path::new(&cp);
                        let sc = collect_tree_and_sizes(fp)?;
                        let work = effective_work_units(fp, &sc);
                        let heavy = !should_use_v5(fp, &sc) && sc.total_bytes > V5_THRESHOLD_BYTES;
                        Ok((idx, cp, sc, work, heavy))
                    });
                    *scan_slots[k].lock().unwrap() = Some(r);
                });
            }
        });
    }

    let mut sum_work = 0u64;
    let mut first_err: Option<String> = None;
    let mut tasks: Vec<((usize, String, TreeScan), bool)> = Vec::with_capacity(cand.len());
    for slot in scan_slots {
        if let Some(res) = slot.into_inner().ok().flatten() {
            match res {
                Ok((idx, cp, sc, work, heavy)) => {
                    sum_work = sum_work.saturating_add(work);
                    tasks.push(((idx, cp, sc), heavy));
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
    }

    if let Some(tot) = total_bytes_out {
        tot.store(sum_work, Ordering::Relaxed);
        if let Some(done) = done_bytes {
            done.store(0, Ordering::Relaxed);
        }
    }
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;

    let sink = ProgressSink::from_atomics(done_bytes, total_bytes_out);
    let results = smart_parallel_map(tasks, &|(idx, clean_p, scan)| {
        let folder_p = Path::new(&clean_p);
        seal_folder_asymmetric_v3_with_scan(vault_path, folder_p, &clean_p, &scan, sink)
            .map(|(fc, b)| (idx, fc, b))
    });

    let mut locked_count = 0usize;
    let mut total_files = 0u32;
    let mut total_locked_bytes = 0u64;
    for res in results {
        match res {
            Ok((idx, fc, b)) => {
                entries[idx].0 = true;
                locked_count += 1;
                total_files = total_files.saturating_add(fc);
                total_locked_bytes = total_locked_bytes.saturating_add(b);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if locked_count > 0 {
        let _ = save_guard_dpapi_entries(&entries);
    }

    if let Some(err) = first_err {
        if locked_count == 0 {
            return Err(err);
        }
        return Err(format!("Locked {locked_count} folder(s); skipped 1: {err}"));
    }
    Ok((locked_count, total_files, total_locked_bytes))
}

/// Reconciles `session.sealed_folders[].is_sealed` against `guard.dpapi` + `<slug>.dat`
/// so folders locked/unlocked externally or after partial batch runs are repaired in `Main`.
pub fn reconcile_v3_lock_state(session: &mut OpenVaultSession) -> bool {
    let dpapi = list_guard_dpapi_entries();
    let mut repaired = false;
    for sf in &mut session.sealed_folders {
        let slug = folder_slug(&sf.folder_path);
        let canonical_blob = sealed_dir().join(format!("{slug}.dat"));
        let blob_exists = if Path::new(&sf.blob_path).exists() {
            true
        } else if canonical_blob.exists() {
            sf.blob_path = canonical_blob.to_string_lossy().to_string();
            repaired = true;
            true
        } else {
            false
        };
        if blob_exists
            && (dpapi
                .iter()
                .any(|(sealed, p)| *sealed && p.eq_ignore_ascii_case(&sf.folder_path))
                || !folder_has_user_files(Path::new(&sf.folder_path)))
        {
            if !sf.is_sealed {
                sf.is_sealed = true;
                repaired = true;
            }
        } else if sf.is_sealed && !blob_exists {
            let q_dir = quarantine_dir_for_slug(&slug);
            let fp = Path::new(&sf.folder_path);
            if !q_dir.exists()
                && (sf.file_count == 0
                    || folder_matches_sealed_footprint(fp, sf.file_count, sf.total_bytes))
            {
                sf.is_sealed = false;
                repaired = true;
            }
        }
    }
    if repaired {
        let _ = sync_guard_index_from_session(session);
    }
    repaired
}

pub fn seal_folder_into_session(
    session: &mut OpenVaultSession,
    folder: &Path,
) -> Result<(u32, u64), String> {
    seal_folder_with_progress(session, folder, true, None, None)
}

pub fn seal_folder_with_progress(
    session: &mut OpenVaultSession,
    folder: &Path,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(u32, u64), String> {
    seal_folder_with_tracker(
        session,
        folder,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn seal_folder_with_prog(
    session: &mut OpenVaultSession,
    folder: &Path,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<(u32, u64), String> {
    seal_folder_with_tracker(
        session,
        folder,
        persist_vault,
        ProgressSink::from_tracker(prog),
    )
}

fn seal_folder_with_tracker(
    session: &mut OpenVaultSession,
    folder: &Path,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<(u32, u64), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let clean_path = normalize_folder_path(folder)?;
    if let Some(other) = find_nested_overlap(&session.sealed_folders, &clean_path) {
        return Err(nested_overlap_err(&clean_path, other));
    }
    let folder_p = Path::new(&clean_path);

    if fs::read_dir(folder_p).is_err() {
        strip_ntfs_deny(folder_p);
    }

    sink.enable_persist_tail(persist_vault);
    sink.advance_prep(4);
    let scan = collect_tree_and_sizes(folder_p)?;
    sink.seed_workload(scan.total_bytes, scan.files.len() as u64, harder_encryption_config_enabled());
    sink.commit_work(effective_work_units(folder_p, &scan), scan.files.len().max(1) as u64);
    let res = seal_folder_with_scan(session, folder_p, &clean_path, &scan, persist_vault, sink)?;
    sink.release_persist_tail();
    sink.finish();
    Ok(res)
}

struct FolderSealSeed {
    existing_idx: Option<usize>,
    id: u64,
    folder_key: [u8; 32],
    already_sealed_meta: Option<(u32, u64)>,
}

fn prepare_folder_seal_seed(
    session: &OpenVaultSession,
    clean_path: &str,
    scan: &TreeScan,
    blob_path: &Path,
) -> Result<FolderSealSeed, String> {
    let existing_idx = session
        .sealed_folders
        .iter()
        .position(|s| s.folder_path.eq_ignore_ascii_case(clean_path));
    if let Some(idx) = existing_idx {
        let sf = &session.sealed_folders[idx];
        if sf.is_sealed && scan.files.is_empty() && blob_path.exists() {
            return Ok(FolderSealSeed {
                existing_idx: Some(idx),
                id: sf.id,
                folder_key: sf.folder_key,
                already_sealed_meta: Some((sf.file_count, sf.total_bytes)),
            });
        }
    }
    let folder_key = if let Some(idx) = existing_idx {
        session.sealed_folders[idx].folder_key
    } else {
        let mut k = [0u8; 32];
        csprng_fill(&mut k)?;
        k
    };
    let id = existing_idx
        .map(|i| session.sealed_folders[i].id)
        .unwrap_or_else(|| {
            let mut b = [0u8; 8];
            let _ = csprng_fill(&mut b);
            u64::from_le_bytes(b) | 1
        });
    Ok(FolderSealSeed {
        existing_idx,
        id,
        folder_key,
        already_sealed_meta: None,
    })
}

fn seal_folder_seed_work(
    seed: FolderSealSeed,
    clean_path: &str,
    scan: &TreeScan,
    sink: ProgressSink<'_>,
) -> Result<(Option<usize>, SealedFolderEntry, u32, u64), String> {
    let folder_p = Path::new(clean_path);
    let slug = folder_slug(clean_path);
    let blob_path = sealed_dir().join(format!("{slug}.dat"));
    let q_dir = quarantine_dir_for_slug(&slug);

    if let Some((fc, tb)) = seed.already_sealed_meta {
        install_padlock_icon(folder_p);
        if overlay_config_enabled() {
            strip_ntfs_deny(folder_p);
        } else {
            apply_ntfs_deny(folder_p);
        }
        notify_explorer_dir(folder_p);
        let entry = SealedFolderEntry {
            id: seed.id,
            folder_path: clean_path.to_string(),
            blob_path: blob_path.to_string_lossy().to_string(),
            folder_key: seed.folder_key,
            file_count: fc,
            total_bytes: tb,
            is_sealed: true,
        };
        return Ok((seed.existing_idx, entry, fc, tb));
    }

    let total_bytes = scan.total_bytes;
    let file_count = scan.files.len() as u32;
    seal_tree_dispatch(
        folder_p,
        scan,
        &blob_path,
        &q_dir,
        &seed.folder_key,
        &[],
        sink,
    )?;

    let entry = SealedFolderEntry {
        id: seed.id,
        folder_path: clean_path.to_string(),
        blob_path: blob_path.to_string_lossy().to_string(),
        folder_key: seed.folder_key,
        file_count,
        total_bytes,
        is_sealed: true,
    };
    Ok((seed.existing_idx, entry, file_count, total_bytes))
}

fn seal_folder_with_scan(
    session: &mut OpenVaultSession,
    _folder_p: &Path,
    clean_path: &str,
    scan: &TreeScan,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<(u32, u64), String> {
    let slug = folder_slug(clean_path);
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;
    let blob_path = sealed_dir().join(format!("{slug}.dat"));

    let seed = prepare_folder_seal_seed(session, clean_path, scan, &blob_path)?;
    let is_new = seed.existing_idx.is_none();
    let already_sealed = seed.already_sealed_meta.is_some();
    let (existing_idx, entry, file_count, total_bytes) =
        seal_folder_seed_work(seed, clean_path, scan, sink)?;

    if already_sealed {
        let _ = sync_guard_index_from_session(session);
        return Ok((file_count, total_bytes));
    }

    if let Some(idx) = existing_idx {
        session.sealed_folders[idx] = entry;
    } else {
        session.sealed_folders.push(entry);
    }

    if persist_vault || is_new {
        session.audit_log.push(AuditRecord {
            ts_unix: unix_now(),
            code: "folder-seal".into(),
            detail: format!("{clean_path} ({file_count} files, {total_bytes} B)"),
        });
        session.save_container()?;
    }

    let _ = sync_guard_index_from_session(session);
    Ok((file_count, total_bytes))
}

fn try_open_v4_from_reader<R: Read>(
    folder_p: &Path,
    q_dir: &Path,
    key: &[u8; 32],
    reader: &mut R,
    remaining_len: usize,
    init_total: bool,
    sink: ProgressSink<'_>,
    collisions: &RestoreCollisionLog,
) -> Result<(u32, u64), String> {
    if remaining_len < 16 {
        return Err("v4 manifest truncated".into());
    }
    let mut head = [0u8; 16];
    reader.read_exact(&mut head).map_err(|e| format!("read v4 head: {e}"))?;
    let m_nonce: [u8; 12] = head[..12].try_into().unwrap();
    let masked_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
    let m_ct_len = (masked_len ^ v2_len_mask(key, &m_nonce)) as usize;
    if m_ct_len < 16 || 16 + m_ct_len > remaining_len || m_ct_len > 64 * 1024 * 1024 {
        return Err("v4 header mismatch".into());
    }
    let mut m_ct = vec![0u8; m_ct_len];
    reader.read_exact(&mut m_ct).map_err(|e| e.to_string())?;
    let m_plain = aes_gcm_open_pinned(key, &m_nonce, b"FLKS4", &m_ct)?;
    let mb = m_plain.as_slice();

    let mut cur = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        if *pos + n > mb.len() {
            return Err("corrupted v4 manifest".into());
        }
        let s = &mb[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };

    let base_nonce: [u8; 12] = take(&mut cur, 12)?.try_into().unwrap();
    let dir_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut dirs = Vec::with_capacity(dir_count);
    for _ in 0..dir_count {
        let dl = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, dl)?).map_err(|_| "bad utf8 dir")?;
        if rel.contains("..") || rel.starts_with('/') || rel.contains(':') {
            return Err("unsafe dir path inside v4 manifest".into());
        }
        dirs.push(rel.to_string());
    }

    let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    struct V4Entry {
        id: u32,
        rel: String,
        hdr_len: u32,
        tag: [u8; 16],
    }
    let mut entries = Vec::with_capacity(file_count);
    let mut tot_orig = 0u64;
    for _ in 0..file_count {
        let id = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap());
        let rl = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, rl)?).map_err(|_| "bad utf8 file")?.to_string();
        if rel.contains("..") || rel.starts_with('/') || rel.contains(':') {
            return Err("unsafe file path inside v4 manifest".into());
        }
        let orig_size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let hdr_len = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap());
        let tag: [u8; 16] = take(&mut cur, 16)?.try_into().unwrap();
        tot_orig = tot_orig.saturating_add(orig_size);
        entries.push(V4Entry {
            id,
            rel,
            hdr_len,
            tag,
        });
    }

    if init_total {
        sink.commit_work(
            (file_count as u64).max(1).saturating_mul(PROGRESS_UNITS_PER_FILE),
            file_count.max(1) as u64,
        );
    }

    let cipher = AesStreamCipher::new(key)?;
    let n_files = entries.len();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(n_files.max(1));
    let chunk_size = (n_files + workers - 1) / workers;
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|sc| {
        for chunk in entries.chunks(chunk_size.max(1)) {
            let cipher_ref = &cipher;
            let err_ref = &first_err;
            sc.spawn(move || {
                let mut hbuf = vec![0u8; V4_HDR_LEN];
                for ent in chunk {
                    let hl = ent.hdr_len as usize;
                    if hl > 0 {
                        let fp = q_dir.join(format!("{}.b", ent.id));
                        let res = (|| -> Result<(), String> {
                            if hl > V4_HDR_LEN {
                                return Err("invalid v4 hdr_len".into());
                            }
                            let mut f = OpenOptions::new()
                                .read(true)
                                .write(true)
                                .open(&fp)
                                .map_err(|e| format!("open quarantined {}: {e}", fp.display()))?;
                            f.read_exact(&mut hbuf[..hl])
                                .map_err(|e| format!("read v4 header: {e}"))?;
                            let nonce_i = xor_chunk_nonce(&base_nonce, ent.id as u64);
                            let aad = ent.id.to_le_bytes();
                            cipher_ref.open_in_place(&nonce_i, &aad, &mut hbuf[..hl], &ent.tag)?;
                            f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                            f.write_all(&hbuf[..hl]).map_err(|e| e.to_string())?;
                            f.sync_all().map_err(|e| format!("sync {}: {e}", fp.display()))?;
                            Ok(())
                        })();
                        if let Err(e) = res {
                            if let Ok(mut g) = err_ref.lock() {
                                if g.is_none() {
                                    *g = Some(e);
                                }
                            }
                            return;
                        }
                    }
                    sink.add_work(85);
                }
                volatile_zero(&mut hbuf);
            });
        }
    });

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }

    for d in dirs {
        let dp = folder_p.join(d.replace('/', "\\"));
        fs::create_dir_all(&dp).map_err(|e| e.to_string())?;
    }
    let has_entries = !entries.is_empty();
    let mut moved_any_or_err: Result<(), String> = Ok(());
    for ent in entries {
        let src = q_dir.join(format!("{}.b", ent.id));
        let dst = folder_p.join(ent.rel.replace('/', "\\"));
        if let Some(parent) = dst.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                moved_any_or_err = Err(e.to_string());
                break;
            }
        }
        if let Err(e) = move_file_non_colliding(&src, &dst, Some(collisions)) {
            moved_any_or_err = Err(e);
            break;
        }
        sink.add_work(15);
        sink.add_files(1);
    }
    moved_any_or_err?;
    if !has_entries {
        sink.add_work(PROGRESS_UNITS_PER_FILE);
    }
    remove_empty_dirs_bottom_up(q_dir)?;
    Ok((file_count as u32, tot_orig))
}

fn try_open_v5_from_reader<R: Read>(
    folder_p: &Path,
    q_dir: &Path,
    key: &[u8; 32],
    reader: &mut R,
    remaining_len: usize,
    init_total: bool,
    budget_hint: Option<u64>,
    sink: ProgressSink<'_>,
    collisions: &RestoreCollisionLog,
) -> Result<(u32, u64), String> {
    if remaining_len < 16 {
        return Err("v5 manifest truncated".into());
    }
    let mut head = [0u8; 16];
    reader.read_exact(&mut head).map_err(|e| format!("read v5 head: {e}"))?;
    let m_nonce: [u8; 12] = head[..12].try_into().unwrap();
    let masked_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
    let m_ct_len = (masked_len ^ v2_len_mask(key, &m_nonce)) as usize;
    if m_ct_len < 16 || 16 + m_ct_len > remaining_len || m_ct_len > 1024 * 1024 {
        return Err("v5 header mismatch".into());
    }
    let mut m_ct = vec![0u8; m_ct_len];
    reader.read_exact(&mut m_ct).map_err(|e| e.to_string())?;
    let m_plain = aes_gcm_open_pinned(key, &m_nonce, b"FLKS5", &m_ct)?;
    let mb = m_plain.as_slice();
    if mb.len() < 2 {
        return Err("corrupted v5 manifest".into());
    }
    let pl = u16::from_le_bytes(mb[0..2].try_into().unwrap()) as usize;
    if 2 + pl + 20 > mb.len() {
        return Err("corrupted v5 manifest lengths".into());
    }
    let pos = 2 + pl;
    let file_count = u32::from_le_bytes(mb[pos..pos + 4].try_into().unwrap());
    let total_bytes = u64::from_le_bytes(mb[pos + 4..pos + 12].try_into().unwrap());

    let budget = budget_hint.unwrap_or_else(|| v5_tree_work_units(file_count as usize, 0));
    if init_total {
        sink.commit_work(budget, file_count.max(1) as u64);
    }

    strip_ntfs_deny_always(q_dir);
    if q_dir.join("caches.hc").is_file() {
        apply_ntfs_deny_non_recursive(q_dir);
        return Err(format!(
            "stale hybrid cache manifest found alongside V5 blob in {} — recover quarantine before unlocking",
            q_dir.display()
        ));
    }
    remove_padlock_icon(folder_p);
    let tree_dir = q_dir.join("tree");
    let move_budget = (budget.saturating_mul(85)) / 100;
    let mut work_rep = 0u64;
    if file_count > 0 && !tree_dir.is_dir() {
        apply_ntfs_deny_non_recursive(q_dir);
        return Err(format!(
            "missing V5 quarantine tree for {file_count} file(s): {}",
            tree_dir.display()
        ));
    }
    if tree_dir.is_dir() {
        let mut entries = Vec::new();
        for ent_res in fs::read_dir(&tree_dir).map_err(|e| format!("read v5 vault tree: {e}"))? {
            entries.push(ent_res.map_err(|e| format!("read v5 vault tree entry: {e}"))?);
        }
        let n_top = entries.len().max(1) as u64;
        for (idx, ent) in entries.into_iter().enumerate() {
            let name = ent.file_name();
            let sp = ent.path();
            if is_reparse_point(&sp) {
                return Err(format!(
                    "refusing to restore reparse point from quarantine: {}",
                    sp.display()
                ));
            }
            let dp = folder_p.join(&name);
            let meta = fs::symlink_metadata(&sp)
                .map_err(|e| format!("stat {}: {e}", sp.display()))?;
            if meta.is_dir() {
                merge_dir_back(&sp, &dp, collisions)?;
            } else {
                move_file_non_colliding(&sp, &dp, Some(collisions))?;
            }
            let target_u = (((idx as u64) + 1).saturating_mul(move_budget)) / n_top;
            let delta = target_u.saturating_sub(work_rep);
            if delta > 0 {
                work_rep = target_u;
                sink.add_work(delta);
            }
        }
    }
    remove_v5_origin(q_dir);
    remove_empty_dirs_bottom_up(q_dir)?;
    sink.add_work(budget.saturating_sub(work_rep));
    sink.add_files(file_count as u64);
    Ok((file_count, total_bytes))
}

enum V2TryResult {
    NotV2,
    Stream(Result<(u32, u64), String>),
}

fn try_open_v2_from_reader<R: Read + Send>(
    folder_p: &Path,
    key: &[u8; 32],
    reader: &mut R,
    remaining_len: usize,
    init_total: bool,
    extra_cache_work: u64,
    sink: ProgressSink<'_>,
    collisions: &RestoreCollisionLog,
) -> V2TryResult {
    if remaining_len < 16 {
        return V2TryResult::NotV2;
    }
    let mut head = [0u8; 16];
    if reader.read_exact(&mut head).is_err() {
        return V2TryResult::NotV2;
    }
    let nonce0: [u8; 12] = head[..12].try_into().unwrap();
    let masked_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
    let meta_ct_len = (masked_len ^ v2_len_mask(key, &nonce0)) as usize;
    if meta_ct_len < 16 || 16 + meta_ct_len > remaining_len || meta_ct_len > 16 * 1024 * 1024 {
        return V2TryResult::NotV2;
    }
    let mut meta_ct = vec![0u8; meta_ct_len];
    if reader.read_exact(&mut meta_ct).is_err() {
        return V2TryResult::NotV2;
    }
    let Ok(meta_plain) = aes_gcm_open_pinned(key, &nonce0, b"FLKS2", &meta_ct) else {
        return V2TryResult::NotV2;
    };
    let data_remaining = (remaining_len - 16 - meta_ct_len) as u64;
    V2TryResult::Stream(restore_v2_stream(
        folder_p,
        key,
        meta_plain.as_slice(),
        reader,
        data_remaining,
        init_total,
        extra_cache_work,
        sink,
        collisions,
    ))
}

pub fn unseal_folder_from_session(
    session: &mut OpenVaultSession,
    folder: &Path,
) -> Result<(u32, u64), String> {
    unseal_folder_with_progress(session, folder, true, None, None)
}

fn resolve_folder_blob_path(entry: &SealedFolderEntry) -> PathBuf {
    let slug = folder_slug(&entry.folder_path);
    let canonical_blob = sealed_dir().join(format!("{slug}.dat"));
    if Path::new(&entry.blob_path).exists() {
        PathBuf::from(&entry.blob_path)
    } else if canonical_blob.exists() {
        canonical_blob
    } else {
        PathBuf::from(&entry.blob_path)
    }
}

fn is_heavy_folder_blob(entry: &SealedFolderEntry, blob_path: &Path) -> bool {
    let blob_len = fs::metadata(blob_path).map(|m| m.len()).unwrap_or(0);
    blob_len > 32 * 1024 * 1024 || entry.total_bytes > 32 * 1024 * 1024 || entry.file_count >= 100
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlobKind {
    V5,
    V4,
    Stream,
}

fn peek_folder_blob_kind(blob_path: &Path) -> BlobKind {
    let Ok(mut f) = File::open(blob_path) else {
        return BlobKind::Stream;
    };
    let mut head = [0u8; 97];
    let n = f.read(&mut head).unwrap_or(0);
    if (n >= 97 && &head[92..97] == b"FLKV5") || (n >= 5 && &head[..5] == b"FLKV5") {
        BlobKind::V5
    } else if (n >= 97 && &head[92..97] == b"FLKV4") || (n >= 5 && &head[..5] == b"FLKV4") {
        BlobKind::V4
    } else {
        BlobKind::Stream
    }
}

pub fn sealed_folder_mode_label(entry: &SealedFolderEntry) -> &'static str {
    let bp = resolve_folder_blob_path(entry);
    match peek_folder_blob_kind(&bp) {
        BlobKind::V5 => "Fast ACL",
        BlobKind::V4 => "Fast V4",
        BlobKind::Stream => "AES-256",
    }
}

fn unseal_entry_work_units(entry: &SealedFolderEntry, blob_path: &Path) -> u64 {
    let q_dir = quarantine_dir_for_slug(&folder_slug(&entry.folder_path));
    let cache_extra = hybrid_cache_reserved_units(&q_dir);
    match peek_folder_blob_kind(blob_path) {
        BlobKind::V5 => v5_tree_work_units(entry.file_count as usize, 0),
        BlobKind::V4 => (entry.file_count as u64)
            .max(1)
            .saturating_mul(PROGRESS_UNITS_PER_FILE)
            .saturating_add(cache_extra),
        BlobKind::Stream => {
            stream_tree_work_units_est(entry.file_count as usize, entry.total_bytes).saturating_add(cache_extra)
        }
    }
}

fn unseal_folder_entry_work(
    entry: &SealedFolderEntry,
    blob_path: &Path,
    audit_priv: Option<&[u8; 32]>,
    container_salt: &[u8; 32],
    batch_budget_units: Option<u64>,
    sink: ProgressSink<'_>,
) -> Result<(u32, u64, bool), String> {
    let folder_p = Path::new(&entry.folder_path);
    if is_reparse_point(folder_p) {
        return Err(format!(
            "refusing to unseal into reparse point folder: {}",
            folder_p.display()
        ));
    }
    fs::create_dir_all(folder_p).map_err(|e| format!("ensure folder: {e}"))?;
    let collisions = RestoreCollisionLog::default();

    strip_ntfs_deny_always(folder_p);
    remove_padlock_icon(folder_p);

    let mut out_files = entry.file_count;
    let mut out_bytes = entry.total_bytes;
    let slug = folder_slug(&entry.folder_path);
    let q_dir = quarantine_dir_for_slug(&slug);
    let init_single = batch_budget_units.is_none();

    if entry.is_sealed || blob_path.exists() {
        if !blob_path.exists() {
            if !q_dir.exists()
                && (entry.file_count == 0
                    || folder_matches_sealed_footprint(folder_p, entry.file_count, entry.total_bytes))
            {
                strip_ntfs_deny(folder_p);
                notify_explorer_dir(folder_p);
                let expected_u = batch_budget_units.unwrap_or_else(|| {
                    (entry.file_count as u64)
                        .max(1)
                        .saturating_mul(PROGRESS_UNITS_PER_FILE)
                });
                if init_single {
                    sink.commit_work(expected_u, entry.file_count.max(1) as u64);
                }
                sink.add_work(expected_u);
                sink.add_files(entry.file_count as u64);
                return Ok((entry.file_count, entry.total_bytes, false));
            }
            return Err(format!(
                "missing sealed vault blob for {}: {}",
                entry.folder_path,
                blob_path.display()
            ));
        }
        let f_len = fs::metadata(blob_path)
            .map_err(|e| format!("stat sealed blob: {e}"))?
            .len() as usize;
        if f_len < 28 {
            return Err("sealed blob truncated".into());
        }

        let mut handled = false;
        let mut is_stream_v2 = false;
        let mut is_v1 = false;
        let mut is_v4 = false;
        let mut used_stream_key: Option<[u8; 32]> = None;
        let read_io_cap = smart_stream_plan(f_len as u64).io_buf_bytes;
        let v5_budget_opt = batch_budget_units;
        let extra_cache_work = hybrid_cache_reserved_units(&q_dir);

        // Scope `f` tightly so the Win32 file handle closes BEFORE `fs::remove_file(blob_path)` below
        // (avoids DELETE_PENDING / ERROR_ACCESS_DENIED on immediate re-checks/re-locks).
        {
            let mut f = open_sequential_read(blob_path).map_err(|e| format!("open sealed blob: {e}"))?;

            // Try X25519 V3 asymmetric wrapper (`[92B V3 header][FLKV5 / FLKV4 / V2 stream]`)
            if f_len >= 120 {
                if let Some(priv_arr) = audit_priv {
                    let mut v3_hdr = [0u8; 92];
                    if f.read_exact(&mut v3_hdr).is_ok() {
                        let masked_eph: [u8; 32] = v3_hdr[..32].try_into().unwrap();
                        let wrap_nonce: [u8; 12] = v3_hdr[32..44].try_into().unwrap();
                        let eph_pub = mask_audit_pubkey(&masked_eph, container_salt);
                        let mut shared = x25519(priv_arr, &eph_pub);
                        let mut wrap_key = v3_wrap_key(&shared, &eph_pub);
                        volatile_zero(&mut shared);
                        if let Ok(eph_k_buf) =
                            aes_gcm_open_pinned(&wrap_key, &wrap_nonce, b"FLKV3KEY", &v3_hdr[44..92])
                        {
                            volatile_zero(&mut wrap_key);
                            if let Ok(eph_key) = <[u8; 32]>::try_from(eph_k_buf.as_slice()) {
                                let mut magic = [0u8; 5];
                                let has_magic = f.read_exact(&mut magic).is_ok();
                                if has_magic && &magic == b"FLKV5" {
                                    let mut r = BufReader::with_capacity(64 * 1024, f.try_clone().map_err(|e| e.to_string())?);
                                    let (fc, tb) = try_open_v5_from_reader(
                                        folder_p,
                                        &q_dir,
                                        &eph_key,
                                        &mut r,
                                        f_len - 97,
                                        init_single,
                                        v5_budget_opt,
                                        sink,
                                        &collisions,
                                    )?;
                                    out_files = fc;
                                    out_bytes = tb;
                                    handled = true;
                                } else if has_magic && &magic == b"FLKV4" {
                                    let mut r = BufReader::with_capacity(512 * 1024, f.try_clone().map_err(|e| e.to_string())?);
                                    let (fc, tb) = try_open_v4_from_reader(
                                        folder_p,
                                        &q_dir,
                                        &eph_key,
                                        &mut r,
                                        f_len - 97,
                                        init_single,
                                        sink,
                                        &collisions,
                                    )?;
                                    out_files = fc;
                                    out_bytes = tb;
                                    used_stream_key = Some(eph_key);
                                    handled = true;
                                    is_v4 = true;
                                } else if has_magic && &magic == b"FLKV6" {
                                    let mut r = BufReader::with_capacity(256 * 1024, f.try_clone().map_err(|e| e.to_string())?);
                                    let (fc, tb) = try_open_v6_from_reader(
                                        folder_p,
                                        &q_dir,
                                        &eph_key,
                                        &mut r,
                                        f_len - 97,
                                        init_single,
                                        extra_cache_work,
                                        sink,
                                        &collisions,
                                    )?;
                                    out_files = fc;
                                    out_bytes = tb;
                                    used_stream_key = Some(eph_key);
                                    handled = true;
                                    is_stream_v2 = true;
                                } else {
                                    f.seek(SeekFrom::Start(92)).map_err(|e| e.to_string())?;
                                    let mut r = BufReader::with_capacity(read_io_cap, f.try_clone().map_err(|e| e.to_string())?);
                                    if let V2TryResult::Stream(res) = try_open_v2_from_reader(
                                        folder_p,
                                        &eph_key,
                                        &mut r,
                                        f_len - 92,
                                        init_single,
                                        extra_cache_work,
                                        sink,
                                        &collisions,
                                    ) {
                                        let (fc, tb) = res?;
                                        out_files = fc;
                                        out_bytes = tb;
                                        used_stream_key = Some(eph_key);
                                        handled = true;
                                        is_stream_v2 = true;
                                    }
                                }
                            }
                        } else {
                            volatile_zero(&mut wrap_key);
                        }
                    }
                }
            }

            if !handled {
                f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                let mut magic = [0u8; 5];
                let has_magic = f.read_exact(&mut magic).is_ok();
                if has_magic && &magic == b"FLKV5" {
                    let mut r = BufReader::with_capacity(64 * 1024, f);
                    let (fc, tb) = try_open_v5_from_reader(
                        folder_p,
                        &q_dir,
                        &entry.folder_key,
                        &mut r,
                        f_len.saturating_sub(5),
                        init_single,
                        v5_budget_opt,
                        sink,
                        &collisions,
                    )?;
                    out_files = fc;
                    out_bytes = tb;
                    handled = true;
                } else if has_magic && &magic == b"FLKV4" {
                    let mut r = BufReader::with_capacity(512 * 1024, f);
                    let (fc, tb) = try_open_v4_from_reader(
                        folder_p,
                        &q_dir,
                        &entry.folder_key,
                        &mut r,
                        f_len.saturating_sub(5),
                        init_single,
                        sink,
                        &collisions,
                    )?;
                    out_files = fc;
                    out_bytes = tb;
                    used_stream_key = Some(entry.folder_key);
                    handled = true;
                    is_v4 = true;
                } else if has_magic && &magic == b"FLKV6" {
                    let mut r = BufReader::with_capacity(256 * 1024, f);
                    let (fc, tb) = try_open_v6_from_reader(
                        folder_p,
                        &q_dir,
                        &entry.folder_key,
                        &mut r,
                        f_len.saturating_sub(5),
                        init_single,
                        extra_cache_work,
                        sink,
                        &collisions,
                    )?;
                    out_files = fc;
                    out_bytes = tb;
                    used_stream_key = Some(entry.folder_key);
                    handled = true;
                    is_stream_v2 = true;
                } else {
                    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                    let mut r = BufReader::with_capacity(read_io_cap, f);
                    if let V2TryResult::Stream(res) = try_open_v2_from_reader(
                        folder_p,
                        &entry.folder_key,
                        &mut r,
                        f_len,
                        init_single,
                        extra_cache_work,
                        sink,
                        &collisions,
                    ) {
                        let (fc, tb) = res?;
                        out_files = fc;
                        out_bytes = tb;
                        used_stream_key = Some(entry.folder_key);
                        handled = true;
                        is_stream_v2 = true;
                    }
                }
            }
        }

        if !handled {
            // Backward-compatible V1 monolithic blob path
            let raw = fs::read(blob_path).map_err(|e| format!("read v1 blob: {e}"))?;
            if raw.len() < 28 {
                return Err("sealed blob truncated".into());
            }
            let nonce0: [u8; 12] = raw[..12].try_into().unwrap();
            let plain = aes_gcm_open_pinned(
                &entry.folder_key,
                &nonce0,
                entry.folder_path.as_bytes(),
                &raw[12..],
            )?;
            let v1_units = batch_budget_units.unwrap_or_else(|| {
                stream_tree_work_units_est(entry.file_count as usize, entry.total_bytes)
            });
            if init_single {
                sink.commit_work(v1_units, entry.file_count.max(1) as u64);
            }
            restore_tree_from_packed(folder_p, plain.as_slice(), &collisions)?;
            sink.add_work(v1_units);
            sink.add_files(entry.file_count as u64);
            is_v1 = true;
        }

        if q_dir.join("caches.hc").is_file() {
            let mut k = used_stream_key
                .take()
                .ok_or_else(|| "missing stream key for hybrid cache restore".to_string())?;
            let res = restore_hybrid_caches(folder_p, &q_dir, &k, extra_cache_work, sink, &collisions);
            volatile_zero(&mut k);
            let _ = res?;
        } else if let Some(mut k) = used_stream_key.take() {
            volatile_zero(&mut k);
        }

        if !is_v1 && !is_stream_v2 {
            // Ensure batch budget delta matches exact batch_budget_units if file_count drifted
            if let Some(expected_b) = batch_budget_units {
                let emitted_b = (out_files as u64)
                    .max(1)
                    .saturating_mul(PROGRESS_UNITS_PER_FILE);
                if is_v4 && expected_b > emitted_b {
                    sink.add_work(expected_b - emitted_b);
                }
            }
        }

        record_restore_collisions(&collisions);
        collisions.sync_created()?;
        let _ = fs::remove_file(blob_path);
        notify_explorer_dir(folder_p);
        return Ok((out_files, out_bytes, true));
    }

    if let Some(expected_u) = batch_budget_units {
        sink.add_work(expected_u);
        sink.add_files(entry.file_count as u64);
    }
    notify_explorer_dir(folder_p);
    Ok((out_files, out_bytes, false))
}

pub fn unseal_folder_with_progress(
    session: &mut OpenVaultSession,
    folder: &Path,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(u32, u64), String> {
    unseal_folder_with_tracker(
        session,
        folder,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn unseal_folder_with_prog(
    session: &mut OpenVaultSession,
    folder: &Path,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<(u32, u64), String> {
    unseal_folder_with_tracker(
        session,
        folder,
        persist_vault,
        ProgressSink::from_tracker(prog),
    )
}

fn unseal_folder_with_tracker(
    session: &mut OpenVaultSession,
    folder: &Path,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<(u32, u64), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    reconcile_v3_lock_state(session);
    let abs = canonical_folder(folder);
    let clean_path = abs.to_string_lossy().trim_start_matches(r"\\?\").to_string();

    let idx = session
        .sealed_folders
        .iter()
        .position(|s| s.folder_path.eq_ignore_ascii_case(&clean_path))
        .ok_or_else(|| "folder is not registered as an L0 sealed folder".to_string())?;

    let entry = session.sealed_folders[idx].clone();
    let blob_path = resolve_folder_blob_path(&entry);
    session.sealed_folders[idx].blob_path = blob_path.to_string_lossy().to_string();
    let priv_arr_opt: Option<[u8; 32]> = session
        .audit_priv
        .as_ref()
        .and_then(|b| b.as_slice().try_into().ok());

    sink.enable_persist_tail(persist_vault);
    sink.seed_workload(entry.total_bytes, entry.file_count.max(1) as u64, harder_encryption_config_enabled());
    let (out_files, out_bytes, had_blob) = unseal_folder_entry_work(
        &entry,
        &blob_path,
        priv_arr_opt.as_ref(),
        &session.container_salt,
        None,
        sink,
    )?;

    session.sealed_folders[idx].file_count = out_files;
    session.sealed_folders[idx].total_bytes = out_bytes;
    session.sealed_folders[idx].is_sealed = false;
    if persist_vault && (had_blob || entry.is_sealed) {
        if had_blob {
            session.audit_log.push(AuditRecord {
                ts_unix: unix_now(),
                code: "folder-unseal".into(),
                detail: format!("{} ({out_files} files)", entry.folder_path),
            });
        }
        session.save_container()?;
    }

    let _ = sync_guard_index_from_session(session);
    sink.release_persist_tail();
    sink.finish();
    Ok((out_files, out_bytes))
}

fn restore_v2_stream<R: Read + Send>(
    root: &Path,
    folder_key: &[u8; 32],
    meta: &[u8],
    reader: &mut R,
    data_remaining_bytes: u64,
    init_total: bool,
    extra_cache_work: u64,
    sink: ProgressSink<'_>,
    collisions: &RestoreCollisionLog,
) -> Result<(u32, u64), String> {
    let mut cur = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        if *pos + n > meta.len() {
            return Err("corrupted v2 folder metadata".into());
        }
        let s = &meta[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };

    let dir_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut dirs = Vec::with_capacity(dir_count);
    for _ in 0..dir_count {
        let dlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, dlen)?).map_err(|_| "bad utf8 dir")?;
        if rel.contains("..") || rel.starts_with('/') || rel.contains(':') {
            return Err("unsafe dir path inside archive".into());
        }
        dirs.push(rel.to_string());
    }
    create_subdirs_parallel(root, &dirs)?;

    let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut file_entries = Vec::with_capacity(file_count);
    let mut tot = 0u64;
    let mut work_total = 0u64;
    for _ in 0..file_count {
        let rlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, rlen)?)
            .map_err(|_| "bad utf8 file")?
            .to_string();
        if rel.contains("..") || rel.starts_with('/') || rel.contains(':') {
            return Err("unsafe file path inside archive".into());
        }
        let size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        tot = tot.saturating_add(size);
        work_total = work_total.saturating_add(stream_file_work_units(size));
        file_entries.push((rel, size));
    }

    let exact_est = stream_tree_work_units_est(file_count, tot);
    let target_budget = exact_est.max(work_total);
    if init_total {
        sink.commit_work(target_budget.saturating_add(extra_cache_work), file_count.max(1) as u64);
    }

    // Backward-compatible V2 chunk-size auto-detection: older FLOCK builds wrote 1 MiB chunks
    // while newer builds use 2 MiB chunks. Compute exact byte length (`tot + 28 * chunks(cs)`).
    let expected_stream_bytes = |cs: usize| -> u64 {
        let cs_u64 = cs as u64;
        let chunks: u64 = file_entries
            .iter()
            .map(|&(_, sz)| if sz == 0 { 0 } else { (sz + cs_u64 - 1) / cs_u64 })
            .sum();
        tot.saturating_add(chunks.saturating_mul(28))
    };
    let chunk_size = [STREAM_CHUNK_SIZE, 1024 * 1024, 512 * 1024, 256 * 1024, 64 * 1024]
        .into_iter()
        .find(|&cs| expected_stream_bytes(cs) == data_remaining_bytes)
        .unwrap_or(STREAM_CHUNK_SIZE);

    let cipher = AesStreamCipher::new(folder_key)?;
    if file_entries.is_empty() {
        sink.add_work(target_budget);
        return Ok((0, 0));
    }

    let targets: Vec<(PathBuf, u64)> = file_entries
        .into_iter()
        .map(|(rel, sz)| (root.join(rel.replace('/', "\\")), sz))
        .collect();

    let max_file_sz = targets.iter().map(|(_, s)| *s).max().unwrap_or(0);
    let plan = smart_stream_plan(tot);
    let slot_stride = (max_file_sz as usize).clamp(1, chunk_size);
    let use_overlap = plan.use_async_writer && tot > STREAM_CHUNK_SIZE as u64;

    if !use_overlap {
        let mut pkt_buf = vec![0u8; slot_stride];
        let mut chunk_idx = 0u64;
        let mut emitted_sum = 0u64;

        for (target, size) in targets {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            if size == 0 {
                drop(create_new_file_no_overwrite(&target, true, None, Some(collisions))?.0);
                let u = stream_file_work_units(0);
                emitted_sum = emitted_sum.saturating_add(u);
                sink.add_work(u);
                sink.add_files(1);
                continue;
            }
            let (mut w, _) = create_new_stream_writer_no_overwrite(
                &target,
                size,
                plan.io_buf_bytes,
                true,
                Some(collisions),
            )?;
            let mut rem = size;
            let file_total_u = stream_file_work_units(size);
            let stream_u = (file_total_u.saturating_mul(8)) / 9;
            let mut file_written = 0u64;
            let mut file_rep = 0u64;

            while rem > 0 {
                let want = (rem as usize).min(slot_stride);
                let mut nonce_i = [0u8; 12];
                let mut tag_i = [0u8; 16];
                reader
                    .read_exact(&mut nonce_i)
                    .map_err(|e| format!("read chunk nonce: {e}"))?;
                reader
                    .read_exact(&mut pkt_buf[..want])
                    .map_err(|e| format!("read chunk data: {e}"))?;
                reader
                    .read_exact(&mut tag_i)
                    .map_err(|e| format!("read chunk tag: {e}"))?;
                let aad = chunk_idx.to_le_bytes();
                cipher.open_in_place(&nonce_i, &aad, &mut pkt_buf[..want], &tag_i)?;
                w.write_all(&pkt_buf[..want]).map_err(|e| e.to_string())?;
                file_written = file_written.saturating_add(want as u64);
                let target_u = (file_written.saturating_mul(stream_u)) / size;
                let delta = target_u.saturating_sub(file_rep);
                if delta > 0 {
                    file_rep = target_u;
                    emitted_sum = emitted_sum.saturating_add(delta);
                    sink.add_work(delta);
                }
                rem -= want as u64;
                chunk_idx = chunk_idx.saturating_add(1);
            }
            w.flush().map_err(|e| e.to_string())?;
            let rem_u = file_total_u.saturating_sub(file_rep);
            if rem_u > 0 {
                emitted_sum = emitted_sum.saturating_add(rem_u);
                sink.add_work(rem_u);
            }
            sink.add_files(1);
        }
        volatile_zero(&mut pkt_buf);
        let adj = target_budget.saturating_sub(emitted_sum);
        sink.add_work(adj);
        return Ok((file_count as u32, tot));
    }

    // Continuous persistent-worker decryption + coalesce/WriteThrough writer pipeline
    let _heavy_guard = HeavyStreamGuard::acquire(tot >= 128 * 1024 * 1024);
    struct ActiveFile {
        w: BufWriter<File>,
        orig_sz: u64,
        file_total_u: u64,
        stream_u: u64,
        written: u64,
        rep_u: u64,
    }
    let targets_ref = &targets;
    let mut cur_idx = 0usize;
    let mut active: Option<ActiveFile> = None;
    let mut emitted_sum = 0u64;

    let open_zeroes_from = |idx: &mut usize, emitted: &mut u64| -> Result<(), String> {
        while *idx < targets_ref.len() && targets_ref[*idx].1 == 0 {
            let p = &targets_ref[*idx].0;
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).map_err(|e| e.to_string())?;
            }
            drop(create_new_file_no_overwrite(p, true, None, Some(collisions))?.0);
            let u = stream_file_work_units(0);
            *emitted = emitted.saturating_add(u);
            sink.add_work(u);
            sink.add_files(1);
            *idx += 1;
        }
        Ok(())
    };
    open_zeroes_from(&mut cur_idx, &mut emitted_sum)?;

    run_chunk_pipeline(
        slot_stride,
        plan.slots,
        plan.crypto_workers,
        PipelineOp::Decrypt { cipher: &cipher },
        |pipe| {
            let mut chunk_idx = 0u64;
            for &(_, size) in targets_ref {
                let mut rem = size;
                while rem > 0 {
                    let want = (rem as usize).min(slot_stride);
                    let Some(mut buf) = pipe.pop_free() else {
                        return Ok(());
                    };
                    let mut nonce_i = [0u8; 12];
                    let mut tag_i = [0u8; 16];
                    if let Err(e) = reader.read_exact(&mut nonce_i) {
                        volatile_zero(&mut buf[..want]);
                        return Err(format!("read chunk nonce: {e}"));
                    }
                    if let Err(e) = reader.read_exact(&mut buf[..want]) {
                        volatile_zero(&mut buf[..want]);
                        return Err(format!("read chunk data: {e}"));
                    }
                    if let Err(e) = reader.read_exact(&mut tag_i) {
                        volatile_zero(&mut buf[..want]);
                        return Err(format!("read chunk tag: {e}"));
                    }
                    let pkt = PipeChunk {
                        chunk_idx,
                        nonce: nonce_i,
                        tag: tag_i,
                        len: want,
                        buf,
                    };
                    if !pipe.push_work(pkt) {
                        return Ok(());
                    }
                    rem -= want as u64;
                    chunk_idx = chunk_idx.saturating_add(1);
                }
            }
            Ok(())
        },
        |pkt| {
            let slice = &pkt.buf[..pkt.len];
            let mut pos = 0usize;
            while pos < slice.len() {
                if active.is_none() {
                    open_zeroes_from(&mut cur_idx, &mut emitted_sum)?;
                    if cur_idx >= targets_ref.len() {
                        return Err("unexpected trailing decrypted bytes".into());
                    }
                    let (ref tgt, sz) = targets_ref[cur_idx];
                    if let Some(par) = tgt.parent() {
                        fs::create_dir_all(par).map_err(|e| e.to_string())?;
                    }
                    // Direct single-write fast path for small files fitting completely in current chunk
                    if sz < 512 * 1024 && (slice.len() - pos) >= sz as usize {
                        let (mut f, _) = create_new_file_no_overwrite(tgt, true, None, Some(collisions))?;
                        f.write_all(&slice[pos..pos + sz as usize])
                            .map_err(|e| e.to_string())?;
                        pos += sz as usize;
                        let ft = stream_file_work_units(sz);
                        emitted_sum = emitted_sum.saturating_add(ft);
                        sink.add_work(ft);
                        sink.add_files(1);
                        cur_idx += 1;
                        open_zeroes_from(&mut cur_idx, &mut emitted_sum)?;
                        continue;
                    }
                    let (w, _) = create_new_stream_writer_no_overwrite(
                        tgt,
                        sz,
                        plan.io_buf_bytes,
                        true,
                        Some(collisions),
                    )?;
                    let ft = stream_file_work_units(sz);
                    active = Some(ActiveFile {
                        w,
                        orig_sz: sz,
                        file_total_u: ft,
                        stream_u: (ft.saturating_mul(8)) / 9,
                        written: 0,
                        rep_u: 0,
                    });
                }
                let af = active.as_mut().unwrap();
                let rem = af.orig_sz.saturating_sub(af.written);
                let take = (slice.len() - pos).min(rem as usize);
                af.w.write_all(&slice[pos..pos + take])
                    .map_err(|e| e.to_string())?;
                pos += take;
                af.written = af.written.saturating_add(take as u64);
                if af.orig_sz > 0 {
                    let tgt_u = (af.written.saturating_mul(af.stream_u)) / af.orig_sz;
                    let delta = tgt_u.saturating_sub(af.rep_u);
                    if delta > 0 {
                        af.rep_u = tgt_u;
                        emitted_sum = emitted_sum.saturating_add(delta);
                        sink.add_work(delta);
                    }
                }
                if af.written >= af.orig_sz {
                    let finished = active.take().unwrap();
                    finished
                        .w
                        .into_inner()
                        .map_err(|e| e.to_string())
                        .and_then(|mut f| f.flush().map_err(|e| e.to_string()))?;
                    let rem_u = finished.file_total_u.saturating_sub(finished.rep_u);
                    if rem_u > 0 {
                        emitted_sum = emitted_sum.saturating_add(rem_u);
                        sink.add_work(rem_u);
                    }
                    sink.add_files(1);
                    cur_idx += 1;
                    open_zeroes_from(&mut cur_idx, &mut emitted_sum)?;
                }
            }
            Ok(())
        },
    )?;

    open_zeroes_from(&mut cur_idx, &mut emitted_sum)?;
    let adj = target_budget.saturating_sub(emitted_sum);
    sink.add_work(adj);
    Ok((file_count as u32, tot))
}

pub fn release_sealed_folder(session: &mut OpenVaultSession, folder: &Path) -> Result<String, String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let abs = canonical_folder(folder);
    let clean_path = abs.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let idx = session
        .sealed_folders
        .iter()
        .position(|s| s.folder_path.eq_ignore_ascii_case(&clean_path))
        .ok_or_else(|| "sealed folder not found".to_string())?;

    let entry = session.sealed_folders[idx].clone();
    let slug = folder_slug(&entry.folder_path);
    let canonical_blob = sealed_dir().join(format!("{slug}.dat"));
    let q_dir = quarantine_dir_for_slug(&slug);
    let folder_p = Path::new(&clean_path);
    if entry.is_sealed
        || Path::new(&entry.blob_path).exists()
        || canonical_blob.exists()
        || q_dir.exists()
    {
        unseal_folder_from_session(session, folder_p)?;
    }
    if q_dir.exists() || is_reparse_point(&q_dir) {
        if is_reparse_point(&q_dir) {
            return Err(format!(
                "refusing to remove reparse-point quarantine folder {}",
                q_dir.display()
            ));
        }
        strip_ntfs_deny_always(&q_dir);
        let has_entries = fs::read_dir(&q_dir)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(true);
        if has_entries {
            return Err(format!(
                "quarantine folder {} still contains unindexed files — recover them before releasing",
                q_dir.display()
            ));
        }
        fs::remove_dir(&q_dir)
            .map_err(|e| format!("remove empty quarantine folder {}: {e}", q_dir.display()))?;
    }
    let removed = session.sealed_folders.remove(idx);
    let _ = fs::remove_file(&removed.blob_path);
    if canonical_blob.exists() {
        let _ = fs::remove_file(&canonical_blob);
    }
    if let Err(warn) = restore_folder_normal_state(folder_p) {
        session.audit_log.push(AuditRecord {
            ts_unix: unix_now(),
            code: "folder-release-warn".into(),
            detail: format!("{}: {warn}", removed.folder_path),
        });
    }
    session.audit_log.push(AuditRecord {
        ts_unix: unix_now(),
        code: "folder-release".into(),
        detail: removed.folder_path.clone(),
    });
    session.save_container()?;
    let _ = sync_guard_index_from_session(session);
    Ok(removed.folder_path)
}

pub fn reseal_all_open_folders_fast(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> usize {
    reseal_all_open_folders_checked(session, persist_vault, done_bytes, total_bytes_out)
        .unwrap_or(0)
}

fn collect_open_folder_scans(
    session: &mut OpenVaultSession,
    sink: ProgressSink<'_>,
) -> (Vec<(String, TreeScan)>, u64, Option<String>) {
    if let Some((a, b)) = find_any_nested_pair(&session.sealed_folders) {
        return (Vec::new(), 0, Some(nested_overlap_err(a, b)));
    }
    let open_paths: Vec<String> = session
        .sealed_folders
        .iter()
        .filter(|s| !s.is_sealed)
        .map(|s| s.folder_path.clone())
        .collect();
    if open_paths.is_empty() {
        return (Vec::new(), 0, None);
    }
    let workers = cpu_thread_count().min(8).min(open_paths.len()).max(1);
    let slots: Vec<std::sync::Mutex<Option<Result<(String, TreeScan, u64), String>>>> =
        (0..open_paths.len()).map(|_| std::sync::Mutex::new(None)).collect();
    let total_dirs = open_paths.len() as u64;
    let scanned_dirs = AtomicU64::new(0);

    if workers == 1 {
        for (i, p) in open_paths.iter().enumerate() {
            let fp = Path::new(p);
            if fs::read_dir(fp).is_err() {
                strip_ntfs_deny(fp);
            }
            let r = normalize_folder_path(fp).and_then(|cp| {
                let sc = collect_tree_and_sizes(Path::new(&cp))?;
                let w = effective_work_units(Path::new(&cp), &sc);
                Ok((cp, sc, w))
            });
            *slots[i].lock().unwrap() = Some(r);
            let done_d = scanned_dirs.fetch_add(1, Ordering::Relaxed) + 1;
            sink.advance_prep(2 + (done_d.saturating_mul(6)) / total_dirs);
        }
    } else {
        let next_i = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|sc_scope| {
            for _ in 0..workers {
                sc_scope.spawn(|| loop {
                    let i = next_i.fetch_add(1, Ordering::Relaxed);
                    if i >= open_paths.len() {
                        break;
                    }
                    let fp = Path::new(&open_paths[i]);
                    if fs::read_dir(fp).is_err() {
                        strip_ntfs_deny(fp);
                    }
                    let r = normalize_folder_path(fp).and_then(|cp| {
                        let sc = collect_tree_and_sizes(Path::new(&cp))?;
                        let w = effective_work_units(Path::new(&cp), &sc);
                        Ok((cp, sc, w))
                    });
                    *slots[i].lock().unwrap() = Some(r);
                    let done_d = scanned_dirs.fetch_add(1, Ordering::Relaxed) + 1;
                    sink.advance_prep(2 + (done_d.saturating_mul(6)) / total_dirs);
                });
            }
        });
    }

    let mut scans = Vec::with_capacity(open_paths.len());
    let mut work_sum = 0u64;
    let mut first_err = None;
    for slot in slots {
        if let Some(res) = slot.into_inner().ok().flatten() {
            match res {
                Ok((clean_p, scan, work)) => {
                    work_sum = work_sum.saturating_add(work);
                    scans.push((clean_p, scan));
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
    }
    (scans, work_sum, first_err)
}

fn seal_scanned_open_folders(
    session: &mut OpenVaultSession,
    scans: &[(String, TreeScan)],
    persist_vault: bool,
    sink: ProgressSink<'_>,
    mut first_err: Option<String>,
) -> Result<usize, String> {
    if scans.is_empty() {
        if let Some(err) = first_err {
            return Err(err);
        }
        return Ok(0);
    }
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;
    let mut tasks = Vec::with_capacity(scans.len());
    for (clean_p, scan) in scans {
        let slug = folder_slug(clean_p);
        let blob_path = sealed_dir().join(format!("{slug}.dat"));
        match prepare_folder_seal_seed(session, clean_p, scan, &blob_path) {
            Ok(seed) => {
                let fp = Path::new(clean_p);
                let heavy = !seed.already_sealed_meta.is_some()
                    && !should_use_v5(fp, scan)
                    && scan.total_bytes > V5_THRESHOLD_BYTES;
                tasks.push(((seed, clean_p.as_str(), scan), heavy));
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    let results = smart_parallel_map(tasks, &|(seed, clean_p, scan)| {
        seal_folder_seed_work(seed, clean_p, scan, sink)
    });

    let mut count = 0usize;
    for res in results {
        match res {
            Ok((existing_idx, entry, _, _)) => {
                if let Some(idx) = existing_idx {
                    session.sealed_folders[idx] = entry;
                } else {
                    session.sealed_folders.push(entry);
                }
                count += 1;
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if count > 0 {
        if persist_vault {
            session.audit_log.push(AuditRecord {
                ts_unix: unix_now(),
                code: "folder-seal-all".into(),
                detail: format!("{count} folder(s) locked"),
            });
            session.save_container()?;
        }
        let _ = sync_guard_index_from_session(session);
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(count)
}

pub fn reseal_all_open_folders_checked(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<usize, String> {
    reseal_all_open_folders_tracker(
        session,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn reseal_all_open_folders_with_prog(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<usize, String> {
    reseal_all_open_folders_tracker(session, persist_vault, ProgressSink::from_tracker(prog))
}

fn reseal_all_open_folders_tracker(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<usize, String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let dir_repaired = reconcile_v3_lock_state(session);
    sink.enable_persist_tail(persist_vault);
    let (scans, work_sum, scan_err) = collect_open_folder_scans(session, sink);
    let files_sum: u64 = scans.iter().map(|(_, s)| s.files.len() as u64).sum();
    let bytes_sum: u64 = scans.iter().map(|(_, s)| s.total_bytes).sum();
    sink.seed_workload(bytes_sum, files_sum, harder_encryption_config_enabled());
    sink.commit_work(work_sum.max(1), files_sum);
    let res = seal_scanned_open_folders(session, &scans, persist_vault, sink, scan_err);
    if dir_repaired && res.as_ref().map(|c| *c == 0).unwrap_or(false) && persist_vault {
        let _ = session.save_container();
    }
    if res.is_ok() {
        sink.release_persist_tail();
        sink.finish();
    }
    res
}

/// Unlocks ALL currently locked directories (`sealed_folders`) under `Main`, leaving standalone files untouched.
#[cfg(test)]
pub fn unseal_all_locked_folders_checked(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(usize, u32, u64), String> {
    unseal_all_locked_folders_tracker(
        session,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn unseal_all_locked_folders_with_prog(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<(usize, u32, u64), String> {
    unseal_all_locked_folders_tracker(session, persist_vault, ProgressSink::from_tracker(prog))
}

fn unseal_all_locked_folders_tracker(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<(usize, u32, u64), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let dir_repaired = reconcile_v3_lock_state(session);
    let mut sum = 0u64;
    let mut files_sum = 0u64;
    let mut tasks: Vec<((usize, SealedFolderEntry, PathBuf, u64), bool)> = Vec::new();
    for (idx, sf) in session.sealed_folders.iter().enumerate() {
        if sf.is_sealed || Path::new(&sf.blob_path).exists() {
            let blob_p = resolve_folder_blob_path(sf);
            let wu = unseal_entry_work_units(sf, &blob_p);
            sum = sum.saturating_add(wu);
            files_sum = files_sum.saturating_add(sf.file_count.max(1) as u64);
            let heavy = is_heavy_folder_blob(sf, &blob_p);
            tasks.push(((idx, sf.clone(), blob_p, wu), heavy));
        }
    }
    sink.enable_persist_tail(persist_vault);
    let bytes_sum: u64 = tasks.iter().map(|((_, entry, _, _), _)| entry.total_bytes).sum();
    sink.seed_workload(bytes_sum, files_sum, harder_encryption_config_enabled());
    sink.commit_work(sum.max(PROGRESS_UNITS_PER_FILE), files_sum);
    let priv_arr_opt: Option<[u8; 32]> = session
        .audit_priv
        .as_ref()
        .and_then(|b| b.as_slice().try_into().ok());
    let salt = session.container_salt;

    let results = smart_parallel_map(tasks, &|(idx, entry, blob_p, wu)| {
        let (fc, tb, _had) = unseal_folder_entry_work(
            &entry,
            &blob_p,
            priv_arr_opt.as_ref(),
            &salt,
            Some(wu),
            sink,
        )?;
        Ok((idx, blob_p, fc, tb))
    });

    let mut unlocked = 0usize;
    let mut tot_files = 0u32;
    let mut tot_bytes = 0u64;
    let mut first_err: Option<String> = None;
    for res in results {
        match res {
            Ok((idx, blob_p, fc, tb)) => {
                session.sealed_folders[idx].blob_path = blob_p.to_string_lossy().to_string();
                session.sealed_folders[idx].file_count = fc;
                session.sealed_folders[idx].total_bytes = tb;
                session.sealed_folders[idx].is_sealed = false;
                unlocked += 1;
                tot_files = tot_files.saturating_add(fc);
                tot_bytes = tot_bytes.saturating_add(tb);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if (unlocked > 0 || dir_repaired) && persist_vault {
        if unlocked > 0 {
            session.audit_log.push(AuditRecord {
                ts_unix: unix_now(),
                code: "folder-unseal-all".into(),
                detail: format!("{unlocked} dir(s) unlocked ({tot_files} files, {tot_bytes} B)"),
            });
        }
        session.save_container()?;
    }
    let _ = sync_guard_index_from_session(session);
    if let Some(err) = first_err {
        if unlocked == 0 {
            return Err(err);
        }
        return Err(format!("Unlocked {unlocked} dir(s); 1 error: {err}"));
    }
    sink.release_persist_tail();
    sink.finish();
    Ok((unlocked, tot_files, tot_bytes))
}

// ============================================================================
// Standalone Encrypted File Locker (`Files` tab — X25519 V3 + Streaming AES-256-GCM)
// ============================================================================

pub fn file_slug(path: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"FLOCK-FILE-V1:");
    h.update(path.to_uppercase().as_bytes());
    let digest = h.finalize();
    format!("f_{}", to_hex(&digest[..16]))
}

fn assert_safe_file(clean: &str) -> Result<(), String> {
    let up = clean.trim_end_matches('\\').to_uppercase();
    for env_key in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(val) = std::env::var(env_key) {
            let vup = val.trim_end_matches('\\').to_uppercase();
            if !vup.is_empty() && (up == vup || up.starts_with(&(vup + "\\"))) {
                return Err(format!("refusing to lock protected system file: {clean}"));
            }
        }
    }
    let flock_up = appdata_flock_dir().to_string_lossy().trim_end_matches('\\').to_uppercase();
    if !flock_up.is_empty() && (up == flock_up || up.starts_with(&(flock_up + "\\"))) {
        return Err(format!("refusing to lock FLOCK internal vault file: {clean}"));
    }
    let fname = Path::new(clean)
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        fname.as_str(),
        "desktop.ini" | "ntuser.dat" | "bootmgr" | "pagefile.sys" | "hiberfil.sys" | "swapfile.sys"
    ) {
        return Err(format!("refusing to lock critical OS file: {clean}"));
    }
    Ok(())
}

fn canonical_file_path_str(file: &Path) -> String {
    if let Ok(abs) = fs::canonicalize(file) {
        return abs.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    }
    if let (Some(parent), Some(fname)) = (file.parent(), file.file_name()) {
        if let Ok(p_abs) = fs::canonicalize(parent) {
            return p_abs
                .join(fname)
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string();
        }
    }
    file.to_string_lossy().trim_start_matches(r"\\?\").to_string()
}

pub fn normalize_file_path(file: &Path) -> Result<String, String> {
    if is_link_reparse_point(file) {
        return Err(format!(
            "refusing to lock symlink or junction file: {}",
            file.display()
        ));
    }
    if let Some(parent) = file.parent() {
        if !parent.as_os_str().is_empty() && is_link_reparse_point(parent) {
            return Err(format!(
                "refusing to lock file inside symlink or junction parent: {}",
                parent.display()
            ));
        }
    }
    let meta = fs::symlink_metadata(file)
        .map_err(|_| format!("not an existing file: {}", file.display()))?;
    if !meta.is_file() {
        return Err(format!("not an existing file: {}", file.display()));
    }
    if (meta.file_attributes() & ATTR_ONEDRIVE_OFFLINE) != 0 {
        return Err(format!(
            "OneDrive cloud-only file '{}' isn't downloaded — right-click file > Always keep on this device",
            file.display()
        ));
    }
    let clean = canonical_file_path_str(file);
    assert_safe_file(&clean)?;
    Ok(clean)
}

fn wrap_v3_file_header(vault_path: &Path, eph_key: &[u8; 32]) -> Result<[u8; 92], String> {
    let (salt, audit_pub) = read_vault_audit_pubkey(vault_path)?;
    let mut eph_priv = [0u8; 32];
    csprng_fill(&mut eph_priv)?;
    let eph_pub = x25519_base(&eph_priv);
    let masked_eph = mask_audit_pubkey(&eph_pub, &salt);
    let mut shared = x25519(&eph_priv, &audit_pub);
    volatile_zero(&mut eph_priv);
    let mut wrap_key = v3_wrap_key(&shared, &eph_pub);
    volatile_zero(&mut shared);
    let (wrap_nonce, wrap_ct) = aes_gcm_seal(&wrap_key, b"FLKV3KEY", eph_key)?;
    volatile_zero(&mut wrap_key);
    if wrap_ct.len() != 48 {
        return Err("unexpected V3 wrap ciphertext length".into());
    }
    let mut out = [0u8; 92];
    out[..32].copy_from_slice(&masked_eph);
    out[32..44].copy_from_slice(&wrap_nonce);
    out[44..92].copy_from_slice(&wrap_ct);
    Ok(out)
}

fn unwrap_v3_file_header(
    v3_hdr: &[u8; 92],
    audit_priv: &[u8; 32],
    container_salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let masked_eph: [u8; 32] = v3_hdr[..32].try_into().unwrap();
    let wrap_nonce: [u8; 12] = v3_hdr[32..44].try_into().unwrap();
    let eph_pub = mask_audit_pubkey(&masked_eph, container_salt);
    let mut shared = x25519(audit_priv, &eph_pub);
    let mut wrap_key = v3_wrap_key(&shared, &eph_pub);
    volatile_zero(&mut shared);
    let eph_buf = aes_gcm_open_pinned(&wrap_key, &wrap_nonce, b"FLKV3KEY", &v3_hdr[44..92])?;
    volatile_zero(&mut wrap_key);
    <[u8; 32]>::try_from(eph_buf.as_slice()).map_err(|_| "corrupted V3 file key".into())
}

/// Encrypts a standalone file 100% end-to-end under X25519 V3 + chunked AES-256-GCM (`FLKFILE1`)
/// into `blob_path` (`sealed/f_<slug>.fdat`) and removes the plaintext file after verifying no app
/// holds an open lock on it.
fn seal_single_file_v3_sink(
    vault_path: &Path,
    file_p: &Path,
    clean_path: &str,
    blob_path: &Path,
    sink: ProgressSink<'_>,
) -> Result<u64, String> {
    if is_link_reparse_point(file_p) {
        return Err(format!(
            "refusing to lock symlink or junction file: {}",
            file_p.display()
        ));
    }
    let parent = file_p
        .parent()
        .ok_or_else(|| "file has no parent directory".to_string())?;
    if !parent.as_os_str().is_empty() && is_link_reparse_point(parent) {
        return Err(format!(
            "refusing to lock file inside symlink or junction parent: {}",
            parent.display()
        ));
    }
    let meta = fs::symlink_metadata(file_p)
        .map_err(|e| format!("file missing on disk {}: {e}", file_p.display()))?;
    if !meta.is_file() {
        return Err(format!("file missing on disk: {}", file_p.display()));
    }
    if (meta.file_attributes() & ATTR_ONEDRIVE_OFFLINE) != 0 {
        return Err(format!(
            "OneDrive cloud-only file '{}' isn't downloaded — right-click file > Always keep on this device",
            file_p.display()
        ));
    }
    if blob_path.exists() {
        return Err(format!(
            "encrypted vault blob already exists for {} — unlock before re-sealing",
            file_p.display()
        ));
    }
    let orig_size = meta.len();

    clear_readonly_attr(file_p);
    let slug = file_slug(clean_path);
    let stage_rnd = crate::mem::csprng_u32().unwrap_or(0);
    let staged_p = parent.join(format!(".~flk_{slug}.{}.{stage_rnd:08x}.stage", std::process::id()));
    if let Err(e) = fs::rename(file_p, &staged_p) {
        return Err(format!(
            "close open app using {} before locking: {e}",
            file_p.display()
        ));
    }
    set_win32_attrs(&staged_p, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);

    let seal_res = (|| -> Result<(u64, u64), String> {
        struct KeyZeroGuard([u8; 32]);
        impl Drop for KeyZeroGuard {
            fn drop(&mut self) {
                volatile_zero(&mut self.0);
            }
        }
        let mut eph_key = KeyZeroGuard([0u8; 32]);
        csprng_fill(&mut eph_key.0)?;
        let v3_hdr = wrap_v3_file_header(vault_path, &eph_key.0)?;

        let mut base_nonce = [0u8; 12];
        csprng_fill(&mut base_nonce)?;
        let path_bytes = clean_path.as_bytes();
        let plen = u16::try_from(path_bytes.len()).map_err(|_| "file path too long".to_string())?;
        let mut meta_plain = Vec::with_capacity(22 + path_bytes.len());
        meta_plain.extend_from_slice(&base_nonce);
        meta_plain.extend_from_slice(&orig_size.to_le_bytes());
        meta_plain.extend_from_slice(&plen.to_le_bytes());
        meta_plain.extend_from_slice(path_bytes);

        let seal_meta = aes_gcm_seal(&eph_key.0, b"FLKFILE1", &meta_plain);
        volatile_zero(&mut meta_plain);
        let (m_nonce, m_ct) = seal_meta?;
        let masked_len = (m_ct.len() as u32) ^ v2_len_mask(&eph_key.0, &m_nonce);

        if let Some(bp) = blob_path.parent() {
            fs::create_dir_all(bp).map_err(|e| e.to_string())?;
        }
        let tmp_blob = unique_tmp_path(blob_path, "ftmp");
        let mut tmp_guard = TmpFileGuard::new(tmp_blob.clone());

        let file_total_u = stream_file_work_units(orig_size);
        let stream_reported = {
            let plan = smart_stream_plan(orig_size);
            let mut w = create_stream_writer(&tmp_blob, orig_size, plan.io_buf_bytes, true, true)
                .map_err(|e| format!("create encrypted file blob: {e}"))?;

            w.write_all(&v3_hdr).map_err(|e| e.to_string())?;
            w.write_all(b"FLKFILE1").map_err(|e| e.to_string())?;
            w.write_all(&m_nonce).map_err(|e| e.to_string())?;
            w.write_all(&masked_len.to_le_bytes()).map_err(|e| e.to_string())?;
            w.write_all(&m_ct).map_err(|e| e.to_string())?;

            let cipher = AesStreamCipher::new(&eph_key.0)?;
            stream_files_encrypted_double_buffered(
                &[staged_p.as_path()],
                &[orig_size],
                orig_size,
                w,
                &cipher,
                &base_nonce,
                sink,
            )?
        };
        drop(eph_key);
        fs::rename(&tmp_blob, blob_path).map_err(|e| format!("commit encrypted blob: {e}"))?;
        tmp_guard.disarm();
        set_win32_attrs(
            blob_path,
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        );
        Ok((stream_reported, file_total_u))
    })();

    let (reported_before_wipe, file_total_u) = match seal_res {
        Ok(r) => r,
        Err(e) => {
            clear_readonly_attr(&staged_p);
            set_win32_attrs(&staged_p, FILE_ATTRIBUTE_NORMAL);
            if let Err(re) = fs::rename(&staged_p, file_p) {
                return Err(format!(
                    "{e}; rollback rename {} -> {} failed: {re}",
                    staged_p.display(),
                    file_p.display()
                ));
            }
            return Err(e);
        }
    };

    parallel_wipe_files_progress(
        &[staged_p.as_path()],
        &[orig_size],
        sink,
        reported_before_wipe,
        file_total_u,
    )
    .map_err(|e| {
        format!(
            "failed to wipe/remove staged plaintext {}: {e}",
            staged_p.display()
        )
    })?;
    purge_recent_file_shortcut(file_p);
    notify_explorer_dir(parent);
    Ok(orig_size)
}

fn unseal_file_with_priv_sink(
    audit_priv: &[u8; 32],
    container_salt: &[u8; 32],
    fallback_path: &Path,
    blob_path: &Path,
    init_total: bool,
    sink: ProgressSink<'_>,
) -> Result<u64, String> {
    let f_len = fs::metadata(blob_path)
        .map_err(|e| format!("stat encrypted file blob: {e}"))?
        .len() as usize;
    if f_len < 92 + 8 + 16 {
        return Err("encrypted file blob truncated".into());
    }
    let f = open_sequential_read(blob_path).map_err(|e| format!("open encrypted file blob: {e}"))?;
    let mut r = BufReader::with_capacity(smart_stream_plan(f_len as u64).io_buf_bytes, f);

    let mut v3_hdr = [0u8; 92];
    r.read_exact(&mut v3_hdr).map_err(|e| format!("read v3 file header: {e}"))?;
    let mut eph_key = unwrap_v3_file_header(&v3_hdr, audit_priv, container_salt)?;

    let mut magic = [0u8; 8];
    r.read_exact(&mut magic).map_err(|e| format!("read file magic: {e}"))?;
    if &magic != b"FLKFILE1" {
        volatile_zero(&mut eph_key);
        return Err("unrecognized encrypted file format".into());
    }

    let mut head = [0u8; 16];
    r.read_exact(&mut head).map_err(|e| format!("read file metadata head: {e}"))?;
    let m_nonce: [u8; 12] = head[..12].try_into().unwrap();
    let masked_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
    let m_ct_len = (masked_len ^ v2_len_mask(&eph_key, &m_nonce)) as usize;
    if m_ct_len < 16 || m_ct_len > 64 * 1024 || 92 + 8 + 16 + m_ct_len > f_len {
        volatile_zero(&mut eph_key);
        return Err("encrypted file header mismatch".into());
    }
    let mut m_ct = vec![0u8; m_ct_len];
    r.read_exact(&mut m_ct).map_err(|e| format!("read file metadata: {e}"))?;
    let meta_plain = aes_gcm_open_pinned(&eph_key, &m_nonce, b"FLKFILE1", &m_ct).inspect_err(|_| {
        volatile_zero(&mut eph_key);
    })?;
    let mb = meta_plain.as_slice();
    if mb.len() < 22 {
        volatile_zero(&mut eph_key);
        return Err("corrupted file metadata".into());
    }
    let base_nonce: [u8; 12] = mb[..12].try_into().unwrap();
    let orig_size = u64::from_le_bytes(mb[12..20].try_into().unwrap());
    let plen = u16::from_le_bytes(mb[20..22].try_into().unwrap()) as usize;
    if 22 + plen > mb.len() {
        volatile_zero(&mut eph_key);
        return Err("corrupted file path metadata".into());
    }
    let orig_path_s = std::str::from_utf8(&mb[22..22 + plen])
        .map_err(|_| "invalid utf8 restored file path".to_string())?;
    let target_p = if orig_path_s.is_empty() {
        fallback_path
    } else {
        Path::new(orig_path_s)
    };
    if let Some(parent) = target_p.parent() {
        if is_reparse_point(parent) {
            volatile_zero(&mut eph_key);
            return Err(format!(
                "refusing to restore file into reparse-point parent: {}",
                parent.display()
            ));
        }
        fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
    }
    let file_total_u = stream_file_work_units(orig_size);
    let stream_u = (file_total_u.saturating_mul(8)) / 9;
    if init_total {
        sink.commit_work(file_total_u, 1);
    }

    let parent = target_p.parent().unwrap_or_else(|| Path::new("."));
    let utmp = parent.join(format!(".~flk_unseal_{}.tmp", file_slug(&target_p.to_string_lossy())));
    let _ = fs::remove_file(&utmp);
    let mut utmp_guard = TmpFileGuard::new(utmp.clone());

    let decrypt_rep: u64 = (|| -> Result<u64, String> {
        let _heavy_guard = HeavyStreamGuard::acquire(orig_size >= 128 * 1024 * 1024);
        let plan = smart_stream_plan(orig_size);
        let mut w = create_stream_writer(&utmp, orig_size, plan.io_buf_bytes, true, false)
            .map_err(|e| format!("create restore temp file: {e}"))?;
        let cipher = AesStreamCipher::new(&eph_key)?;
        let slot_stride = (orig_size as usize).clamp(1, STREAM_CHUNK_SIZE);

        if orig_size == 0 || !plan.use_async_writer || orig_size <= STREAM_CHUNK_SIZE as u64 {
            let mut pkt_buf = vec![0u8; slot_stride];
            let mut rem = orig_size;
            let mut chunk_idx = 0u64;
            let mut written_bytes = 0u64;
            let mut rep_units = 0u64;
            while rem > 0 {
                let want = (rem as usize).min(slot_stride);
                let mut nonce_i = [0u8; 12];
                let mut tag_i = [0u8; 16];
                r.read_exact(&mut nonce_i).map_err(|e| format!("read file chunk nonce: {e}"))?;
                r.read_exact(&mut pkt_buf[..want]).map_err(|e| format!("read file chunk data: {e}"))?;
                r.read_exact(&mut tag_i).map_err(|e| format!("read file chunk tag: {e}"))?;
                let expected_nonce = xor_chunk_nonce(&base_nonce, chunk_idx);
                if !constant_time_eq(&nonce_i, &expected_nonce) {
                    volatile_zero(&mut pkt_buf);
                    return Err("file chunk sequence tamper detected".into());
                }
                let aad = chunk_idx.to_le_bytes();
                cipher.open_in_place(&nonce_i, &aad, &mut pkt_buf[..want], &tag_i)?;
                w.write_all(&pkt_buf[..want]).map_err(|e| e.to_string())?;
                written_bytes = written_bytes.saturating_add(want as u64);
                let target_u = (written_bytes.saturating_mul(stream_u)) / orig_size.max(1);
                let delta = target_u.saturating_sub(rep_units);
                if delta > 0 {
                    rep_units = target_u;
                    sink.add_work(delta);
                }
                rem -= want as u64;
                chunk_idx = chunk_idx.saturating_add(1);
            }
            volatile_zero(&mut pkt_buf);
            w.flush().map_err(|e| e.to_string())?;
            w.get_ref().sync_all().map_err(|e| format!("sync restored file: {e}"))?;
            return Ok(rep_units);
        }

        // Continuous persistent-worker decryption + coalesce/WriteThrough writer for standalone files
        let mut written_bytes = 0u64;
        let mut rep_units = 0u64;
        run_chunk_pipeline(
            slot_stride,
            plan.slots,
            plan.crypto_workers,
            PipelineOp::Decrypt { cipher: &cipher },
            |pipe| {
                let mut rem = orig_size;
                let mut chunk_idx = 0u64;
                while rem > 0 {
                    let want = (rem as usize).min(slot_stride);
                    let Some(mut buf) = pipe.pop_free() else {
                        return Ok(());
                    };
                    let mut nonce_i = [0u8; 12];
                    let mut tag_i = [0u8; 16];
                    if let Err(e) = r.read_exact(&mut nonce_i) {
                        volatile_zero(&mut buf[..want]);
                        return Err(format!("read file chunk nonce: {e}"));
                    }
                    if let Err(e) = r.read_exact(&mut buf[..want]) {
                        volatile_zero(&mut buf[..want]);
                        return Err(format!("read file chunk data: {e}"));
                    }
                    if let Err(e) = r.read_exact(&mut tag_i) {
                        volatile_zero(&mut buf[..want]);
                        return Err(format!("read file chunk tag: {e}"));
                    }
                    let expected_nonce = xor_chunk_nonce(&base_nonce, chunk_idx);
                    if !constant_time_eq(&nonce_i, &expected_nonce) {
                        volatile_zero(&mut buf[..want]);
                        return Err("file chunk sequence tamper detected".into());
                    }
                    let pkt = PipeChunk {
                        chunk_idx,
                        nonce: nonce_i,
                        tag: tag_i,
                        len: want,
                        buf,
                    };
                    if !pipe.push_work(pkt) {
                        return Ok(());
                    }
                    rem -= want as u64;
                    chunk_idx = chunk_idx.saturating_add(1);
                }
                Ok(())
            },
            |pkt| {
                w.write_all(&pkt.buf[..pkt.len]).map_err(|e| e.to_string())?;
                written_bytes = written_bytes.saturating_add(pkt.len as u64);
                let target_u = (written_bytes.saturating_mul(stream_u)) / orig_size.max(1);
                let delta = target_u.saturating_sub(rep_units);
                if delta > 0 {
                    rep_units = target_u;
                    sink.add_work(delta);
                }
                Ok(())
            },
        )?;
        w.flush().map_err(|e| e.to_string())?;
        w.get_ref().sync_all().map_err(|e| format!("sync restored file: {e}"))?;
        Ok(rep_units)
    })()?;
    volatile_zero(&mut eph_key);

    let collisions = RestoreCollisionLog::default();
    let _final_target = move_file_non_colliding(&utmp, target_p, Some(&collisions))?;
    utmp_guard.disarm();
    record_restore_collisions(&collisions);
    let _ = fs::remove_file(blob_path);
    notify_explorer_dir(parent);
    let rem_u = file_total_u.saturating_sub(decrypt_rep);
    sink.add_work(rem_u);
    sink.add_files(1);
    Ok(orig_size)
}

pub fn reconcile_v3_file_lock_state(session: &mut OpenVaultSession) -> bool {
    if !session.has_audit_priv {
        return false;
    }
    let dpapi = list_fguard_dpapi_entries();
    let mut changed = false;
    for sfi in &mut session.sealed_files {
        let canonical_blob = sealed_dir().join(format!("{}.fdat", file_slug(&sfi.file_path)));
        let blob_exists = if Path::new(&sfi.blob_path).exists() {
            true
        } else if canonical_blob.exists() {
            sfi.blob_path = canonical_blob.to_string_lossy().to_string();
            changed = true;
            true
        } else {
            false
        };
        let disk_exists = Path::new(&sfi.file_path).exists();
        let sealed_state = if blob_exists && !disk_exists {
            true
        } else if !blob_exists && disk_exists {
            false
        } else {
            sfi.is_sealed
        };
        if sealed_state != sfi.is_sealed {
            sfi.is_sealed = sealed_state;
            changed = true;
        }
        if let Some((_, d_sz, _)) = dpapi.iter().find(|(_, _, p)| p.eq_ignore_ascii_case(&sfi.file_path)) {
            if *d_sz > 0 && sfi.file_bytes != *d_sz {
                sfi.file_bytes = *d_sz;
            }
        }
    }
    if changed {
        let _ = sync_fguard_from_session(session);
    }
    changed
}

pub fn register_files_unlocked_batch(
    session: &mut OpenVaultSession,
    files: &[PathBuf],
) -> Result<(usize, u64), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;
    let mut added = 0usize;
    let mut tot_bytes = 0u64;
    for file in files {
        let clean_path = normalize_file_path(file)?;
        let sz = fs::metadata(&clean_path).map(|m| m.len()).unwrap_or(0);
        if let Some(idx) = session
            .sealed_files
            .iter()
            .position(|f| f.file_path.eq_ignore_ascii_case(&clean_path))
        {
            session.sealed_files[idx].file_bytes = sz;
            tot_bytes = tot_bytes.saturating_add(sz);
            continue;
        }
        let slug = file_slug(&clean_path);
        let blob_path = sealed_dir().join(format!("{slug}.fdat"));
        let mut id_b = [0u8; 8];
        let _ = csprng_fill(&mut id_b);
        let mut file_key = [0u8; 32];
        csprng_fill(&mut file_key)?;
        session.sealed_files.push(SealedFileEntry {
            id: u64::from_le_bytes(id_b) | 1,
            file_path: clean_path,
            blob_path: blob_path.to_string_lossy().to_string(),
            file_key,
            file_bytes: sz,
            is_sealed: false,
        });
        added += 1;
        tot_bytes = tot_bytes.saturating_add(sz);
    }
    session.audit_log.push(AuditRecord {
        ts_unix: unix_now(),
        code: "file-guard-add".into(),
        detail: format!("{added} file(s) registered (unlocked)"),
    });
    session.save_container()?;
    let _ = sync_fguard_from_session(session);
    Ok((added, tot_bytes))
}

pub fn seal_file_into_session_with_prog(
    session: &mut OpenVaultSession,
    file: &Path,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<u64, String> {
    seal_file_into_session_tracker(
        session,
        file,
        persist_vault,
        ProgressSink::from_tracker(prog),
    )
}

fn seal_file_into_session_tracker(
    session: &mut OpenVaultSession,
    file: &Path,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<u64, String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let clean_path = canonical_file_path_str(file);
    let idx = session
        .sealed_files
        .iter()
        .position(|s| s.file_path.eq_ignore_ascii_case(&clean_path))
        .ok_or_else(|| "file is not protected".to_string())?;
    let entry = session.sealed_files[idx].clone();
    let blob_p = Path::new(&entry.blob_path);
    let file_p = Path::new(&entry.file_path);

    if entry.is_sealed && blob_p.exists() && !file_p.exists() {
        return Ok(entry.file_bytes);
    }

    assert_safe_file(&entry.file_path)?;
    let meta = fs::metadata(file_p).map_err(|e| format!("file missing on disk: {e}"))?;
    sink.enable_persist_tail(persist_vault);
    sink.commit_work(stream_file_work_units(meta.len()), 1);
    let sealed_sz = seal_single_file_v3_sink(
        &session.container_path,
        file_p,
        &entry.file_path,
        blob_p,
        sink,
    )?;
    session.sealed_files[idx].file_bytes = sealed_sz;
    session.sealed_files[idx].is_sealed = true;
    if persist_vault {
        session.audit_log.push(AuditRecord {
            ts_unix: unix_now(),
            code: "file-seal".into(),
            detail: format!("{} ({sealed_sz} B)", entry.file_path),
        });
        session.save_container()?;
    }
    let _ = sync_fguard_from_session(session);
    sink.release_persist_tail();
    sink.finish();
    Ok(sealed_sz)
}

pub fn unseal_file_from_session(
    session: &mut OpenVaultSession,
    file: &Path,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<u64, String> {
    unseal_file_from_session_tracker(
        session,
        file,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn unseal_file_from_session_with_prog(
    session: &mut OpenVaultSession,
    file: &Path,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<u64, String> {
    unseal_file_from_session_tracker(
        session,
        file,
        persist_vault,
        ProgressSink::from_tracker(prog),
    )
}

fn unseal_file_from_session_tracker(
    session: &mut OpenVaultSession,
    file: &Path,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<u64, String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let priv_arr: [u8; 32] = session
        .audit_priv
        .as_ref()
        .ok_or_else(|| "operation unavailable in current container view".to_string())?
        .as_slice()
        .try_into()
        .unwrap();
    let clean_path = canonical_file_path_str(file);
    let idx = session
        .sealed_files
        .iter()
        .position(|s| s.file_path.eq_ignore_ascii_case(&clean_path))
        .ok_or_else(|| "protected file not found".to_string())?;
    let entry = session.sealed_files[idx].clone();
    let canonical_blob = sealed_dir().join(format!("{}.fdat", file_slug(&entry.file_path)));
    let blob_p_owned = if Path::new(&entry.blob_path).exists() {
        PathBuf::from(&entry.blob_path)
    } else if canonical_blob.exists() {
        session.sealed_files[idx].blob_path = canonical_blob.to_string_lossy().to_string();
        canonical_blob
    } else {
        PathBuf::from(&entry.blob_path)
    };
    let blob_p = blob_p_owned.as_path();
    let file_p = Path::new(&entry.file_path);

    if !blob_p.exists() {
        if entry.is_sealed {
            if !file_p.exists() {
                return Err(format!(
                    "missing sealed blob and original file for {}: {}",
                    entry.file_path,
                    blob_p.display()
                ));
            }
            session.sealed_files[idx].is_sealed = false;
            if persist_vault {
                let _ = session.save_container();
            }
            let _ = sync_fguard_from_session(session);
        }
        return Ok(entry.file_bytes);
    }
    sink.enable_persist_tail(persist_vault);
    let sz = unseal_file_with_priv_sink(
        &priv_arr,
        &session.container_salt,
        file_p,
        blob_p,
        true,
        sink,
    )?;
    session.sealed_files[idx].file_bytes = sz;
    session.sealed_files[idx].is_sealed = false;
    if persist_vault {
        session.audit_log.push(AuditRecord {
            ts_unix: unix_now(),
            code: "file-unseal".into(),
            detail: format!("{} ({sz} B)", entry.file_path),
        });
        session.save_container()?;
    }
    let _ = sync_fguard_from_session(session);
    sink.release_persist_tail();
    sink.finish();
    Ok(sz)
}

pub fn release_sealed_file(session: &mut OpenVaultSession, file: &Path) -> Result<String, String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let clean_path = canonical_file_path_str(file);
    let idx = session
        .sealed_files
        .iter()
        .position(|s| s.file_path.eq_ignore_ascii_case(&clean_path))
        .ok_or_else(|| "protected file not found".to_string())?;
    let entry = session.sealed_files[idx].clone();
    let canonical_blob = sealed_dir().join(format!("{}.fdat", file_slug(&entry.file_path)));
    if entry.is_sealed || Path::new(&entry.blob_path).exists() || canonical_blob.exists() {
        unseal_file_from_session(session, Path::new(&clean_path), false, None, None)?;
    }
    let removed = session.sealed_files.remove(idx);
    let fp = Path::new(&removed.file_path);
    if fp.exists() && !is_reparse_point(fp) {
        strip_ntfs_deny_always(fp);
        clear_lock_attrs(fp);
        if let Some(par) = fp.parent() {
            notify_explorer_dir(par);
        }
    }
    session.audit_log.push(AuditRecord {
        ts_unix: unix_now(),
        code: "file-release".into(),
        detail: removed.file_path.clone(),
    });
    session.save_container()?;
    let _ = sync_fguard_from_session(session);
    Ok(removed.file_path)
}

#[cfg(test)]
pub fn reseal_all_open_files_checked(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(usize, u64), String> {
    reseal_all_open_files_tracker(
        session,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn reseal_all_open_files_with_prog(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<(usize, u64), String> {
    reseal_all_open_files_tracker(session, persist_vault, ProgressSink::from_tracker(prog))
}

fn reseal_all_open_files_tracker(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<(usize, u64), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    reconcile_v3_file_lock_state(session);
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;

    let mut sum = 0u64;
    let mut files_sum = 0u64;
    let mut first_err: Option<String> = None;
    let mut tasks: Vec<((usize, String, String), bool)> = Vec::new();
    for (idx, sf) in session.sealed_files.iter().enumerate() {
        if sf.is_sealed || !Path::new(&sf.file_path).exists() {
            continue;
        }
        if let Err(e) = assert_safe_file(&sf.file_path) {
            if first_err.is_none() {
                first_err = Some(e);
            }
            continue;
        }
        let sz = fs::metadata(&sf.file_path).map(|m| m.len()).unwrap_or(0);
        sum = sum.saturating_add(stream_file_work_units(sz));
        files_sum += 1;
        tasks.push((
            (idx, sf.file_path.clone(), sf.blob_path.clone()),
            sz > V5_THRESHOLD_BYTES,
        ));
    }
    sink.enable_persist_tail(persist_vault);
    let tot_b_seed: u64 = tasks
        .iter()
        .filter_map(|((_, fp, _), _)| fs::metadata(fp).ok().map(|m| m.len()))
        .sum();
    sink.seed_workload(tot_b_seed, files_sum, harder_encryption_config_enabled());
    sink.commit_work(sum.max(PROGRESS_UNITS_PER_FILE), files_sum);
    let vault_path = session.container_path.clone();
    let results = smart_parallel_map(tasks, &|(idx, file_path, blob_path)| {
        seal_single_file_v3_sink(
            &vault_path,
            Path::new(&file_path),
            &file_path,
            Path::new(&blob_path),
            sink,
        )
        .map(|sz| (idx, sz))
    });

    let mut cnt = 0usize;
    let mut tot_b = 0u64;
    for res in results {
        match res {
            Ok((idx, sz)) => {
                session.sealed_files[idx].file_bytes = sz;
                session.sealed_files[idx].is_sealed = true;
                cnt += 1;
                tot_b = tot_b.saturating_add(sz);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if cnt > 0 && persist_vault {
        session.audit_log.push(AuditRecord {
            ts_unix: unix_now(),
            code: "file-seal-all".into(),
            detail: format!("{cnt} file(s) encrypted ({tot_b} B)"),
        });
        session.save_container()?;
    }
    let _ = sync_fguard_from_session(session);
    if let Some(err) = first_err {
        return Err(err);
    }
    sink.release_persist_tail();
    sink.finish();
    Ok((cnt, tot_b))
}

/// Unlocks ALL currently locked standalone files (`sealed_files`) under `Main`, leaving directories untouched.
#[cfg(test)]
pub fn unseal_all_locked_files_checked(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(usize, u64), String> {
    unseal_all_locked_files_tracker(
        session,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn unseal_all_locked_files_with_prog(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<(usize, u64), String> {
    unseal_all_locked_files_tracker(session, persist_vault, ProgressSink::from_tracker(prog))
}

fn unseal_all_locked_files_tracker(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<(usize, u64), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let priv_arr: [u8; 32] = session
        .audit_priv
        .as_ref()
        .ok_or_else(|| "operation unavailable in current container view".to_string())?
        .as_slice()
        .try_into()
        .unwrap();
    let salt = session.container_salt;
    let mut file_repaired = reconcile_v3_file_lock_state(session);

    let mut sum = 0u64;
    let mut files_sum = 0u64;
    let mut tasks: Vec<((usize, String, PathBuf, u64), bool)> = Vec::new();
    let mut unlocked = 0usize;
    let mut tot_b = 0u64;

    for idx in 0..session.sealed_files.len() {
        let s = &session.sealed_files[idx];
        let canonical_blob = sealed_dir().join(format!("{}.fdat", file_slug(&s.file_path)));
        let blob_p = if Path::new(&s.blob_path).exists() {
            PathBuf::from(&s.blob_path)
        } else if canonical_blob.exists() {
            file_repaired = true;
            session.sealed_files[idx].blob_path = canonical_blob.to_string_lossy().to_string();
            canonical_blob
        } else {
            PathBuf::from(&s.blob_path)
        };
        let (s_is_sealed, s_bytes, s_path) = {
            let s = &session.sealed_files[idx];
            (s.is_sealed, s.file_bytes, s.file_path.clone())
        };
        if !s_is_sealed && !blob_p.exists() {
            continue;
        }
        if !blob_p.exists() {
            if s_is_sealed && Path::new(&s_path).exists() {
                session.sealed_files[idx].is_sealed = false;
                file_repaired = true;
                unlocked += 1;
                tot_b = tot_b.saturating_add(s_bytes);
                continue;
            }
        }
        sum = sum.saturating_add(stream_file_work_units(s_bytes));
        files_sum += 1;
        let heavy = s_bytes > V5_THRESHOLD_BYTES;
        tasks.push(((idx, s_path, blob_p, s_bytes), heavy));
    }

    sink.enable_persist_tail(persist_vault);
    let tot_b_seed: u64 = tasks.iter().map(|((_, _, _, b), _)| *b).sum();
    sink.seed_workload(tot_b_seed, files_sum, harder_encryption_config_enabled());
    sink.commit_work(sum.max(PROGRESS_UNITS_PER_FILE), files_sum);

    let results = smart_parallel_map(tasks, &|(idx, file_path, blob_p, _est)| {
        let sz = unseal_file_with_priv_sink(
            &priv_arr,
            &salt,
            Path::new(&file_path),
            &blob_p,
            false,
            sink,
        )?;
        Ok((idx, sz))
    });

    let mut first_err: Option<String> = None;
    for res in results {
        match res {
            Ok((idx, tb)) => {
                session.sealed_files[idx].file_bytes = tb;
                session.sealed_files[idx].is_sealed = false;
                unlocked += 1;
                tot_b = tot_b.saturating_add(tb);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if (unlocked > 0 || file_repaired) && persist_vault {
        if unlocked > 0 {
            session.audit_log.push(AuditRecord {
                ts_unix: unix_now(),
                code: "file-unseal-all".into(),
                detail: format!("{unlocked} file(s) unlocked ({tot_b} B)"),
            });
        }
        session.save_container()?;
    }
    let _ = sync_fguard_from_session(session);
    if let Some(err) = first_err {
        if unlocked == 0 {
            return Err(err);
        }
        return Err(format!("Unlocked {unlocked} file(s); 1 error: {err}"));
    }
    sink.release_persist_tail();
    sink.finish();
    Ok((unlocked, tot_b))
}

/// Unlocks ALL currently locked directories and locked standalone files together under `Main` concurrently.
#[cfg(test)]
pub fn unlock_all_guarded_combined(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(usize, u32, usize, u64), String> {
    unlock_all_guarded_combined_tracker(
        session,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn unlock_all_guarded_combined_with_prog(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<(usize, u32, usize, u64), String> {
    unlock_all_guarded_combined_tracker(
        session,
        persist_vault,
        ProgressSink::from_tracker(prog),
    )
}

fn unlock_all_guarded_combined_tracker(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<(usize, u32, usize, u64), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    let dir_repaired = reconcile_v3_lock_state(session);
    let mut file_repaired = reconcile_v3_file_lock_state(session);

    enum UnsealTask {
        Dir { idx: usize, entry: SealedFolderEntry, blob: PathBuf, wu: u64 },
        File { idx: usize, file_path: String, blob: PathBuf },
    }
    enum UnsealOut {
        Dir { idx: usize, blob: PathBuf, fc: u32, tb: u64 },
        File { idx: usize, tb: u64 },
    }

    let priv_arr_opt: Option<[u8; 32]> = session
        .audit_priv
        .as_ref()
        .and_then(|b| b.as_slice().try_into().ok());
    let salt = session.container_salt;

    let mut tasks: Vec<(UnsealTask, bool)> = Vec::new();
    let mut sum_work = 0u64;
    let mut sum_files = 0u64;
    let mut d_cnt = 0usize;
    let mut d_files = 0u32;
    let mut f_cnt = 0usize;
    let mut tot_b = 0u64;

    for (idx, sf) in session.sealed_folders.iter().enumerate() {
        if sf.is_sealed || Path::new(&sf.blob_path).exists() {
            let blob = resolve_folder_blob_path(sf);
            let wu = unseal_entry_work_units(sf, &blob);
            sum_work = sum_work.saturating_add(wu);
            sum_files = sum_files.saturating_add(sf.file_count.max(1) as u64);
            let heavy = is_heavy_folder_blob(sf, &blob);
            tasks.push((
                UnsealTask::Dir {
                    idx,
                    entry: sf.clone(),
                    blob,
                    wu,
                },
                heavy,
            ));
        }
    }

    for idx in 0..session.sealed_files.len() {
        let s = &session.sealed_files[idx];
        let canonical_blob = sealed_dir().join(format!("{}.fdat", file_slug(&s.file_path)));
        let blob = if Path::new(&s.blob_path).exists() {
            PathBuf::from(&s.blob_path)
        } else if canonical_blob.exists() {
            file_repaired = true;
            session.sealed_files[idx].blob_path = canonical_blob.to_string_lossy().to_string();
            canonical_blob
        } else {
            PathBuf::from(&s.blob_path)
        };
        let (s_is_sealed, s_bytes, s_path) = {
            let s = &session.sealed_files[idx];
            (s.is_sealed, s.file_bytes, s.file_path.clone())
        };
        if !s_is_sealed && !blob.exists() {
            continue;
        }
        if !blob.exists() && s_is_sealed && Path::new(&s_path).exists() {
            session.sealed_files[idx].is_sealed = false;
            file_repaired = true;
            f_cnt += 1;
            tot_b = tot_b.saturating_add(s_bytes);
            continue;
        }
        sum_work = sum_work.saturating_add(stream_file_work_units(s_bytes));
        sum_files += 1;
        let heavy = s_bytes > V5_THRESHOLD_BYTES;
        tasks.push((
            UnsealTask::File {
                idx,
                file_path: s_path,
                blob,
            },
            heavy,
        ));
    }

    sink.enable_persist_tail(persist_vault);
    let sum_bytes: u64 = tasks
        .iter()
        .map(|(t, _)| match t {
            UnsealTask::Dir { entry, .. } => entry.total_bytes,
            UnsealTask::File { idx, .. } => session.sealed_files[*idx].file_bytes,
        })
        .sum();
    sink.seed_workload(sum_bytes, sum_files, harder_encryption_config_enabled());
    sink.commit_work(sum_work.max(PROGRESS_UNITS_PER_FILE), sum_files);

    let results = smart_parallel_map(tasks, &|task| match task {
        UnsealTask::Dir { idx, entry, blob, wu } => {
            let (fc, tb, _) = unseal_folder_entry_work(
                &entry,
                &blob,
                priv_arr_opt.as_ref(),
                &salt,
                Some(wu),
                sink,
            )?;
            Ok(UnsealOut::Dir { idx, blob, fc, tb })
        }
        UnsealTask::File { idx, file_path, blob } => {
            let p_arr = priv_arr_opt
                .as_ref()
                .ok_or_else(|| "operation unavailable in current container view".to_string())?;
            let tb = unseal_file_with_priv_sink(p_arr, &salt, Path::new(&file_path), &blob, false, sink)?;
            Ok(UnsealOut::File { idx, tb })
        }
    });

    let mut first_err: Option<String> = None;
    for res in results {
        match res {
            Ok(UnsealOut::Dir { idx, blob, fc, tb }) => {
                session.sealed_folders[idx].blob_path = blob.to_string_lossy().to_string();
                session.sealed_folders[idx].file_count = fc;
                session.sealed_folders[idx].total_bytes = tb;
                session.sealed_folders[idx].is_sealed = false;
                d_cnt += 1;
                d_files = d_files.saturating_add(fc);
                tot_b = tot_b.saturating_add(tb);
            }
            Ok(UnsealOut::File { idx, tb }) => {
                session.sealed_files[idx].file_bytes = tb;
                session.sealed_files[idx].is_sealed = false;
                f_cnt += 1;
                tot_b = tot_b.saturating_add(tb);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    if (d_cnt > 0 || f_cnt > 0 || dir_repaired || file_repaired) && persist_vault {
        if d_cnt > 0 || f_cnt > 0 {
            session.audit_log.push(AuditRecord {
                ts_unix: unix_now(),
                code: "unlock-all".into(),
                detail: format!("{d_cnt} dirs ({d_files} files), {f_cnt} standalone files ({tot_b} B)"),
            });
        }
        session.save_container()?;
    }
    let _ = sync_guard_index_from_session(session);
    let _ = sync_fguard_from_session(session);
    if let Some(err) = first_err {
        if d_cnt == 0 && f_cnt == 0 {
            return Err(err);
        }
        return Err(format!(
            "Unlocked {d_cnt} dir(s), {f_cnt} file(s); 1 error: {err}"
        ));
    }
    sink.release_persist_tail();
    sink.finish();
    Ok((d_cnt, d_files, f_cnt, tot_b))
}

/// Passwordlessly locks ALL unlocked directories and unlocked standalone files together (`Ctrl+Space` x5)
/// in a single parallel scan + smart concurrent batch without double-scanning.
#[cfg(test)]
pub fn lock_all_unlocked_combined_v3(
    vault_path: &Path,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(usize, u32, usize, u64), String> {
    lock_all_unlocked_combined_v3_tracker(
        vault_path,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn lock_all_unlocked_combined_v3_with_prog(
    vault_path: &Path,
    prog: Option<&ProgressTracker>,
) -> Result<(usize, u32, usize, u64), String> {
    lock_all_unlocked_combined_v3_tracker(vault_path, ProgressSink::from_tracker(prog))
}

fn lock_all_unlocked_combined_v3_tracker(
    vault_path: &Path,
    sink: ProgressSink<'_>,
) -> Result<(usize, u32, usize, u64), String> {
    let mut dir_entries = list_guard_dpapi_entries();
    let mut file_entries = list_fguard_dpapi_entries();

    let dir_cands: Vec<(usize, String)> = dir_entries
        .iter()
        .enumerate()
        .filter(|(_, (sealed, p))| !*sealed && Path::new(p).is_dir())
        .map(|(i, (_, p))| (i, p.clone()))
        .collect();

    let scan_workers = cpu_thread_count().min(8).min(dir_cands.len()).max(1);
    let dir_scans: Vec<std::sync::Mutex<Option<Result<(usize, String, TreeScan, u64, bool), String>>>> =
        (0..dir_cands.len()).map(|_| std::sync::Mutex::new(None)).collect();
    let total_scan_dirs = dir_cands.len().max(1) as u64;
    let scanned_cnt = AtomicU64::new(0);

    if scan_workers == 1 {
        for (k, (idx, p_str)) in dir_cands.iter().enumerate() {
            let fp = Path::new(p_str);
            if fs::read_dir(fp).is_err() {
                strip_ntfs_deny(fp);
            }
            let r = normalize_folder_path(fp).and_then(|cp| {
                let cf = Path::new(&cp);
                let sc = collect_tree_and_sizes(cf)?;
                let wu = effective_work_units(cf, &sc);
                let heavy = !should_use_v5(cf, &sc) && sc.total_bytes > V5_THRESHOLD_BYTES;
                Ok((*idx, cp, sc, wu, heavy))
            });
            *dir_scans[k].lock().unwrap() = Some(r);
            let d = scanned_cnt.fetch_add(1, Ordering::Relaxed) + 1;
            sink.advance_prep(2 + (d.saturating_mul(6)) / total_scan_dirs);
        }
    } else {
        let next_k = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|sc_scope| {
            for _ in 0..scan_workers {
                sc_scope.spawn(|| loop {
                    let k = next_k.fetch_add(1, Ordering::Relaxed);
                    if k >= dir_cands.len() {
                        break;
                    }
                    let (idx, ref p_str) = dir_cands[k];
                    let fp = Path::new(p_str);
                    if fs::read_dir(fp).is_err() {
                        strip_ntfs_deny(fp);
                    }
                    let r = normalize_folder_path(fp).and_then(|cp| {
                        let cf = Path::new(&cp);
                        let sc = collect_tree_and_sizes(cf)?;
                        let wu = effective_work_units(cf, &sc);
                        let heavy = !should_use_v5(cf, &sc) && sc.total_bytes > V5_THRESHOLD_BYTES;
                        Ok((idx, cp, sc, wu, heavy))
                    });
                    *dir_scans[k].lock().unwrap() = Some(r);
                    let d = scanned_cnt.fetch_add(1, Ordering::Relaxed) + 1;
                    sink.advance_prep(2 + (d.saturating_mul(6)) / total_scan_dirs);
                });
            }
        });
    }

    enum SealV3Task {
        Dir { idx: usize, clean_p: String, scan: TreeScan },
        File { idx: usize, clean_p: String },
    }
    enum SealV3Out {
        Dir { idx: usize, fc: u32, tb: u64 },
        File { idx: usize, sz: u64 },
    }

    let mut tasks: Vec<(SealV3Task, bool)> = Vec::new();
    let mut sum_work = 0u64;
    let mut sum_files = 0u64;
    let mut first_err: Option<String> = None;

    for slot in dir_scans {
        if let Some(res) = slot.into_inner().ok().flatten() {
            match res {
                Ok((idx, cp, sc, wu, heavy)) => {
                    sum_work = sum_work.saturating_add(wu);
                    sum_files = sum_files.saturating_add(sc.files.len() as u64);
                    tasks.push((SealV3Task::Dir { idx, clean_p: cp, scan: sc }, heavy));
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
    }

    for (idx, (sealed, _, path_str)) in file_entries.iter().enumerate() {
        if *sealed {
            continue;
        }
        let fp = Path::new(path_str);
        if !fp.exists() || !fp.is_file() {
            continue;
        }
        match normalize_file_path(fp).and_then(|cp| {
            assert_safe_file(&cp)?;
            fs::metadata(&cp)
                .map(|m| (cp, m.len()))
                .map_err(|e| format!("stat: {e}"))
        }) {
            Ok((cp, sz)) => {
                sum_work = sum_work.saturating_add(stream_file_work_units(sz));
                sum_files += 1;
                tasks.push((SealV3Task::File { idx, clean_p: cp }, sz > V5_THRESHOLD_BYTES));
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    sink.enable_persist_tail(true);
    let sum_bytes: u64 = tasks
        .iter()
        .map(|(t, _)| match t {
            SealV3Task::Dir { scan, .. } => scan.total_bytes,
            SealV3Task::File { clean_p, .. } => fs::metadata(clean_p).map(|m| m.len()).unwrap_or(0),
        })
        .sum();
    sink.seed_workload(sum_bytes, sum_files, harder_encryption_config_enabled());
    sink.commit_work(sum_work.max(PROGRESS_UNITS_PER_FILE), sum_files);
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;

    let results = smart_parallel_map(tasks, &|task| match task {
        SealV3Task::Dir { idx, clean_p, scan } => {
            let (fc, tb) = seal_folder_asymmetric_v3_with_scan(
                vault_path,
                Path::new(&clean_p),
                &clean_p,
                &scan,
                sink,
            )?;
            Ok(SealV3Out::Dir { idx, fc, tb })
        }
        SealV3Task::File { idx, clean_p } => {
            let slug = file_slug(&clean_p);
            let blob_p = sealed_dir().join(format!("{slug}.fdat"));
            let sz = seal_single_file_v3_sink(vault_path, Path::new(&clean_p), &clean_p, &blob_p, sink)?;
            Ok(SealV3Out::File { idx, sz })
        }
    });

    let mut d_cnt = 0usize;
    let mut d_files = 0u32;
    let mut f_cnt = 0usize;
    let mut tot_b = 0u64;
    for res in results {
        match res {
            Ok(SealV3Out::Dir { idx, fc, tb }) => {
                dir_entries[idx].0 = true;
                d_cnt += 1;
                d_files = d_files.saturating_add(fc);
                tot_b = tot_b.saturating_add(tb);
            }
            Ok(SealV3Out::File { idx, sz }) => {
                file_entries[idx].0 = true;
                file_entries[idx].1 = sz;
                f_cnt += 1;
                tot_b = tot_b.saturating_add(sz);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    let mut save_err: Option<String> = None;
    if d_cnt > 0 {
        if let Err(e) = save_guard_dpapi_entries(&dir_entries) {
            save_err = Some(e);
        }
    }
    if f_cnt > 0 {
        if let Err(e) = save_fguard_dpapi_entries(&file_entries) {
            save_err = Some(match save_err {
                Some(prev) => format!("{prev}; {e}"),
                None => e,
            });
        }
    }
    if let Some(se) = save_err {
        return Err(match first_err {
            Some(err) => format!("Locked {d_cnt} dir(s), {f_cnt} file(s); guard save failed: {se}; skipped 1: {err}"),
            None => format!("Locked {d_cnt} dir(s), {f_cnt} file(s); guard save failed: {se}"),
        });
    }
    if let Some(err) = first_err {
        if d_cnt == 0 && f_cnt == 0 {
            return Err(err);
        }
        return Err(format!("Locked {d_cnt} dir(s), {f_cnt} file(s); skipped 1: {err}"));
    }
    sink.release_persist_tail();
    sink.finish();
    Ok((d_cnt, d_files, f_cnt, tot_b))
}

/// Locks ALL unlocked directories and standalone files inside an active `Main` session concurrently.
#[cfg(test)]
pub fn reseal_all_open_combined_checked(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    done_bytes: Option<&AtomicU64>,
    total_bytes_out: Option<&AtomicU64>,
) -> Result<(usize, usize), String> {
    reseal_all_open_combined_tracker(
        session,
        persist_vault,
        ProgressSink::from_atomics(done_bytes, total_bytes_out),
    )
}

pub fn reseal_all_open_combined_with_prog(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    prog: Option<&ProgressTracker>,
) -> Result<(usize, usize), String> {
    reseal_all_open_combined_tracker(
        session,
        persist_vault,
        ProgressSink::from_tracker(prog),
    )
}

fn reseal_all_open_combined_tracker(
    session: &mut OpenVaultSession,
    persist_vault: bool,
    sink: ProgressSink<'_>,
) -> Result<(usize, usize), String> {
    if !session.has_audit_priv {
        return Err("operation unavailable in current container view".into());
    }
    reconcile_v3_lock_state(session);
    reconcile_v3_file_lock_state(session);
    fs::create_dir_all(sealed_dir()).map_err(|e| e.to_string())?;

    let (folder_scans, dir_work, mut first_err) = collect_open_folder_scans(session, sink);
    let mut sum_files: u64 = folder_scans.iter().map(|(_, sc)| sc.files.len() as u64).sum();

    enum CombinedTask<'a> {
        Dir { seed: FolderSealSeed, clean_p: &'a str, scan: &'a TreeScan },
        File { idx: usize, file_path: String, blob_path: String },
    }
    enum CombinedOut {
        Dir { existing_idx: Option<usize>, entry: SealedFolderEntry },
        File { idx: usize, sz: u64 },
    }

    let mut tasks: Vec<(CombinedTask<'_>, bool)> = Vec::new();
    for (clean_p, scan) in &folder_scans {
        let slug = folder_slug(clean_p);
        let blob_path = sealed_dir().join(format!("{slug}.dat"));
        match prepare_folder_seal_seed(session, clean_p, scan, &blob_path) {
            Ok(seed) => {
                let fp = Path::new(clean_p);
                let heavy = !seed.already_sealed_meta.is_some()
                    && !should_use_v5(fp, scan)
                    && scan.total_bytes > V5_THRESHOLD_BYTES;
                tasks.push((
                    CombinedTask::Dir {
                        seed,
                        clean_p: clean_p.as_str(),
                        scan,
                    },
                    heavy,
                ));
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    let mut file_work = 0u64;
    for (idx, sf) in session.sealed_files.iter().enumerate() {
        if sf.is_sealed || !Path::new(&sf.file_path).exists() {
            continue;
        }
        if let Err(e) = assert_safe_file(&sf.file_path) {
            if first_err.is_none() {
                first_err = Some(e);
            }
            continue;
        }
        let sz = fs::metadata(&sf.file_path).map(|m| m.len()).unwrap_or(0);
        file_work = file_work.saturating_add(stream_file_work_units(sz));
        sum_files += 1;
        tasks.push((
            CombinedTask::File {
                idx,
                file_path: sf.file_path.clone(),
                blob_path: sf.blob_path.clone(),
            },
            sz > V5_THRESHOLD_BYTES,
        ));
    }

    sink.enable_persist_tail(persist_vault);
    let sum_bytes: u64 = tasks
        .iter()
        .map(|(t, _)| match t {
            CombinedTask::Dir { scan, .. } => scan.total_bytes,
            CombinedTask::File { file_path, .. } => fs::metadata(file_path).map(|m| m.len()).unwrap_or(0),
        })
        .sum();
    sink.seed_workload(sum_bytes, sum_files, harder_encryption_config_enabled());
    sink.commit_work(dir_work.saturating_add(file_work).max(PROGRESS_UNITS_PER_FILE), sum_files);

    let vault_path = session.container_path.clone();
    let results = smart_parallel_map(tasks, &|task| match task {
        CombinedTask::Dir { seed, clean_p, scan } => {
            let (existing_idx, entry, _, _) =
                seal_folder_seed_work(seed, clean_p, scan, sink)?;
            Ok(CombinedOut::Dir {
                existing_idx,
                entry,
            })
        }
        CombinedTask::File { idx, file_path, blob_path } => {
            let sz = seal_single_file_v3_sink(
                &vault_path,
                Path::new(&file_path),
                &file_path,
                Path::new(&blob_path),
                sink,
            )?;
            Ok(CombinedOut::File { idx, sz })
        }
    });

    let mut d_cnt = 0usize;
    let mut f_cnt = 0usize;
    let mut f_bytes = 0u64;
    for res in results {
        match res {
            Ok(CombinedOut::Dir { existing_idx, entry }) => {
                if let Some(idx) = existing_idx {
                    session.sealed_folders[idx] = entry;
                } else {
                    session.sealed_folders.push(entry);
                }
                d_cnt += 1;
            }
            Ok(CombinedOut::File { idx, sz }) => {
                session.sealed_files[idx].file_bytes = sz;
                session.sealed_files[idx].is_sealed = true;
                f_cnt += 1;
                f_bytes = f_bytes.saturating_add(sz);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if (d_cnt > 0 || f_cnt > 0) && persist_vault {
        session.audit_log.push(AuditRecord {
            ts_unix: unix_now(),
            code: "lock-all".into(),
            detail: format!("{d_cnt} dir(s), {f_cnt} file(s) ({f_bytes} B) locked"),
        });
        session.save_container()?;
    }
    let _ = sync_guard_index_from_session(session);
    let _ = sync_fguard_from_session(session);
    if let Some(err) = first_err {
        return Err(err);
    }
    sink.release_persist_tail();
    sink.finish();
    Ok((d_cnt, f_cnt))
}

#[cfg(test)]
mod file_vault_tests {
    use super::*;
    use crate::container::{create_container, unlock_container, UnlockOutcome};

    #[test]
    fn standalone_file_v3_aes_gcm_roundtrip_and_decoy_rejection() {
        TEST_OVERLAY_MODE.with(|m| m.set(true)); // writes into a locked folder
        let _guard = tests::TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ = fs::remove_dir_all(appdata_flock_dir());
        let root = std::env::temp_dir().join(format!("flock-file-unit-{}", unix_now()));
        let downloads_dir = root.join("Downloads");
        let sub_dir = root.join("ExtraFolder");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&downloads_dir).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();

        // Whole Downloads-style directory must pass normalize_folder_path safety checks,
        // while protected system/root paths must be rejected.
        let norm_dl = normalize_folder_path(&downloads_dir).unwrap();
        assert!(norm_dl.to_ascii_lowercase().ends_with("downloads"));
        assert!(assert_safe_folder(r"C:\").is_err());
        assert!(assert_safe_folder(r"C:\Users\Demo\Desktop").is_err());
        assert!(assert_safe_folder(r"C:\Users\Demo\Documents").is_err());

        let vault = root.join("vault.dat");
        create_container(&vault, b"file-main-test", b"file-decoy-test", 256 * 1024, 8192).unwrap();

        let dir_item = sub_dir.join("notes_in_dir.txt");
        fs::write(&dir_item, b"inside guarded folder").unwrap();

        let target = downloads_dir.join("Confidential_Tax_Return.bin");
        let empty_f = downloads_dir.join("Empty.txt");
        let mut payload = vec![0xA5u8; 3 * 1024 * 1024 + 777];
        payload[..14].copy_from_slice(b"SECRET-HEADER!");
        fs::write(&target, &payload).unwrap();
        fs::write(&empty_f, b"").unwrap();
        let canon_target = canonical_file_path_str(&target);

        // Register unlocked folder + unlocked standalone files, then lock ALL together via V3 X25519
        let mut main_sess = match unlock_container(&vault, b"file-main-test", 8192, false).unwrap() {
            UnlockOutcome::Opened(s) => s,
            UnlockOutcome::Denied => panic!("main should unlock"),
        };
        register_folder_unlocked_into_session(&mut main_sess, &sub_dir).unwrap();
        let (added, _) = register_files_unlocked_batch(&mut main_sess, &[target.clone(), empty_f.clone()]).unwrap();
        assert_eq!(added, 2);
        assert!(target.exists() && empty_f.exists() && dir_item.exists());
        drop(main_sess);

        let (d_cnt, d_files, f_cnt, total_b) = lock_all_unlocked_combined_v3(&vault, None, None).unwrap();
        assert_eq!(d_cnt, 1);
        assert_eq!(d_files, 1);
        assert_eq!(f_cnt, 2);
        assert_eq!(total_b, (payload.len() + b"inside guarded folder".len()) as u64);
        assert!(!target.exists() && !empty_f.exists() && !dir_item.exists(), "all plaintext must vanish");

        // Verify .fdat ciphertext reveals no plaintext marker
        let blob_p = sealed_dir().join(format!("{}.fdat", file_slug(&canon_target)));
        let blob_raw = fs::read(&blob_p).unwrap();
        assert!(!blob_raw.windows(14).any(|w| w == b"SECRET-HEADER!"));

        // Decoy MUST have zero access to Main's protected folders or files
        let mut decoy_sess = match unlock_container(&vault, b"file-decoy-test", 8192, false).unwrap() {
            UnlockOutcome::Opened(s) => s,
            UnlockOutcome::Denied => panic!("decoy should unlock"),
        };
        assert!(decoy_sess.sealed_folders.is_empty());
        assert!(decoy_sess.sealed_files.is_empty());
        assert!(unseal_all_locked_files_checked(&mut decoy_sess, true, None, None).is_err());
        assert!(unseal_all_locked_folders_checked(&mut decoy_sess, true, None, None).is_err());
        assert!(unlock_all_guarded_combined(&mut decoy_sess, true, None, None).is_err());
        drop(decoy_sess);

        // Main unlocks ALL folders and standalone files together with byte-for-byte parity
        let mut main_sess2 = match unlock_container(&vault, b"file-main-test", 8192, false).unwrap() {
            UnlockOutcome::Opened(s) => s,
            UnlockOutcome::Denied => panic!("main should unlock"),
        };
        reconcile_v3_lock_state(&mut main_sess2);
        reconcile_v3_file_lock_state(&mut main_sess2);
        assert_eq!(main_sess2.sealed_files.len(), 2);
        assert!(main_sess2.sealed_files.iter().all(|f| f.is_sealed));

        let (ud_c, ud_f, uf_c, un_b) = unlock_all_guarded_combined(&mut main_sess2, true, None, None).unwrap();
        assert_eq!(ud_c, 1);
        assert_eq!(ud_f, 1);
        assert_eq!(uf_c, 2);
        assert_eq!(un_b, (payload.len() + b"inside guarded folder".len()) as u64);
        assert_eq!(fs::read(&target).unwrap(), payload);
        assert_eq!(fs::read(&empty_f).unwrap(), b"");
        assert_eq!(fs::read(&dir_item).unwrap(), b"inside guarded folder");

        // Regression test: stale `is_sealed = true` in vault.dat while `.dat` is gone and plaintext is
        // already on disk must self-heal cleanly without `stat sealed blob: os error 2`, and still unlock remaining folders.
        let folder2 = root.join("SecondGuarded");
        fs::create_dir_all(&folder2).unwrap();
        let f2_item = folder2.join("important.txt");
        fs::write(&f2_item, b"second-secret").unwrap();
        seal_folder_into_session(&mut main_sess2, &sub_dir).unwrap();
        seal_folder_into_session(&mut main_sess2, &folder2).unwrap();
        // Simulate external unseal/desync on sub_dir where blob is gone + files exist on disk, while vault.dat still says is_sealed=true:
        let stale_blob = PathBuf::from(&main_sess2.sealed_folders[0].blob_path);
        let _ = fs::remove_file(&stale_blob);
        fs::write(&dir_item, b"inside guarded folder").unwrap();
        let (hc_d, _, _, _) = unlock_all_guarded_combined(&mut main_sess2, true, None, None).unwrap();
        assert_eq!(hc_d, 1, "reconcile heals sub_dir upfront and unlocks folder2");
        assert!(!main_sess2.sealed_folders[0].is_sealed);
        assert!(!main_sess2.sealed_folders[1].is_sealed);
        assert_eq!(fs::read(&f2_item).unwrap(), b"second-secret");

        // Also confirm calling unseal directly on a stale entry repairs without os error 2:
        main_sess2.sealed_folders[0].is_sealed = true;
        assert!(unseal_folder_with_progress(&mut main_sess2, &sub_dir, true, None, None).is_ok());
        assert!(!main_sess2.sealed_folders[0].is_sealed);

        // Regression test: legacy 1 MiB-chunked V2 blobs (e.g., large media folders sealed under 1 MiB)
        // must unlock cleanly alongside newer 2 MiB V2 blobs without `chunk auth tag mismatch`.
        let v2_legacy_dir = root.join("Legacy1MiBFolder");
        fs::create_dir_all(&v2_legacy_dir).unwrap();
        let big_name = "big_video.bin";
        let mut big_data = vec![0u8; 2 * 1024 * 1024 + 123_456];
        for (i, b) in big_data.iter_mut().enumerate() {
            *b = ((i * 31) ^ 0x5A) as u8;
        }
        let legacy_slug = folder_slug(&normalize_folder_path(&v2_legacy_dir).unwrap());
        let legacy_blob = sealed_dir().join(format!("{legacy_slug}.dat"));
        let mut legacy_key = [0u8; 32];
        csprng_fill(&mut legacy_key).unwrap();
        {
            let mut meta = Vec::new();
            meta.extend_from_slice(&0u32.to_le_bytes()); // 0 subdirs
            meta.extend_from_slice(&1u32.to_le_bytes()); // 1 file
            meta.extend_from_slice(&(big_name.len() as u16).to_le_bytes());
            meta.extend_from_slice(big_name.as_bytes());
            meta.extend_from_slice(&(big_data.len() as u64).to_le_bytes());
            let (nonce0, meta_ct) = aes_gcm_seal(&legacy_key, b"FLKS2", &meta).unwrap();
            let masked_len = (meta_ct.len() as u32) ^ v2_len_mask(&legacy_key, &nonce0);
            let mut base_nonce = [0u8; 12];
            csprng_fill(&mut base_nonce).unwrap();
            let cipher = AesStreamCipher::new(&legacy_key).unwrap();
            let mut out = File::create(&legacy_blob).unwrap();
            out.write_all(&nonce0).unwrap();
            out.write_all(&masked_len.to_le_bytes()).unwrap();
            out.write_all(&meta_ct).unwrap();
            let mut rem = big_data.as_slice();
            let mut ci = 0u64;
            while !rem.is_empty() {
                let take = rem.len().min(1024 * 1024); // Old 1 MiB chunk size!
                let mut chunk = rem[..take].to_vec();
                let ni = xor_chunk_nonce(&base_nonce, ci);
                let tag = cipher.seal_in_place(&ni, &ci.to_le_bytes(), &mut chunk).unwrap();
                out.write_all(&ni).unwrap();
                out.write_all(&chunk).unwrap();
                out.write_all(&tag).unwrap();
                rem = &rem[take..];
                ci += 1;
            }
        }
        main_sess2.sealed_folders.push(crate::container::SealedFolderEntry {
            id: 99,
            folder_path: normalize_folder_path(&v2_legacy_dir).unwrap(),
            blob_path: legacy_blob.to_string_lossy().to_string(),
            folder_key: legacy_key,
            file_count: 1,
            total_bytes: big_data.len() as u64,
            is_sealed: true,
        });
        let (lc_f, lc_b) = unseal_folder_with_progress(&mut main_sess2, &v2_legacy_dir, true, None, None).unwrap();
        assert_eq!(lc_f, 1);
        assert_eq!(lc_b, big_data.len() as u64);
        assert_eq!(fs::read(v2_legacy_dir.join(big_name)).unwrap(), big_data);

        // Multi-chunk (> 6 MiB, spans multiple CPU cores) parallel V2 folder + FLKFILE1 standalone file roundtrip,
        // PLUS scoped lock/unlock isolation (Files-only must leave Dirs untouched; Dirs-only must leave Files untouched).
        let big_dir = root.join("MultiChunkFolder");
        fs::create_dir_all(&big_dir).unwrap();
        let big_file_path = root.join("MultiChunkStandalone.bin");
        let big_dir_file = big_dir.join("media.bin");
        let chunk_payload: Vec<u8> = (0..(7 * 1024 * 1024 + 987)).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
        fs::write(&big_dir_file, &chunk_payload).unwrap();
        fs::write(&big_file_path, &chunk_payload).unwrap();

        register_folder_unlocked_into_session(&mut main_sess2, &big_dir).unwrap();
        register_files_unlocked_batch(&mut main_sess2, &[big_file_path.clone()]).unwrap();
        // Make sure all previous entries are unlocked, then test Files-only lock leaves big_dir UNLOCKED:
        let _ = unlock_all_guarded_combined(&mut main_sess2, true, None, None);
        let (fl_cnt, _) = reseal_all_open_files_checked(&mut main_sess2, true, None, None).unwrap();
        assert!(fl_cnt >= 1);
        assert!(!big_file_path.exists(), "locked file must vanish");
        assert!(big_dir_file.exists(), "Files-only lock must leave guarded directories untouched");

        // Unlock Files-only -> restored byte-for-byte via parallel chunk decryption:
        let (fu_cnt, _) = unseal_all_locked_files_checked(&mut main_sess2, true, None, None).unwrap();
        assert!(fu_cnt >= 1);
        assert_eq!(fs::read(&big_file_path).unwrap(), chunk_payload);

        // Lock Dirs-only -> leaves standalone files UNLOCKED:
        let dl_cnt = reseal_all_open_folders_checked(&mut main_sess2, true, None, None).unwrap();
        assert!(dl_cnt >= 1);
        assert!(!big_dir_file.exists(), "locked dir must seal");
        assert!(big_file_path.exists(), "Dirs-only lock must leave standalone files untouched");

        // Unlock Dirs-only -> restored byte-for-byte via parallel V2 decryption:
        let (du_cnt, _, _) = unseal_all_locked_folders_checked(&mut main_sess2, true, None, None).unwrap();
        assert!(du_cnt >= 1);
        assert_eq!(fs::read(&big_dir_file).unwrap(), chunk_payload);

        // Verify V5 byte-size routing chooses instant atomic V5 above V5_THRESHOLD_BYTES even for 1 large file:
        let fake_heavy_scan = TreeScan {
            dirs: Vec::new(),
            files: vec![("4gb.mkv".into(), root.join("4gb.mkv"))],
            sizes: vec![V5_THRESHOLD_BYTES + 1],
            total_bytes: V5_THRESHOLD_BYTES + 1,
            cache_dirs: Vec::new(),
        };
        assert!(should_use_v5(&appdata_flock_dir(), &fake_heavy_scan));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }
}

fn scan_one_dir(
    root: &Path,
    dir: &Path,
    same_vol: bool,
) -> Result<(Vec<PathBuf>, Vec<String>, Vec<(String, PathBuf, u64)>, Vec<(String, PathBuf)>, u64), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    let mut sub_dirs = Vec::new();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut cache_dirs = Vec::new();
    let mut bytes = 0u64;
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        // Never traverse NTFS junctions/symlinks! Prevents infinite loops and system errors.
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if should_skip_os_junk(&name) {
            continue;
        }
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        if ft.is_dir() {
            if same_vol && is_verified_cache_dir(&p, &name) {
                cache_dirs.push((rel, p));
            } else {
                dirs.push(rel);
                sub_dirs.push(p);
            }
        } else if ft.is_file() {
            let meta = entry
                .metadata()
                .map_err(|e| format!("stat {}: {e}", p.display()))?;
            if (meta.file_attributes() & ATTR_ONEDRIVE_OFFLINE) != 0 {
                return Err(format!(
                    "OneDrive cloud-only file '{}' isn't downloaded — right-click folder > Always keep on this device",
                    rel
                ));
            }
            let sz = meta.len();
            bytes = bytes.saturating_add(sz);
            files.push((rel, p, sz));
        }
    }
    Ok((sub_dirs, dirs, files, cache_dirs, bytes))
}

fn collect_tree_and_sizes(root: &Path) -> Result<TreeScan, String> {
    let same_vol = same_volume_root(root, &sealed_dir());
    let (top_subs, mut dirs, mut file_triples, mut cache_dirs, mut total_bytes) =
        scan_one_dir(root, root, same_vol)?;

    if !top_subs.is_empty() {
        struct ScanQueue {
            pending: Vec<PathBuf>,
            active: usize,
            err: Option<String>,
        }
        let workers = cpu_thread_count().clamp(2, 8);
        let queue = Mutex::new(ScanQueue {
            pending: top_subs,
            active: 0,
            err: None,
        });
        let cvar = Condvar::new();
        let merged = Mutex::new((
            Vec::<String>::new(),
            Vec::<(String, PathBuf, u64)>::new(),
            Vec::<(String, PathBuf)>::new(),
            0u64,
        ));

        std::thread::scope(|sc| {
            for _ in 0..workers {
                let q_ref = &queue;
                let cv_ref = &cvar;
                let m_ref = &merged;
                sc.spawn(move || {
                    let mut l_dirs = Vec::new();
                    let mut l_files = Vec::new();
                    let mut l_caches = Vec::new();
                    let mut l_bytes = 0u64;
                    loop {
                        let next_dir = {
                            let mut g = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if g.err.is_some() {
                                    break None;
                                }
                                if let Some(d) = g.pending.pop() {
                                    g.active += 1;
                                    break Some(d);
                                }
                                if g.active == 0 {
                                    cv_ref.notify_all();
                                    break None;
                                }
                                g = cv_ref.wait(g).unwrap_or_else(|e| e.into_inner());
                            }
                        };
                        let Some(d) = next_dir else {
                            break;
                        };
                        match scan_one_dir(root, &d, same_vol) {
                            Ok((subs, d_out, f_out, c_out, b_out)) => {
                                l_dirs.extend(d_out);
                                l_files.extend(f_out);
                                l_caches.extend(c_out);
                                l_bytes = l_bytes.saturating_add(b_out);
                                let mut g = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                                g.active -= 1;
                                let pushed = !subs.is_empty();
                                if pushed {
                                    g.pending.extend(subs);
                                    cv_ref.notify_all();
                                } else if g.pending.is_empty() && g.active == 0 {
                                    cv_ref.notify_all();
                                }
                            }
                            Err(e) => {
                                let mut g = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                                if g.err.is_none() {
                                    g.err = Some(e);
                                }
                                g.active -= 1;
                                cv_ref.notify_all();
                                break;
                            }
                        }
                    }
                    if let Ok(mut mg) = m_ref.lock() {
                        mg.0.extend(l_dirs);
                        mg.1.extend(l_files);
                        mg.2.extend(l_caches);
                        mg.3 = mg.3.saturating_add(l_bytes);
                    }
                });
            }
        });

        let q_done = queue.into_inner().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = q_done.err {
            return Err(e);
        }
        let (m_dirs, m_files, m_caches, m_bytes) =
            merged.into_inner().unwrap_or_else(|e| e.into_inner());
        dirs.extend(m_dirs);
        file_triples.extend(m_files);
        cache_dirs.extend(m_caches);
        total_bytes = total_bytes.saturating_add(m_bytes);
    }

    dirs.sort();
    file_triples.sort_by(|a, b| a.0.cmp(&b.0));
    cache_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut files = Vec::with_capacity(file_triples.len());
    let mut sizes = Vec::with_capacity(file_triples.len());
    for (rel, p, sz) in file_triples {
        files.push((rel, p));
        sizes.push(sz);
    }
    Ok(TreeScan {
        dirs,
        files,
        sizes,
        total_bytes,
        cache_dirs,
    })
}

fn restore_tree_from_packed(
    root: &Path,
    buf: &[u8],
    collisions: &RestoreCollisionLog,
) -> Result<(), String> {
    let mut cur = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        if *pos + n > buf.len() {
            return Err("corrupted packed folder stream".into());
        }
        let s = &buf[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };
    let dir_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    for _ in 0..dir_count {
        let dlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, dlen)?).map_err(|_| "bad utf8 dir")?;
        if rel.contains("..") || rel.starts_with('/') || rel.contains(':') {
            return Err("unsafe path inside archive".into());
        }
        let dp = root.join(rel.replace('/', "\\"));
        fs::create_dir_all(&dp).map_err(|e| e.to_string())?;
    }
    let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    for _ in 0..file_count {
        let rlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, rlen)?).map_err(|_| "bad utf8 file")?;
        if rel.contains("..") || rel.starts_with('/') || rel.contains(':') {
            return Err("unsafe file path inside archive".into());
        }
        let size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap()) as usize;
        let bytes = take(&mut cur, size)?;
        let target = root.join(rel.replace('/', "\\"));
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let (mut f, _) = create_new_file_no_overwrite(&target, false, None, Some(collisions))?;
        f.write_all(bytes)
            .map_err(|e| format!("restore {}: {e}", target.display()))?;
    }
    Ok(())
}

fn file_link_count(file: &File) -> Option<u32> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok != 0 {
        Some(info.nNumberOfLinks)
    } else {
        None
    }
}

fn fast_wipe_and_delete(p: &Path, size: u64) -> Result<(), String> {
    clear_readonly_attr(p);
    if size > 0 {
        // Hardlink safety: only overwrite/truncate in-place when nNumberOfLinks == 1.
        // Only overwrite NTFS MFT-resident files (<= 4 KiB) with CSPRNG bytes on stack;
        // larger SSD files skip redundant 1 MiB zero-writes and rely on set_len(0) TRIM + DeleteFileW.
        if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(p) {
            if file_link_count(&f) == Some(1) {
                if size <= 4096 {
                    let mut buf = [0u8; 4096];
                    let _ = csprng_fill(&mut buf[..size as usize]);
                    let _ = f.write_all(&buf[..size as usize]);
                    volatile_zero(&mut buf[..size as usize]);
                }
                let _ = f.set_len(0);
            }
        }
    }
    let w = wide_str(p);
    let deleted = unsafe { DeleteFileW(w.as_ptr()) != 0 } || fs::remove_file(p).is_ok();
    if deleted {
        Ok(())
    } else {
        Err(format!("failed to remove plaintext file {}", p.display()))
    }
}

// ============================================================================
// Legacy Tier-1 NTFS ACL Sentry & Reset
// ============================================================================
pub fn list_legacy_vaults() -> Vec<LegacyVaultRecord> {
    let store_dir = appdata_flock_dir().join("store");
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(store_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(txt) = fs::read_to_string(&p) else {
            continue;
        };
        let folder_path = extract_json_str(&txt, "path").unwrap_or_default();
        if folder_path.is_empty() {
            continue;
        }
        let salt_hex = extract_json_str(&txt, "salt").unwrap_or_default();
        let verifier_hex = extract_json_str(&txt, "verifier").unwrap_or_default();
        let iters = extract_json_u32(&txt, "iters").unwrap_or(210_000);
        let live_state = query_ntfs_deny_state(Path::new(&folder_path));
        out.push(LegacyVaultRecord {
            folder_path,
            state: live_state,
            salt_hex,
            verifier_hex,
            iters,
        });
    }
    out
}

pub fn query_ntfs_deny_state(folder: &Path) -> String {
    if !folder.exists() {
        return "missing".to_string();
    }
    if fs::read_dir(folder).is_err() {
        return "locked".to_string();
    }
    if let Ok(sid) = everyone_sid() {
        let w = wide_str(folder);
        let mut p_dacl: *mut ACL = ptr::null_mut();
        let mut p_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut p_dacl,
                ptr::null_mut(),
                &mut p_sd,
            )
        };
        if rc == ERROR_SUCCESS {
            let _sd_guard = LocalMemGuard(p_sd);
            if unsafe { dacl_has_everyone_deny(p_dacl, sid.0, false, None, None) } {
                return "locked".to_string();
            }
        }
    }
    "unlocked".to_string()
}

pub fn lock_legacy_folder(folder: &Path, password: &str) -> Result<String, String> {
    let clean_path = normalize_folder_path(folder)?;
    let store_dir = appdata_flock_dir().join("store");
    fs::create_dir_all(&store_dir).map_err(|e| e.to_string())?;
    let slug = folder_slug(&clean_path);
    let json_path = store_dir.join(format!("{slug}.json"));

    if !json_path.exists() {
        if password.is_empty() {
            return Err("password required to initialize new folder lock".to_string());
        }
        let mut salt = [0u8; 32];
        csprng_fill(&mut salt)?;
        let verifier = pbkdf2_hmac_sha256(password.as_bytes(), &salt, 210_000, 32);
        let json = format!(
            "{{\n  \"version\": 1,\n  \"path\": \"{}\",\n  \"salt\": \"{}\",\n  \"verifier\": \"{}\",\n  \"iters\": 210000,\n  \"state\": \"locked\"\n}}\n",
            escape_json(&clean_path),
            to_hex(&salt),
            to_hex(&verifier)
        );
        fs::write(&json_path, json).map_err(|e| e.to_string())?;
    }

    install_padlock_icon(Path::new(&clean_path));
    apply_ntfs_acl_deny(
        Path::new(&clean_path),
        FILE_ALL_ACCESS,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
    )?;
    Ok(clean_path)
}

pub fn unlock_legacy_folder(folder: &Path, password: &str) -> Result<String, String> {
    let abs = fs::canonicalize(folder).unwrap_or_else(|_| {
        if let (Some(par), Some(name)) = (folder.parent(), folder.file_name()) {
            let p_clean = if par.as_os_str().is_empty() {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            } else {
                fs::canonicalize(par).unwrap_or_else(|_| par.to_path_buf())
            };
            p_clean.join(name)
        } else {
            folder.to_path_buf()
        }
    });
    let clean_path = abs.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let vaults = list_legacy_vaults();
    let matched = vaults
        .into_iter()
        .find(|v| v.folder_path.eq_ignore_ascii_case(&clean_path) || Path::new(&v.folder_path) == folder)
        .ok_or_else(|| "no legacy FLOCK metadata found for this folder".to_string())?;

    if !verify_legacy_record(&matched, password)? {
        return Err("wrong legacy folder password".to_string());
    }

    remove_ntfs_acl_deny(Path::new(&matched.folder_path))?;
    remove_padlock_icon(Path::new(&matched.folder_path));
    Ok(matched.folder_path)
}

pub fn verify_legacy_record(rec: &LegacyVaultRecord, password: &str) -> Result<bool, String> {
    let salt = from_hex(&rec.salt_hex)?;
    let expected = from_hex(&rec.verifier_hex)?;
    let candidate = pbkdf2_hmac_sha256(password.as_bytes(), &salt, rec.iters, expected.len());
    Ok(constant_time_eq(&candidate, &expected))
}

pub fn migrate_folder_into_session(
    folder: &Path,
    legacy_password: Option<&str>,
    session: &mut OpenVaultSession,
) -> Result<usize, String> {
    if query_ntfs_deny_state(folder) == "locked" {
        let pw = legacy_password.ok_or_else(|| "folder is locked — legacy password required".to_string())?;
        unlock_legacy_folder(folder, pw)?;
    }

    let scan = collect_tree_and_sizes(folder)?;
    let mut imported = 0usize;
    for (rel, full) in scan.files {
        let bytes = fs::read(&full).map_err(|e| format!("read {}: {e}", full.display()))?;
        let kind = if rel.ends_with(".txt") || rel.ends_with(".md") || rel.ends_with(".json") {
            ItemKind::Note
        } else {
            ItemKind::File
        };
        session.add_or_update_item(None, kind, &rel, &bytes)?;
        imported += 1;
    }
    if imported > 0 {
        session.save_container()?;
    }
    Ok(imported)
}

pub fn reset_all_locks(extra_folder: Option<&Path>) -> Result<Vec<String>, String> {
    let mut cleared = Vec::new();
    for rec in list_legacy_vaults() {
        let p = Path::new(&rec.folder_path);
        if p.exists() {
            strip_ntfs_deny_always(p);
            remove_padlock_icon(p);
            cleared.push(rec.folder_path);
        }
    }
    if let Some(f) = extra_folder {
        if f.exists() {
            strip_ntfs_deny_always(f);
            remove_padlock_icon(f);
            cleared.push(f.display().to_string());
        }
    }
    let store_dir = appdata_flock_dir().join("store");
    if store_dir.exists() {
        let _ = fs::remove_dir_all(&store_dir);
    }
    let _ = fs::remove_file(guard_index_path());
    let _ = fs::remove_file(guard_dpapi_path());
    let _ = fs::remove_file(rate_limit_path());
    let mut cmd = std::process::Command::new(crate::shield::app_guard::system_exe_path(
        r"WindowsPowerShell\v1.0\powershell.exe",
    ));
    cmd.creation_flags(0x0800_0000);
    // Only remove legacy per-folder `FLOCK-<hex>` tasks; never wipe the protected `'FLOCK Guard'` logon task.
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        "Get-ScheduledTask -TaskName 'FLOCK-*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue",
    ]);
    let _ = crate::shield::app_guard::run_cmd_timeout(cmd, 6000);
    Ok(cleared)
}

pub fn read_legacy_audit_tail(limit: usize) -> Vec<String> {
    let p = appdata_flock_dir().join("audit.log");
    let Ok(txt) = fs::read_to_string(p) else {
        return Vec::new();
    };
    let lines: Vec<String> = txt.lines().map(|l| l.to_string()).collect();
    let start = lines.len().saturating_sub(limit);
    lines[start..].to_vec()
}

pub fn folder_slug(path: &str) -> String {
    let mut h = Sha256::new();
    h.update(path.to_uppercase().as_bytes());
    let digest = h.finalize();
    to_hex(&digest[..8])
}

fn extract_json_str(txt: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let idx = txt.find(&pat)?;
    let rest = &txt[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after_colon[1..].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

fn extract_json_u32(txt: &str, key: &str) -> Option<u32> {
    let pat = format!("\"{key}\"");
    let idx = txt.find(&pat)?;
    let rest = &txt[idx + pat.len()..];
    let colon = rest.find(':')?;
    let digits: String = rest[colon + 1..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err("invalid hex length".to_string());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "bad hex".to_string()))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::container::{create_container, unlock_container, UnlockOutcome};
    use std::sync::Mutex;

    pub(crate) static TEST_APPDATA_GUARD: Mutex<()> = Mutex::new(());

    #[test]
    fn streaming_v2_chunked_roundtrip_and_progress() {
        let _guard = TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("flock-v2-stream-{}", unix_now()));
        let folder = base.join("chunky");
        let nested = folder.join("sub");
        fs::create_dir_all(&nested).unwrap();

        // 2.3 MiB file across 3 streaming chunks (1 MiB + 1 MiB + 0.3 MiB) + small file
        let big_len = 2 * 1024 * 1024 + 300_000;
        let big_data: Vec<u8> = (0..big_len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        fs::write(folder.join("big.bin"), &big_data).unwrap();
        fs::write(nested.join("tiny.txt"), b"hello-nested").unwrap();

        let vault = base.join("v.dat");
        create_container(&vault, b"m-pass", b"d-pass", 128 * 1024, 8192).unwrap();
        let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("should open");
        };

        let done = AtomicU64::new(0);
        let tot = AtomicU64::new(0);
        let (cnt, bytes) = seal_folder_with_progress(&mut sess, &folder, true, Some(&done), Some(&tot)).unwrap();
        let expected_work = stream_tree_work_units(&[big_len as u64, 12], 0);
        assert_eq!(cnt, 2);
        assert_eq!(bytes, (big_len + 12) as u64);
        assert_eq!(tot.load(Ordering::Relaxed), expected_work);
        assert_eq!(done.load(Ordering::Relaxed), tot.load(Ordering::Relaxed));
        assert!(!folder.join("big.bin").exists());

        done.store(0, Ordering::Relaxed);
        unseal_folder_with_progress(&mut sess, &folder, false, Some(&done), Some(&tot)).unwrap();
        assert_eq!(tot.load(Ordering::Relaxed), expected_work);
        assert_eq!(done.load(Ordering::Relaxed), tot.load(Ordering::Relaxed));
        assert_eq!(fs::read(folder.join("big.bin")).unwrap(), big_data);
        assert_eq!(fs::read(nested.join("tiny.txt")).unwrap(), b"hello-nested");

        // Register unlocked -> passwordless V3 asymmetric seal -> Decoy blocked -> Main unseals
        register_folder_unlocked_ex(&mut sess, &folder, false).unwrap();
        let blob_path = PathBuf::from(&sess.sealed_folders[0].blob_path);
        drop(sess); // Zero password/audit_priv in memory!

        seal_folder_asymmetric_v3(&vault, &folder, Some(&done), Some(&tot)).unwrap();
        assert!(!folder.join("big.bin").exists());
        assert!(blob_path.exists());
        assert_eq!(done.load(Ordering::Relaxed), expected_work);

        let UnlockOutcome::Opened(mut decoy_sess) = unlock_container(&vault, b"d-pass", 8192, false).unwrap() else {
            panic!("decoy should open");
        };
        assert!(!decoy_sess.has_audit_priv);
        assert!(unseal_folder_with_progress(&mut decoy_sess, &folder, false, None, None).is_err());
        drop(decoy_sess);

        let UnlockOutcome::Opened(mut main_sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main should open");
        };
        done.store(0, Ordering::Relaxed);
        let (restored_fc, restored_bytes) =
            unseal_folder_with_progress(&mut main_sess, &folder, false, Some(&done), Some(&tot)).unwrap();
        assert_eq!(restored_fc, 2);
        assert_eq!(restored_bytes, bytes);
        assert!(!blob_path.exists());
        assert_eq!(fs::read(folder.join("big.bin")).unwrap(), big_data);
        assert_eq!(fs::read(nested.join("tiny.txt")).unwrap(), b"hello-nested");

        let _ = fs::remove_file(&blob_path);
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }

    #[test]
    fn v4_instant_quarantine_multi_thread_and_v3_asymmetric_roundtrip() {
        let _guard = TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("flock-v4-inst-{}", unix_now()));
        let folder = base.join("gallery_sample");
        let sub = folder.join("trip_2026");
        fs::create_dir_all(&sub).unwrap();

        // Trigger V4 tier (>100 files and >8 MiB) within local volume
        let mut expected_bytes = 0u64;
        for i in 0..105 {
            let payload = vec![((i * 17 + 3) & 0xFF) as u8; 100_000];
            expected_bytes += payload.len() as u64;
            let p = if i % 2 == 0 {
                folder.join(format!("img_{i}.jpg"))
            } else {
                sub.join(format!("vid_{i}.mp4"))
            };
            fs::write(p, &payload).unwrap();
        }

        let vault = base.join("v4.dat");
        create_container(&vault, b"m-pass", b"d-pass", 128 * 1024, 8192).unwrap();
        let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main should open");
        };

        register_folder_unlocked_ex(&mut sess, &folder, false).unwrap();
        let slug = folder_slug(&normalize_folder_path(&folder).unwrap());
        let blob_path = PathBuf::from(&sess.sealed_folders[0].blob_path);
        let q_dir = quarantine_dir_for_slug(&slug);
        drop(sess);

        let done = AtomicU64::new(0);
        let tot = AtomicU64::new(0);
        // Verify backward-compatible V4 decoder using V3 asymmetric wrapper (`[92B V3][FLKV4]`):
        let norm_dir = normalize_folder_path(&folder).unwrap();
        let scan = collect_tree_and_sizes(&folder).unwrap();
        let (salt, audit_pub) = read_vault_audit_pubkey(&vault).unwrap();
        let mut eph_priv = [0u8; 32];
        csprng_fill(&mut eph_priv).unwrap();
        let eph_pub = x25519_base(&eph_priv);
        let masked_eph = mask_audit_pubkey(&eph_pub, &salt);
        let mut shared = x25519(&eph_priv, &audit_pub);
        volatile_zero(&mut eph_priv);
        let mut wrap_key = v3_wrap_key(&shared, &eph_pub);
        volatile_zero(&mut shared);
        let mut eph_key = [0u8; 32];
        csprng_fill(&mut eph_key).unwrap();
        let (wn, wct) = aes_gcm_seal(&wrap_key, b"FLKV3KEY", &eph_key).unwrap();
        volatile_zero(&mut wrap_key);
        let mut prefix = Vec::with_capacity(92);
        prefix.extend_from_slice(&masked_eph);
        prefix.extend_from_slice(&wn);
        prefix.extend_from_slice(&wct);
        seal_v4_instant(Path::new(&norm_dir), &scan, &blob_path, &q_dir, &eph_key, &prefix, Some(&done)).unwrap();
        volatile_zero(&mut eph_key);
        let (cnt, bytes) = (scan.files.len() as u32, scan.total_bytes);
        save_guard_dpapi_entries(&[(true, norm_dir)]).unwrap();
        assert_eq!(cnt, 105);
        assert_eq!(bytes, expected_bytes);
        assert!(!folder.join("img_0.jpg").exists());
        assert!(blob_path.exists());
        assert!(q_dir.exists());

        // Verify header bytes on quarantined opaque file are AES-GCM scrambled (not plaintext!)
        let q0 = fs::read(q_dir.join("0.b")).unwrap();
        assert_eq!(q0.len(), 100_000);
        assert_ne!(&q0[..64], &[3u8; 64]);

        // Decoy cannot open V4 folder
        let UnlockOutcome::Opened(mut decoy_sess) = unlock_container(&vault, b"d-pass", 8192, false).unwrap() else {
            panic!("decoy should open");
        };
        assert!(unseal_folder_with_progress(&mut decoy_sess, &folder, false, None, None).is_err());
        drop(decoy_sess);

        // Main restores all 105 files & clean contents
        let UnlockOutcome::Opened(mut main_sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main should open");
        };
        let (rcnt, rbytes) = unseal_folder_with_progress(&mut main_sess, &folder, false, Some(&done), Some(&tot)).unwrap();
        assert_eq!(rcnt, 105);
        assert_eq!(rbytes, expected_bytes);
        assert!(!blob_path.exists());
        assert!(!q_dir.exists());
        assert_eq!(fs::read(folder.join("img_0.jpg")).unwrap(), vec![3u8; 100_000]);
        assert_eq!(fs::read(sub.join("vid_103.mp4")).unwrap(), vec![((103 * 17 + 3) & 0xFF) as u8; 100_000]);

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }

    #[test]
    fn hmac_bool_cfg_defaults_and_tamper_fail_closed() {
        let base = std::env::temp_dir().join(format!("flock-cfg-hmac-{}", unix_now()));
        fs::create_dir_all(&base).unwrap();
        let cfg = base.join("autolock.cfg");
        // Missing -> respects caller default (Manual = false, Overlay = true)
        assert!(!read_hmac_bool_cfg(&cfg, b"FALC", false));
        assert!(read_hmac_bool_cfg(&cfg, b"FCFG", true));
        // Authenticated write + read roundtrip
        write_hmac_bool_cfg(&cfg, b"FALC", "autolock.cfg", true).unwrap();
        assert!(read_hmac_bool_cfg(&cfg, b"FALC", false));

        // Capture-block (Anti-RDP) defaults & fails closed to true on missing/corrupt
        let cb_cfg = base.join("captureblock.cfg");
        assert!(read_hmac_bool_cfg_ex(&cb_cfg, b"FCBK", true, true));
        write_hmac_bool_cfg(&cb_cfg, b"FCBK", "captureblock.cfg", false).unwrap();
        assert!(!read_hmac_bool_cfg_ex(&cb_cfg, b"FCBK", true, true));
        let _ = fs::write(&cb_cfg, b"tampered-bytes");
        assert!(read_hmac_bool_cfg_ex(&cb_cfg, b"FCBK", true, true));
        let _ = fs::remove_file(&cb_cfg);

        let hk_cfg = base.join("hotkey.cfg");
        let custom = HotkeyConfig {
            mod_ctrl: true,
            mod_shift: true,
            mod_alt: false,
            vk: 0x78, // F9
            taps: 2,
        };
        assert!(custom.validate().is_ok());
        assert_eq!(custom.display_label(), "Ctrl+Shift+F9 ×2");
        write_hotkey_cfg_to(&hk_cfg, custom).unwrap();
        assert_eq!(read_hotkey_cfg_from(&hk_cfg), custom);
        let mut raw = fs::read(&hk_cfg).unwrap();
        raw[10] ^= 0xFF;
        fs::write(&hk_cfg, &raw).unwrap();
        assert_eq!(read_hotkey_cfg_from(&hk_cfg), HotkeyConfig::default());
        assert!((HotkeyConfig { mod_ctrl: false, mod_shift: false, mod_alt: false, vk: 0x20, taps: 1 }).validate().is_err());
        assert!((HotkeyConfig { mod_ctrl: false, mod_shift: false, mod_alt: true, vk: 0x73, taps: 1 }).validate().is_err());
        assert!((HotkeyConfig { mod_ctrl: true, mod_shift: false, mod_alt: false, vk: b'C' as u16, taps: 1 }).validate().is_err());
        assert!((HotkeyConfig { mod_ctrl: true, mod_shift: false, mod_alt: false, vk: 0x20, taps: 5 }).validate().is_ok());
        // Wrong magic fails closed
        assert!(!read_hmac_bool_cfg(&cfg, b"FCFG", true));
        // Tampered byte fails closed
        let mut raw = fs::read(&cfg).unwrap();
        raw[10] ^= 0xAA;
        fs::write(&cfg, &raw).unwrap();
        assert!(!read_hmac_bool_cfg(&cfg, b"FALC", false));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn v5_atomic_large_tree_seal_unseal_speed_and_decoy_block() {
        let _guard = TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ = fs::remove_dir_all(appdata_flock_dir());
        let base = std::env::temp_dir().join(format!("flock-v5-atomic-{}", unix_now()));
        let folder = base.join("massive_repo");
        let sub_a = folder.join("node_modules").join("pkg_a");
        let sub_b = folder.join("src").join("components");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();

        // >450 files triggers V5 O(1) Atomic Tree Vault cleanly
        for i in 0..600 {
            let dir = if i % 2 == 0 { &sub_a } else { &sub_b };
            fs::write(dir.join(format!("f_{i}.js")), format!("export const id = {i};")).unwrap();
        }
        fs::write(folder.join("package.json"), r#"{"name":"v5-test"}"#).unwrap();

        let vault = base.join("v.dat");
        create_container(&vault, b"m-pass", b"d-pass", 128 * 1024, 8192).unwrap();
        let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("should open");
        };
        register_folder_unlocked_ex(&mut sess, &folder, true).unwrap();
        let clean = normalize_folder_path(&folder).unwrap();
        let slug = folder_slug(&clean);
        let blob_path = sealed_dir().join(format!("{slug}.dat"));
        let q_dir = quarantine_dir_for_slug(&slug);
        drop(sess);

        let done = AtomicU64::new(0);
        let tot = AtomicU64::new(0);
        let t0 = std::time::Instant::now();
        let (cnt, _files, _bytes) = seal_all_unlocked_guarded_v3(&vault, Some(&done), Some(&tot)).unwrap();
        let seal_elapsed = t0.elapsed();
        assert_eq!(cnt, 1);
        assert!(seal_elapsed.as_secs_f32() < 3.0, "V5 seal unexpectedly slow: {seal_elapsed:?}");
        assert!(blob_path.exists());
        assert!(q_dir.exists());
        // Verify q_dir itself is non-recursively access-denied via Win32 advapi32 ACL!
        assert!(fs::read_dir(&q_dir).is_err(), "q_dir must deny directory listing while locked");
        assert!(!folder.join("package.json").exists());

        // Decoy cannot open V5 vault
        let UnlockOutcome::Opened(mut decoy_sess) = unlock_container(&vault, b"d-pass", 8192, false).unwrap() else {
            panic!("decoy open");
        };
        assert!(unseal_folder_with_progress(&mut decoy_sess, &folder, false, None, None).is_err());
        drop(decoy_sess);

        // Main restores all 601 physical files instantaneously (301 scanned user files + O(1) node_modules)
        let UnlockOutcome::Opened(mut main_sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main open");
        };
        let t1 = std::time::Instant::now();
        let (rcnt, _rbytes) = unseal_folder_with_progress(&mut main_sess, &folder, false, Some(&done), Some(&tot)).unwrap();
        let unseal_elapsed = t1.elapsed();
        assert_eq!(rcnt, 301);
        assert!(unseal_elapsed.as_secs_f32() < 3.0, "V5 unseal unexpectedly slow: {unseal_elapsed:?}");
        assert!(!blob_path.exists());
        assert!(!q_dir.exists());
        assert_eq!(fs::read_to_string(folder.join("package.json")).unwrap(), r#"{"name":"v5-test"}"#);
        assert_eq!(fs::read_to_string(sub_b.join("f_599.js")).unwrap(), "export const id = 599;");
        assert_eq!(fs::read_to_string(sub_a.join("f_598.js")).unwrap(), "export const id = 598;");

        // Harder Encryption toggle ON forces AES-256-GCM V2 encryption on user source files (never V5 tree)
        // while Smart Hybrid quarantines verified `node_modules` in O(1), and updates time estimates:
        let _ = fs::remove_file(&blob_path);
        set_harder_encryption_config_enabled(true).unwrap();
        assert!(harder_encryption_config_enabled());
        let (is_aes, est_s) = estimate_folder_lock_secs(&folder, 601, 200 * 1024 * 1024, true);
        assert!(is_aes && est_s >= 2);
        let (is_aes_fast, est_fast) = estimate_folder_lock_secs(&folder, 601, 200 * 1024 * 1024, false);
        assert!(!is_aes_fast && est_fast == 0);
        assert!(seal_all_unlocked_guarded_v3(&vault, None, None).is_ok());
        assert!(blob_path.exists());
        assert!(!q_dir.join("tree").exists(), "Harder Encryption ON must encrypt user files in V2, never V5 tree");
        assert!(q_dir.join("caches.hc").is_file() && q_dir.join("hc").exists(), "verified node_modules uses Smart Hybrid O(1) cache quarantine");
        assert!(!folder.join("package.json").exists());
        assert!(!folder.join("node_modules").exists());
        let UnlockOutcome::Opened(mut main_sess_hard) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main open");
        };
        let (hc, _) = unseal_folder_with_progress(&mut main_sess_hard, &folder, false, None, None).unwrap();
        assert_eq!(hc, 301);
        assert!(!q_dir.exists());
        assert_eq!(fs::read_to_string(sub_b.join("f_599.js")).unwrap(), "export const id = 599;");
        assert_eq!(fs::read_to_string(sub_a.join("f_598.js")).unwrap(), "export const id = 598;");
        set_harder_encryption_config_enabled(false).unwrap();

        // NTFS Hardlink preservation: sealing a file or folder containing a hardlink MUST NOT
        // overwrite/zero external hardlinks sharing that NTFS inode (unlink-only when nNumberOfLinks > 1).
        let ext_dir = base.join("external_cache");
        let hl_dir = base.join("linked_folder");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::create_dir_all(&hl_dir).unwrap();
        let ext_file = ext_dir.join("cached_pkg.json");
        let link_file = hl_dir.join("package.json");
        let hl_payload = br#"{"name":"hardlink-safe","version":"1.0.0"}"#;
        fs::write(&ext_file, hl_payload).unwrap();
        fs::hard_link(&ext_file, &link_file).unwrap();
        seal_folder_into_session(&mut main_sess_hard, &hl_dir).unwrap();
        assert!(!link_file.exists(), "locked folder file removed cleanly");
        assert_eq!(fs::read(&ext_file).unwrap(), hl_payload, "external hardlink must remain untouched");
        unseal_folder_with_progress(&mut main_sess_hard, &hl_dir, false, None, None).unwrap();
        assert_eq!(fs::read(&link_file).unwrap(), hl_payload);

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }

    #[test]
    fn parallel_combined_batch_and_smart_pipeline_parity() {
        let _guard = TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (cores, avail_mb, tot_mb, tier) = system_perf_profile();
        assert!(cores >= 1);
        assert!(tot_mb >= avail_mb && avail_mb > 0);
        assert!(!tier.is_empty());

        let base = std::env::temp_dir().join(format!("flock-parallel-batch-{}", unix_now()));
        let dir1 = base.join("alpha_dir");
        let dir2 = base.join("beta_dir");
        fs::create_dir_all(&dir1).unwrap();
        fs::create_dir_all(&dir2).unwrap();

        // dir1 has multi-chunk (>2 MiB) data so double-buffered pipeline & parallel wipe run cleanly
        let big_payload: Vec<u8> = (0..(2 * 1024 * 1024 + 450_000))
            .map(|i| ((i * 73 + 11) & 0xFF) as u8)
            .collect();
        fs::write(dir1.join("stream.bin"), &big_payload).unwrap();
        fs::write(dir1.join("a.txt"), b"alpha-one").unwrap();
        fs::write(dir1.join("b.txt"), b"alpha-two").unwrap();
        fs::write(dir2.join("note.txt"), b"beta-data").unwrap();

        let file1 = base.join("solo_one.dat");
        let file2 = base.join("solo_two.bin");
        let solo_big: Vec<u8> = (0..(2 * 1024 * 1024 + 123_456))
            .map(|i| ((i * 19 + 5) & 0xFF) as u8)
            .collect();
        fs::write(&file1, b"solo-small-payload").unwrap();
        fs::write(&file2, &solo_big).unwrap();

        let vault = base.join("vault.dat");
        create_container(&vault, b"m-pass", b"d-pass", 128 * 1024, 8192).unwrap();
        let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main open");
        };

        register_folder_unlocked_ex(&mut sess, &dir1, false).unwrap();
        register_folder_unlocked_ex(&mut sess, &dir2, true).unwrap();
        register_files_unlocked_batch(&mut sess, &[file1.clone(), file2.clone()]).unwrap();

        // 1. Concurrent combined lock inside session
        let expected_combined_work =
            stream_file_work_units(big_payload.len() as u64)
                + 4 * PROGRESS_UNITS_PER_FILE
                + stream_file_work_units(solo_big.len() as u64);
        let done = AtomicU64::new(0);
        let tot = AtomicU64::new(0);
        let (dc, fc) = reseal_all_open_combined_checked(&mut sess, true, Some(&done), Some(&tot)).unwrap();
        assert_eq!((dc, fc), (2, 2));
        assert_eq!(tot.load(Ordering::Relaxed), expected_combined_work);
        assert_eq!(done.load(Ordering::Relaxed), tot.load(Ordering::Relaxed));
        assert!(!dir1.join("stream.bin").exists());
        assert!(!file1.exists() && !file2.exists());

        // 2. Concurrent combined unlock
        done.store(0, Ordering::Relaxed);
        let (ud, _uf, ufile, _) = unlock_all_guarded_combined(&mut sess, true, Some(&done), Some(&tot)).unwrap();
        assert_eq!((ud, ufile), (2, 2));
        assert_eq!(tot.load(Ordering::Relaxed), expected_combined_work);
        assert_eq!(done.load(Ordering::Relaxed), tot.load(Ordering::Relaxed));
        assert_eq!(fs::read(dir1.join("stream.bin")).unwrap(), big_payload);
        assert_eq!(fs::read(dir2.join("note.txt")).unwrap(), b"beta-data");
        assert_eq!(fs::read(&file1).unwrap(), b"solo-small-payload");
        assert_eq!(fs::read(&file2).unwrap(), solo_big);

        // 3. Passwordless Ctrl+Space combined V3 seal across all unlocked items -> session unlock
        drop(sess);
        done.store(0, Ordering::Relaxed);
        let (vd, _vdf, vf, _) = lock_all_unlocked_combined_v3(&vault, Some(&done), Some(&tot)).unwrap();
        assert_eq!((vd, vf), (2, 2));
        assert_eq!(done.load(Ordering::Relaxed), tot.load(Ordering::Relaxed));
        assert!(!dir2.join("note.txt").exists());
        assert!(!file1.exists());

        let UnlockOutcome::Opened(mut sess2) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main open 2");
        };
        let (ud2, _, uf2, _) = unlock_all_guarded_combined(&mut sess2, true, None, None).unwrap();
        assert_eq!((ud2, uf2), (2, 2));
        assert_eq!(fs::read(&file2).unwrap(), solo_big);
        assert_eq!(fs::read(dir1.join("a.txt")).unwrap(), b"alpha-one");

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }

    #[test]
    fn native_win32_acl_deny_query_and_strip_without_icacls() {
        let _guard = TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ = fs::remove_dir_all(appdata_flock_dir());
        let base = std::env::temp_dir().join(format!("flock-win32-acl-{}", unix_now()));
        let protected = base.join("acl_target");
        let nested = protected.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let child = nested.join("secret.txt");
        fs::write(&child, b"top-secret-acl").unwrap();

        assert_eq!(query_ntfs_deny_state(&protected), "unlocked");
        apply_ntfs_deny(&protected);
        assert_eq!(query_ntfs_deny_state(&protected), "locked");
        assert!(fs::read_dir(&protected).is_err(), "Everyone deny ACE must block read_dir");
        assert!(fs::read(&child).is_err(), "inherited Everyone deny ACE must block child file read");

        strip_ntfs_deny(&protected);
        assert_eq!(query_ntfs_deny_state(&protected), "unlocked");
        assert!(fs::read_dir(&protected).is_ok(), "strip_ntfs_deny must restore read_dir");
        assert_eq!(fs::read(&child).unwrap(), b"top-secret-acl");

        // Legacy folder lock/unlock path must also succeed purely via advapi32 ACL APIs
        lock_legacy_folder(&protected, "legacy-pass-1").unwrap();
        assert_eq!(query_ntfs_deny_state(&protected), "locked");
        assert!(fs::read_dir(&protected).is_err());
        let wrong_err = unlock_legacy_folder(&protected, "wrong").unwrap_err();
        assert!(wrong_err.contains("wrong legacy"), "unexpected error: {wrong_err}");
        unlock_legacy_folder(&protected, "legacy-pass-1").unwrap();
        assert_eq!(query_ntfs_deny_state(&protected), "unlocked");
        assert_eq!(fs::read(&child).unwrap(), b"top-secret-acl");

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }

    #[test]
    fn smart_hybrid_harder_encryption_caches_and_parallel_scan_roundtrip() {
        let _guard = TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ = fs::remove_dir_all(appdata_flock_dir());
        let base = std::env::temp_dir().join(format!("flock-smart-hybrid-{}", unix_now()));
        let repo = base.join("fullstack_app");
        let src_dir = repo.join("src").join("routes");
        let git_dir = repo.join(".git");
        let nm_dir = repo.join("node_modules").join("dep-a");
        let target_dir = repo.join("target").join("debug");
        let plain_target_user = repo.join("personal").join("target");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&nm_dir).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        fs::create_dir_all(&plain_target_user).unwrap();

        fs::write(repo.join("Cargo.toml"), b"[package]\nname=\"demo\"\n").unwrap();
        fs::write(repo.join(".env"), b"API_SECRET=hunter2").unwrap();
        fs::write(git_dir.join("config"), b"[core]\nbare = false\n").unwrap();
        for i in 0..24 {
            fs::write(src_dir.join(format!("mod_{i}.rs")), format!("pub fn f{i}() {{}}")).unwrap();
        }
        // User folder merely named "target" without Cargo/CACHEDIR.TAG must NOT be treated as a cache!
        fs::write(plain_target_user.join("tax.txt"), b"must-encrypt-tax-doc").unwrap();
        // Genuine caches (node_modules + Cargo target) must be isolated in O(1) without deep scanning
        for i in 0..40 {
            fs::write(nm_dir.join(format!("pkg_{i}.js")), format!("module.exports = {i};")).unwrap();
        }
        fs::write(target_dir.join("app.exe"), b"MZ_FAKE_BUILD_CACHE").unwrap();

        let scan = collect_tree_and_sizes(&repo).unwrap();
        // 24 src + Cargo.toml + .env + .git/config + personal/target/tax.txt = 28 user files
        assert_eq!(scan.files.len(), 28);
        assert_eq!(scan.cache_dirs.len(), 2, "only node_modules and Cargo target are cache dirs");
        assert!(scan.files.iter().any(|(rel, _)| rel == "personal/target/tax.txt"));
        assert!(scan.files.iter().any(|(rel, _)| rel == ".git/config"));
        assert!(scan.files.iter().any(|(rel, _)| rel == ".env"));

        let vault = base.join("v.dat");
        create_container(&vault, b"m-pass", b"d-pass", 128 * 1024, 8192).unwrap();
        set_harder_encryption_config_enabled(true).unwrap();

        let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main open");
        };
        register_folder_unlocked_ex(&mut sess, &repo, true).unwrap();
        let slug = folder_slug(&normalize_folder_path(&repo).unwrap());
        let q_dir = quarantine_dir_for_slug(&slug);
        let blob_path = sealed_dir().join(format!("{slug}.dat"));
        drop(sess);

        let done = AtomicU64::new(0);
        let tot = AtomicU64::new(0);
        let (cnt, _, _) = seal_all_unlocked_guarded_v3(&vault, Some(&done), Some(&tot)).unwrap();
        assert_eq!(cnt, 1);
        assert_eq!(tot.load(Ordering::Relaxed), 30 * PROGRESS_UNITS_PER_FILE);
        assert_eq!(done.load(Ordering::Relaxed), tot.load(Ordering::Relaxed));
        assert!(blob_path.exists());
        assert!(q_dir.join("caches.hc").is_file());
        assert!(!q_dir.join("tree").exists());
        assert!(fs::read_dir(&q_dir).is_err(), "hybrid q_dir must deny directory listing");
        assert!(!repo.join(".env").exists());
        assert!(!repo.join("personal").exists());
        assert!(!repo.join("node_modules").exists());
        assert!(!repo.join("target").exists());

        // Decoy PIN must be blocked from reading both .dat and caches.hc
        let UnlockOutcome::Opened(mut decoy_sess) = unlock_container(&vault, b"d-pass", 8192, false).unwrap() else {
            panic!("decoy open");
        };
        assert!(unseal_folder_with_progress(&mut decoy_sess, &repo, false, None, None).is_err());
        drop(decoy_sess);

        // Main PIN restores user encrypted files + quarantined caches cleanly to 100%
        let UnlockOutcome::Opened(mut main_sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("main open 2");
        };
        done.store(0, Ordering::Relaxed);
        tot.store(0, Ordering::Relaxed);
        let (rcnt, _) = unseal_folder_with_progress(&mut main_sess, &repo, false, Some(&done), Some(&tot)).unwrap();
        assert_eq!(rcnt, 28);
        assert_eq!(tot.load(Ordering::Relaxed), 30 * PROGRESS_UNITS_PER_FILE);
        assert_eq!(done.load(Ordering::Relaxed), tot.load(Ordering::Relaxed));
        assert!(!blob_path.exists());
        assert!(!q_dir.exists());
        assert_eq!(fs::read(repo.join(".env")).unwrap(), b"API_SECRET=hunter2");
        assert_eq!(fs::read(git_dir.join("config")).unwrap(), b"[core]\nbare = false\n");
        assert_eq!(fs::read(plain_target_user.join("tax.txt")).unwrap(), b"must-encrypt-tax-doc");
        assert_eq!(fs::read(nm_dir.join("pkg_39.js")).unwrap(), b"module.exports = 39;");
        assert_eq!(fs::read(target_dir.join("app.exe")).unwrap(), b"MZ_FAKE_BUILD_CACHE");

        set_harder_encryption_config_enabled(false).unwrap();
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }

    #[test]
    fn release_sealed_folder_reverts_hidden_system_readonly_deny_and_preserves_custom_ini() {
        let base = std::env::temp_dir().join(format!("flock-rel-revert-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let folder = base.join("UserFolder");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("doc.txt"), b"keep-me").unwrap();
        let child = folder.join("sub.txt");
        fs::write(&child, b"indexed-again").unwrap();
        mark_not_indexed(&child);

        // Simulate FLOCK padlock desktop.ini + leftover H/S/R/I + NTFS DENY on folder
        let flock_ini = folder.join("desktop.ini");
        let utf16: Vec<u8> = "[.ShellClassInfo]\r\nIconResource=C:\\FLOCK\\assets\\lock.ico,0\r\n"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        fs::write(&flock_ini, &utf16).unwrap();
        set_win32_attrs(&flock_ini, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        set_win32_attrs(
            &folder,
            FILE_ATTRIBUTE_HIDDEN
                | FILE_ATTRIBUTE_SYSTEM
                | FILE_ATTRIBUTE_READONLY
                | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        );
        apply_ntfs_deny(&folder);

        // Restore must strip DENY, remove FLOCK desktop.ini, clear H/S/R/I, and clear child I
        restore_folder_normal_state(&folder).unwrap();
        assert_eq!(query_ntfs_deny_state(&folder), "unlocked");
        assert!(!flock_ini.exists(), "FLOCK padlock desktop.ini must be removed");
        let attrs = unsafe { GetFileAttributesW(wide_str(&folder).as_ptr()) };
        assert_eq!(
            attrs
                & (FILE_ATTRIBUTE_HIDDEN
                    | FILE_ATTRIBUTE_SYSTEM
                    | FILE_ATTRIBUTE_READONLY
                    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED),
            0,
            "folder must have zero leftover lock attributes, got {attrs:#x}"
        );
        let child_attrs = unsafe { GetFileAttributesW(wide_str(&child).as_ptr()) };
        assert_eq!(child_attrs & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, 0);

        // Custom user desktop.ini must NOT be deleted
        let custom_ini = folder.join("desktop.ini");
        fs::write(&custom_ini, b"[.ShellClassInfo]\r\nIconResource=C:\\Windows\\shell32.dll,3\r\n").unwrap();
        remove_padlock_icon(&folder);
        assert!(custom_ini.exists(), "user custom desktop.ini must be preserved");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn release_sealed_folder_restores_drifted_blob_even_when_flag_is_false() {
        let _guard = TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("flock-rel-drift-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
        let vault = base.join("vault.dat");
        let folder = base.join("MyWorld");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("important.txt"), b"never-lose-this").unwrap();

        create_container(&vault, b"m-pass", b"d-pass", 128 * 1024, 8192).unwrap();
        let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"m-pass", 8192, false).unwrap() else {
            panic!("open");
        };
        seal_folder_into_session(&mut sess, &folder).unwrap();
        assert!(!folder.join("important.txt").exists());
        // Simulate state drift where metadata says is_sealed=false while .dat blob still holds files
        sess.sealed_folders[0].is_sealed = false;
        release_sealed_folder(&mut sess, &folder).unwrap();
        assert_eq!(fs::read(folder.join("important.txt")).unwrap(), b"never-lose-this");
        assert!(sess.sealed_folders.is_empty());

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }

    #[test]
    fn restore_collisions_preserve_both_files_across_v2_v5_v6_and_standalone() {
        TEST_OVERLAY_MODE.with(|m| m.set(true)); // writes into a locked folder
        let _guard = TEST_APPDATA_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("flock-collisions-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
        fs::create_dir_all(&base).unwrap();

        // 1. Unit checks for naming (extension, second collision, dotfile)
        assert_eq!(vault_suffixed_name(std::ffi::OsStr::new("shot1.png"), 0), "shot1 (from vault).png");
        assert_eq!(vault_suffixed_name(std::ffi::OsStr::new("shot1.png"), 1), "shot1 (from vault 2).png");
        assert_eq!(vault_suffixed_name(std::ffi::OsStr::new(".gitignore"), 0), ".gitignore (from vault)");

        let case_dir = base.join("case_test");
        fs::create_dir_all(&case_dir).unwrap();
        let disk_case = case_dir.join("Shot.PNG");
        fs::write(&disk_case, b"new-case-disk").unwrap();
        let (cand1, col1) = resolve_non_colliding_restore_path(&case_dir.join("shot.png")).unwrap();
        assert!(col1);
        assert_eq!(cand1.file_name().unwrap(), "shot (from vault).png");
        fs::write(&cand1, b"old-vault-1").unwrap();
        let (cand2, col2) = resolve_non_colliding_restore_path(&case_dir.join("shot.png")).unwrap();
        assert!(col2);
        assert_eq!(cand2.file_name().unwrap(), "shot (from vault 2).png");

        // 2. remove_empty_dirs_bottom_up refuses non-empty dir and leaves file intact
        let ne_dir = base.join("non_empty_q");
        let ne_sub = ne_dir.join("sub");
        fs::create_dir_all(&ne_sub).unwrap();
        fs::write(ne_sub.join("keep.txt"), b"must-stay").unwrap();
        assert!(remove_empty_dirs_bottom_up(&ne_dir).is_err());
        assert_eq!(fs::read(ne_sub.join("keep.txt")).unwrap(), b"must-stay");
        fs::remove_file(ne_sub.join("keep.txt")).unwrap();
        remove_empty_dirs_bottom_up(&ne_dir).unwrap();
        assert!(!ne_dir.exists());

        // 3. merge_dir_back preserves non-colliding, same-name, read-only, and subfolder collisions
        let q_src = base.join("merge_src");
        let q_dst = base.join("merge_dst");
        fs::create_dir_all(q_src.join("sub")).unwrap();
        fs::create_dir_all(q_dst.join("sub")).unwrap();
        fs::write(q_src.join("shot1.png"), b"vault-shot1").unwrap();
        fs::write(q_src.join("sub").join("shot.png"), b"vault-sub-shot").unwrap();
        fs::write(q_dst.join("shot1.png"), b"disk-shot1-ro").unwrap();
        let mut perms = fs::metadata(q_dst.join("shot1.png")).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(q_dst.join("shot1.png"), perms).unwrap();
        fs::write(q_dst.join("new_shot.png"), b"disk-new").unwrap();
        fs::write(q_dst.join("sub").join("shot.png"), b"disk-sub-shot").unwrap();
        let mlog = RestoreCollisionLog::default();
        merge_dir_back(&q_src, &q_dst, &mlog).unwrap();
        assert_eq!(fs::read(q_dst.join("new_shot.png")).unwrap(), b"disk-new");
        assert_eq!(fs::read(q_dst.join("shot1.png")).unwrap(), b"disk-shot1-ro");
        assert_eq!(fs::read(q_dst.join("shot1 (from vault).png")).unwrap(), b"vault-shot1");
        assert_eq!(fs::read(q_dst.join("sub").join("shot.png")).unwrap(), b"disk-sub-shot");
        assert_eq!(fs::read(q_dst.join("sub").join("shot (from vault).png")).unwrap(), b"vault-sub-shot");
        assert!(mlog.take_note().unwrap().contains("preserved 2 existing files"));

        // Clear RO so cleanup removes temp dir cleanly
        clear_readonly_attr(&q_dst.join("shot1.png"));

        // 4. V6/V2 encrypted folder unlock preserves new_shot.png + same-name RO collision
        let vault = base.join("vault.dat");
        create_container(&vault, b"master-1234", b"decoy-5678", 128 * 1024, 8192).unwrap();
        let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"master-1234", 8192, false).unwrap() else {
            panic!("open");
        };
        let folder = base.join("Pics");
        fs::create_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("shot1.png"), b"vault-v6-shot").unwrap();
        fs::write(folder.join(".gitignore"), b"vault-ignore").unwrap();
        fs::write(folder.join("sub").join("a.txt"), b"vault-sub-a").unwrap();
        set_harder_encryption_config_enabled(true).unwrap();
        seal_folder_into_session(&mut sess, &folder).unwrap();
        assert!(!folder.join("shot1.png").exists());

        // User saves new screenshot + same-name RO file + dotfile while locked
        fs::write(folder.join("new_shot.png"), b"new-live-shot").unwrap();
        fs::write(folder.join("shot1.png"), b"new-ro-collision").unwrap();
        let mut p2 = fs::metadata(folder.join("shot1.png")).unwrap().permissions();
        p2.set_readonly(true);
        fs::set_permissions(folder.join("shot1.png"), p2).unwrap();
        fs::write(folder.join(".gitignore"), b"new-ignore").unwrap();
        fs::create_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("sub").join("a.txt"), b"new-sub-a").unwrap();

        let _ = take_last_restore_collision_note();
        unseal_folder_from_session(&mut sess, &folder).unwrap();
        assert_eq!(fs::read(folder.join("new_shot.png")).unwrap(), b"new-live-shot");
        assert_eq!(fs::read(folder.join("shot1.png")).unwrap(), b"new-ro-collision");
        assert_eq!(fs::read(folder.join("shot1 (from vault).png")).unwrap(), b"vault-v6-shot");
        assert_eq!(fs::read(folder.join(".gitignore")).unwrap(), b"new-ignore");
        assert_eq!(fs::read(folder.join(".gitignore (from vault)")).unwrap(), b"vault-ignore");
        assert_eq!(fs::read(folder.join("sub").join("a.txt")).unwrap(), b"new-sub-a");
        assert_eq!(fs::read(folder.join("sub").join("a (from vault).txt")).unwrap(), b"vault-sub-a");
        assert!(take_last_restore_collision_note().is_some());
        clear_readonly_attr(&folder.join("shot1.png"));
        set_harder_encryption_config_enabled(false).unwrap();

        // 5. V5 atomic tree unlock preserves new_shot.png + same-name collision
        let v5_dir = base.join("v5_pics");
        fs::create_dir_all(v5_dir.join("node_modules").join("dep")).unwrap();
        fs::write(v5_dir.join("node_modules").join("dep").join("index.js"), b"module.exports=1;").unwrap();
        fs::write(v5_dir.join("shot1.png"), b"vault-v5-shot").unwrap();
        seal_folder_into_session(&mut sess, &v5_dir).unwrap();
        assert!(!v5_dir.join("shot1.png").exists());
        fs::write(v5_dir.join("new_shot.png"), b"v5-new-live").unwrap();
        fs::write(v5_dir.join("shot1.png"), b"v5-new-collide").unwrap();
        unseal_folder_from_session(&mut sess, &v5_dir).unwrap();
        assert_eq!(fs::read(v5_dir.join("new_shot.png")).unwrap(), b"v5-new-live");
        assert_eq!(fs::read(v5_dir.join("shot1.png")).unwrap(), b"v5-new-collide");
        assert_eq!(fs::read(v5_dir.join("shot1 (from vault).png")).unwrap(), b"vault-v5-shot");

        // 6. Standalone locked file collision restores non-destructively
        let solo = base.join("secret.txt");
        fs::write(&solo, b"vault-solo").unwrap();
        register_files_unlocked_batch(&mut sess, &[solo.clone()]).unwrap();
        seal_file_into_session_tracker(&mut sess, &solo, true, ProgressSink::from_atomics(None, None)).unwrap();
        assert!(!solo.exists());
        fs::write(&solo, b"new-solo-on-disk").unwrap();
        unseal_file_from_session(&mut sess, &solo, true, None, None).unwrap();
        assert_eq!(fs::read(&solo).unwrap(), b"new-solo-on-disk");
        assert_eq!(fs::read(base.join("secret (from vault).txt")).unwrap(), b"vault-solo");

        // 7. reconcile_v3_lock_state does NOT clear is_sealed when file_count > 0 and blob is missing
        let missing_dir = base.join("missing_blob_dir");
        fs::create_dir_all(&missing_dir).unwrap();
        fs::write(missing_dir.join("new_shot.png"), b"dropped-after-loss").unwrap();
        let slug = folder_slug(&missing_dir.to_string_lossy());
        sess.sealed_folders.push(SealedFolderEntry {
            id: 991,
            folder_path: missing_dir.to_string_lossy().to_string(),
            blob_path: sealed_dir().join(format!("{slug}.dat")).to_string_lossy().to_string(),
            folder_key: [7u8; 32],
            file_count: 5,
            total_bytes: 100,
            is_sealed: true,
        });
        let idx_m = sess.sealed_folders.len() - 1;
        let _ = reconcile_v3_lock_state(&mut sess);
        assert!(sess.sealed_folders[idx_m].is_sealed, "missing blob with file_count > 0 must stay sealed");

        // 8. Junction / reparse-point root rejected on unseal & merge_dir_back refuses junction
        let real_tgt = base.join("real_target");
        let junc = base.join("junc_link");
        fs::create_dir_all(&real_tgt).unwrap();
        let mk_ok = hidden_cmd("cmd")
            .args(["/C", "mklink", "/J", &junc.to_string_lossy(), &real_tgt.to_string_lossy()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if mk_ok {
            assert!(is_reparse_point(&junc));
            let j_entry = SealedFolderEntry {
                id: 992,
                folder_path: junc.to_string_lossy().to_string(),
                blob_path: base.join("nonexistent.dat").to_string_lossy().to_string(),
                folder_key: [1u8; 32],
                file_count: 1,
                total_bytes: 10,
                is_sealed: true,
            };
            let j_err = unseal_folder_entry_work(
                &j_entry,
                Path::new(&j_entry.blob_path),
                None,
                &sess.container_salt,
                None,
                ProgressSink::from_atomics(None, None),
            )
            .unwrap_err();
            assert!(j_err.contains("reparse point"), "unexpected err: {j_err}");
            let m_err = merge_dir_back(&junc, &base.join("junc_dst"), &RestoreCollisionLog::default()).unwrap_err();
            assert!(m_err.contains("reparse point"), "unexpected err: {m_err}");
            let _ = fs::remove_dir(&junc);
        }

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(appdata_flock_dir());
    }

    #[test]
    fn reparse_tag_distinguishes_cloud_from_links_and_unknown() {
        // Windows Cloud Files tags (IO_REPARSE_TAG_CLOUD..=IO_REPARSE_TAG_CLOUD_F) are allowed
        for tag in [0x9000_001Au32, 0x9000_101A, 0x9000_601A, 0x9000_F01A] {
            assert!(is_cloud_reparse_tag(tag), "expected cloud tag {tag:#x}");
            assert!(!is_unsafe_reparse_tag(tag), "cloud tag {tag:#x} must not be unsafe");
        }
        // Symlink, mount point/junction, unknown/non-cloud tags must fail closed as unsafe
        for tag in [
            IO_REPARSE_TAG_SYMLINK,
            IO_REPARSE_TAG_MOUNT_POINT,
            0x9000_601Bu32,
            0x8000_001Bu32,
            0xA000_001Du32,
            0u32,
        ] {
            assert!(!is_cloud_reparse_tag(tag), "unexpected cloud tag {tag:#x}");
            assert!(is_unsafe_reparse_tag(tag), "tag {tag:#x} must be unsafe");
        }
    }

    #[test]
    fn seal_v5_instant_rejects_nested_junction_upfront() {
        let base = std::env::temp_dir().join(format!(
            "flock_v5_nested_junc_{}_{}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&base);
        let folder = base.join("folder");
        let sub = folder.join("sub");
        let ext_target = base.join("external_target");
        let q_dir = base.join("q_dir");
        let blob = base.join("blob.dat");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&ext_target).unwrap();
        fs::write(folder.join("keep.txt"), b"must-stay").unwrap();

        assert!(!is_link_reparse_point(&folder));
        assert!(!is_link_reparse_point(&base.join("does_not_exist")));

        let nested_junc = sub.join("link_out");
        let mk_ok = hidden_cmd("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &nested_junc.to_string_lossy(),
                &ext_target.to_string_lossy(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if mk_ok {
            assert!(is_link_reparse_point(&nested_junc));
            let scan = TreeScan {
                dirs: vec!["sub".into()],
                files: vec![("keep.txt".into(), folder.join("keep.txt"))],
                sizes: vec![9],
                cache_dirs: Vec::new(),
                total_bytes: 9,
            };
            let err = seal_v5_instant(
                &folder,
                &scan,
                &blob,
                &q_dir,
                &[0x42u8; 32],
                b"",
                ProgressSink::from_atomics(None, None),
            )
            .unwrap_err();
            assert!(
                err.contains("symlink or junction"),
                "unexpected v5 nested junction error: {err}"
            );
            assert!(folder.join("keep.txt").exists(), "keep.txt must remain untouched");
            assert!(!q_dir.exists(), "quarantine dir must not be created on upfront reject");
            assert!(!blob.exists(), "blob must not be created on upfront reject");
            let _ = fs::remove_dir(&nested_junc);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_padlock_icon_preserves_custom_ini() {
        let base = std::env::temp_dir().join(format!(
            "flock_ini_guard_{}_{}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let ini = base.join("desktop.ini");
        let custom = b"[.ShellClassInfo]\r\nLocalizedResourceName=Custom\r\n";
        fs::write(&ini, custom).unwrap();
        install_padlock_icon(&base);
        assert_eq!(fs::read(&ini).unwrap(), custom);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn restored_files_are_synced_and_a_missing_one_keeps_the_sealed_copy() {
        let base = std::env::temp_dir().join(format!("flock_sync_{}_{}", std::process::id(), unix_now()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let log = RestoreCollisionLog::default();

        let (mut f, _) =
            create_new_file_no_overwrite(&base.join("a.bin"), true, None, Some(&log)).unwrap();
        f.write_all(b"x").unwrap();
        drop(f);
        log.sync_created().unwrap();

        let (f, gone) =
            create_new_file_no_overwrite(&base.join("b.bin"), true, None, Some(&log)).unwrap();
        drop(f);
        fs::remove_file(gone).unwrap();
        // An error here is what stops the caller before it deletes the blob.
        assert!(log.sync_created().is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn debris_from_a_lock_that_never_moved_does_not_block_relocking() {
        let base = std::env::temp_dir().join(format!("flock_v5_debris_{}_{}", std::process::id(), unix_now()));
        let _ = fs::remove_dir_all(&base);
        let q_dir = base.join("x.q");
        let blob = base.join("x.dat");

        fs::create_dir_all(q_dir.join("tree")).unwrap();
        fs::write(q_dir.join(V5_ORIGIN_FILE), b"torn").unwrap();
        prepare_clean_quarantine_dir(&q_dir, &blob).unwrap();
        assert!(!q_dir.exists());

        // With a file in the tree, both it and the breadcrumb must survive.
        fs::create_dir_all(q_dir.join("tree")).unwrap();
        fs::write(q_dir.join("tree").join("keep.txt"), b"user").unwrap();
        fs::write(q_dir.join(V5_ORIGIN_FILE), b"crumb").unwrap();
        assert!(prepare_clean_quarantine_dir(&q_dir, &blob).is_err());
        strip_ntfs_deny_always(&q_dir);
        assert_eq!(fs::read(q_dir.join("tree").join("keep.txt")).unwrap(), b"user");
        assert!(q_dir.join(V5_ORIGIN_FILE).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn interrupted_v5_move_is_recovered_without_overwriting() {
        let base = std::env::temp_dir().join(format!("flock_v5_recover_{}_{}", std::process::id(), unix_now()));
        let _ = fs::remove_dir_all(&base);
        let folder = base.join("target");
        let q_dir = base.join("x.q");
        let blob = base.join("x.dat");
        fs::create_dir_all(q_dir.join("tree").join("sub")).unwrap();
        fs::create_dir_all(&folder).unwrap();
        fs::write(q_dir.join("tree").join("a.txt"), b"old").unwrap();
        fs::write(q_dir.join("tree").join("sub").join("b.txt"), b"nested").unwrap();
        fs::write(folder.join("a.txt"), b"new").unwrap();
        write_v5_origin(&q_dir, &folder).unwrap();
        assert_eq!(read_v5_origin(&q_dir).unwrap(), folder.to_string_lossy());

        // A committed blob means the lock succeeded: nothing may move.
        fs::write(&blob, b"committed").unwrap();
        assert!(!recover_v5_quarantine(&folder, &q_dir, &blob).unwrap());
        assert!(q_dir.join("tree").join("a.txt").exists());

        fs::remove_file(&blob).unwrap();
        assert!(recover_v5_quarantine(&folder, &q_dir, &blob).unwrap());
        assert_eq!(fs::read(folder.join("a.txt")).unwrap(), b"new");
        assert_eq!(fs::read(folder.join("sub").join("b.txt")).unwrap(), b"nested");
        let kept_old = fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .any(|e| fs::read(e.path()).map(|c| c == b"old").unwrap_or(false));
        assert!(kept_old, "colliding quarantine copy must survive under a new name");
        assert!(!q_dir.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_clean_quarantine_clears_empty_denied_qdir_and_v5_missing_tree_fails_closed() {
        let base = std::env::temp_dir().join(format!(
            "flock_qdir_guard_{}_{}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&base);
        let q_empty = base.join("empty.q");
        let q_nonempty = base.join("nonempty.q");
        let missing_blob = base.join("missing.dat");
        fs::create_dir_all(&q_empty).unwrap();
        fs::create_dir_all(&q_nonempty).unwrap();
        fs::write(q_nonempty.join("keep.txt"), b"data").unwrap();

        // Empty ACL-denied q_dir must be stripped & cleaned cleanly rather than failing AccessDenied.
        apply_ntfs_deny_non_recursive(&q_empty);
        assert!(prepare_clean_quarantine_dir(&q_empty, &missing_blob).is_ok());
        assert!(!q_empty.exists());

        // Non-empty ACL-denied q_dir must still refuse to overwrite/delete user recovery files.
        apply_ntfs_deny_non_recursive(&q_nonempty);
        let err = prepare_clean_quarantine_dir(&q_nonempty, &missing_blob).unwrap_err();
        assert!(err.contains("unindexed recovery files"), "unexpected err: {err}");
        strip_ntfs_deny_always(&q_nonempty);
        assert!(q_nonempty.join("keep.txt").exists());

        // Missing V5 `tree` directory for file_count > 0 must fail closed instead of deleting `.dat`.
        let folder = base.join("v5_target");
        let q_v5 = base.join("v5_missing.q");
        fs::create_dir_all(&folder).unwrap();
        fs::create_dir_all(&q_v5).unwrap();
        let key = [0x33u8; 32];
        let mut manifest = Vec::new();
        let pb = folder.to_string_lossy().as_bytes().to_vec();
        manifest.extend_from_slice(&(pb.len() as u16).to_le_bytes());
        manifest.extend_from_slice(&pb);
        manifest.extend_from_slice(&3u32.to_le_bytes()); // file_count = 3
        manifest.extend_from_slice(&1024u64.to_le_bytes());
        manifest.extend_from_slice(&unix_now().to_le_bytes());
        let (m_nonce, m_ct) = aes_gcm_seal(&key, b"FLKS5", &manifest).unwrap();
        let masked_len = (m_ct.len() as u32) ^ v2_len_mask(&key, &m_nonce);
        let mut raw = Vec::new();
        raw.extend_from_slice(&m_nonce);
        raw.extend_from_slice(&masked_len.to_le_bytes());
        raw.extend_from_slice(&m_ct);
        let mut cursor = std::io::Cursor::new(&raw);
        let collisions = RestoreCollisionLog::default();
        let res = try_open_v5_from_reader(
            &folder,
            &q_v5,
            &key,
            &mut cursor,
            raw.len(),
            false,
            None,
            ProgressSink::from_atomics(None, None),
            &collisions,
        );
        let v5_err = res.unwrap_err();
        assert!(
            v5_err.contains("missing V5 quarantine tree"),
            "unexpected v5 err: {v5_err}"
        );
        strip_ntfs_deny_always(&q_v5);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn purge_recent_removes_only_matching_folder_lnk_targets() {
        fn build_test_lnk_utf16(base: &str, suffix: &str) -> Vec<u8> {
            let mut out = vec![0u8; 76];
            out[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
            let clsid: [u8; 16] = [
                0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x46,
            ];
            out[4..20].copy_from_slice(&clsid);
            out[0x14..0x18].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo
            let mut li = vec![0u8; 0x24];
            li[4..8].copy_from_slice(&0x24u32.to_le_bytes()); // LinkInfoHeaderSize
            li[8..12].copy_from_slice(&0x01u32.to_le_bytes()); // VolumeIDAndLocalBasePath
            let base_off = li.len() as u32;
            li[0x1C..0x20].copy_from_slice(&base_off.to_le_bytes());
            for u in base.encode_utf16().chain(std::iter::once(0)) {
                li.extend_from_slice(&u.to_le_bytes());
            }
            let suf_off = li.len() as u32;
            li[0x20..0x24].copy_from_slice(&suf_off.to_le_bytes());
            for u in suffix.encode_utf16().chain(std::iter::once(0)) {
                li.extend_from_slice(&u.to_le_bytes());
            }
            let li_len = li.len() as u32;
            li[0..4].copy_from_slice(&li_len.to_le_bytes());
            out.extend_from_slice(&li);
            out
        }

        let base = std::env::temp_dir().join(format!("flock_recent_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let recent = base.join("Recent");
        let target_dir = base.join("Photos");
        let sibling_dir = base.join("PhotosBackup");
        fs::create_dir_all(&recent).unwrap();
        let lnk_folder = recent.join("Photos.lnk");
        let lnk_inside = recent.join("shot1.png.lnk");
        let lnk_sibling = recent.join("keep_sibling.png.lnk");
        let lnk_other = recent.join("work.docx.lnk");
        fs::write(
            &lnk_folder,
            build_test_lnk_utf16(&target_dir.to_string_lossy(), ""),
        )
        .unwrap();
        fs::write(
            &lnk_inside,
            build_test_lnk_utf16(&target_dir.to_string_lossy(), "shot1.png"),
        )
        .unwrap();
        fs::write(
            &lnk_sibling,
            build_test_lnk_utf16(&sibling_dir.to_string_lossy(), "keep.png"),
        )
        .unwrap();
        fs::write(&lnk_other, build_test_lnk_utf16(r"C:\Work", "work.docx")).unwrap();

        purge_recent_in_dir(&recent, &target_dir);

        assert!(!lnk_folder.exists(), "folder lnk should be removed");
        assert!(!lnk_inside.exists(), "inside-folder file lnk should be removed");
        assert!(lnk_sibling.exists(), "sibling prefix folder lnk must be preserved");
        assert!(lnk_other.exists(), "unrelated lnk must be preserved");

        // Standalone file purge removes only the exact target file shortcut
        let target_file = sibling_dir.join("secret.pdf");
        let sibling_file = sibling_dir.join("secret.pdf.bak");
        let lnk_file = recent.join("doc_alias.lnk");
        let lnk_bak = recent.join("doc_bak.lnk");
        fs::write(
            &lnk_file,
            build_test_lnk_utf16(&sibling_dir.to_string_lossy(), "secret.pdf"),
        )
        .unwrap();
        fs::write(
            &lnk_bak,
            build_test_lnk_utf16(&sibling_dir.to_string_lossy(), "secret.pdf.bak"),
        )
        .unwrap();
        purge_recent_file_in_dir(&recent, &target_file);
        assert!(!lnk_file.exists(), "standalone locked file lnk must be removed");
        assert!(lnk_bak.exists(), "similarly prefixed file lnk must be preserved");

        // Same-name Photos.lnk pointing at a DIFFERENT directory must NOT be deleted.
        let recent_decoy = base.join("RecentDecoy");
        fs::create_dir_all(&recent_decoy).unwrap();
        let lnk_same_name_other = recent_decoy.join("Photos.lnk");
        fs::write(
            &lnk_same_name_other,
            build_test_lnk_utf16(r"D:\Family\Photos", ""),
        )
        .unwrap();
        purge_recent_in_dir(&recent_decoy, &target_dir);
        assert!(lnk_same_name_other.exists(), "same-name lnk for unrelated folder must be preserved");

        let _ = sibling_file;
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn nested_guarded_folder_overlap_rejected_and_sibling_allowed() {
        let mk = |p: &str| SealedFolderEntry {
            id: 1,
            folder_path: p.into(),
            blob_path: String::new(),
            folder_key: [0u8; 32],
            file_count: 0,
            total_bytes: 0,
            is_sealed: false,
        };
        assert!(paths_strictly_nest(
            r"C:\Users\Alice\Pictures",
            r"C:\Users\Alice\Pictures\Screenshots"
        ));
        assert!(paths_strictly_nest(
            r"C:\Users\Alice\Pictures\Screenshots\",
            r"c:\users\alice\pictures"
        ));
        assert!(!paths_strictly_nest(
            r"C:\Users\Alice\Pictures",
            r"C:\Users\Alice\Pictures"
        ));
        assert!(!paths_strictly_nest(
            r"C:\Users\Alice\Pictures",
            r"C:\Users\Alice\PicturesBackup"
        ));
        assert!(!paths_strictly_nest(
            r"C:\Users\Alice\Pictures",
            r"C:\Users\Alice\Videos"
        ));

        let list = vec![mk(r"C:\Users\Alice\Pictures"), mk(r"C:\Users\Alice\Videos")];
        assert!(find_any_nested_pair(&list).is_none());
        assert_eq!(
            find_nested_overlap(&list, r"C:\Users\Alice\Pictures\Screenshots"),
            Some(r"C:\Users\Alice\Pictures")
        );
        assert!(find_nested_overlap(&list, r"C:\Users\Alice\PicturesBackup").is_none());

        let nested = vec![
            mk(r"C:\Users\Alice\Pictures"),
            mk(r"C:\Users\Alice\Pictures\Screenshots"),
        ];
        let pair = find_any_nested_pair(&nested).unwrap();
        let msg = nested_overlap_err(pair.0, pair.1);
        assert!(msg.contains("Overlapping folders") && msg.contains("Pictures") && msg.contains("Screenshots"));
    }
}
