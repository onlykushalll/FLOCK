//! Standalone read-only verification and copy-out recovery tool for FLOCK vaults.
//! Links ONLY `mem.rs`, `crypto.rs`, and `container.rs` (zero GUI, Shield, WFP, or HTTP code).
//!
//! Safety invariants:
//! - Never modifies `vault.dat`, blobs (`.dat`/`.fdat`), shards, `caches.hc`, `.q\tree`, or ACLs.
//! - Never deletes or overwrites any source or destination file (collision-safe copy-out).
//! - Rejects `--pin` / `--password` / `-p` on argv; hides interactive console input.
//! - Holds `Local\FlockNotes_V5_Singleton` so it refuses to race a live FLOCK instance.
//! - Rejects reparse points (symlinks/junctions) on all inputs and output ancestors.
//! - Requires valid MAIN vault PIN even for `salvage-v5` (never discloses sibling persona).

#[allow(dead_code)]
#[path = "../mem.rs"]
mod mem;
#[allow(dead_code)]
#[path = "../crypto.rs"]
mod crypto;
#[allow(dead_code)]
#[path = "../container.rs"]
mod container;

use crate::container::{
    unlock_container_readonly, OpenVaultSession, SealedFileEntry, SealedFolderEntry, UnlockOutcome,
    DEFAULT_ARGON_KIB,
};
use crate::crypto::{aes_gcm_open_pinned, constant_time_eq, mask_audit_pubkey, x25519, AesStreamCipher};
use crate::mem::{volatile_zero, PinnedBuffer};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT,
};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::CreateMutexW;

const STREAM_CHUNK_SIZE: usize = 2 * 1024 * 1024;
const V4_HDR_LEN: usize = 65_536;
const SINGLETON_MUTEX_NAME: &str = "Local\\FlockNotes_V5_Singleton";

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn folder_slug(path: &str) -> String {
    let mut h = Sha256::new();
    h.update(path.to_uppercase().as_bytes());
    let digest = h.finalize();
    to_hex(&digest[..8])
}

fn file_slug(path: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"FLOCK-FILE-V1:");
    h.update(path.to_uppercase().as_bytes());
    let digest = h.finalize();
    format!("f_{}", to_hex(&digest[..16]))
}

fn xor_chunk_nonce(base: &[u8; 12], idx: u64) -> [u8; 12] {
    let mut n = *base;
    let ib = idx.wrapping_add(1).to_le_bytes();
    for i in 0..8 {
        n[4 + i] ^= ib[i];
    }
    n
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

fn wide_str(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn is_reparse_point(p: &Path) -> bool {
    let w = wide_str(p);
    let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
    attrs != u32::MAX && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn ensure_no_reparse_ancestors(p: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in p.components() {
        cur.push(comp);
        if matches!(comp, Component::Normal(_)) && cur.exists() && is_reparse_point(&cur) {
            return Err(format!("refusing reparse point: {}", cur.display()));
        }
    }
    Ok(())
}

fn canonicalize_planned_path(p: &Path) -> Result<PathBuf, String> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("resolve cwd: {e}"))?
            .join(p)
    };
    ensure_no_reparse_ancestors(&abs)?;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = abs.as_path();
    while !probe.exists() {
        let name = probe
            .file_name()
            .ok_or_else(|| format!("cannot resolve path: {}", p.display()))?;
        tail.push(name.to_os_string());
        probe = probe
            .parent()
            .ok_or_else(|| format!("cannot resolve parent of: {}", p.display()))?;
    }
    let mut base = fs::canonicalize(probe).map_err(|e| format!("canonicalize {}: {e}", probe.display()))?;
    for seg in tail.into_iter().rev() {
        let s = seg.to_string_lossy();
        if s == ".." || s == "." || s.contains(':') {
            return Err(format!("unsafe output path segment: {s}"));
        }
        base.push(seg);
    }
    Ok(base)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let sa = a.to_string_lossy().to_uppercase();
    let sb = b.to_string_lossy().to_uppercase();
    let sa = sa.trim_end_matches('\\');
    let sb = sb.trim_end_matches('\\');
    sa == sb || sa.starts_with(&(sb.to_string() + "\\")) || sb.starts_with(&(sa.to_string() + "\\"))
}

fn validate_out_dir(out: &Path, vault: &Path, sealed_dir: &Path, extras: &[PathBuf]) -> Result<PathBuf, String> {
    let out_c = canonicalize_planned_path(out)?;
    let sealed_c = canonicalize_planned_path(sealed_dir)
        .map_err(|e| format!("cannot validate --sealed-dir ({}): {e}", sealed_dir.display()))?;
    if paths_overlap(&out_c, &sealed_c) {
        return Err(format!(
            "--out ({}) must not overlap --sealed-dir ({})",
            out_c.display(),
            sealed_c.display()
        ));
    }
    let vault_c = canonicalize_planned_path(vault)
        .map_err(|e| format!("cannot validate --vault ({}): {e}", vault.display()))?;
    if let Some(vp) = vault_c.parent() {
        if paths_overlap(&out_c, vp) {
            return Err(format!(
                "--out ({}) must be outside the vault directory ({})",
                out_c.display(),
                vp.display()
            ));
        }
    }
    for ex in extras {
        let ex_c = canonicalize_planned_path(ex)
            .map_err(|e| format!("cannot validate --extra-dir ({}): {e}", ex.display()))?;
        if paths_overlap(&out_c, &ex_c) {
            return Err(format!(
                "--out ({}) must not overlap --extra-dir ({})",
                out_c.display(),
                ex_c.display()
            ));
        }
    }
    Ok(out_c)
}

fn is_windows_reserved_name(seg: &str) -> bool {
    let base = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

fn sanitize_rel_path(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') || rel.contains(':') {
        return Err(format!("unsafe relative path: {rel:?}"));
    }
    let mut out = PathBuf::new();
    for raw_seg in rel.split(['/', '\\']) {
        if raw_seg.is_empty() {
            continue;
        }
        if raw_seg == "." || raw_seg == ".." {
            return Err(format!("path traversal rejected: {rel:?}"));
        }
        if raw_seg.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')) {
            return Err(format!("invalid character in relative path: {rel:?}"));
        }
        if raw_seg.ends_with('.') || raw_seg.ends_with(' ') {
            return Err(format!("ambiguous Windows trailing dot/space segment: {rel:?}"));
        }
        if is_windows_reserved_name(raw_seg) {
            return Err(format!("reserved Windows device name rejected: {rel:?}"));
        }
        out.push(raw_seg);
    }
    if out.as_os_str().is_empty() {
        return Err(format!("empty relative path: {rel:?}"));
    }
    Ok(out)
}

fn sanitize_leaf_label(raw: &str, fallback: &str) -> String {
    let leaf = Path::new(raw)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cleaned: String = leaf
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || is_windows_reserved_name(trimmed) {
        fallback.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

#[allow(dead_code)]
fn create_new_no_overwrite(target: &Path) -> Result<(File, PathBuf), String> {
    if let Some(parent) = target.parent() {
        ensure_no_reparse_ancestors(parent)?;
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    match OpenOptions::new().write(true).create_new(true).open(target) {
        Ok(f) => return Ok((f, target.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("create {}: {e}", target.display())),
    }
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
    let ext = target.extension().map(|s| s.to_string_lossy().into_owned());
    for n in 1..=9999u32 {
        let name = match &ext {
            Some(ex) => format!("{stem} (recovered {n}).{ex}"),
            None => format!("{stem} (recovered {n})"),
        };
        let cand = parent.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&cand) {
            Ok(f) => return Ok((f, cand)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", cand.display())),
        }
    }
    Err(format!("too many recovery filename collisions for {}", target.display()))
}

struct SingletonGuard(HANDLE);

impl Drop for SingletonGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn acquire_flock_singleton() -> Result<SingletonGuard, String> {
    let name: Vec<u16> = SINGLETON_MUTEX_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if h.is_null() {
        return Err(format!("CreateMutexW failed: {}", unsafe { GetLastError() }));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(h) };
        return Err("Flock Notes is currently running. Close it completely before running flock-recover.".into());
    }
    Ok(SingletonGuard(h))
}

struct ConsoleEchoGuard {
    handle: HANDLE,
    orig_mode: u32,
}

impl Drop for ConsoleEchoGuard {
    fn drop(&mut self) {
        unsafe {
            SetConsoleMode(self.handle, self.orig_mode);
        }
    }
}

fn read_passcode_hidden(prompt: &str) -> Result<PinnedBuffer, String> {
    let stdin_h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0u32;
    let is_console = !stdin_h.is_null()
        && stdin_h != INVALID_HANDLE_VALUE
        && unsafe { GetConsoleMode(stdin_h, &mut mode) } != 0;

    let _guard = if is_console {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        unsafe { SetConsoleMode(stdin_h, mode & !ENABLE_ECHO_INPUT) };
        Some(ConsoleEchoGuard {
            handle: stdin_h,
            orig_mode: mode,
        })
    } else {
        None
    };

    let mut line = String::new();
    let stdin = io::stdin();
    let mut locked = stdin.lock();
    locked.read_line(&mut line).map_err(|e| format!("read passcode: {e}"))?;
    if is_console {
        eprintln!();
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let res = PinnedBuffer::from_slice(trimmed.as_bytes());
    let raw = unsafe { line.as_bytes_mut() };
    volatile_zero(raw);
    res
}

fn resolve_folder_blob(entry: &SealedFolderEntry, sealed_dir: &Path) -> PathBuf {
    let bp = PathBuf::from(&entry.blob_path);
    if bp.exists() {
        return bp;
    }
    let canonical = sealed_dir.join(format!("{}.dat", folder_slug(&entry.folder_path)));
    if canonical.exists() {
        return canonical;
    }
    bp
}

fn resolve_file_blob(entry: &SealedFileEntry, sealed_dir: &Path) -> PathBuf {
    let bp = PathBuf::from(&entry.blob_path);
    if bp.exists() {
        return bp;
    }
    let canonical = sealed_dir.join(format!("{}.fdat", file_slug(&entry.file_path)));
    if canonical.exists() {
        return canonical;
    }
    bp
}

fn unwrap_v3_header(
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
    let eph_k_buf = aes_gcm_open_pinned(&wrap_key, &wrap_nonce, b"FLKV3KEY", &v3_hdr[44..92])?;
    volatile_zero(&mut wrap_key);
    <[u8; 32]>::try_from(eph_k_buf.as_slice()).map_err(|_| "corrupted V3 key".into())
}

fn detect_folder_format(
    blob_path: &Path,
    entry: &SealedFolderEntry,
    q_dir: &Path,
    audit_priv: Option<&[u8; 32]>,
    container_salt: &[u8; 32],
) -> String {
    if !blob_path.exists() {
        return if q_dir.join("tree").is_dir() {
            "V5-orphan".into()
        } else {
            "missing".into()
        };
    }
    let Ok(mut f) = File::open(blob_path) else {
        return "unreadable".into();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut head = [0u8; 97];
    let n = f.read(&mut head).unwrap_or(0);
    if len >= 120 {
        if let Some(priv_k) = audit_priv {
            let hdr: [u8; 92] = head[..92].try_into().unwrap();
            if let Ok(mut k) = unwrap_v3_header(&hdr, priv_k, container_salt) {
                volatile_zero(&mut k);
                let tag = if n >= 97 && &head[92..97] == b"FLKV5" {
                    "V3+V5"
                } else if n >= 97 && &head[92..97] == b"FLKV4" {
                    "V3+V4"
                } else if n >= 97 && &head[92..97] == b"FLKV6" {
                    "V3+V6"
                } else {
                    "V3+V2"
                };
                return if q_dir.join("caches.hc").is_file() {
                    format!("{tag}+hc")
                } else {
                    tag.into()
                };
            }
        }
    }
    let _ = entry;
    let tag = if n >= 5 && &head[..5] == b"FLKV5" {
        "V5"
    } else if n >= 5 && &head[..5] == b"FLKV4" {
        "V4"
    } else if n >= 5 && &head[..5] == b"FLKV6" {
        "V6"
    } else {
        "V1/V2"
    };
    if q_dir.join("caches.hc").is_file() {
        format!("{tag}+hc")
    } else {
        tag.into()
    }
}

fn ensure_eof<R: Read>(r: &mut R, label: &str) -> Result<(), String> {
    let mut b = [0u8; 1];
    if r.read(&mut b).map_err(|e| format!("eof check {label}: {e}"))? != 0 {
        return Err(format!("unexpected trailing bytes in {label}"));
    }
    Ok(())
}

fn copy_dir_readonly(src: &Path, dst: &Path, files_out: &mut u64, bytes_out: &mut u64) -> Result<(), String> {
    if is_reparse_point(src) {
        return Err(format!("refusing reparse point dir: {}", src.display()));
    }
    ensure_no_reparse_ancestors(dst)?;
    fs::create_dir_all(dst).map_err(|e| format!("create dir {}: {e}", dst.display()))?;
    for ent_res in fs::read_dir(src).map_err(|e| format!("read dir {}: {e}", src.display()))? {
        let ent = ent_res.map_err(|e| format!("read dir entry in {}: {e}", src.display()))?;
        let sp = ent.path();
        let name = ent.file_name();
        let name_s = name.to_string_lossy();
        let safe_name = sanitize_rel_path(&name_s)?;
        let dp = dst.join(safe_name);
        if is_reparse_point(&sp) {
            return Err(format!("refusing reparse point entry: {}", sp.display()));
        }
        let ft = ent.file_type().map_err(|e| format!("file_type {}: {e}", sp.display()))?;
        if ft.is_dir() {
            copy_dir_readonly(&sp, &dp, files_out, bytes_out)?;
        } else if ft.is_file() {
            copy_file_readonly(&sp, &dp, bytes_out)?;
            *files_out = files_out.saturating_add(1);
        }
    }
    Ok(())
}

/// Writes recovered bytes to a unique `.partial` sibling and commits via `MoveFileExW`
/// with flags=0 (never overwrites) only after flush + `sync_all()`. Removes `.partial` on Drop.
struct PartialOutFile {
    target: PathBuf,
    temp_path: PathBuf,
    writer: Option<BufWriter<File>>,
    committed: bool,
}

impl PartialOutFile {
    fn create(target: &Path, buf_cap: usize) -> Result<Self, String> {
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        ensure_no_reparse_ancestors(parent)?;
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        let mut rnd = [0u8; 6];
        crate::mem::csprng_fill(&mut rnd)?;
        let temp_path = parent.join(format!(
            ".~flk_rec_{}_{}.partial",
            std::process::id(),
            to_hex(&rnd)
        ));
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|e| format!("create partial {}: {e}", temp_path.display()))?;
        Ok(Self {
            target: target.to_path_buf(),
            temp_path,
            writer: Some(BufWriter::with_capacity(buf_cap, f)),
            committed: false,
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.writer
            .as_mut()
            .ok_or_else(|| "partial writer closed".to_string())?
            .write_all(bytes)
            .map_err(|e| format!("write {}: {e}", self.temp_path.display()))
    }

    fn writer_mut(&mut self) -> Result<&mut BufWriter<File>, String> {
        self.writer
            .as_mut()
            .ok_or_else(|| "partial writer closed".to_string())
    }

    fn commit(mut self) -> Result<PathBuf, String> {
        let mut w = self
            .writer
            .take()
            .ok_or_else(|| "partial writer closed".to_string())?;
        w.flush()
            .map_err(|e| format!("flush {}: {e}", self.temp_path.display()))?;
        let f = w
            .into_inner()
            .map_err(|e| format!("flush {}: {e}", self.temp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", self.temp_path.display()))?;
        drop(f);

        let src_w = wide_str(&self.temp_path);
        let try_move = |dst: &Path| -> Result<bool, String> {
            let dst_w = wide_str(dst);
            let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
            if ok != 0 {
                return Ok(true);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS {
                return Ok(false);
            }
            Err(format!(
                "move {} -> {} failed (win32 {err})",
                self.temp_path.display(),
                dst.display()
            ))
        };

        if try_move(&self.target)? {
            self.committed = true;
            return Ok(self.target.clone());
        }
        let parent = self.target.parent().unwrap_or_else(|| Path::new("."));
        let stem = self
            .target
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".into());
        let ext = self
            .target
            .extension()
            .map(|s| s.to_string_lossy().into_owned());
        for n in 1..=9999u32 {
            let name = match &ext {
                Some(ex) => format!("{stem} (recovered {n}).{ex}"),
                None => format!("{stem} (recovered {n})"),
            };
            let cand = parent.join(name);
            if try_move(&cand)? {
                self.committed = true;
                return Ok(cand);
            }
        }
        Err(format!(
            "too many recovery filename collisions for {}",
            self.target.display()
        ))
    }
}

impl Drop for PartialOutFile {
    fn drop(&mut self) {
        self.writer.take();
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

fn copy_file_readonly(src: &Path, dst: &Path, bytes_out: &mut u64) -> Result<PathBuf, String> {
    if is_reparse_point(src) {
        return Err(format!("refusing reparse point file: {}", src.display()));
    }
    let mut r = BufReader::with_capacity(256 * 1024, File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?);
    let mut out = PartialOutFile::create(dst, 256 * 1024)?;
    let copied = io::copy(&mut r, out.writer_mut()?)
        .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    let actual = out.commit()?;
    *bytes_out = bytes_out.saturating_add(copied);
    Ok(actual)
}

fn count_dir_files_readonly(dir: &Path) -> Result<(u64, u64), String> {
    if is_reparse_point(dir) {
        return Err(format!("refusing reparse point dir: {}", dir.display()));
    }
    let mut files = 0u64;
    let mut bytes = 0u64;
    for ent_res in fs::read_dir(dir).map_err(|e| format!("read dir {}: {e}", dir.display()))? {
        let ent = ent_res.map_err(|e| format!("read dir entry in {}: {e}", dir.display()))?;
        let sp = ent.path();
        if is_reparse_point(&sp) {
            return Err(format!("refusing reparse point entry: {}", sp.display()));
        }
        let ft = ent.file_type().map_err(|e| format!("file_type {}: {e}", sp.display()))?;
        if ft.is_dir() {
            let (f2, b2) = count_dir_files_readonly(&sp)?;
            files = files.saturating_add(f2);
            bytes = bytes.saturating_add(b2);
        } else if ft.is_file() {
            let meta = fs::metadata(&sp).map_err(|e| format!("stat {}: {e}", sp.display()))?;
            files = files.saturating_add(1);
            bytes = bytes.saturating_add(meta.len());
        }
    }
    Ok((files, bytes))
}

fn process_hybrid_caches(
    q_dir: &Path,
    stream_key: &[u8; 32],
    out_root: Option<&Path>,
) -> Result<(u64, u64), String> {
    let manifest_path = q_dir.join("caches.hc");
    if !manifest_path.is_file() {
        return Ok((0, 0));
    }
    if is_reparse_point(&manifest_path) {
        return Err("refusing reparse point caches.hc".into());
    }
    let raw = fs::read(&manifest_path).map_err(|e| format!("read caches.hc: {e}"))?;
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
        let rel = std::str::from_utf8(&buf[pos..pos + rl]).map_err(|_| "bad utf8 cache rel")?;
        let safe = sanitize_rel_path(rel)?;
        pos += rl;
        rels.push(safe);
    }
    if pos != buf.len() {
        return Err("unexpected trailing bytes in caches.hc manifest".into());
    }
    let hc_dir = q_dir.join("hc");
    let mut files = 0u64;
    let mut bytes = 0u64;
    for (idx, safe_rel) in rels.iter().enumerate() {
        let src = hc_dir.join(idx.to_string());
        if !src.exists() {
            return Err(format!("missing hybrid cache directory hc\\{idx} for {}", safe_rel.display()));
        }
        if let Some(root) = out_root {
            copy_dir_readonly(&src, &root.join(safe_rel), &mut files, &mut bytes)?;
        } else {
            let (f2, b2) = count_dir_files_readonly(&src)?;
            files = files.saturating_add(f2);
            bytes = bytes.saturating_add(b2);
        }
    }
    Ok((files, bytes))
}

fn process_v6<R: Read>(
    q_dir: &Path,
    key: &[u8; 32],
    reader: &mut R,
    remaining_len: usize,
    out_root: Option<&Path>,
) -> Result<(u64, u64), String> {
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
        dirs.push(sanitize_rel_path(rel)?);
    }
    let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    struct V6Ent {
        rel: PathBuf,
        size: u64,
        chunk_base: u64,
    }
    let mut shard_lists: Vec<Vec<V6Ent>> = (0..small_shards).map(|_| Vec::new()).collect();
    let mut big_list: Vec<V6Ent> = Vec::new();
    for _ in 0..file_count {
        let shard_id = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap());
        let size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let chunk_base = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let rl = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, rl)?).map_err(|_| "bad utf8 file")?;
        let ent = V6Ent {
            rel: sanitize_rel_path(rel)?,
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

    if let Some(root) = out_root {
        ensure_no_reparse_ancestors(root)?;
        fs::create_dir_all(root).map_err(|e| format!("create dir {}: {e}", root.display()))?;
        for d in &dirs {
            let dp = root.join(d);
            ensure_no_reparse_ancestors(&dp)?;
            fs::create_dir_all(&dp).map_err(|e| format!("create subdir {}: {e}", dp.display()))?;
        }
    }

    let sh_dir = q_dir.join("sh");
    let cipher = AesStreamCipher::new(key)?;
    let mut pkt = vec![0u8; STREAM_CHUNK_SIZE];
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;

    for (s, list) in shard_lists.iter().enumerate() {
        let s_path = sh_dir.join(format!("{s}.s"));
        if is_reparse_point(&s_path) {
            volatile_zero(&mut pkt);
            return Err(format!("refusing reparse point shard: {}", s_path.display()));
        }
        let sf = File::open(&s_path).map_err(|e| format!("open v6 shard {s}: {e}"))?;
        let mut sr = BufReader::with_capacity(512 * 1024, sf);
        for ent in list {
            let mut out_file = if let Some(root) = out_root {
                Some(PartialOutFile::create(&root.join(&ent.rel), 256 * 1024)?)
            } else {
                None
            };
            let mut rem = ent.size;
            let mut c_idx = ent.chunk_base;
            while rem > 0 {
                let want = (rem as usize).min(STREAM_CHUNK_SIZE);
                let mut nonce_i = [0u8; 12];
                let mut tag_i = [0u8; 16];
                sr.read_exact(&mut nonce_i).map_err(|e| format!("read v6 nonce: {e}"))?;
                sr.read_exact(&mut pkt[..want]).map_err(|e| format!("read v6 data: {e}"))?;
                sr.read_exact(&mut tag_i).map_err(|e| format!("read v6 tag: {e}"))?;
                let expected = xor_chunk_nonce(&base_nonce, c_idx);
                if !constant_time_eq(&nonce_i, &expected) {
                    volatile_zero(&mut pkt);
                    return Err("v6 chunk sequence mismatch".into());
                }
                let aad = c_idx.to_le_bytes();
                cipher.open_in_place(&nonce_i, &aad, &mut pkt[..want], &tag_i)?;
                if let Some(ref mut w) = out_file {
                    w.write_all(&pkt[..want])?;
                }
                rem -= want as u64;
                c_idx = c_idx.saturating_add(1);
            }
            if let Some(w) = out_file {
                w.commit()?;
            }
            total_files = total_files.saturating_add(1);
            total_bytes = total_bytes.saturating_add(ent.size);
        }
        ensure_eof(&mut sr, &format!("v6 shard {s}.s"))?;
    }

    if has_big && !big_list.is_empty() {
        let big_p = sh_dir.join("big.s");
        if is_reparse_point(&big_p) {
            volatile_zero(&mut pkt);
            return Err(format!("refusing reparse point shard: {}", big_p.display()));
        }
        let bf = File::open(&big_p).map_err(|e| format!("open v6 big shard: {e}"))?;
        let mut br = BufReader::with_capacity(512 * 1024, bf);
        // NOTE: FLKV6 big.s derives nonce from global `c_idx`, and AAD from sequential `seq_i`.
        let mut seq_i = 0u64;
        for ent in &big_list {
            let mut out_file = if let Some(root) = out_root {
                Some(PartialOutFile::create(&root.join(&ent.rel), 512 * 1024)?)
            } else {
                None
            };
            let mut rem = ent.size;
            let mut c_idx = ent.chunk_base;
            while rem > 0 {
                let want = (rem as usize).min(STREAM_CHUNK_SIZE);
                let mut nonce_i = [0u8; 12];
                let mut tag_i = [0u8; 16];
                br.read_exact(&mut nonce_i).map_err(|e| format!("read v6 big nonce: {e}"))?;
                br.read_exact(&mut pkt[..want]).map_err(|e| format!("read v6 big data: {e}"))?;
                br.read_exact(&mut tag_i).map_err(|e| format!("read v6 big tag: {e}"))?;
                let expected = xor_chunk_nonce(&base_nonce, c_idx);
                if !constant_time_eq(&nonce_i, &expected) {
                    volatile_zero(&mut pkt);
                    return Err("v6 big chunk sequence mismatch".into());
                }
                let aad = seq_i.to_le_bytes();
                cipher.open_in_place(&nonce_i, &aad, &mut pkt[..want], &tag_i)?;
                if let Some(ref mut w) = out_file {
                    w.write_all(&pkt[..want])?;
                }
                rem -= want as u64;
                c_idx = c_idx.saturating_add(1);
                seq_i = seq_i.saturating_add(1);
            }
            if let Some(w) = out_file {
                w.commit()?;
            }
            total_files = total_files.saturating_add(1);
            total_bytes = total_bytes.saturating_add(ent.size);
        }
        ensure_eof(&mut br, "v6 shard big.s")?;
    }
    volatile_zero(&mut pkt);
    let (hc_f, hc_b) = process_hybrid_caches(q_dir, key, out_root)?;
    Ok((total_files.saturating_add(hc_f), total_bytes.saturating_add(hc_b)))
}

fn process_v4<R: Read>(
    q_dir: &Path,
    key: &[u8; 32],
    reader: &mut R,
    remaining_len: usize,
    out_root: Option<&Path>,
) -> Result<(u64, u64), String> {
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
        dirs.push(sanitize_rel_path(rel)?);
    }
    let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let cipher = AesStreamCipher::new(key)?;
    if let Some(root) = out_root {
        ensure_no_reparse_ancestors(root)?;
        fs::create_dir_all(root).map_err(|e| format!("create dir {}: {e}", root.display()))?;
        for d in &dirs {
            let dp = root.join(d);
            ensure_no_reparse_ancestors(&dp)?;
            fs::create_dir_all(&dp).map_err(|e| format!("create subdir {}: {e}", dp.display()))?;
        }
    }
    let mut hbuf = vec![0u8; V4_HDR_LEN];
    let mut total_bytes = 0u64;
    for _ in 0..file_count {
        let id = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap());
        let rl = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, rl)?).map_err(|_| "bad utf8 file")?;
        let safe_rel = sanitize_rel_path(rel)?;
        let orig_size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let hdr_len = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
        let tag: [u8; 16] = take(&mut cur, 16)?.try_into().unwrap();
        if hdr_len > V4_HDR_LEN {
            volatile_zero(&mut hbuf);
            return Err("invalid v4 hdr_len".into());
        }
        let fp = q_dir.join(format!("{id}.b"));
        if is_reparse_point(&fp) {
            volatile_zero(&mut hbuf);
            return Err(format!("refusing reparse point v4 file: {}", fp.display()));
        }
        let mut src = File::open(&fp).map_err(|e| format!("open v4 {}: {e}", fp.display()))?;
        let actual_len = src.metadata().map_err(|e| format!("stat v4 {}: {e}", fp.display()))?.len();
        if (hdr_len as u64) > orig_size || actual_len != orig_size {
            volatile_zero(&mut hbuf);
            return Err(format!(
                "v4 file {id}.b length mismatch: got {actual_len} B, expected {orig_size} B"
            ));
        }
        if hdr_len > 0 {
            src.read_exact(&mut hbuf[..hdr_len]).map_err(|e| format!("read v4 hdr {id}: {e}"))?;
            let nonce_i = xor_chunk_nonce(&base_nonce, id as u64);
            let aad = id.to_le_bytes();
            cipher.open_in_place(&nonce_i, &aad, &mut hbuf[..hdr_len], &tag)?;
        }
        if let Some(root) = out_root {
            let mut out = PartialOutFile::create(&root.join(&safe_rel), 256 * 1024)?;
            if hdr_len > 0 {
                out.write_all(&hbuf[..hdr_len])?;
            }
            let copied_tail = io::copy(&mut src, out.writer_mut()?)
                .map_err(|e| format!("copy v4 tail {id}: {e}"))?;
            if (hdr_len as u64).saturating_add(copied_tail) != orig_size {
                volatile_zero(&mut hbuf);
                return Err(format!("v4 file {id}.b truncated during copy"));
            }
            out.commit()?;
        }
        total_bytes = total_bytes.saturating_add(orig_size);
    }
    volatile_zero(&mut hbuf);
    let (hc_f, hc_b) = process_hybrid_caches(q_dir, key, out_root)?;
    Ok(((file_count as u64).saturating_add(hc_f), total_bytes.saturating_add(hc_b)))
}

fn process_v5<R: Read>(
    q_dir: &Path,
    key: &[u8; 32],
    reader: &mut R,
    remaining_len: usize,
    out_root: Option<&Path>,
) -> Result<(u64, u64), String> {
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
    let manifest_bytes = u64::from_le_bytes(mb[pos + 4..pos + 12].try_into().unwrap());

    if q_dir.join("caches.hc").is_file() {
        return Err(format!("stale caches.hc alongside V5 blob in {}", q_dir.display()));
    }
    let tree_dir = q_dir.join("tree");
    if file_count > 0 && !tree_dir.is_dir() {
        return Err(format!("missing V5 quarantine tree for {file_count} file(s): {}", tree_dir.display()));
    }
    if !tree_dir.is_dir() {
        return Ok((0, 0));
    }
    let (fc, tb) = if let Some(root) = out_root {
        let mut fc = 0u64;
        let mut tb = 0u64;
        copy_dir_readonly(&tree_dir, root, &mut fc, &mut tb)?;
        (fc, tb)
    } else {
        count_dir_files_readonly(&tree_dir)?
    };
    if fc < file_count as u64 {
        return Err(format!(
            "incomplete V5 tree: found {fc} file(s), manifest expects at least {file_count}"
        ));
    }
    if fc == file_count as u64 && tb != manifest_bytes {
        return Err(format!(
            "V5 tree byte count mismatch: found {tb} B, manifest expects {manifest_bytes} B"
        ));
    }
    Ok((fc, tb))
}

fn process_v2_stream<R: Read>(
    key: &[u8; 32],
    meta: &[u8],
    reader: &mut R,
    data_remaining_bytes: u64,
    out_root: Option<&Path>,
) -> Result<(u64, u64), String> {
    let mut cur = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        if *pos + n > meta.len() {
            return Err("corrupted v2 metadata".into());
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
        dirs.push(sanitize_rel_path(rel)?);
    }
    let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut entries = Vec::with_capacity(file_count);
    let mut tot = 0u64;
    for _ in 0..file_count {
        let rlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, rlen)?).map_err(|_| "bad utf8 file")?;
        let size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        tot = tot.saturating_add(size);
        entries.push((sanitize_rel_path(rel)?, size));
    }
    let expected_bytes = |cs: usize| -> u64 {
        let cs_u64 = cs as u64;
        let chunks: u64 = entries
            .iter()
            .map(|(_, sz)| if *sz == 0 { 0 } else { (sz + cs_u64 - 1) / cs_u64 })
            .sum();
        tot.saturating_add(chunks.saturating_mul(28))
    };
    let chunk_size = [STREAM_CHUNK_SIZE, 1024 * 1024, 512 * 1024, 256 * 1024, 64 * 1024]
        .into_iter()
        .find(|&cs| expected_bytes(cs) == data_remaining_bytes)
        .unwrap_or(STREAM_CHUNK_SIZE);

    if let Some(root) = out_root {
        ensure_no_reparse_ancestors(root)?;
        fs::create_dir_all(root).map_err(|e| format!("create dir {}: {e}", root.display()))?;
        for d in &dirs {
            let dp = root.join(d);
            ensure_no_reparse_ancestors(&dp)?;
            fs::create_dir_all(&dp).map_err(|e| format!("create subdir {}: {e}", dp.display()))?;
        }
    }

    let cipher = AesStreamCipher::new(key)?;
    let mut buf = vec![0u8; chunk_size];
    let mut chunk_idx = 0u64;
    for (safe_rel, size) in &entries {
        let mut out_w = if let Some(root) = out_root {
            Some(PartialOutFile::create(&root.join(safe_rel), 256 * 1024)?)
        } else {
            None
        };
        let mut rem = *size;
        while rem > 0 {
            let want = (rem as usize).min(chunk_size);
            let mut nonce_i = [0u8; 12];
            let mut tag_i = [0u8; 16];
            reader.read_exact(&mut nonce_i).map_err(|e| format!("read v2 nonce: {e}"))?;
            reader.read_exact(&mut buf[..want]).map_err(|e| format!("read v2 data: {e}"))?;
            reader.read_exact(&mut tag_i).map_err(|e| format!("read v2 tag: {e}"))?;
            let aad = chunk_idx.to_le_bytes();
            cipher.open_in_place(&nonce_i, &aad, &mut buf[..want], &tag_i)?;
            if let Some(ref mut w) = out_w {
                w.write_all(&buf[..want])?;
            }
            rem -= want as u64;
            chunk_idx = chunk_idx.saturating_add(1);
        }
        if let Some(w) = out_w {
            w.commit()?;
        }
    }
    volatile_zero(&mut buf);
    ensure_eof(reader, "v2 stream")?;
    Ok((entries.len() as u64, tot))
}

fn try_open_v2<R: Read>(
    key: &[u8; 32],
    reader: &mut R,
    remaining_len: usize,
    out_root: Option<&Path>,
) -> Option<Result<(u64, u64), String>> {
    if remaining_len < 16 {
        return None;
    }
    let mut head = [0u8; 16];
    reader.read_exact(&mut head).ok()?;
    let nonce0: [u8; 12] = head[..12].try_into().unwrap();
    let masked_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
    let meta_ct_len = (masked_len ^ v2_len_mask(key, &nonce0)) as usize;
    if meta_ct_len < 16 || 16 + meta_ct_len > remaining_len || meta_ct_len > 16 * 1024 * 1024 {
        return None;
    }
    let mut meta_ct = vec![0u8; meta_ct_len];
    reader.read_exact(&mut meta_ct).ok()?;
    let meta_plain = aes_gcm_open_pinned(key, &nonce0, b"FLKS2", &meta_ct).ok()?;
    let data_rem = (remaining_len - 16 - meta_ct_len) as u64;
    Some(process_v2_stream(key, meta_plain.as_slice(), reader, data_rem, out_root))
}

fn process_v1_blob(
    blob_path: &Path,
    entry: &SealedFolderEntry,
    out_root: Option<&Path>,
) -> Result<(u64, u64), String> {
    let raw = fs::read(blob_path).map_err(|e| format!("read v1 blob: {e}"))?;
    if raw.len() < 28 {
        return Err("v1 blob truncated".into());
    }
    let nonce0: [u8; 12] = raw[..12].try_into().unwrap();
    let plain = aes_gcm_open_pinned(&entry.folder_key, &nonce0, entry.folder_path.as_bytes(), &raw[12..])?;
    let buf = plain.as_slice();
    let mut cur = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        if *pos + n > buf.len() {
            return Err("corrupted v1 packed stream".into());
        }
        let s = &buf[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };
    let dir_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut dirs = Vec::with_capacity(dir_count);
    for _ in 0..dir_count {
        let dlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, dlen)?).map_err(|_| "bad utf8 dir")?;
        dirs.push(sanitize_rel_path(rel)?);
    }
    if let Some(root) = out_root {
        ensure_no_reparse_ancestors(root)?;
        fs::create_dir_all(root).map_err(|e| format!("create dir {}: {e}", root.display()))?;
        for d in &dirs {
            let dp = root.join(d);
            ensure_no_reparse_ancestors(&dp)?;
            fs::create_dir_all(&dp).map_err(|e| format!("create subdir {}: {e}", dp.display()))?;
        }
    }
    let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut total_bytes = 0u64;
    for _ in 0..file_count {
        let rlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let rel = std::str::from_utf8(take(&mut cur, rlen)?).map_err(|_| "bad utf8 file")?;
        let safe_rel = sanitize_rel_path(rel)?;
        let size = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap()) as usize;
        let bytes = take(&mut cur, size)?;
        if let Some(root) = out_root {
            let mut out = PartialOutFile::create(&root.join(&safe_rel), 64 * 1024)?;
            out.write_all(bytes)?;
            out.commit()?;
        }
        total_bytes = total_bytes.saturating_add(size as u64);
    }
    if cur != buf.len() {
        return Err("unexpected trailing bytes in v1 packed stream".into());
    }
    Ok((file_count as u64, total_bytes))
}

fn process_folder_entry(
    entry: &SealedFolderEntry,
    sealed_dir: &Path,
    audit_priv: Option<&[u8; 32]>,
    container_salt: &[u8; 32],
    out_base: Option<&Path>,
) -> Result<(String, u64, u64), String> {
    let blob_path = resolve_folder_blob(entry, sealed_dir);
    let slug = folder_slug(&entry.folder_path);
    let q_dir = sealed_dir.join(format!("{slug}.q"));
    if !blob_path.exists() {
        return Err(format!("missing sealed blob: {}", blob_path.display()));
    }
    if is_reparse_point(&blob_path) {
        return Err(format!("refusing reparse point blob: {}", blob_path.display()));
    }
    let out_root = out_base.map(|b| {
        let leaf = sanitize_leaf_label(&entry.folder_path, "folder");
        b.join("folders").join(format!("{slug}_{leaf}"))
    });
    let f_len = fs::metadata(&blob_path).map_err(|e| format!("stat blob: {e}"))?.len() as usize;
    if f_len < 28 {
        return Err("sealed blob truncated".into());
    }
    let mut f = File::open(&blob_path).map_err(|e| format!("open blob: {e}"))?;

    if f_len >= 120 {
        if let Some(priv_k) = audit_priv {
            let mut v3_hdr = [0u8; 92];
            if f.read_exact(&mut v3_hdr).is_ok() {
                if let Ok(mut eph_key) = unwrap_v3_header(&v3_hdr, priv_k, container_salt) {
                    let mut magic = [0u8; 5];
                    let has_magic = f.read_exact(&mut magic).is_ok();
                    let res = if has_magic && &magic == b"FLKV5" {
                        let mut r = BufReader::with_capacity(64 * 1024, f.try_clone().map_err(|e| e.to_string())?);
                        process_v5(&q_dir, &eph_key, &mut r, f_len - 97, out_root.as_deref())
                            .map(|(fc, tb)| ("V3+V5".to_string(), fc, tb))
                    } else if has_magic && &magic == b"FLKV4" {
                        let mut r = BufReader::with_capacity(256 * 1024, f.try_clone().map_err(|e| e.to_string())?);
                        process_v4(&q_dir, &eph_key, &mut r, f_len - 97, out_root.as_deref())
                            .map(|(fc, tb)| ("V3+V4".to_string(), fc, tb))
                    } else if has_magic && &magic == b"FLKV6" {
                        let mut r = BufReader::with_capacity(256 * 1024, f.try_clone().map_err(|e| e.to_string())?);
                        process_v6(&q_dir, &eph_key, &mut r, f_len - 97, out_root.as_deref())
                            .map(|(fc, tb)| ("V3+V6".to_string(), fc, tb))
                    } else {
                        f.seek(SeekFrom::Start(92)).map_err(|e| e.to_string())?;
                        let mut r = BufReader::with_capacity(256 * 1024, f.try_clone().map_err(|e| e.to_string())?);
                        match try_open_v2(&eph_key, &mut r, f_len - 92, out_root.as_deref()) {
                            Some(Ok((fc, tb))) => {
                                let (hc_f, hc_b) = process_hybrid_caches(&q_dir, &eph_key, out_root.as_deref())?;
                                Ok(("V3+V2".to_string(), fc.saturating_add(hc_f), tb.saturating_add(hc_b)))
                            }
                            Some(Err(e)) => Err(e),
                            None => Err("unrecognized V3 inner stream".into()),
                        }
                    };
                    volatile_zero(&mut eph_key);
                    return res;
                }
            }
        }
    }

    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut magic = [0u8; 5];
    let has_magic = f.read_exact(&mut magic).is_ok();
    if has_magic && &magic == b"FLKV5" {
        let mut r = BufReader::with_capacity(64 * 1024, f);
        let (fc, tb) = process_v5(&q_dir, &entry.folder_key, &mut r, f_len.saturating_sub(5), out_root.as_deref())?;
        return Ok(("V5".into(), fc, tb));
    }
    if has_magic && &magic == b"FLKV4" {
        let mut r = BufReader::with_capacity(256 * 1024, f);
        let (fc, tb) = process_v4(&q_dir, &entry.folder_key, &mut r, f_len.saturating_sub(5), out_root.as_deref())?;
        return Ok(("V4".into(), fc, tb));
    }
    if has_magic && &magic == b"FLKV6" {
        let mut r = BufReader::with_capacity(256 * 1024, f);
        let (fc, tb) = process_v6(&q_dir, &entry.folder_key, &mut r, f_len.saturating_sub(5), out_root.as_deref())?;
        return Ok(("V6".into(), fc, tb));
    }
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut r = BufReader::with_capacity(256 * 1024, f);
    if let Some(res) = try_open_v2(&entry.folder_key, &mut r, f_len, out_root.as_deref()) {
        let (fc, tb) = res?;
        let (hc_f, hc_b) = process_hybrid_caches(&q_dir, &entry.folder_key, out_root.as_deref())?;
        return Ok(("V2".into(), fc.saturating_add(hc_f), tb.saturating_add(hc_b)));
    }
    let (fc, tb) = process_v1_blob(&blob_path, entry, out_root.as_deref())?;
    Ok(("V1".into(), fc, tb))
}

fn process_file_entry(
    entry: &SealedFileEntry,
    sealed_dir: &Path,
    audit_priv: &[u8; 32],
    container_salt: &[u8; 32],
    out_base: Option<&Path>,
) -> Result<u64, String> {
    let blob_path = resolve_file_blob(entry, sealed_dir);
    if !blob_path.exists() {
        return Err(format!("missing encrypted file blob: {}", blob_path.display()));
    }
    if is_reparse_point(&blob_path) {
        return Err(format!("refusing reparse point file blob: {}", blob_path.display()));
    }
    let f_len = fs::metadata(&blob_path).map_err(|e| format!("stat fdat: {e}"))?.len() as usize;
    if f_len < 92 + 8 + 16 {
        return Err("encrypted file blob truncated".into());
    }
    let mut r = BufReader::with_capacity(256 * 1024, File::open(&blob_path).map_err(|e| format!("open fdat: {e}"))?);
    let mut v3_hdr = [0u8; 92];
    r.read_exact(&mut v3_hdr).map_err(|e| format!("read v3 hdr: {e}"))?;
    let mut eph_key = unwrap_v3_header(&v3_hdr, audit_priv, container_salt)?;

    let res = (|| -> Result<u64, String> {
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic).map_err(|e| format!("read magic: {e}"))?;
        if &magic != b"FLKFILE1" {
            return Err("unrecognized encrypted file format".into());
        }
        let mut head = [0u8; 16];
        r.read_exact(&mut head).map_err(|e| format!("read file meta head: {e}"))?;
        let m_nonce: [u8; 12] = head[..12].try_into().unwrap();
        let masked_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
        let m_ct_len = (masked_len ^ v2_len_mask(&eph_key, &m_nonce)) as usize;
        if m_ct_len < 16 || m_ct_len > 64 * 1024 || 92 + 8 + 16 + m_ct_len > f_len {
            return Err("encrypted file header mismatch".into());
        }
        let mut m_ct = vec![0u8; m_ct_len];
        r.read_exact(&mut m_ct).map_err(|e| format!("read file meta: {e}"))?;
        let meta_plain = aes_gcm_open_pinned(&eph_key, &m_nonce, b"FLKFILE1", &m_ct)?;
        let mb = meta_plain.as_slice();
        if mb.len() < 22 {
            return Err("corrupted file metadata".into());
        }
        let base_nonce: [u8; 12] = mb[..12].try_into().unwrap();
        let orig_size = u64::from_le_bytes(mb[12..20].try_into().unwrap());
        let plen = u16::from_le_bytes(mb[20..22].try_into().unwrap()) as usize;
        if 22 + plen > mb.len() {
            return Err("corrupted file path metadata".into());
        }
        let orig_path_s = std::str::from_utf8(&mb[22..22 + plen]).map_err(|_| "bad utf8 file path")?;
        let leaf_src = if orig_path_s.is_empty() {
            &entry.file_path
        } else {
            orig_path_s
        };
        let mut out_w = if let Some(base) = out_base {
            let leaf = sanitize_leaf_label(leaf_src, &file_slug(&entry.file_path));
            Some(PartialOutFile::create(&base.join("files").join(leaf), 256 * 1024)?)
        } else {
            None
        };
        let cipher = AesStreamCipher::new(&eph_key)?;
        let mut buf = vec![0u8; (orig_size as usize).clamp(1, STREAM_CHUNK_SIZE)];
        let mut rem = orig_size;
        let mut chunk_idx = 0u64;
        while rem > 0 {
            let want = (rem as usize).min(STREAM_CHUNK_SIZE);
            let mut nonce_i = [0u8; 12];
            let mut tag_i = [0u8; 16];
            r.read_exact(&mut nonce_i).map_err(|e| format!("read file chunk nonce: {e}"))?;
            r.read_exact(&mut buf[..want]).map_err(|e| format!("read file chunk data: {e}"))?;
            r.read_exact(&mut tag_i).map_err(|e| format!("read file chunk tag: {e}"))?;
            let expected = xor_chunk_nonce(&base_nonce, chunk_idx);
            if !constant_time_eq(&nonce_i, &expected) {
                volatile_zero(&mut buf);
                return Err("file chunk sequence mismatch".into());
            }
            let aad = chunk_idx.to_le_bytes();
            cipher.open_in_place(&nonce_i, &aad, &mut buf[..want], &tag_i)?;
            if let Some(ref mut w) = out_w {
                w.write_all(&buf[..want])?;
            }
            rem -= want as u64;
            chunk_idx = chunk_idx.saturating_add(1);
        }
        volatile_zero(&mut buf);
        ensure_eof(&mut r, "FLKFILE1 stream")?;
        if let Some(w) = out_w {
            w.commit()?;
        }
        Ok(orig_size)
    })();
    volatile_zero(&mut eph_key);
    res
}

fn cmd_list(session: &OpenVaultSession, sealed_dir: &Path) {
    let priv_ref = session.audit_priv.as_ref().map(|b| b.as_slice().try_into().unwrap());
    println!("Notes: {}", session.items.len());
    println!("Folders: {}", session.sealed_folders.len());
    for sf in &session.sealed_folders {
        let state = if sf.is_sealed { "sealed" } else { "open" };
        let bp = resolve_folder_blob(sf, sealed_dir);
        let q_dir = sealed_dir.join(format!("{}.q", folder_slug(&sf.folder_path)));
        let fmt = if sf.is_sealed {
            detect_folder_format(&bp, sf, &q_dir, priv_ref, &session.container_salt)
        } else {
            "-".into()
        };
        println!(
            "  [{state}] [{fmt}] {} ({} files, {} bytes)",
            sf.folder_path, sf.file_count, sf.total_bytes
        );
    }
    println!("Files: {}", session.sealed_files.len());
    for sfi in &session.sealed_files {
        let state = if sfi.is_sealed { "sealed" } else { "open" };
        let bp = resolve_file_blob(sfi, sealed_dir);
        let fmt = if sfi.is_sealed {
            if bp.exists() { "FLKFILE1" } else { "missing" }
        } else {
            "-"
        };
        println!("  [{state}] [{fmt}] {} ({} bytes)", sfi.file_path, sfi.file_bytes);
    }
}

#[derive(Default, Debug)]
struct RunSummary {
    ok: u64,
    failed: u64,
    files: u64,
    bytes: u64,
    errors: Vec<String>,
}

fn cmd_verify_or_restore(
    session: &OpenVaultSession,
    sealed_dir: &Path,
    out_dir: Option<&Path>,
) -> RunSummary {
    let mut sum = RunSummary::default();
    let priv_ref: Option<&[u8; 32]> = session.audit_priv.as_ref().map(|b| b.as_slice().try_into().unwrap());
    let mode = if out_dir.is_some() { "RESTORE" } else { "VERIFY" };

    for sf in &session.sealed_folders {
        if !sf.is_sealed {
            continue;
        }
        match process_folder_entry(sf, sealed_dir, priv_ref, &session.container_salt, out_dir) {
            Ok((fmt, fc, tb)) => {
                println!("{mode} OK [folder:{fmt}] {} ({fc} files, {tb} bytes)", sf.folder_path);
                sum.ok += 1;
                sum.files = sum.files.saturating_add(fc);
                sum.bytes = sum.bytes.saturating_add(tb);
            }
            Err(e) => {
                eprintln!("{mode} FAIL [folder] {}: {e}", sf.folder_path);
                sum.failed += 1;
                sum.errors.push(format!("{}: {e}", sf.folder_path));
            }
        }
    }
    for sfi in &session.sealed_files {
        if !sfi.is_sealed {
            continue;
        }
        let Some(priv_k) = priv_ref else {
            let msg = format!("{}: missing key in opened persona", sfi.file_path);
            eprintln!("{mode} FAIL [file] {msg}");
            sum.failed += 1;
            sum.errors.push(msg);
            continue;
        };
        match process_file_entry(sfi, sealed_dir, priv_k, &session.container_salt, out_dir) {
            Ok(tb) => {
                println!("{mode} OK [file:FLKFILE1] {} ({tb} bytes)", sfi.file_path);
                sum.ok += 1;
                sum.files = sum.files.saturating_add(1);
                sum.bytes = sum.bytes.saturating_add(tb);
            }
            Err(e) => {
                eprintln!("{mode} FAIL [file] {}: {e}", sfi.file_path);
                sum.failed += 1;
                sum.errors.push(format!("{}: {e}", sfi.file_path));
            }
        }
    }
    println!(
        "{mode} SUMMARY: {} ok, {} failed, {} files, {} bytes",
        sum.ok, sum.failed, sum.files, sum.bytes
    );
    sum
}

fn cmd_salvage_v5(
    session: &OpenVaultSession,
    sealed_dir: &Path,
    extra_dirs: &[PathBuf],
    out_dir: &Path,
) -> Result<RunSummary, String> {
    if !session.has_audit_priv {
        return Err("invalid passcode for recovery".into());
    }
    let mut sum = RunSummary::default();
    let salvage_root = out_dir.join("salvage");
    ensure_no_reparse_ancestors(&salvage_root)?;
    fs::create_dir_all(&salvage_root).map_err(|e| format!("create salvage root: {e}"))?;

    if !sealed_dir.is_dir() {
        return Err(format!("sealed dir does not exist: {}", sealed_dir.display()));
    }
    if is_reparse_point(sealed_dir) {
        return Err(format!("refusing reparse point sealed dir: {}", sealed_dir.display()));
    }

    let entries = fs::read_dir(sealed_dir).map_err(|e| format!("read sealed dir: {e}"))?;
    let mut q_dirs = Vec::new();
    let mut stage_files = Vec::new();
    for ent_res in entries {
        let ent = match ent_res {
            Ok(e) => e,
            Err(e) => {
                sum.failed += 1;
                sum.errors.push(format!("read_dir sealed: {e}"));
                continue;
            }
        };
        let p = ent.path();
        if is_reparse_point(&p) {
            sum.failed += 1;
            sum.errors.push(format!("skipped reparse point: {}", p.display()));
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.ends_with(".q") && p.is_dir() {
            q_dirs.push((name, p));
        } else if name.ends_with(".stage") && p.is_file() {
            stage_files.push((name, p));
        }
    }

    for (q_name, q_path) in q_dirs {
        let slug = q_name.strip_suffix(".q").unwrap_or(&q_name);
        let dst_q = salvage_root.join(sanitize_leaf_label(slug, "quarantine"));
        // Copy `.q\tree` even if `<slug>.dat` or `caches.hc` also exists!
        let tree_p = q_path.join("tree");
        if tree_p.is_dir() {
            let mut fc = 0u64;
            let mut tb = 0u64;
            match copy_dir_readonly(&tree_p, &dst_q.join("tree"), &mut fc, &mut tb) {
                Ok(()) => {
                    println!("SALVAGE OK [v5-tree] {} ({fc} files, {tb} bytes)", q_path.display());
                    sum.ok += 1;
                    sum.files = sum.files.saturating_add(fc);
                    sum.bytes = sum.bytes.saturating_add(tb);
                }
                Err(e) => {
                    eprintln!("SALVAGE FAIL [v5-tree] {}: {e}", q_path.display());
                    sum.failed += 1;
                    sum.errors.push(format!("{}: {e}", tree_p.display()));
                }
            }
        }
        let hc_p = q_path.join("hc");
        if hc_p.is_dir() {
            let mut fc = 0u64;
            let mut tb = 0u64;
            match copy_dir_readonly(&hc_p, &dst_q.join("hc"), &mut fc, &mut tb) {
                Ok(()) => {
                    println!("SALVAGE OK [hc] {} ({fc} files, {tb} bytes)", q_path.display());
                    sum.ok += 1;
                    sum.files = sum.files.saturating_add(fc);
                    sum.bytes = sum.bytes.saturating_add(tb);
                }
                Err(e) => {
                    eprintln!("SALVAGE FAIL [hc] {}: {e}", q_path.display());
                    sum.failed += 1;
                    sum.errors.push(format!("{}: {e}", hc_p.display()));
                }
            }
        }
        // Probe direct child metadata files first (works even under non-recursive DENY via Bypass Traverse Checking).
        for meta_name in ["origin.bin", "caches.hc"] {
            let mp = q_path.join(meta_name);
            if mp.is_file() && !is_reparse_point(&mp) {
                let mut tb = 0u64;
                match copy_file_readonly(&mp, &dst_q.join("meta").join(meta_name), &mut tb) {
                    Ok(_) => {
                        sum.ok += 1;
                        sum.files = sum.files.saturating_add(1);
                        sum.bytes = sum.bytes.saturating_add(tb);
                    }
                    Err(e) => {
                        sum.failed += 1;
                        sum.errors.push(format!("{}: {e}", mp.display()));
                    }
                }
            }
        }
        // Also salvage any raw V4 `*.b` files without modifying ACLs; report cleanly if `.q` listing is ACL-denied.
        match fs::read_dir(&q_path) {
            Ok(rd) => {
                for er in rd {
                    let ent = match er {
                        Ok(x) => x,
                        Err(e) => {
                            sum.failed += 1;
                            sum.errors.push(format!("read_dir {}: {e}", q_path.display()));
                            continue;
                        }
                    };
                    let fp = ent.path();
                    let fn_s = ent.file_name().to_string_lossy().into_owned();
                    if fn_s.ends_with(".b") && fp.is_file() {
                        if is_reparse_point(&fp) {
                            sum.failed += 1;
                            sum.errors.push(format!("skipped reparse point: {}", fp.display()));
                            continue;
                        }
                        let mut tb = 0u64;
                        match copy_file_readonly(&fp, &dst_q.join("v4_blobs").join(&fn_s), &mut tb) {
                            Ok(_) => {
                                sum.ok += 1;
                                sum.files = sum.files.saturating_add(1);
                                sum.bytes = sum.bytes.saturating_add(tb);
                            }
                            Err(e) => {
                                sum.failed += 1;
                                sum.errors.push(format!("{}: {e}", fp.display()));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "SALVAGE WARN [dir-list] {}: {e} (tree/hc/origin.bin/caches.hc were probed directly; use restore-all --vault for V4 *.b blobs)",
                    q_path.display()
                );
                sum.failed += 1;
                sum.errors.push(format!("list {}: {e}", q_path.display()));
            }
        }
    }

    for extra in extra_dirs {
        if is_reparse_point(extra) || !extra.is_dir() {
            sum.failed += 1;
            sum.errors.push(format!("invalid --extra-dir: {}", extra.display()));
            continue;
        }
        let rd = match fs::read_dir(extra) {
            Ok(r) => r,
            Err(e) => {
                sum.failed += 1;
                sum.errors.push(format!("read_dir {}: {e}", extra.display()));
                continue;
            }
        };
        for er in rd {
            let ent = match er {
                Ok(x) => x,
                Err(e) => {
                    sum.failed += 1;
                    sum.errors.push(format!("read_dir {}: {e}", extra.display()));
                    continue;
                }
            };
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.ends_with(".stage") && p.is_file() && !is_reparse_point(&p) {
                stage_files.push((name, p));
            }
        }
    }

    for (name, p) in stage_files {
        let mut tb = 0u64;
        match copy_file_readonly(&p, &salvage_root.join("stage").join(sanitize_leaf_label(&name, "item.stage")), &mut tb) {
            Ok(_) => {
                println!("SALVAGE OK [stage] {} ({tb} bytes)", p.display());
                sum.ok += 1;
                sum.files = sum.files.saturating_add(1);
                sum.bytes = sum.bytes.saturating_add(tb);
            }
            Err(e) => {
                eprintln!("SALVAGE FAIL [stage] {}: {e}", p.display());
                sum.failed += 1;
                sum.errors.push(format!("{}: {e}", p.display()));
            }
        }
    }

    println!(
        "SALVAGE SUMMARY: {} ok, {} failed, {} files, {} bytes",
        sum.ok, sum.failed, sum.files, sum.bytes
    );
    Ok(sum)
}

fn print_usage() {
    eprintln!(
        "flock-recover - read-only FLOCK vault verification and copy-out recovery\n\
         \n\
         Usage:\n\
         \x20 flock-recover verify      --vault <vault.dat> [--sealed-dir <dir>] [--argon-kib <n>]\n\
         \x20 flock-recover list        --vault <vault.dat> [--sealed-dir <dir>] [--argon-kib <n>]\n\
         \x20 flock-recover restore-all --vault <vault.dat> --out <dir> [--sealed-dir <dir>] [--argon-kib <n>]\n\
         \x20 flock-recover salvage-v5  --vault <vault.dat> --sealed-dir <dir> --out <dir> [--extra-dir <dir>] [--argon-kib <n>]\n\
         \n\
         Notes:\n\
         \x20 - Passcode is read interactively with hidden echo (or from piped stdin). --pin is rejected.\n\
         \x20 - Close Flock Notes completely before running (holds Local\\FlockNotes_V5_Singleton).\n\
         \x20 - Never modifies, deletes, or overwrites source or destination files."
    );
}

struct ParsedArgs {
    cmd: String,
    vault: PathBuf,
    sealed_dir: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    extra_dirs: Vec<PathBuf>,
    argon_kib: u32,
}

fn parse_args(args: &[String]) -> Result<Option<ParsedArgs>, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Ok(None);
    }
    let cmd = args[0].clone();
    if !matches!(cmd.as_str(), "verify" | "list" | "restore-all" | "salvage-v5") {
        return Err(format!("unknown command: {cmd}"));
    }
    let mut flags: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut i = 1usize;
    while i < args.len() {
        let k = &args[i];
        if k == "--pin" || k == "--password" || k == "-p" || k.starts_with("--pin=") || k.starts_with("--password=") {
            return Err("passing passcode on command line is rejected; enter it at the hidden prompt or via piped stdin".into());
        }
        if !k.starts_with("--") {
            return Err(format!("unexpected positional argument: {k}"));
        }
        let val = args.get(i + 1).ok_or_else(|| format!("missing value for {k}"))?;
        flags.entry(k.clone()).or_default().push(val.clone());
        i += 2;
    }
    let vault = flags
        .get("--vault")
        .and_then(|v| v.last())
        .map(PathBuf::from)
        .ok_or_else(|| "--vault <vault.dat> is required".to_string())?;
    let sealed_dir = flags.get("--sealed-dir").and_then(|v| v.last()).map(PathBuf::from);
    let out_dir = flags.get("--out").and_then(|v| v.last()).map(PathBuf::from);
    let extra_dirs = flags
        .get("--extra-dir")
        .map(|v| v.iter().map(PathBuf::from).collect())
        .unwrap_or_default();
    let argon_kib = match flags.get("--argon-kib").and_then(|v| v.last()) {
        Some(s) => s.parse::<u32>().map_err(|_| "invalid --argon-kib value".to_string())?.max(8192),
        None => DEFAULT_ARGON_KIB,
    };
    if matches!(cmd.as_str(), "restore-all" | "salvage-v5") && out_dir.is_none() {
        return Err(format!("--out <dir> is required for {cmd}"));
    }
    if cmd == "salvage-v5" && sealed_dir.is_none() {
        return Err("--sealed-dir <dir> is required for salvage-v5".into());
    }
    Ok(Some(ParsedArgs {
        cmd,
        vault,
        sealed_dir,
        out_dir,
        extra_dirs,
        argon_kib,
    }))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_args(&args) {
        Ok(Some(p)) => p,
        Ok(None) => {
            print_usage();
            process::exit(0);
        }
        Err(e) => {
            eprintln!("error: {e}");
            print_usage();
            process::exit(2);
        }
    };

    let _singleton = match acquire_flock_singleton() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(2);
        }
    };

    let sealed_dir = parsed.sealed_dir.clone().unwrap_or_else(|| {
        parsed
            .vault
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("sealed")
    });

    if let Some(ref out) = parsed.out_dir {
        if let Err(e) = validate_out_dir(out, &parsed.vault, &sealed_dir, &parsed.extra_dirs) {
            eprintln!("error: {e}");
            process::exit(2);
        }
    }

    let pin = match read_passcode_hidden("Vault passcode: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(2);
        }
    };

    let session = match unlock_container_readonly(&parsed.vault, pin.as_slice(), parsed.argon_kib) {
        Ok(UnlockOutcome::Opened(s)) => s,
        Ok(UnlockOutcome::Denied) => {
            eprintln!("error: invalid passcode");
            process::exit(2);
        }
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(2);
        }
    };
    drop(pin);

    match parsed.cmd.as_str() {
        "list" => {
            cmd_list(&session, &sealed_dir);
            process::exit(0);
        }
        "verify" => {
            let sum = cmd_verify_or_restore(&session, &sealed_dir, None);
            process::exit(if sum.failed == 0 { 0 } else { 1 });
        }
        "restore-all" => {
            let out = parsed.out_dir.as_deref().unwrap();
            let sum = cmd_verify_or_restore(&session, &sealed_dir, Some(out));
            process::exit(if sum.failed == 0 { 0 } else { 1 });
        }
        "salvage-v5" => {
            let out = parsed.out_dir.as_deref().unwrap();
            match cmd_salvage_v5(&session, &sealed_dir, &parsed.extra_dirs, out) {
                Ok(sum) => process::exit(if sum.failed == 0 { 0 } else { 1 }),
                Err(e) => {
                    eprintln!("error: {e}");
                    process::exit(2);
                }
            }
        }
        _ => process::exit(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::create_container;
    use crate::crypto::{aes_gcm_seal, x25519_base};

    fn tmp_dir(label: &str) -> PathBuf {
        let mut r = [0u8; 4];
        let _ = crate::mem::csprng_fill(&mut r);
        let d = std::env::temp_dir().join(format!(
            "flock_recover_t_{label}_{}_{}",
            std::process::id(),
            to_hex(&r)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn wrap_v3_test(audit_pub: &[u8; 32], salt: &[u8; 32], inner_key: &[u8; 32]) -> [u8; 92] {
        let mut eph_priv = [0u8; 32];
        crate::mem::csprng_fill(&mut eph_priv).unwrap();
        let eph_pub = x25519_base(&eph_priv);
        let mut shared = x25519(&eph_priv, audit_pub);
        let wrap_key = v3_wrap_key(&shared, &eph_pub);
        volatile_zero(&mut shared);
        volatile_zero(&mut eph_priv);
        let (nonce, ct) = aes_gcm_seal(&wrap_key, b"FLKV3KEY", inner_key).unwrap();
        let masked = mask_audit_pubkey(&eph_pub, salt);
        let mut hdr = [0u8; 92];
        hdr[..32].copy_from_slice(&masked);
        hdr[32..44].copy_from_slice(&nonce);
        hdr[44..92].copy_from_slice(&ct);
        hdr
    }

    #[test]
    fn sanitize_and_parse_reject_unsafe_inputs() {
        assert!(sanitize_rel_path("../secret").is_err());
        assert!(sanitize_rel_path("a/..\\b").is_err());
        assert!(sanitize_rel_path("C:/x").is_err());
        assert!(sanitize_rel_path("CON").is_err());
        assert!(sanitize_rel_path("dir/nul.txt").is_err());
        assert!(sanitize_rel_path("bad./file").is_err());
        assert!(sanitize_rel_path("sub/ok file.png").is_ok());

        let bad_pin = vec!["verify".into(), "--vault".into(), "v".into(), "--pin".into(), "1234".into()];
        assert!(parse_args(&bad_pin).is_err());
        let no_out = vec!["restore-all".into(), "--vault".into(), "v".into()];
        assert!(parse_args(&no_out).is_err());
        let no_sealed = vec!["salvage-v5".into(), "--vault".into(), "v".into(), "--out".into(), "o".into()];
        assert!(parse_args(&no_sealed).is_err());
    }

    #[test]
    fn readonly_unlock_does_not_mutate_vault_and_validates_all_formats() {
        let root = tmp_dir("allfmt");
        let vault_p = root.join("vault.dat");
        let sealed_d = root.join("sealed");
        let out_d = root.join("out");
        let extra_d = root.join("extra");
        fs::create_dir_all(&sealed_d).unwrap();
        fs::create_dir_all(&extra_d).unwrap();

        create_container(&vault_p, b"main-pass-123", b"decoy-pass-456", 128 * 1024, 8192).unwrap();
        let before_bytes = fs::read(&vault_p).unwrap();

        // Wrong pin under readonly unlock leaves vault.dat byte-for-byte identical.
        assert!(matches!(
            unlock_container_readonly(&vault_p, b"wrong-pass-000", 8192).unwrap(),
            UnlockOutcome::Denied
        ));
        assert_eq!(before_bytes, fs::read(&vault_p).unwrap());

        let mut session = match unlock_container_readonly(&vault_p, b"main-pass-123", 8192).unwrap() {
            UnlockOutcome::Opened(s) => s,
            _ => panic!("expected main open"),
        };
        let audit_priv: [u8; 32] = session.audit_priv.as_ref().unwrap().as_slice().try_into().unwrap();
        let audit_pub = x25519_base(&audit_priv);
        let salt = session.container_salt;

        // 1) V3+V6 folder + caches.hc
        let f6_path = r"C:\Test\FolderV6".to_string();
        let f6_slug = folder_slug(&f6_path);
        let f6_q = sealed_d.join(format!("{f6_slug}.q"));
        fs::create_dir_all(f6_q.join("sh")).unwrap();
        fs::create_dir_all(f6_q.join("hc").join("0")).unwrap();
        let mut f6_key = [0x42u8; 32];
        let mut base_n = [0x11u8; 12];
        let ciph = AesStreamCipher::new(&f6_key).unwrap();
        let mut s0_data = b"hello v6 shard!".to_vec();
        let n0 = xor_chunk_nonce(&base_n, 0);
        let t0 = ciph.seal_in_place(&n0, &0u64.to_le_bytes(), &mut s0_data).unwrap();
        let mut s0_bytes = Vec::new();
        s0_bytes.extend_from_slice(&n0);
        s0_bytes.extend_from_slice(&s0_data);
        s0_bytes.extend_from_slice(&t0);
        fs::write(f6_q.join("sh").join("0.s"), &s0_bytes).unwrap();
        let mut big_data = b"big v6 payload".to_vec();
        let n_big = xor_chunk_nonce(&base_n, 1);
        let t_big = ciph.seal_in_place(&n_big, &0u64.to_le_bytes(), &mut big_data).unwrap();
        let mut big_bytes = Vec::new();
        big_bytes.extend_from_slice(&n_big);
        big_bytes.extend_from_slice(&big_data);
        big_bytes.extend_from_slice(&t_big);
        fs::write(f6_q.join("sh").join("big.s"), &big_bytes).unwrap();
        fs::write(f6_q.join("hc").join("0").join("cache.bin"), b"cached").unwrap();
        let mut hc_m = Vec::new();
        hc_m.extend_from_slice(&1u32.to_le_bytes());
        hc_m.extend_from_slice(&(b"sub/cache".len() as u16).to_le_bytes());
        hc_m.extend_from_slice(b"sub/cache");
        let (hcn, hcct) = aes_gcm_seal(&f6_key, b"FLKHC1", &hc_m).unwrap();
        let mut hc_file = b"HC01".to_vec();
        hc_file.extend_from_slice(&hcn);
        hc_file.extend_from_slice(&hcct);
        fs::write(f6_q.join("caches.hc"), &hc_file).unwrap();
        let mut m6 = Vec::new();
        m6.extend_from_slice(&base_n);
        m6.extend_from_slice(&1u16.to_le_bytes());
        m6.push(1u8);
        m6.extend_from_slice(&1u32.to_le_bytes());
        m6.extend_from_slice(&(b"sub".len() as u16).to_le_bytes());
        m6.extend_from_slice(b"sub");
        m6.extend_from_slice(&2u32.to_le_bytes());
        // small entry
        m6.extend_from_slice(&0u16.to_le_bytes());
        m6.extend_from_slice(&(s0_data.len() as u64).to_le_bytes());
        m6.extend_from_slice(&0u64.to_le_bytes());
        m6.extend_from_slice(&(b"sub/a.txt".len() as u16).to_le_bytes());
        m6.extend_from_slice(b"sub/a.txt");
        // big entry
        m6.extend_from_slice(&u16::MAX.to_le_bytes());
        m6.extend_from_slice(&(big_data.len() as u64).to_le_bytes());
        m6.extend_from_slice(&1u64.to_le_bytes());
        m6.extend_from_slice(&(b"big.bin".len() as u16).to_le_bytes());
        m6.extend_from_slice(b"big.bin");
        let (mn6, mct6) = aes_gcm_seal(&f6_key, b"FLKS6", &m6).unwrap();
        let mlen6 = (mct6.len() as u32) ^ v2_len_mask(&f6_key, &mn6);
        let mut b6 = wrap_v3_test(&audit_pub, &salt, &f6_key).to_vec();
        b6.extend_from_slice(b"FLKV6");
        b6.extend_from_slice(&mn6);
        b6.extend_from_slice(&mlen6.to_le_bytes());
        b6.extend_from_slice(&mct6);
        let b6_p = sealed_d.join(format!("{f6_slug}.dat"));
        fs::write(&b6_p, &b6).unwrap();
        session.sealed_folders.push(SealedFolderEntry {
            id: 1,
            folder_path: f6_path,
            blob_path: b6_p.to_string_lossy().into_owned(),
            folder_key: f6_key,
            file_count: 2,
            total_bytes: (s0_data.len() + big_data.len()) as u64,
            is_sealed: true,
        });

        // 2) V3+V5 folder with tree
        let f5_path = r"C:\Test\FolderV5".to_string();
        let f5_slug = folder_slug(&f5_path);
        let f5_q = sealed_d.join(format!("{f5_slug}.q"));
        fs::create_dir_all(f5_q.join("tree")).unwrap();
        fs::write(f5_q.join("tree").join("photo.png"), b"PNGDATA").unwrap();
        let mut f5_key = [0x55u8; 32];
        let mut m5 = Vec::new();
        m5.extend_from_slice(&(f5_path.len() as u16).to_le_bytes());
        m5.extend_from_slice(f5_path.as_bytes());
        m5.extend_from_slice(&1u32.to_le_bytes());
        m5.extend_from_slice(&7u64.to_le_bytes());
        m5.extend_from_slice(&0u64.to_le_bytes());
        let (mn5, mct5) = aes_gcm_seal(&f5_key, b"FLKS5", &m5).unwrap();
        let mlen5 = (mct5.len() as u32) ^ v2_len_mask(&f5_key, &mn5);
        let mut b5 = wrap_v3_test(&audit_pub, &salt, &f5_key).to_vec();
        b5.extend_from_slice(b"FLKV5");
        b5.extend_from_slice(&mn5);
        b5.extend_from_slice(&mlen5.to_le_bytes());
        b5.extend_from_slice(&mct5);
        let b5_p = sealed_d.join(format!("{f5_slug}.dat"));
        fs::write(&b5_p, &b5).unwrap();
        session.sealed_folders.push(SealedFolderEntry {
            id: 2,
            folder_path: f5_path,
            blob_path: b5_p.to_string_lossy().into_owned(),
            folder_key: f5_key,
            file_count: 1,
            total_bytes: 7,
            is_sealed: true,
        });

        // 3) V3+V4 header-encrypted file
        let f4_path = r"C:\Test\FolderV4".to_string();
        let f4_slug = folder_slug(&f4_path);
        let f4_q = sealed_d.join(format!("{f4_slug}.q"));
        fs::create_dir_all(&f4_q).unwrap();
        let f4_key = [0x44u8; 32];
        let c4 = AesStreamCipher::new(&f4_key).unwrap();
        let mut hdr_part = b"HDR!".to_vec();
        let t4 = c4.seal_in_place(&xor_chunk_nonce(&base_n, 0), &0u32.to_le_bytes(), &mut hdr_part).unwrap();
        let mut blob4 = hdr_part.clone();
        blob4.extend_from_slice(b"-TAIL");
        fs::write(f4_q.join("0.b"), &blob4).unwrap();
        let mut m4 = Vec::new();
        m4.extend_from_slice(&base_n);
        m4.extend_from_slice(&0u32.to_le_bytes());
        m4.extend_from_slice(&1u32.to_le_bytes());
        m4.extend_from_slice(&0u32.to_le_bytes());
        m4.extend_from_slice(&(b"doc.bin".len() as u16).to_le_bytes());
        m4.extend_from_slice(b"doc.bin");
        m4.extend_from_slice(&9u64.to_le_bytes());
        m4.extend_from_slice(&4u32.to_le_bytes());
        m4.extend_from_slice(&t4);
        let (mn4, mct4) = aes_gcm_seal(&f4_key, b"FLKS4", &m4).unwrap();
        let mlen4 = (mct4.len() as u32) ^ v2_len_mask(&f4_key, &mn4);
        let mut b4 = wrap_v3_test(&audit_pub, &salt, &f4_key).to_vec();
        b4.extend_from_slice(b"FLKV4");
        b4.extend_from_slice(&mn4);
        b4.extend_from_slice(&mlen4.to_le_bytes());
        b4.extend_from_slice(&mct4);
        let b4_p = sealed_d.join(format!("{f4_slug}.dat"));
        fs::write(&b4_p, &b4).unwrap();
        session.sealed_folders.push(SealedFolderEntry {
            id: 3,
            folder_path: f4_path,
            blob_path: b4_p.to_string_lossy().into_owned(),
            folder_key: f4_key,
            file_count: 1,
            total_bytes: 9,
            is_sealed: true,
        });

        // 4) Standalone FLKFILE1
        let sf_path = r"C:\Test\note.txt".to_string();
        let sf_key = [0x77u8; 32];
        let csf = AesStreamCipher::new(&sf_key).unwrap();
        let mut sf_meta = Vec::new();
        sf_meta.extend_from_slice(&base_n);
        sf_meta.extend_from_slice(&11u64.to_le_bytes());
        sf_meta.extend_from_slice(&(sf_path.len() as u16).to_le_bytes());
        sf_meta.extend_from_slice(sf_path.as_bytes());
        let (sf_mn, sf_mct) = aes_gcm_seal(&sf_key, b"FLKFILE1", &sf_meta).unwrap();
        let sf_mlen = (sf_mct.len() as u32) ^ v2_len_mask(&sf_key, &sf_mn);
        let mut sf_ct = b"secret note".to_vec();
        let sf_n0 = xor_chunk_nonce(&base_n, 0);
        let sf_t0 = csf.seal_in_place(&sf_n0, &0u64.to_le_bytes(), &mut sf_ct).unwrap();
        let mut fdat = wrap_v3_test(&audit_pub, &salt, &sf_key).to_vec();
        fdat.extend_from_slice(b"FLKFILE1");
        fdat.extend_from_slice(&sf_mn);
        fdat.extend_from_slice(&sf_mlen.to_le_bytes());
        fdat.extend_from_slice(&sf_mct);
        fdat.extend_from_slice(&sf_n0);
        fdat.extend_from_slice(&sf_ct);
        fdat.extend_from_slice(&sf_t0);
        let fdat_p = sealed_d.join(format!("{}.fdat", file_slug(&sf_path)));
        fs::write(&fdat_p, &fdat).unwrap();
        session.sealed_files.push(SealedFileEntry {
            id: 4,
            file_path: sf_path,
            blob_path: fdat_p.to_string_lossy().into_owned(),
            file_key: sf_key,
            file_bytes: 11,
            is_sealed: true,
        });

        // 4b) V3+V2 streaming folder
        let f2_path = r"C:\Test\FolderV2".to_string();
        let f2_slug = folder_slug(&f2_path);
        let f2_key = [0x22u8; 32];
        let c2 = AesStreamCipher::new(&f2_key).unwrap();
        let mut v2_meta = Vec::new();
        v2_meta.extend_from_slice(&0u32.to_le_bytes());
        v2_meta.extend_from_slice(&1u32.to_le_bytes());
        v2_meta.extend_from_slice(&(b"v2.txt".len() as u16).to_le_bytes());
        v2_meta.extend_from_slice(b"v2.txt");
        v2_meta.extend_from_slice(&8u64.to_le_bytes());
        let (v2_n0, v2_mct) = aes_gcm_seal(&f2_key, b"FLKS2", &v2_meta).unwrap();
        let v2_mlen = (v2_mct.len() as u32) ^ v2_len_mask(&f2_key, &v2_n0);
        let mut v2_ct = b"v2stream".to_vec();
        let v2_cn = [0x23u8; 12];
        let v2_t = c2.seal_in_place(&v2_cn, &0u64.to_le_bytes(), &mut v2_ct).unwrap();
        let mut b2 = wrap_v3_test(&audit_pub, &salt, &f2_key).to_vec();
        b2.extend_from_slice(&v2_n0);
        b2.extend_from_slice(&v2_mlen.to_le_bytes());
        b2.extend_from_slice(&v2_mct);
        b2.extend_from_slice(&v2_cn);
        b2.extend_from_slice(&v2_ct);
        b2.extend_from_slice(&v2_t);
        let b2_p = sealed_d.join(format!("{f2_slug}.dat"));
        fs::write(&b2_p, &b2).unwrap();
        session.sealed_folders.push(SealedFolderEntry {
            id: 5,
            folder_path: f2_path,
            blob_path: b2_p.to_string_lossy().into_owned(),
            folder_key: f2_key,
            file_count: 1,
            total_bytes: 8,
            is_sealed: true,
        });

        // 4c) V1 legacy monolithic folder
        let f1_path = r"C:\Test\FolderV1".to_string();
        let f1_slug = folder_slug(&f1_path);
        let f1_key = [0x11u8; 32];
        let mut v1_plain = Vec::new();
        v1_plain.extend_from_slice(&0u32.to_le_bytes());
        v1_plain.extend_from_slice(&1u32.to_le_bytes());
        v1_plain.extend_from_slice(&(b"old.txt".len() as u16).to_le_bytes());
        v1_plain.extend_from_slice(b"old.txt");
        v1_plain.extend_from_slice(&6u64.to_le_bytes());
        v1_plain.extend_from_slice(b"legacy");
        let (v1_n0, v1_ct) = aes_gcm_seal(&f1_key, f1_path.as_bytes(), &v1_plain).unwrap();
        let mut b1 = v1_n0.to_vec();
        b1.extend_from_slice(&v1_ct);
        let b1_p = sealed_d.join(format!("{f1_slug}.dat"));
        fs::write(&b1_p, &b1).unwrap();
        session.sealed_folders.push(SealedFolderEntry {
            id: 6,
            folder_path: f1_path,
            blob_path: b1_p.to_string_lossy().into_owned(),
            folder_key: f1_key,
            file_count: 1,
            total_bytes: 6,
            is_sealed: true,
        });

        // 5) Stage file + verify
        fs::write(extra_d.join(".~flk_ab.stage"), b"staged").unwrap();

        let vsum = cmd_verify_or_restore(&session, &sealed_d, None);
        assert_eq!(vsum.ok, 6, "verify errors: {:?}", vsum.errors);
        assert_eq!(vsum.failed, 0);

        let rsum = cmd_verify_or_restore(&session, &sealed_d, Some(&out_d));
        assert_eq!(rsum.ok, 6, "restore errors: {:?}", rsum.errors);
        assert_eq!(rsum.failed, 0);

        assert_eq!(
            fs::read(out_d.join("folders").join(format!("{f6_slug}_FolderV6")).join("sub").join("a.txt")).unwrap(),
            b"hello v6 shard!"
        );
        assert_eq!(
            fs::read(out_d.join("folders").join(format!("{f6_slug}_FolderV6")).join("big.bin")).unwrap(),
            b"big v6 payload"
        );
        assert_eq!(
            fs::read(out_d.join("folders").join(format!("{f6_slug}_FolderV6")).join("sub").join("cache").join("cache.bin")).unwrap(),
            b"cached"
        );
        assert_eq!(
            fs::read(out_d.join("folders").join(format!("{f5_slug}_FolderV5")).join("photo.png")).unwrap(),
            b"PNGDATA"
        );
        assert_eq!(
            fs::read(out_d.join("folders").join(format!("{f4_slug}_FolderV4")).join("doc.bin")).unwrap(),
            b"HDR!-TAIL"
        );
        assert_eq!(fs::read(out_d.join("files").join("note.txt")).unwrap(), b"secret note");
        assert_eq!(
            fs::read(out_d.join("folders").join(format!("{f2_slug}_FolderV2")).join("v2.txt")).unwrap(),
            b"v2stream"
        );
        assert_eq!(
            fs::read(out_d.join("folders").join(format!("{f1_slug}_FolderV1")).join("old.txt")).unwrap(),
            b"legacy"
        );

        // Sources must still exist untouched!
        assert!(b6_p.exists() && b5_p.exists() && b4_p.exists() && b2_p.exists() && b1_p.exists() && fdat_p.exists());
        assert_eq!(fs::read(f4_q.join("0.b")).unwrap(), blob4);

        // Tamper one byte of V6 shard and confirm verify catches it cleanly.
        let mut s0_bad = fs::read(f6_q.join("sh").join("0.s")).unwrap();
        s0_bad[15] ^= 0x01;
        fs::write(f6_q.join("sh").join("0.s"), &s0_bad).unwrap();
        let tsum = cmd_verify_or_restore(&session, &sealed_d, None);
        assert_eq!(tsum.ok, 5);
        assert_eq!(tsum.failed, 1);

        // Salvage rejects decoy session
        let decoy = match unlock_container_readonly(&vault_p, b"decoy-pass-456", 8192).unwrap() {
            UnlockOutcome::Opened(s) => s,
            _ => panic!("expected decoy open"),
        };
        let sal_out = root.join("salvage_out");
        assert!(cmd_salvage_v5(&decoy, &sealed_d, &[extra_d.clone()], &sal_out).is_err());

        // Salvage succeeds on MAIN even when .dat and caches.hc exist
        let ssum = cmd_salvage_v5(&session, &sealed_d, &[extra_d], &sal_out).unwrap();
        assert_eq!(ssum.failed, 0);
        assert!(sal_out.join("salvage").join(&f5_slug).join("tree").join("photo.png").is_file());
        assert!(sal_out.join("salvage").join(&f6_slug).join("hc").join("0").join("cache.bin").is_file());
        assert!(sal_out.join("salvage").join("stage").join(".~flk_ab.stage").is_file());

        // Restore with tampered V6 shard MUST leave zero final file or .partial debris behind.
        let bad_out = root.join("bad_out");
        let bad_rsum = cmd_verify_or_restore(&session, &sealed_d, Some(&bad_out));
        assert_eq!(bad_rsum.failed, 1);
        let bad_f6 = bad_out.join("folders").join(format!("{f6_slug}_FolderV6"));
        assert!(!bad_f6.join("sub").join("a.txt").exists());
        if let Ok(rd) = fs::read_dir(bad_f6.join("sub")) {
            assert_eq!(rd.count(), 0, "no .partial file may remain after failed decrypt");
        }

        // Negative verify checks: truncated V4 .b, incomplete V5 tree, missing hc\0.
        let orig_s0 = s0_bytes.clone();
        fs::write(f6_q.join("sh").join("0.s"), &orig_s0).unwrap();
        // 1) Truncate V4 tail by 1 byte -> verify must fail
        fs::write(f4_q.join("0.b"), &blob4[..blob4.len() - 1]).unwrap();
        let v_v4 = cmd_verify_or_restore(&session, &sealed_d, None);
        assert_eq!(v_v4.failed, 1, "truncated V4 tail must fail verify");
        fs::write(f4_q.join("0.b"), &blob4).unwrap();
        // 2) Delete V5 tree file -> verify must fail
        fs::remove_file(f5_q.join("tree").join("photo.png")).unwrap();
        let v_v5 = cmd_verify_or_restore(&session, &sealed_d, None);
        assert_eq!(v_v5.failed, 1, "incomplete V5 tree must fail verify");
        fs::write(f5_q.join("tree").join("photo.png"), b"PNGDATA").unwrap();
        // 3) Rename hc\0 -> verify must fail (missing hybrid cache dir)
        fs::rename(f6_q.join("hc").join("0"), f6_q.join("hc").join("0_gone")).unwrap();
        let v_hc = cmd_verify_or_restore(&session, &sealed_d, None);
        assert_eq!(v_hc.failed, 1, "missing hc/0 must fail verify");
        fs::rename(f6_q.join("hc").join("0_gone"), f6_q.join("hc").join("0")).unwrap();

        // Real non-recursive DENY ACL test on .q: origin.bin, caches.hc, tree, and hc are STILL salvaged,
        // while ACL-denied read_dir(.q) is explicitly reported as a failure!
        fs::write(f5_q.join("origin.bin"), b"orig-marker").unwrap();
        let deny_status = std::process::Command::new("icacls")
            .arg(&f5_q)
            .args(["/deny", "*S-1-1-0:(RX,D)"])
            .status()
            .unwrap();
        assert!(deny_status.success());
        let sal_acl = root.join("salvage_acl");
        let acl_sum = cmd_salvage_v5(&session, &sealed_d, &[], &sal_acl).unwrap();
        let _ = std::process::Command::new("icacls")
            .arg(&f5_q)
            .args(["/remove:d", "*S-1-1-0"])
            .status();
        assert!(acl_sum.failed >= 1, "ACL-denied read_dir(.q) must count as failure");
        assert!(sal_acl.join("salvage").join(&f5_slug).join("tree").join("photo.png").is_file());
        assert!(sal_acl.join("salvage").join(&f5_slug).join("meta").join("origin.bin").is_file());
        assert!(sal_acl.join("salvage").join(&f6_slug).join("meta").join("caches.hc").is_file());
        assert!(sal_acl.join("salvage").join(&f6_slug).join("hc").join("0").join("cache.bin").is_file());

        // Also confirm vault.dat was NEVER modified across all operations!
        assert_eq!(before_bytes, fs::read(&vault_p).unwrap());

        volatile_zero(&mut f6_key);
        volatile_zero(&mut f5_key);
        volatile_zero(&mut base_n);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_out_dir_blocks_overlap() {
        let root = tmp_dir("overlap");
        let vault = root.join("vault.dat");
        let sealed = root.join("sealed");
        let out_inside = root.join("out_inside");
        let out_ok = std::env::temp_dir().join(format!("flock_recover_ok_{}", std::process::id()));
        assert!(validate_out_dir(&out_inside, &vault, &sealed, &[]).is_err());
        assert!(validate_out_dir(&sealed.join("sub"), &vault, &sealed, &[]).is_err());
        assert!(validate_out_dir(&out_ok, &vault, &sealed, &[]).is_ok());
        let _ = fs::remove_dir_all(&root);
    }
}
