use crate::shield::app_guard::{apply_deny_execute, query_deny_execute, remove_deny_execute};
use crate::shield::domain_hash::to_hex;
use crate::shield::live_guard::{decode_hex, is_safe_exe_restore_path};
use crate::shield::notif_guard::{
    apply_notif_mute, read_notif_setting_snapshot, restore_notif_setting, NotifSettingSnapshot,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceState {
    Unlocked,
    Locked,
    Drifted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    pub kind: String,
    pub key: String,
    pub prior: String,
}

impl JournalEntry {
    pub fn serialize_line(&self) -> String {
        format!(
            "J|{}|{}|{}",
            to_hex(self.kind.as_bytes()),
            to_hex(self.key.as_bytes()),
            to_hex(self.prior.as_bytes()),
        )
    }

    pub fn parse_line(line: &str) -> Option<Self> {
        let rest = line.strip_prefix("J|")?;
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 3 {
            return None;
        }
        let kind = String::from_utf8(decode_hex(parts[0])?).ok()?;
        let key = String::from_utf8(decode_hex(parts[1])?).ok()?;
        let prior = String::from_utf8(decode_hex(parts[2])?).ok()?;
        Some(Self { kind, key, prior })
    }
}

/// Crash-safe prior-state journal flushed atomically (temp + `sync_all` + rename) *before*
/// each resource mutates OS state. Preserves the first recorded prior value on relock/retry so
/// retrying a partial lock can never overwrite the user's true pre-lock setting.
pub struct Journal {
    path: Option<PathBuf>,
    entries: Vec<JournalEntry>,
}

impl Journal {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            entries: Vec::new(),
        }
    }

    pub fn with_path(path: PathBuf) -> Self {
        let entries = fs::read_to_string(&path)
            .ok()
            .map(|raw| {
                raw.lines()
                    .filter_map(JournalEntry::parse_line)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Self {
            path: Some(path),
            entries,
        }
    }

    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    pub fn get(&self, kind: &str, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.kind == kind && e.key.eq_ignore_ascii_case(key))
            .map(|e| e.prior.as_str())
    }

    /// Records the original prior value only once (never clobbers on retry) and flushes to disk
    /// when a journal path is attached.
    pub fn record_before_apply(
        &mut self,
        kind: &str,
        key: &str,
        prior: &str,
    ) -> Result<(), String> {
        if self.get(kind, key).is_some() {
            return Ok(());
        }
        self.entries.push(JournalEntry {
            kind: kind.to_string(),
            key: key.to_string(),
            prior: prior.to_string(),
        });
        self.flush()
    }

    pub fn flush(&self) -> Result<(), String> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("journal mkdir: {e}"))?;
        }
        let mut body = String::with_capacity(self.entries.len() * 96);
        for e in &self.entries {
            body.push_str(&e.serialize_line());
            body.push('\n');
        }
        let tmp = path.with_extension(format!("jtmp.{}", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| format!("journal open tmp: {e}"))?;
            f.write_all(body.as_bytes())
                .map_err(|e| format!("journal write: {e}"))?;
            f.sync_all().map_err(|e| format!("journal sync: {e}"))?;
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("journal commit: {e}"));
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

pub trait Resource {
    fn id(&self) -> String;
    fn observe(&self) -> Result<ResourceState, String>;
    fn apply(&mut self, journal: &mut Journal) -> Result<(), String>;
    fn revert(&mut self, journal: &Journal) -> Result<(), String>;
}

#[derive(Clone, Debug, Default)]
pub struct ReconcileReport {
    pub applied: usize,
    pub already_locked: usize,
    pub reverted: usize,
    pub warnings: Vec<String>,
}

/// Idempotently applies every resource in forward order; skips resources already in `Locked`.
/// Errors are collected without aborting remaining lock layers (fail-closed bias).
pub fn apply_all(resources: &mut [Box<dyn Resource>], journal: &mut Journal) -> ReconcileReport {
    let mut rep = ReconcileReport::default();
    for res in resources.iter_mut() {
        match res.observe() {
            Ok(ResourceState::Locked) => {
                rep.already_locked += 1;
            }
            Ok(ResourceState::Unlocked) | Ok(ResourceState::Drifted) | Err(_) => {
                match res.apply(journal) {
                    Ok(()) => rep.applied += 1,
                    Err(e) => rep.warnings.push(format!("{}: {e}", res.id())),
                }
            }
        }
    }
    rep
}

/// Reverts every resource in exact reverse order using prior snapshots from `journal`.
/// Best-effort full unwind: collects warnings without stopping on the first failure.
pub fn revert_all(resources: &mut [Box<dyn Resource>], journal: &Journal) -> ReconcileReport {
    let mut rep = ReconcileReport::default();
    for res in resources.iter_mut().rev() {
        match res.revert(journal) {
            Ok(()) => rep.reverted += 1,
            Err(e) => rep.warnings.push(format!("{}: {e}", res.id())),
        }
    }
    rep
}

pub struct NotifSettingResource {
    pub root_subkey: String,
    pub aumid: String,
}

impl NotifSettingResource {
    pub const KIND: &'static str = "notif";

    fn journal_key(&self) -> String {
        format!("{}::{}", self.root_subkey, self.aumid)
    }
}

impl Resource for NotifSettingResource {
    fn id(&self) -> String {
        format!("notif:{}", self.aumid)
    }

    fn observe(&self) -> Result<ResourceState, String> {
        let snap = read_notif_setting_snapshot(&self.root_subkey, &self.aumid);
        if snap.key_existed
            && snap.orig_enabled == Some(0)
            && snap.orig_banner == Some(0)
            && snap.orig_action_center == Some(0)
        {
            Ok(ResourceState::Locked)
        } else if snap.key_existed && snap.orig_enabled == Some(0) {
            Ok(ResourceState::Drifted)
        } else {
            Ok(ResourceState::Unlocked)
        }
    }

    fn apply(&mut self, journal: &mut Journal) -> Result<(), String> {
        let snap = read_notif_setting_snapshot(&self.root_subkey, &self.aumid);
        journal.record_before_apply(Self::KIND, &self.journal_key(), &snap.serialize_line())?;
        apply_notif_mute(&self.root_subkey, &self.aumid)
    }

    fn revert(&mut self, journal: &Journal) -> Result<(), String> {
        let Some(raw) = journal.get(Self::KIND, &self.journal_key()) else {
            return Ok(());
        };
        let rest = raw.strip_prefix("NOTIF=").unwrap_or(raw);
        let Some(snap) = NotifSettingSnapshot::parse_line(rest) else {
            return Err("corrupt notif journal snapshot".into());
        };
        restore_notif_setting(&self.root_subkey, &snap)
    }
}

pub struct ExeDenyResource {
    pub exe_path: PathBuf,
}

impl ExeDenyResource {
    pub const KIND: &'static str = "exe_deny";
}

impl Resource for ExeDenyResource {
    fn id(&self) -> String {
        let leaf = self
            .exe_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("exe");
        format!("exe_deny:{leaf}")
    }

    fn observe(&self) -> Result<ResourceState, String> {
        if !self.exe_path.exists() {
            return Ok(ResourceState::Unlocked);
        }
        if query_deny_execute(&self.exe_path) {
            Ok(ResourceState::Locked)
        } else {
            Ok(ResourceState::Unlocked)
        }
    }

    fn apply(&mut self, journal: &mut Journal) -> Result<(), String> {
        if !is_safe_exe_restore_path(&self.exe_path) || !self.exe_path.is_file() {
            return Ok(());
        }
        let key = self.exe_path.to_string_lossy().to_string();
        journal.record_before_apply(Self::KIND, &key, "1")?;
        apply_deny_execute(&self.exe_path)
    }

    fn revert(&mut self, journal: &Journal) -> Result<(), String> {
        let key = self.exe_path.to_string_lossy().to_string();
        if journal.get(Self::KIND, &key).is_none() {
            return Ok(());
        }
        if !is_safe_exe_restore_path(&self.exe_path) {
            return Ok(());
        }
        remove_deny_execute(&self.exe_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shield::app_guard::wide;
    use crate::shield::net_filter::set_reg_dword;
    use std::ptr;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, HKEY, HKEY_CURRENT_USER, KEY_WRITE,
    };

    struct FailResource;
    impl Resource for FailResource {
        fn id(&self) -> String {
            "fail:simulated".into()
        }
        fn observe(&self) -> Result<ResourceState, String> {
            Ok(ResourceState::Unlocked)
        }
        fn apply(&mut self, _journal: &mut Journal) -> Result<(), String> {
            Err("simulated crash mid-apply".into())
        }
        fn revert(&mut self, _journal: &Journal) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn notif_resource_mid_apply_crash_recovery_and_idempotency() {
        let base = format!(r"Software\FLOCK_ReconcilerTest_{}", std::process::id());
        let app_a = "TestAppA!Main";
        let app_b = "TestAppB!Fresh";
        let full_a = format!(r"{base}\{app_a}");
        let full_b = format!(r"{base}\{app_b}");
        unsafe {
            let mut hk: HKEY = ptr::null_mut();
            assert_eq!(
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    wide(&full_a).as_ptr(),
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

        let j_path = std::env::temp_dir().join(format!("flock_journal_test_{}.jnl", std::process::id()));
        let _ = fs::remove_file(&j_path);

        // 1. Apply A, simulate mid-apply failure, then apply B; verify idempotency on second run.
        let mut journal = Journal::with_path(j_path.clone());
        let mut res_list: Vec<Box<dyn Resource>> = vec![
            Box::new(NotifSettingResource { root_subkey: base.clone(), aumid: app_a.into() }),
            Box::new(FailResource),
            Box::new(NotifSettingResource { root_subkey: base.clone(), aumid: app_b.into() }),
        ];
        let rep1 = apply_all(&mut res_list, &mut journal);
        assert_eq!(rep1.applied, 2);
        assert_eq!(rep1.warnings.len(), 1);
        assert!(j_path.is_file(), "journal must be flushed atomically to disk");

        let rep2 = apply_all(&mut res_list, &mut journal);
        assert_eq!(rep2.already_locked, 2, "second apply must skip already-locked resources");
        assert_eq!(rep2.applied, 0);

        // 2. Simulate hard restart: reload a brand-new Journal from disk and revert in reverse order.
        let reloaded = Journal::with_path(j_path.clone());
        let mut revert_list: Vec<Box<dyn Resource>> = vec![
            Box::new(NotifSettingResource { root_subkey: base.clone(), aumid: app_a.into() }),
            Box::new(NotifSettingResource { root_subkey: base.clone(), aumid: app_b.into() }),
        ];
        let rev = revert_all(&mut revert_list, &reloaded);
        assert_eq!(rev.reverted, 2);
        assert!(rev.warnings.is_empty());

        let snap_a = read_notif_setting_snapshot(&base, app_a);
        let snap_b = read_notif_setting_snapshot(&base, app_b);
        assert!(snap_a.key_existed);
        assert_eq!(snap_a.orig_enabled, Some(1), "prior Enabled=1 must not be clobbered on retry");
        assert_eq!(snap_a.orig_banner, None);
        assert_eq!(snap_a.orig_action_center, Some(1));
        assert!(!snap_b.key_existed, "fresh key created during lock must be removed on revert");

        let _ = fs::remove_file(&j_path);
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&full_a).as_ptr());
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&full_b).as_ptr());
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&base).as_ptr());
        }
    }

    #[test]
    fn exe_deny_resource_roundtrip_and_idempotency() {
        let tmp = std::env::temp_dir().join(format!("flock_reconcile_exe_{}.exe", std::process::id()));
        fs::write(&tmp, b"mz-dummy").unwrap();
        let mut journal = Journal::in_memory();
        let mut res_list: Vec<Box<dyn Resource>> = vec![Box::new(ExeDenyResource { exe_path: tmp.clone() })];
        assert_eq!(res_list[0].observe().unwrap(), ResourceState::Unlocked);
        let r1 = apply_all(&mut res_list, &mut journal);
        assert_eq!(r1.applied, 1);
        assert_eq!(res_list[0].observe().unwrap(), ResourceState::Locked);
        let r2 = apply_all(&mut res_list, &mut journal);
        assert_eq!(r2.already_locked, 1);
        let rv = revert_all(&mut res_list, &journal);
        assert_eq!(rv.reverted, 1);
        assert_eq!(res_list[0].observe().unwrap(), ResourceState::Unlocked);
        assert_eq!(fs::read(&tmp).unwrap(), b"mz-dummy");
        let _ = fs::remove_file(&tmp);
    }
}
