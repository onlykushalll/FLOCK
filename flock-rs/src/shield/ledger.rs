use crate::shield::app_guard::{
    apply_deny_execute, is_reparse_point, query_deny_execute, remove_deny_execute,
    restore_ifeo_debugger, set_ifeo_debugger, unsafe_to_ifeo_basename, wide,
};
use crate::shield::domain_hash::to_hex;
use crate::shield::live_guard::{
    decode_hex, is_allowed_ff_policy_path, is_flock_ff_policy_content, is_safe_exe_restore_path,
};
use crate::shield::net_filter::{
    cleanup_empty_policy_roots, is_allowed_policy_value, query_reg_dword, query_reg_sz,
    set_reg_dword, set_reg_sz, CHROMIUM_ROOT_POLICIES, DNSCACHE_REG_PATH,
    DNSCLIENT_POLICY_REG_PATH, WINHTTP_POLICY_REG_PATH,
};
use crate::shield::notif_guard::{
    apply_notif_mute, is_notif_key_flock_marked, is_safe_aumid, read_notif_setting_snapshot,
    restore_notif_setting, NOTIF_SETTINGS_SUBKEY,
};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE,
};

const LEDGER_HEADER: &str = "FLOCK_LEDGER_V1";
const IFEO_BASE: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegHive {
    Hkcu,
    Hklm,
}

impl RegHive {
    fn raw(self) -> HKEY {
        match self {
            RegHive::Hkcu => HKEY_CURRENT_USER,
            RegHive::Hklm => HKEY_LOCAL_MACHINE,
        }
    }

    fn tag(self) -> &'static str {
        match self {
            RegHive::Hkcu => "HKCU",
            RegHive::Hklm => "HKLM",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "HKCU" => Some(RegHive::Hkcu),
            "HKLM" => Some(RegHive::Hklm),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerVal {
    Missing,
    Dword(u32),
    Sz(String),
    Bool(bool),
}

impl LedgerVal {
    fn encode(&self) -> String {
        match self {
            LedgerVal::Missing => "M".into(),
            LedgerVal::Dword(v) => format!("D:{v}"),
            LedgerVal::Sz(s) => format!("S:{}", to_hex(s.as_bytes())),
            LedgerVal::Bool(b) => if *b { "B:1" } else { "B:0" }.into(),
        }
    }

    fn decode(s: &str) -> Option<Self> {
        if s == "M" {
            return Some(LedgerVal::Missing);
        }
        if let Some(d) = s.strip_prefix("D:") {
            return d.parse::<u32>().ok().map(LedgerVal::Dword);
        }
        if let Some(h) = s.strip_prefix("S:") {
            let bytes = decode_hex(h)?;
            return String::from_utf8(bytes).ok().map(LedgerVal::Sz);
        }
        match s {
            "B:1" => Some(LedgerVal::Bool(true)),
            "B:0" => Some(LedgerVal::Bool(false)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum LedgerTarget {
    RegVal { hive: RegHive, subkey: String, name: String },
    IfeoDebugger { exe_basename: String },
    NotifMute { aumid: String },
    ExeDeny { path: PathBuf },
    FileCreated { path: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerEntry {
    pub target: LedgerTarget,
    pub prior: LedgerVal,
    pub written: LedgerVal,
}

impl LedgerEntry {
    fn serialize(&self) -> String {
        let p = self.prior.encode();
        let w = self.written.encode();
        match &self.target {
            LedgerTarget::RegVal { hive, subkey, name } => format!(
                "L|R|{}|{}|{}|{p}|{w}",
                hive.tag(),
                to_hex(subkey.as_bytes()),
                to_hex(name.as_bytes())
            ),
            LedgerTarget::IfeoDebugger { exe_basename } => {
                format!("L|I|{}|{p}|{w}", to_hex(exe_basename.as_bytes()))
            }
            LedgerTarget::NotifMute { aumid } => {
                format!("L|N|{}|{p}|{w}", to_hex(aumid.as_bytes()))
            }
            LedgerTarget::ExeDeny { path } => {
                format!("L|E|{}|{p}|{w}", to_hex(path.to_string_lossy().as_bytes()))
            }
            LedgerTarget::FileCreated { path } => {
                format!("L|F|{}|{p}|{w}", to_hex(path.to_string_lossy().as_bytes()))
            }
        }
    }

    #[cfg(test)]
    fn parse_unchecked(line: &str) -> Option<Self> {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() == 7 && parts[0] == "L" && parts[1] == "R" {
            let hive = RegHive::parse(parts[2])?;
            let subkey = String::from_utf8(decode_hex(parts[3])?).ok()?;
            let name = String::from_utf8(decode_hex(parts[4])?).ok()?;
            let prior = LedgerVal::decode(parts[5])?;
            let written = LedgerVal::decode(parts[6])?;
            return Some(Self {
                target: LedgerTarget::RegVal { hive, subkey, name },
                prior,
                written,
            });
        }
        Self::parse(line)
    }

    fn parse(line: &str) -> Option<Self> {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.first() != Some(&"L") {
            return None;
        }
        match parts.get(1).copied()? {
            "R" if parts.len() == 7 => {
                let hive = RegHive::parse(parts[2])?;
                let subkey = String::from_utf8(decode_hex(parts[3])?).ok()?;
                let name = String::from_utf8(decode_hex(parts[4])?).ok()?;
                let prior = LedgerVal::decode(parts[5])?;
                let written = LedgerVal::decode(parts[6])?;
                if !is_allowed_ledger_reg_target(hive, &subkey, &name) {
                    return None;
                }
                Some(Self { target: LedgerTarget::RegVal { hive, subkey, name }, prior, written })
            }
            "I" if parts.len() == 5 => {
                let bn = String::from_utf8(decode_hex(parts[2])?).ok()?;
                if unsafe_to_ifeo_basename(&bn) || bn.contains(['\\', '/', '\0']) {
                    return None;
                }
                // Never restore arbitrary IFEO Debugger command strings from disk (no HKLM EoP).
                let written = LedgerVal::decode(parts[4])?;
                Some(Self {
                    target: LedgerTarget::IfeoDebugger { exe_basename: bn },
                    prior: LedgerVal::Missing,
                    written,
                })
            }
            "N" if parts.len() == 5 => {
                let aumid = String::from_utf8(decode_hex(parts[2])?).ok()?;
                if !is_safe_aumid(&aumid) {
                    return None;
                }
                let prior = LedgerVal::decode(parts[3])?;
                let written = LedgerVal::decode(parts[4])?;
                Some(Self { target: LedgerTarget::NotifMute { aumid }, prior, written })
            }
            "E" if parts.len() == 5 => {
                let path = PathBuf::from(String::from_utf8(decode_hex(parts[2])?).ok()?);
                if !is_safe_exe_restore_path(&path) {
                    return None;
                }
                let prior = LedgerVal::decode(parts[3])?;
                let written = LedgerVal::decode(parts[4])?;
                Some(Self { target: LedgerTarget::ExeDeny { path }, prior, written })
            }
            "F" if parts.len() == 5 => {
                let path = PathBuf::from(String::from_utf8(decode_hex(parts[2])?).ok()?);
                if !is_allowed_ff_policy_path(&path) {
                    return None;
                }
                let prior = LedgerVal::decode(parts[3])?;
                let written = LedgerVal::decode(parts[4])?;
                Some(Self { target: LedgerTarget::FileCreated { path }, prior, written })
            }
            _ => None,
        }
    }
}

fn is_allowed_ledger_reg_target(hive: RegHive, subkey: &str, name: &str) -> bool {
    match hive {
        RegHive::Hklm => is_allowed_policy_value(subkey, name),
        RegHive::Hkcu => false,
    }
}

fn read_reg_val(hive: RegHive, subkey: &str, name: &str) -> LedgerVal {
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(hive.raw(), wide(subkey).as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return LedgerVal::Missing;
        }
        let val = if let Some(d) = query_reg_dword(hk, name) {
            LedgerVal::Dword(d)
        } else if let Some(s) = query_reg_sz(hk, name) {
            LedgerVal::Sz(s)
        } else {
            LedgerVal::Missing
        };
        RegCloseKey(hk);
        val
    }
}

fn write_reg_val(hive: RegHive, subkey: &str, name: &str, val: &LedgerVal) -> Result<(), String> {
    unsafe {
        if matches!(val, LedgerVal::Missing) {
            let mut hk: HKEY = ptr::null_mut();
            let rc = RegOpenKeyExW(hive.raw(), wide(subkey).as_ptr(), 0, KEY_READ | KEY_WRITE, &mut hk);
            if rc == 2 {
                return Ok(());
            }
            if rc != 0 {
                return Err(format!("open {subkey} err {rc}"));
            }
            let drc = RegDeleteValueW(hk, wide(name).as_ptr());
            if drc != 0 && drc != 2 {
                RegCloseKey(hk);
                return Err(format!("delete {subkey}\\{name} err {drc}"));
            }
            let mut nbuf = [0u16; 64];
            let mut nlen = nbuf.len() as u32;
            let has_vals = RegEnumValueW(hk, 0, nbuf.as_mut_ptr(), &mut nlen, ptr::null(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) != ERROR_NO_MORE_ITEMS;
            let mut kbuf = [0u16; 64];
            let mut klen = kbuf.len() as u32;
            let has_subs = RegEnumKeyExW(hk, 0, kbuf.as_mut_ptr(), &mut klen, ptr::null(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) != ERROR_NO_MORE_ITEMS;
            RegCloseKey(hk);
            if !has_vals && !has_subs && hive == RegHive::Hkcu {
                let _ = RegDeleteKeyW(hive.raw(), wide(subkey).as_ptr());
            }
            return Ok(());
        }
        let mut hk: HKEY = ptr::null_mut();
        let rc = RegCreateKeyExW(hive.raw(), wide(subkey).as_ptr(), 0, ptr::null(), 0, KEY_WRITE, ptr::null(), &mut hk, ptr::null_mut());
        if rc != 0 {
            return Err(format!("create {subkey} err {rc}"));
        }
        let res = match val {
            LedgerVal::Dword(d) => set_reg_dword(hk, name, *d).map_err(|e| format!("set dword {name} err {e}")),
            LedgerVal::Sz(s) => set_reg_sz(hk, name, s).map_err(|e| format!("set sz {name} err {e}")),
            _ => Err("unsupported ledger reg val".into()),
        };
        RegCloseKey(hk);
        res
    }
}

fn read_ifeo_debugger(bn: &str) -> LedgerVal {
    let sub = format!(r"{IFEO_BASE}\{bn}");
    read_reg_val(RegHive::Hklm, &sub, "Debugger")
}

#[derive(Clone, Debug, Default)]
pub struct LedgerRevertReport {
    pub reverted: usize,
    pub already_clean: usize,
    pub preserved_user_edits: usize,
    pub handled_targets: HashSet<LedgerTarget>,
    pub errors: Vec<String>,
}

/// Persistent `{target, prior, written}` undo ledger implementing:
/// - **Flush-before-mutate:** every entry is durably written (`sync_all` + atomic rename) before OS mutation.
/// - **First-writer-wins:** retrying/re-locking never overwrites an existing entry's `prior`.
/// - **Compare-before-restore:** restores `prior` only when live `current == written` (preserving
///   user/admin edits made while locked) and removes the entry only after read-back verifies `after == prior`.
/// - **Invariant:** unlocked state means an empty ledger (file deleted).
pub struct Ledger {
    path: Option<PathBuf>,
    entries: Vec<LedgerEntry>,
    #[cfg(test)]
    allow_unchecked_reg: bool,
}

impl Ledger {
    pub fn open(path: PathBuf) -> Self {
        let entries = if !is_reparse_point(&path) {
            fs::read_to_string(&path)
                .ok()
                .map(|raw| raw.lines().filter_map(LedgerEntry::parse).collect::<Vec<_>>())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Self {
            path: Some(path),
            entries,
            #[cfg(test)]
            allow_unchecked_reg: false,
        }
    }

    pub fn entry_count_on_disk(path: &Path) -> usize {
        if !path.is_file() || is_reparse_point(path) {
            return 0;
        }
        fs::read_to_string(path)
            .ok()
            .map(|raw| raw.lines().filter(|l| l.starts_with("L|")).count())
            .unwrap_or(0)
    }

    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    fn flush(&self) -> Result<(), String> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        if self.entries.is_empty() {
            let _ = fs::remove_file(path);
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            if is_reparse_point(parent) {
                return Err("refused reparse ledger parent dir".into());
            }
            fs::create_dir_all(parent).map_err(|e| format!("ledger mkdir: {e}"))?;
        }
        let mut buf = String::with_capacity(32 + self.entries.len() * 128);
        buf.push_str(LEDGER_HEADER);
        buf.push('\n');
        for e in &self.entries {
            buf.push_str(&e.serialize());
            buf.push('\n');
        }
        let tmp = path.with_extension(format!("ltmp.{}", std::process::id()));
        if is_reparse_point(&tmp) {
            return Err("refused reparse ledger tmp".into());
        }
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| format!("ledger tmp open: {e}"))?;
            f.write_all(buf.as_bytes()).map_err(|e| format!("ledger write: {e}"))?;
            f.sync_all().map_err(|e| format!("ledger sync: {e}"))?;
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("ledger commit: {e}"));
        }
        Ok(())
    }

    fn record_entry(&mut self, target: LedgerTarget, prior: LedgerVal, written: LedgerVal) -> Result<(), String> {
        if self.entries.iter().any(|e| e.target == target) {
            return Ok(());
        }
        self.entries.push(LedgerEntry { target, prior, written });
        self.flush()
    }

    pub fn apply_reg_val(
        &mut self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        written: LedgerVal,
    ) -> Result<(), String> {
        #[cfg(test)]
        let allowed = self.allow_unchecked_reg || is_allowed_ledger_reg_target(hive, subkey, name);
        #[cfg(not(test))]
        let allowed = is_allowed_ledger_reg_target(hive, subkey, name);
        if !allowed {
            return Err(format!("rejected non-allowlisted ledger reg target {subkey}\\{name}"));
        }
        let target = LedgerTarget::RegVal {
            hive,
            subkey: subkey.to_string(),
            name: name.to_string(),
        };
        if !self.entries.iter().any(|e| e.target == target) {
            let prior = read_reg_val(hive, subkey, name);
            if matches!(written, LedgerVal::Missing) && matches!(prior, LedgerVal::Missing) {
                return Ok(());
            }
            self.record_entry(target, prior, written.clone())?;
        }
        write_reg_val(hive, subkey, name, &written)
    }

    pub fn apply_autodoh_locked(&mut self) -> Result<(), String> {
        self.apply_reg_val(RegHive::Hklm, DNSCACHE_REG_PATH, "EnableAutoDoh", LedgerVal::Dword(0))
    }

    pub fn apply_os_dns_and_wpad_policies(&mut self) -> Result<(), String> {
        let mut errs = Vec::new();
        for (sub, name, val) in [
            (DNSCLIENT_POLICY_REG_PATH, "DoHPolicy", 1u32),
            (DNSCLIENT_POLICY_REG_PATH, "DisableSmartNameResolution", 1u32),
            (DNSCACHE_REG_PATH, "DisableParallelAandAAAA", 1u32),
            (WINHTTP_POLICY_REG_PATH, "DisableWpad", 1u32),
        ] {
            if let Err(e) = self.apply_reg_val(RegHive::Hklm, sub, name, LedgerVal::Dword(val)) {
                errs.push(e);
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join(" | "))
        }
    }

    pub fn apply_browser_doh_quic_policies(&mut self, proxy_port: Option<u16>) -> Result<(), String> {
        let mut errs = Vec::new();
        for sub in CHROMIUM_ROOT_POLICIES {
            let mut note = |r: Result<(), String>| {
                if let Err(e) = r {
                    errs.push(e);
                }
            };
            note(self.apply_reg_val(RegHive::Hklm, sub, "QuicAllowed", LedgerVal::Dword(0)));
            note(self.apply_reg_val(
                RegHive::Hklm,
                sub,
                "BuiltInDnsClientEnabled",
                LedgerVal::Dword(0),
            ));
            note(self.apply_reg_val(
                RegHive::Hklm,
                sub,
                "EncryptedClientHelloEnabled",
                LedgerVal::Dword(0),
            ));
            note(self.apply_reg_val(
                RegHive::Hklm,
                sub,
                "DnsOverHttpsMode",
                LedgerVal::Sz("off".into()),
            ));
            note(self.apply_reg_val(
                RegHive::Hklm,
                sub,
                "WebRtcIPHandling",
                LedgerVal::Sz("disable_non_proxied_udp".into()),
            ));
            if let Some(port) = proxy_port {
                let json = format!(
                    "{{\"ProxyMode\":\"fixed_servers\",\"ProxyServer\":\"127.0.0.1:{port}\",\"ProxyBypassList\":\"<local>;localhost;127.0.0.1\"}}"
                );
                note(self.apply_reg_val(RegHive::Hklm, sub, "ProxySettings", LedgerVal::Sz(json)));
                for dep in ["ProxyMode", "ProxyServer", "ProxyBypassList"] {
                    note(self.apply_reg_val(RegHive::Hklm, sub, dep, LedgerVal::Missing));
                }
            }
            if sub.contains("Brave") {
                for name in ["TorDisabled", "BraveVPNDisabled", "BraveWalletDisabled"] {
                    note(self.apply_reg_val(RegHive::Hklm, sub, name, LedgerVal::Dword(1)));
                }
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join(" | "))
        }
    }

    pub fn apply_ifeo_debugger(&mut self, exe_basename: &str, debugger_cmd: &str) -> Result<Option<String>, String> {
        if unsafe_to_ifeo_basename(exe_basename) {
            return Err(format!("refused unsafe IFEO target: {exe_basename}"));
        }
        self.record_entry(
            LedgerTarget::IfeoDebugger { exe_basename: exe_basename.to_string() },
            LedgerVal::Missing,
            LedgerVal::Sz(debugger_cmd.to_string()),
        )?;
        set_ifeo_debugger(exe_basename, debugger_cmd)
    }

    pub fn apply_notif_mute(&mut self, aumid: &str) -> Result<(), String> {
        if !is_safe_aumid(aumid) {
            return Err("Rejected unsafe AUMID".into());
        }
        let target = LedgerTarget::NotifMute { aumid: aumid.to_string() };
        let snap = read_notif_setting_snapshot(NOTIF_SETTINGS_SUBKEY, aumid);
        self.record_entry(
            target,
            LedgerVal::Sz(snap.serialize_line()),
            LedgerVal::Bool(true),
        )?;
        apply_notif_mute(NOTIF_SETTINGS_SUBKEY, aumid)
    }

    pub fn apply_exe_deny(&mut self, path: &Path) -> Result<(), String> {
        if !is_safe_exe_restore_path(path) || !path.is_file() {
            return Ok(());
        }
        let prior = LedgerVal::Bool(query_deny_execute(path));
        self.record_entry(
            LedgerTarget::ExeDeny { path: path.to_path_buf() },
            prior,
            LedgerVal::Bool(true),
        )?;
        apply_deny_execute(path)
    }

    pub fn record_file_created(&mut self, path: &Path) -> Result<(), String> {
        if !is_allowed_ff_policy_path(path) {
            return Err("refused non-allowlisted file ledger path".into());
        }
        self.record_entry(
            LedgerTarget::FileCreated { path: path.to_path_buf() },
            LedgerVal::Bool(false),
            LedgerVal::Bool(true),
        )
    }

    pub fn unrecord_if_absent(&mut self, target: &LedgerTarget) {
        self.entries.retain(|e| &e.target != target);
        let _ = self.flush();
    }

    /// Reverts every entry in exact reverse order using compare-before-restore + read-back verify.
    pub fn revert_all(&mut self) -> LedgerRevertReport {
        let mut rep = LedgerRevertReport::default();
        let mut remaining: Vec<LedgerEntry> = Vec::new();
        for entry in self.entries.drain(..).rev() {
            let outcome = revert_single_entry(&entry);
            match outcome {
                RevertOne::Reverted => {
                    rep.reverted += 1;
                    rep.handled_targets.insert(entry.target);
                }
                RevertOne::AlreadyClean => {
                    rep.already_clean += 1;
                    rep.handled_targets.insert(entry.target);
                }
                RevertOne::PreservedUserEdit => {
                    rep.preserved_user_edits += 1;
                    rep.handled_targets.insert(entry.target);
                }
                RevertOne::Failed(msg) => {
                    rep.errors.push(msg);
                    remaining.push(entry);
                }
            }
        }
        remaining.reverse();
        self.entries = remaining;
        if let Err(e) = self.flush() {
            rep.errors.push(e);
        }
        cleanup_empty_policy_roots();
        rep
    }
}

enum RevertOne {
    Reverted,
    AlreadyClean,
    PreservedUserEdit,
    Failed(String),
}

fn revert_single_entry(entry: &LedgerEntry) -> RevertOne {
    match &entry.target {
        LedgerTarget::RegVal { hive, subkey, name } => {
            let cur = read_reg_val(*hive, subkey, name);
            if cur == entry.prior {
                return RevertOne::AlreadyClean;
            }
            if cur != entry.written {
                return RevertOne::PreservedUserEdit;
            }
            if let Err(e) = write_reg_val(*hive, subkey, name, &entry.prior) {
                return RevertOne::Failed(format!("reg {subkey}\\{name}: {e}"));
            }
            let after = read_reg_val(*hive, subkey, name);
            if after != entry.prior {
                return RevertOne::Failed(format!("reg {subkey}\\{name}: read-back mismatch"));
            }
            RevertOne::Reverted
        }
        LedgerTarget::IfeoDebugger { exe_basename } => {
            let cur = read_ifeo_debugger(exe_basename);
            if matches!(cur, LedgerVal::Missing) {
                return RevertOne::AlreadyClean;
            }
            if cur != entry.written {
                return RevertOne::PreservedUserEdit;
            }
            if let Err(e) = restore_ifeo_debugger(exe_basename, None) {
                return RevertOne::Failed(format!("ifeo {exe_basename}: {e}"));
            }
            if !matches!(read_ifeo_debugger(exe_basename), LedgerVal::Missing) {
                return RevertOne::Failed(format!("ifeo {exe_basename}: read-back still set"));
            }
            RevertOne::Reverted
        }
        LedgerTarget::NotifMute { aumid } => {
            if !is_notif_key_flock_marked(NOTIF_SETTINGS_SUBKEY, aumid) {
                return RevertOne::AlreadyClean;
            }
            let snap_res = match &entry.prior {
                LedgerVal::Sz(raw) => {
                    let rest = raw.strip_prefix("NOTIF=").unwrap_or(raw);
                    crate::shield::notif_guard::NotifSettingSnapshot::parse_line(rest)
                }
                _ => None,
            };
            let Some(snap) = snap_res else {
                return RevertOne::Failed(format!("notif {aumid}: corrupt ledger prior"));
            };
            if let Err(e) = restore_notif_setting(NOTIF_SETTINGS_SUBKEY, &snap) {
                return RevertOne::Failed(e);
            }
            if is_notif_key_flock_marked(NOTIF_SETTINGS_SUBKEY, aumid) {
                return RevertOne::Failed(format!("notif {aumid}: FlockMuted still present after restore"));
            }
            RevertOne::Reverted
        }
        LedgerTarget::ExeDeny { path } => {
            if matches!(entry.prior, LedgerVal::Bool(true)) {
                return RevertOne::PreservedUserEdit;
            }
            if !path.exists() || !query_deny_execute(path) {
                return RevertOne::AlreadyClean;
            }
            if let Err(e) = remove_deny_execute(path) {
                return RevertOne::Failed(e);
            }
            if query_deny_execute(path) {
                return RevertOne::Failed(format!("exe deny {}: still denied after restore", path.display()));
            }
            RevertOne::Reverted
        }
        LedgerTarget::FileCreated { path } => {
            if !path.exists() {
                return RevertOne::AlreadyClean;
            }
            if !is_allowed_ff_policy_path(path) || is_reparse_point(path) {
                return RevertOne::PreservedUserEdit;
            }
            let is_ours = fs::read_to_string(path)
                .map(|raw| is_flock_ff_policy_content(&raw))
                .unwrap_or(false);
            if !is_ours {
                return RevertOne::PreservedUserEdit;
            }
            if let Err(e) = fs::remove_file(path) {
                return RevertOne::Failed(format!("remove file {}: {e}", path.display()));
            }
            if path.exists() {
                return RevertOne::Failed(format!("remove file {}: still exists", path.display()));
            }
            RevertOne::Reverted
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(test)]
    fn open_test_ledger(path: PathBuf) -> Ledger {
        let entries = fs::read_to_string(&path)
            .ok()
            .map(|raw| raw.lines().filter_map(LedgerEntry::parse_unchecked).collect::<Vec<_>>())
            .unwrap_or_default();
        Ledger {
            path: Some(path),
            entries,
            allow_unchecked_reg: true,
        }
    }

    #[test]
    fn ledger_kill_points_user_edit_and_mid_recovery_invariants() {
        let root = format!(r"Software\FLOCK_LedgerTest_{}", std::process::id());
        let lpath = std::env::temp_dir().join(format!("flock_ledger_test_{}.txt", std::process::id()));
        let _ = fs::remove_file(&lpath);

        // Baseline: A=Dword(1), B=Dword(0), C=Sz("corp"), D=Missing
        write_reg_val(RegHive::Hkcu, &root, "A", &LedgerVal::Dword(1)).unwrap();
        write_reg_val(RegHive::Hkcu, &root, "B", &LedgerVal::Dword(0)).unwrap();
        write_reg_val(RegHive::Hkcu, &root, "C", &LedgerVal::Sz("corp".into())).unwrap();
        write_reg_val(RegHive::Hkcu, &root, "D", &LedgerVal::Missing).unwrap();

        let ops: [(&str, LedgerVal); 4] = [
            ("A", LedgerVal::Dword(9)),
            ("B", LedgerVal::Dword(7)),
            ("C", LedgerVal::Sz("flock".into())),
            ("D", LedgerVal::Dword(1)),
        ];

        // 1. Kill-point tests: abort after write 1, 2, 3, and 4 -> reload -> revert -> zero diff vs baseline.
        for kp in 1..=ops.len() {
            let _ = fs::remove_file(&lpath);
            let mut l = open_test_ledger(lpath.clone());
            for (name, val) in &ops[..kp] {
                l.apply_reg_val(RegHive::Hkcu, &root, name, val.clone()).unwrap();
            }
            assert_eq!(Ledger::entry_count_on_disk(&lpath), kp);
            drop(l); // simulated crash

            let mut reloaded = open_test_ledger(lpath.clone());
            let rep = reloaded.revert_all();
            assert!(rep.errors.is_empty(), "kp={kp} errs={:?}", rep.errors);
            assert_eq!(Ledger::entry_count_on_disk(&lpath), 0, "ledger must be empty after revert");
            assert_eq!(read_reg_val(RegHive::Hkcu, &root, "A"), LedgerVal::Dword(1));
            assert_eq!(read_reg_val(RegHive::Hkcu, &root, "B"), LedgerVal::Dword(0));
            assert_eq!(read_reg_val(RegHive::Hkcu, &root, "C"), LedgerVal::Sz("corp".into()));
            assert_eq!(read_reg_val(RegHive::Hkcu, &root, "D"), LedgerVal::Missing);
        }

        // 2. User edit mid-lock: compare-before-restore leaves C="user_override" alone while reverting A/B/D.
        let mut l2 = open_test_ledger(lpath.clone());
        for (name, val) in &ops {
            l2.apply_reg_val(RegHive::Hkcu, &root, name, val.clone()).unwrap();
        }
        // Re-apply must NOT overwrite original prior (first writer wins).
        l2.apply_reg_val(RegHive::Hkcu, &root, "A", LedgerVal::Dword(9)).unwrap();
        write_reg_val(RegHive::Hkcu, &root, "C", &LedgerVal::Sz("user_override".into())).unwrap();
        drop(l2);

        let mut r2 = open_test_ledger(lpath.clone());
        let rep2 = r2.revert_all();
        assert_eq!(rep2.preserved_user_edits, 1);
        assert_eq!(rep2.reverted, 3);
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "A"), LedgerVal::Dword(1));
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "B"), LedgerVal::Dword(0));
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "C"), LedgerVal::Sz("user_override".into()));
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "D"), LedgerVal::Missing);

        // 3. Simulated crash mid-recovery (revert idempotency): re-running revert after partial manual undo.
        let mut l3 = open_test_ledger(lpath.clone());
        l3.apply_reg_val(RegHive::Hkcu, &root, "A", LedgerVal::Dword(9)).unwrap();
        l3.apply_reg_val(RegHive::Hkcu, &root, "D", LedgerVal::Dword(1)).unwrap();
        drop(l3);
        write_reg_val(RegHive::Hkcu, &root, "D", &LedgerVal::Missing).unwrap(); // already undone before crash
        let mut r3 = open_test_ledger(lpath.clone());
        let rep3 = r3.revert_all();
        assert_eq!(rep3.already_clean, 1);
        assert_eq!(rep3.reverted, 1);
        assert_eq!(Ledger::entry_count_on_disk(&lpath), 0);
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "A"), LedgerVal::Dword(1));
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "D"), LedgerVal::Missing);

        // Cleanup test registry key
        let _ = write_reg_val(RegHive::Hkcu, &root, "A", &LedgerVal::Missing);
        let _ = write_reg_val(RegHive::Hkcu, &root, "B", &LedgerVal::Missing);
        let _ = write_reg_val(RegHive::Hkcu, &root, "C", &LedgerVal::Missing);
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&root).as_ptr());
        }
    }

    #[test]
    fn ledger_parser_rejects_poisoned_hklm_and_ifeo_eop() {
        let evil_sub = to_hex(br"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        let evil_name = to_hex(b"Backdoor");
        let evil_val = to_hex(br"C:\evil.exe");
        assert!(LedgerEntry::parse(&format!("L|R|HKLM|{evil_sub}|{evil_name}|M|S:{evil_val}")).is_none());
        let bad_ifeo = to_hex(b"sethc.exe");
        assert!(LedgerEntry::parse(&format!("L|I|{bad_ifeo}|M|S:{evil_val}")).is_none());
        let ok_ifeo = to_hex(b"Discord.exe");
        let parsed = LedgerEntry::parse(&format!("L|I|{ok_ifeo}|S:{evil_val}|S:{evil_val}")).unwrap();
        assert_eq!(parsed.prior, LedgerVal::Missing, "IFEO prior must never restore arbitrary disk cmd");
    }

    #[test]
    fn ledger_missing_noop_delete_restore_and_policy_allowlist() {
        // Every scalar HKLM policy written via Ledger must pass is_allowed_policy_value.
        for (sub, name) in [
            (DNSCLIENT_POLICY_REG_PATH, "DoHPolicy"),
            (DNSCLIENT_POLICY_REG_PATH, "DisableSmartNameResolution"),
            (DNSCACHE_REG_PATH, "DisableParallelAandAAAA"),
            (DNSCACHE_REG_PATH, "EnableAutoDoh"),
            (WINHTTP_POLICY_REG_PATH, "DisableWpad"),
        ] {
            assert!(is_allowed_policy_value(sub, name), "not allowlisted: {sub}\\{name}");
        }
        for sub in CHROMIUM_ROOT_POLICIES {
            for name in [
                "QuicAllowed",
                "BuiltInDnsClientEnabled",
                "EncryptedClientHelloEnabled",
                "DnsOverHttpsMode",
                "WebRtcIPHandling",
                "ProxySettings",
                "ProxyMode",
                "ProxyServer",
                "ProxyBypassList",
            ] {
                assert!(is_allowed_policy_value(sub, name), "not allowlisted: {sub}\\{name}");
            }
            if sub.contains("Brave") {
                for name in ["TorDisabled", "BraveVPNDisabled", "BraveWalletDisabled"] {
                    assert!(is_allowed_policy_value(sub, name), "not allowlisted: {sub}\\{name}");
                }
            }
        }

        // Missing -> Missing creates no ledger line; Dword(1) -> Missing restores on revert
        // and preserves mid-lock user/admin edits.
        let root = format!(r"Software\FLOCK_LedgerDelTest_{}", std::process::id());
        let lpath = std::env::temp_dir().join(format!("flock_ledger_del_{}.txt", std::process::id()));
        let _ = fs::remove_file(&lpath);
        write_reg_val(RegHive::Hkcu, &root, "DepKey", &LedgerVal::Dword(5)).unwrap();

        let mut l = open_test_ledger(lpath.clone());
        l.apply_reg_val(RegHive::Hkcu, &root, "AbsentKey", LedgerVal::Missing).unwrap();
        assert_eq!(Ledger::entry_count_on_disk(&lpath), 0, "Missing->Missing must be a no-op");
        l.apply_reg_val(RegHive::Hkcu, &root, "DepKey", LedgerVal::Missing).unwrap();
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "DepKey"), LedgerVal::Missing);
        assert_eq!(Ledger::entry_count_on_disk(&lpath), 1);
        drop(l);

        let mut r = open_test_ledger(lpath.clone());
        let rep = r.revert_all();
        assert!(rep.errors.is_empty());
        assert_eq!(rep.reverted, 1);
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "DepKey"), LedgerVal::Dword(5));
        assert_eq!(Ledger::entry_count_on_disk(&lpath), 0);

        // Mid-lock edit after deletion -> preserved.
        let mut l2 = open_test_ledger(lpath.clone());
        l2.apply_reg_val(RegHive::Hkcu, &root, "DepKey", LedgerVal::Missing).unwrap();
        write_reg_val(RegHive::Hkcu, &root, "DepKey", &LedgerVal::Dword(99)).unwrap();
        drop(l2);
        let mut r2 = open_test_ledger(lpath.clone());
        let rep2 = r2.revert_all();
        assert_eq!(rep2.preserved_user_edits, 1);
        assert_eq!(read_reg_val(RegHive::Hkcu, &root, "DepKey"), LedgerVal::Dword(99));

        let _ = write_reg_val(RegHive::Hkcu, &root, "DepKey", &LedgerVal::Missing);
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, wide(&root).as_ptr());
        }
    }
}
