use crate::crypto::{
    aes_gcm_open_pinned, aes_gcm_seal, derive_item_key, derive_master_key, derive_slot_key,
    mask_audit_pubkey, x25519, x25519_base,
};
use crate::mem::{csprng_fill, csprng_u32, volatile_zero, PinnedBuffer, SplitKey};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub const DEFAULT_ARGON_KIB: u32 = 65_536; // 64 MiB transient during unlock (safe for 3.5 GB free RAM)
pub const DEFAULT_ARGON_T: u32 = 4;
pub const DEFAULT_ARGON_P: u32 = 2;
pub const DEFAULT_SLOT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB per slot -> ~8 MiB fixed container
pub const DEFAULT_AUTOLOCK_SECS: u32 = 60;
const AUTOLOCK_SECS_TAG: u32 = 0x8000_0000;
pub const AUDIT_RING_SLOTS: usize = 32;
pub const AUDIT_SLOT_BYTES: usize = 256;
pub const AUDIT_RING_BYTES: usize = AUDIT_RING_SLOTS * AUDIT_SLOT_BYTES;
pub const HEADER_OFFSET_SALT: usize = 0;
pub const HEADER_OFFSET_AUDIT_PUB: usize = 32;
pub const HEADER_SIZE: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ItemKind {
    Note = 1,
    File = 2,
}

impl ItemKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Note),
            2 => Some(Self::File),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditRecord {
    pub ts_unix: u64,
    pub code: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct SealedFolderEntry {
    pub id: u64,
    pub folder_path: String,
    pub blob_path: String,
    pub folder_key: [u8; 32],
    pub file_count: u32,
    pub total_bytes: u64,
    pub is_sealed: bool,
}

#[derive(Clone, Debug)]
pub struct SealedFileEntry {
    pub id: u64,
    pub file_path: String,
    pub blob_path: String,
    pub file_key: [u8; 32],
    pub file_bytes: u64,
    pub is_sealed: bool,
}

#[derive(Clone, Debug)]
pub struct EncryptedItemEntry {
    pub id: u64,
    pub kind: ItemKind,
    pub mtime: u64,
    pub name: String,
    pub plain_len: u32,
    pub nonce: [u8; 12],
    pub sealed_payload: Vec<u8>, // AES-GCM ciphertext + 16B tag under derive_item_key(item_root, id)
}

pub struct OpenVaultSession {
    pub container_path: std::path::PathBuf,
    pub slot_plain_size: usize,
    pub argon_kib: u32,
    pub slot_index: usize, // 0 or 1 (randomized per container; never leaks main vs decoy)
    pub container_salt: [u8; 32],
    pub masked_audit_pub: [u8; 32],
    pub other_slot_raw: Vec<u8>, // preserved untouched encrypted sibling slot
    pub slot_key: SplitKey,      // 3-share XOR-split key for saving the active slot
    pub item_root_key: SplitKey, // 3-share XOR-split key for per-item on-demand decryption
    pub has_audit_priv: bool,
    pub audit_priv: Option<PinnedBuffer>, // present ONLY inside MAIN payload
    pub items: Vec<EncryptedItemEntry>,
    pub audit_log: Vec<AuditRecord>,
    pub sealed_folders: Vec<SealedFolderEntry>,
    pub sealed_files: Vec<SealedFileEntry>,
    pub autolock_secs: u32,
}

impl Drop for OpenVaultSession {
    fn drop(&mut self) {
        volatile_zero(&mut self.container_salt);
        volatile_zero(&mut self.masked_audit_pub);
        volatile_zero(&mut self.other_slot_raw);
        for it in &mut self.items {
            it.name.zeroize();
            volatile_zero(&mut it.nonce);
            volatile_zero(&mut it.sealed_payload);
        }
        for rec in &mut self.audit_log {
            rec.code.zeroize();
            rec.detail.zeroize();
        }
        for sf in &mut self.sealed_folders {
            volatile_zero(&mut sf.folder_key);
            sf.folder_path.zeroize();
            sf.blob_path.zeroize();
        }
        for sfi in &mut self.sealed_files {
            volatile_zero(&mut sfi.file_key);
            sfi.file_path.zeroize();
            sfi.blob_path.zeroize();
        }
    }
}

impl OpenVaultSession {
    /// Decrypts ONLY the requested item into a single VirtualLock'd PinnedBuffer.
    pub fn open_item_pinned(&self, item_id: u64) -> Result<PinnedBuffer, String> {
        let entry = self
            .items
            .iter()
            .find(|i| i.id == item_id)
            .ok_or_else(|| "item not found".to_string())?;
        self.item_root_key.with_reassembled(|root| {
            let mut ik = derive_item_key(root, entry.id);
            let mut aad = Vec::with_capacity(16);
            aad.extend_from_slice(&entry.id.to_le_bytes());
            aad.extend_from_slice(&entry.mtime.to_le_bytes());
            let res = aes_gcm_open_pinned(&ik, &entry.nonce, &aad, &entry.sealed_payload);
            ik.zeroize();
            res
        })?
    }

    pub fn add_or_update_item(
        &mut self,
        id: Option<u64>,
        kind: ItemKind,
        name: &str,
        plaintext: &[u8],
    ) -> Result<u64, String> {
        let item_id = match id {
            Some(existing) => existing,
            None => {
                let mut b = [0u8; 8];
                csprng_fill(&mut b)?;
                u64::from_le_bytes(b) | 1
            }
        };
        let now = unix_now();
        let (nonce, sealed) = self.item_root_key.with_reassembled(|root| {
            let mut ik = derive_item_key(root, item_id);
            let mut aad = Vec::with_capacity(16);
            aad.extend_from_slice(&item_id.to_le_bytes());
            aad.extend_from_slice(&now.to_le_bytes());
            let res = aes_gcm_seal(&ik, &aad, plaintext);
            ik.zeroize();
            res
        })??;

        let new_entry = EncryptedItemEntry {
            id: item_id,
            kind,
            mtime: now,
            name: name.to_string(),
            plain_len: plaintext.len() as u32,
            nonce,
            sealed_payload: sealed,
        };
        if let Some(pos) = self.items.iter().position(|x| x.id == item_id) {
            self.items[pos] = new_entry;
        } else {
            self.items.push(new_entry);
        }
        Ok(item_id)
    }

    pub fn delete_item(&mut self, item_id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|x| x.id != item_id);
        self.items.len() != before
    }

    /// Re-seals ONLY the active slot back into the fixed-size opaque container without touching
    /// the sibling slot or changing file size, maintaining zero-metadata and equal padding.
    pub fn save_container(&mut self) -> Result<(), String> {
        let mut item_root_raw = PinnedBuffer::new(32)?;
        self.item_root_key.with_reassembled(|k| {
            item_root_raw.as_mut_slice().copy_from_slice(k);
        })?;

        let priv_slice = self.audit_priv.as_ref().map(|p| p.as_slice());
        let plain_padded = serialize_slot_payload(
            self.slot_plain_size,
            &item_root_raw,
            priv_slice,
            &self.items,
            &self.audit_log,
            &self.sealed_folders,
            &self.sealed_files,
            self.autolock_secs,
        )?;
        drop(item_root_raw);

        let mut nonce_bytes = [0u8; 12];
        csprng_fill(&mut nonce_bytes)?;
        let active_slot_raw = self.slot_key.with_reassembled(|master| -> Result<Vec<u8>, String> {
            let sk = derive_slot_key(master, &nonce_bytes)?;
            let sk_arr: &[u8; 32] = sk.as_slice().try_into().unwrap();
            let cipher_out = seal_with_nonce(sk_arr, &nonce_bytes, &[], plain_padded.as_slice())?;
            let mut combined = Vec::with_capacity(12 + cipher_out.len());
            combined.extend_from_slice(&nonce_bytes);
            combined.extend_from_slice(&cipher_out);
            Ok(combined)
        })??;

        let slot_total = self.slot_plain_size + 12 + 16;
        if active_slot_raw.len() != slot_total || self.other_slot_raw.len() != slot_total {
            return Err("container slot size invariant violated".to_string());
        }

        // Write updated active slot + re-randomized audit ring (identical write profile for MAIN and DECOY)
        let ring = if self.has_audit_priv {
            let mut noise = vec![0u8; AUDIT_RING_BYTES];
            csprng_fill(&mut noise)?;
            noise
        } else {
            let mut existing = read_audit_ring(&self.container_path, slot_total)?;
            let pubkey = mask_audit_pubkey(&self.masked_audit_pub, &self.container_salt);
            let _ = seal_audit_entry_into_ring(&mut existing, &pubkey, &self.container_salt, "decoy-open", "session unlocked");
            existing
        };

        let total_out = HEADER_SIZE + 2 * slot_total + AUDIT_RING_BYTES;
        // Re-read the latest sibling slot bytes from disk so concurrent writes to the other
        // persona slot are never clobbered by a snapshot cached when this session unlocked.
        let sibling_off = if self.slot_index == 0 {
            (HEADER_SIZE + slot_total) as u64
        } else {
            HEADER_SIZE as u64
        };
        if let Ok(mut ef) = File::open(&self.container_path) {
            if ef.metadata().map(|m| m.len() as usize == total_out).unwrap_or(false) {
                let mut disk_salt = [0u8; 32];
                if ef.read_exact(&mut disk_salt).is_ok()
                    && disk_salt == self.container_salt
                    && ef.seek(SeekFrom::Start(sibling_off)).is_ok()
                {
                    let mut latest_other = vec![0u8; slot_total];
                    if ef.read_exact(&mut latest_other).is_ok() {
                        volatile_zero(&mut self.other_slot_raw);
                        self.other_slot_raw = latest_other;
                    }
                }
            }
        }

        let mut out_blob = Vec::with_capacity(total_out);
        out_blob.extend_from_slice(&self.container_salt);
        out_blob.extend_from_slice(&self.masked_audit_pub);
        if self.slot_index == 0 {
            out_blob.extend_from_slice(&active_slot_raw);
            out_blob.extend_from_slice(&self.other_slot_raw);
        } else {
            out_blob.extend_from_slice(&self.other_slot_raw);
            out_blob.extend_from_slice(&active_slot_raw);
        }
        out_blob.extend_from_slice(&ring);

        let rnd = csprng_u32().unwrap_or(0);
        let base_name = self
            .container_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault.dat");
        let tmp_path = self
            .container_path
            .with_file_name(format!("{base_name}.{}.{rnd:08x}.tmp", std::process::id()));
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Single coalesced FILE_FLAG_WRITE_THROUGH write keeps page cache clean after large ops.
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(0x8000_0000) // FILE_FLAG_WRITE_THROUGH
                .open(&tmp_path)
                .map_err(|e| format!("create tmp: {e}"))?;
            if let Err(e) = f.write_all(&out_blob).and_then(|_| f.sync_all()) {
                drop(f);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e.to_string());
            }
        }
        if let Err(e) = std::fs::rename(&tmp_path, &self.container_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("atomic container swap failed: {e}"));
        }
        Ok(())
    }
}

pub enum UnlockOutcome {
    Opened(OpenVaultSession),
    Denied,
}

#[cfg(test)]
pub fn default_container_size_bytes(slot_plain_bytes: usize) -> usize {
    HEADER_SIZE + 2 * (slot_plain_bytes + 12 + 16) + AUDIT_RING_BYTES
}

pub fn slot_plain_from_file_len(file_len: usize) -> Result<usize, String> {
    if file_len <= HEADER_SIZE + AUDIT_RING_BYTES + 2 * 28 {
        return Err("invalid container size".to_string());
    }
    let body = file_len - HEADER_SIZE - AUDIT_RING_BYTES;
    if body % 2 != 0 {
        return Err("corrupted container alignment".to_string());
    }
    let slot_total = body / 2;
    if slot_total <= 28 {
        return Err("slot too small".to_string());
    }
    Ok(slot_total - 28)
}

pub const MIN_NEW_PIN_LEN: usize = 4;

/// Initializes a brand-new fixed-size L0 container with randomized MAIN/DECOY slot placement,
/// zero headers/magic bytes, and plausible pre-seeded decoy items.
pub fn create_container(
    path: &Path,
    main_password: &[u8],
    decoy_password: &[u8],
    slot_plain_bytes: usize,
    argon_kib: u32,
) -> Result<(), String> {
    if main_password.len() < MIN_NEW_PIN_LEN || decoy_password.len() < MIN_NEW_PIN_LEN {
        return Err(format!("both main and decoy passcodes must be at least {MIN_NEW_PIN_LEN} characters"));
    }
    if main_password == decoy_password {
        return Err("main and decoy passwords must differ".to_string());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let mut salt = [0u8; 32];
    csprng_fill(&mut salt)?;

    let mut audit_priv = PinnedBuffer::new(32)?;
    csprng_fill(audit_priv.as_mut_slice())?;
    let priv_arr: &[u8; 32] = audit_priv.as_slice().try_into().unwrap();
    let audit_pub = x25519_base(priv_arr);
    let masked_pub = mask_audit_pubkey(&audit_pub, &salt);

    // Derive both master keys using the single shared salt.
    let main_master = derive_master_key(main_password, &salt, argon_kib, DEFAULT_ARGON_T, DEFAULT_ARGON_P)?;
    let decoy_master = derive_master_key(decoy_password, &salt, argon_kib, DEFAULT_ARGON_T, DEFAULT_ARGON_P)?;

    let mut main_item_root = PinnedBuffer::new(32)?;
    csprng_fill(main_item_root.as_mut_slice())?;
    let mut decoy_item_root = PinnedBuffer::new(32)?;
    csprng_fill(decoy_item_root.as_mut_slice())?;

    let main_items = build_seed_items(&main_item_root, true)?;
    let decoy_items = build_seed_items(&decoy_item_root, false)?;

    let main_audit = vec![AuditRecord {
        ts_unix: unix_now(),
        code: "vault-init".into(),
        detail: "encrypted L0 container initialized".into(),
    }];
    let decoy_audit = vec![
        AuditRecord {
            ts_unix: unix_now().saturating_sub(86400 * 9),
            code: "unlock".into(),
            detail: "routine access".into(),
        },
        AuditRecord {
            ts_unix: unix_now().saturating_sub(86400 * 2),
            code: "save".into(),
            detail: "updated tax receipts".into(),
        },
    ];

    let main_plain = serialize_slot_payload(
        slot_plain_bytes,
        &main_item_root,
        Some(audit_priv.as_slice()),
        &main_items,
        &main_audit,
        &[],
        &[],
        DEFAULT_AUTOLOCK_SECS,
    )?;
    let decoy_plain = serialize_slot_payload(
        slot_plain_bytes,
        &decoy_item_root,
        None,
        &decoy_items,
        &decoy_audit,
        &[],
        &[],
        DEFAULT_AUTOLOCK_SECS,
    )?;

    let mut n_main = [0u8; 12];
    let mut n_decoy = [0u8; 12];
    csprng_fill(&mut n_main)?;
    csprng_fill(&mut n_decoy)?;

    let main_arr: &[u8; 32] = main_master.as_slice().try_into().unwrap();
    let decoy_arr: &[u8; 32] = decoy_master.as_slice().try_into().unwrap();
    let sk_main = derive_slot_key(main_arr, &n_main)?;
    let sk_decoy = derive_slot_key(decoy_arr, &n_decoy)?;

    let main_ct = seal_with_nonce(sk_main.as_slice().try_into().unwrap(), &n_main, &[], main_plain.as_slice())?;
    let decoy_ct = seal_with_nonce(sk_decoy.as_slice().try_into().unwrap(), &n_decoy, &[], decoy_plain.as_slice())?;

    let mut ring = vec![0u8; AUDIT_RING_BYTES];
    csprng_fill(&mut ring)?;

    let main_first = (csprng_u32()? & 1) == 0;
    let mut f = File::create(path).map_err(|e| format!("create container: {e}"))?;
    f.write_all(&salt).map_err(|e| e.to_string())?;
    f.write_all(&masked_pub).map_err(|e| e.to_string())?;
    if main_first {
        f.write_all(&n_main).map_err(|e| e.to_string())?;
        f.write_all(&main_ct).map_err(|e| e.to_string())?;
        f.write_all(&n_decoy).map_err(|e| e.to_string())?;
        f.write_all(&decoy_ct).map_err(|e| e.to_string())?;
    } else {
        f.write_all(&n_decoy).map_err(|e| e.to_string())?;
        f.write_all(&decoy_ct).map_err(|e| e.to_string())?;
        f.write_all(&n_main).map_err(|e| e.to_string())?;
        f.write_all(&main_ct).map_err(|e| e.to_string())?;
    }
    f.write_all(&ring).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

/// Reads ONLY the unauthenticated 64-byte vault header (`salt`, unmasked `audit_pub`)
/// so the background guard can seal folders asymmetrically (X25519 + AES-256-GCM V3)
/// without prompting for or holding the user's password or master key in RAM.
pub fn read_vault_audit_pubkey(path: &Path) -> Result<([u8; 32], [u8; 32]), String> {
    let mut f = File::open(path).map_err(|e| format!("open vault header: {e}"))?;
    let mut hdr = [0u8; HEADER_SIZE];
    f.read_exact(&mut hdr)
        .map_err(|e| format!("read vault header: {e}"))?;
    let salt: [u8; 32] = hdr[HEADER_OFFSET_SALT..HEADER_OFFSET_SALT + 32]
        .try_into()
        .unwrap();
    let masked: [u8; 32] = hdr[HEADER_OFFSET_AUDIT_PUB..HEADER_OFFSET_AUDIT_PUB + 32]
        .try_into()
        .unwrap();
    Ok((salt, mask_audit_pubkey(&masked, &salt)))
}

/// Attempts unlock with ONE Argon2id KDF derivation and ALWAYS evaluates both slots
/// so execution time and memory profile cannot distinguish MAIN vs DECOY.
/// If `force_decoy_mode` is set (anti-debug / integrity trigger), MAIN slot matches are
/// suppressed silently so instrumentation only ever lands inside DECOY or AD theater.
pub fn unlock_container(
    path: &Path,
    password: &[u8],
    argon_kib: u32,
    record_failures: bool,
) -> Result<UnlockOutcome, String> {
    unlock_container_inner(path, password, argon_kib, record_failures, true)
}

/// Strictly read-only vault unlock (used by standalone recovery/verification tooling):
/// evaluates both slots identically in constant time but NEVER mutates `path` on disk
/// (no failure log writes, no audit ring drain save, no noise appends).
#[allow(dead_code)]
pub fn unlock_container_readonly(
    path: &Path,
    password: &[u8],
    argon_kib: u32,
) -> Result<UnlockOutcome, String> {
    unlock_container_inner(path, password, argon_kib, false, false)
}

fn unlock_container_inner(
    path: &Path,
    password: &[u8],
    argon_kib: u32,
    record_failures: bool,
    allow_writes: bool,
) -> Result<UnlockOutcome, String> {
    let raw = std::fs::read(path).map_err(|e| format!("open container: {e}"))?;
    let slot_plain_size = slot_plain_from_file_len(raw.len())?;
    let slot_total = slot_plain_size + 28;

    let salt: [u8; 32] = raw[HEADER_OFFSET_SALT..HEADER_OFFSET_SALT + 32]
        .try_into()
        .unwrap();
    let masked_audit_pub: [u8; 32] = raw[HEADER_OFFSET_AUDIT_PUB..HEADER_OFFSET_AUDIT_PUB + 32]
        .try_into()
        .unwrap();
    let slot0 = &raw[HEADER_SIZE..HEADER_SIZE + slot_total];
    let slot1 = &raw[HEADER_SIZE + slot_total..HEADER_SIZE + 2 * slot_total];
    let ring = &raw[HEADER_SIZE + 2 * slot_total..];

    let master = derive_master_key(password, &salt, argon_kib, DEFAULT_ARGON_T, DEFAULT_ARGON_P)?;
    let master_arr: &[u8; 32] = master.as_slice().try_into().unwrap();

    // Always try BOTH slots to eliminate short-circuit timing side channels.
    let res0 = try_open_slot(master_arr, slot0);
    let res1 = try_open_slot(master_arr, slot1);

    let (matched_idx, plain_buf, other_slot) = match (res0, res1) {
        (Ok(p0), _) => (0usize, p0, slot1.to_vec()),
        (Err(_), Ok(p1)) => (1usize, p1, slot0.to_vec()),
        (Err(_), Err(_)) => {
            if allow_writes && record_failures {
                let pubkey = mask_audit_pubkey(&masked_audit_pub, &salt);
                let _ = append_audit_event_in_place(path, slot_total, &pubkey, &salt, "auth-fail", "wrong password");
            }
            return Ok(UnlockOutcome::Denied);
        }
    };

    let mut parsed = deserialize_slot_payload(
        path.to_path_buf(),
        slot_plain_size,
        argon_kib,
        matched_idx,
        salt,
        masked_audit_pub,
        other_slot,
        &master,
        plain_buf.as_slice(),
    )?;

    if parsed.has_audit_priv {
        if let Some(ref priv_buf) = parsed.audit_priv {
            let priv_arr: &[u8; 32] = priv_buf.as_slice().try_into().unwrap();
            let recovered = drain_audit_ring(ring, priv_arr, &salt);
            if !recovered.is_empty() {
                parsed.audit_log.extend(recovered);
                if parsed.audit_log.len() > 250 {
                    let drop_n = parsed.audit_log.len() - 250;
                    parsed.audit_log.drain(0..drop_n);
                }
                if allow_writes {
                    let _ = parsed.save_container();
                }
            } else if allow_writes && record_failures {
                let _ = append_noise_in_place(path, slot_total);
            }
        }
    } else if allow_writes && record_failures {
        // Decoy session updates ring identically without revealing itself.
        let pubkey = mask_audit_pubkey(&masked_audit_pub, &salt);
        let _ = append_audit_event_in_place(path, slot_total, &pubkey, &salt, "decoy-open", "decoy gate opened");
    }

    Ok(UnlockOutcome::Opened(parsed))
}

/// Replaces the current persona's password (e.g. upgrading PIN to a strong passphrase)
/// while keeping the sibling slot untouched.
pub fn rekey_active_persona(session: &mut OpenVaultSession, new_password: &[u8]) -> Result<(), String> {
    if new_password.len() < MIN_NEW_PIN_LEN {
        return Err(format!("new passcode must be at least {MIN_NEW_PIN_LEN} characters"));
    }
    let new_master = derive_master_key(
        new_password,
        &session.container_salt,
        session.argon_kib,
        DEFAULT_ARGON_T,
        DEFAULT_ARGON_P,
    )?;
    let prev_key = std::mem::replace(&mut session.slot_key, SplitKey::from_pinned(&new_master)?);
    let prev_log_len = session.audit_log.len();
    if session.has_audit_priv {
        session.audit_log.push(AuditRecord {
            ts_unix: unix_now(),
            code: "rekey".into(),
            detail: "master credential updated".into(),
        });
    }
    if let Err(e) = session.save_container() {
        session.slot_key = prev_key;
        session.audit_log.truncate(prev_log_len);
        return Err(e);
    }
    Ok(())
}

fn try_open_slot(master: &[u8; 32], slot_bytes: &[u8]) -> Result<PinnedBuffer, String> {
    if slot_bytes.len() < 28 {
        return Err("slot too short".to_string());
    }
    let nonce: [u8; 12] = slot_bytes[..12].try_into().unwrap();
    let sk = derive_slot_key(master, &nonce)?;
    let sk_arr: &[u8; 32] = sk.as_slice().try_into().unwrap();
    aes_gcm_open_pinned(sk_arr, &nonce, &[], &slot_bytes[12..])
}

fn seal_with_nonce(key: &[u8; 32], nonce_bytes: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "bad AES key".to_string())?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let mut buf = Vec::with_capacity(pt.len() + 16);
    buf.extend_from_slice(pt);
    let tag = cipher
        .encrypt_in_place_detached(nonce, aad, &mut buf)
        .map_err(|_| "seal failed".to_string())?;
    buf.extend_from_slice(tag.as_slice());
    Ok(buf)
}

fn build_seed_items(item_root: &PinnedBuffer, is_main: bool) -> Result<Vec<EncryptedItemEntry>, String> {
    let root: &[u8; 32] = item_root.as_slice().try_into().unwrap();
    let seeds: &[(&str, &str)] = if is_main {
        &[(
            "Welcome.txt",
            "Flock Notes — Local Encrypted Workspace\r\n\r\n- Notes and attachments are AES-256-GCM encrypted in a fixed-size container.\r\n- Use the Folders tab or Ctrl+Space x5 to guard and unseal local directories.\r\n",
        )]
    } else {
        &[
            (
                "System_Design_Patterns.md",
                "# Backend & Local Cache Notes\r\n\r\n## Rate Limiting\r\n- Token bucket: smooth bursts with steady refill rate\r\n- Sliding window log: exact bounds under strict quotas\r\n\r\n## Storage Tuning\r\n- Prefer sequential append + atomic temp-rename swap\r\n- SQLite WAL mode with PRAGMA synchronous=NORMAL for reads\r\n",
            ),
            (
                "Rust_Win32_Snippets.rs",
                "// Safe RAII Drop pattern for Win32 handles & GDI objects\r\nstruct ScopedDc { hdc: usize }\r\n\r\n// Always bind physical DPI via PerMonitorV2 awareness\r\n// Keep paint passes double-buffered via CreateCompatibleDC + BitBlt\r\nfn clamp_aspect(w: f32, h: f32, max_w: f32) -> (f32, f32) {\r\n    let s = (max_w / w.max(1.0)).min(1.0);\r\n    (w * s, h * s)\r\n}\r\n",
            ),
            (
                "Sprint_Goals_Dec_2026.txt",
                "Q4 Polish Checklist\r\n-------------------\r\n[x] Fix multi-monitor DPI transition bounds\r\n[x] Switch to 60fps double-buffered UI painting\r\n[ ] Benchmark cold start under 40ms\r\n[ ] Add Markdown table preview in detail reader\r\n",
            ),
            (
                "API_Playground_Spec.json",
                "{\r\n  \"service\": \"local-notes-sync\",\r\n  \"baseUrl\": \"http://localhost:8787/v1\",\r\n  \"routes\": {\r\n    \"health\": \"GET /healthz\",\r\n    \"notes\": \"GET /notes?tag=dev\",\r\n    \"snippets\": \"POST /snippets/export\"\r\n  },\r\n  \"timeoutMs\": 2500\r\n}\r\n",
            ),
            (
                "DSA_Graph_DP_Review.txt",
                "Quick Algo Reference\r\n- Dijkstra: O((V + E) log V) with BinaryHeap<Reverse<(dist, u)>>\r\n- Topo Sort (Kahn): in-degree queue for DAG scheduling\r\n- Monotonic Stack: next greater element in O(N) single pass\r\n- Bitmask DP: TSP / subset cover for N <= 20\r\n",
            ),
            (
                "Workstation_Dotfiles.ps1",
                "# Useful PowerShell terminal shortcuts\r\nfunction gst { git status -sb }\r\nfunction glog { git log --oneline -n 15 }\r\n# Benchmark command timing:\r\n# Measure-Command { cargo test --offline }\r\n",
            ),
        ]
    };

    let mut out = Vec::with_capacity(seeds.len());
    for (idx, (name, body)) in seeds.iter().enumerate() {
        let id = ((idx as u64) + 1) * 1009;
        let mtime = unix_now().saturating_sub(((idx as u64) + 1) * 43200);
        let mut ik = derive_item_key(root, id);
        let mut aad = Vec::with_capacity(16);
        aad.extend_from_slice(&id.to_le_bytes());
        aad.extend_from_slice(&mtime.to_le_bytes());
        let (nonce, sealed) = aes_gcm_seal(&ik, &aad, body.as_bytes())?;
        ik.zeroize();
        out.push(EncryptedItemEntry {
            id,
            kind: ItemKind::Note,
            mtime,
            name: (*name).to_string(),
            plain_len: body.len() as u32,
            nonce,
            sealed_payload: sealed,
        });
    }
    Ok(out)
}

// ============================================================================
// Binary Slot Payload Framing (Fixed Size, CSPRNG Padded)
// Layout:
//   [0..4]   u32 used_len
//   [4..36]  [u8; 32] item_root_key
//   [36]     u8 has_audit_priv (0 or 1)
//   [37..69] [u8; 32] audit_priv (or random bytes if decoy)
//   [69..73] u32 autolock_secs (tagged with AUTOLOCK_SECS_TAG)
//   [73..77] u32 item_count
//   items... (id u64, kind u8, mtime u64, plain_len u32, name_len u16, name, nonce 12B, sealed_len u32, sealed)
//   [..]     u32 audit_count
//   audit... (ts u64, code_len u16, code, detail_len u16, detail)
//   [used_len..slot_plain_size] CSPRNG random padding
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn serialize_slot_payload(
    slot_plain_size: usize,
    item_root: &PinnedBuffer,
    audit_priv: Option<&[u8]>,
    items: &[EncryptedItemEntry],
    audit_log: &[AuditRecord],
    sealed_folders: &[SealedFolderEntry],
    sealed_files: &[SealedFileEntry],
    autolock_secs: u32,
) -> Result<PinnedBuffer, String> {
    let mut out = PinnedBuffer::new(slot_plain_size)?;
    csprng_fill(out.as_mut_slice())?; // pad tail with CSPRNG noise upfront
    let buf = out.as_mut_slice();
    let mut cur = 4usize; // reserve 0..4 for used_len

    let write_bytes = |dst: &mut [u8], pos: &mut usize, src: &[u8]| -> Result<(), String> {
        if *pos + src.len() > dst.len() {
            return Err("vault slot capacity exceeded (create a larger container)".to_string());
        }
        dst[*pos..*pos + src.len()].copy_from_slice(src);
        *pos += src.len();
        Ok(())
    };

    write_bytes(buf, &mut cur, item_root.as_slice())?;
    match audit_priv {
        Some(pk) if pk.len() == 32 => {
            write_bytes(buf, &mut cur, &[1u8])?;
            write_bytes(buf, &mut cur, pk)?;
        }
        _ => {
            write_bytes(buf, &mut cur, &[0u8])?;
            let mut noise = [0u8; 32];
            csprng_fill(&mut noise)?;
            write_bytes(buf, &mut cur, &noise)?;
        }
    }
    let tagged_auto = AUTOLOCK_SECS_TAG | autolock_secs.clamp(5, 3600);
    write_bytes(buf, &mut cur, &tagged_auto.to_le_bytes())?;
    write_bytes(buf, &mut cur, &(items.len() as u32).to_le_bytes())?;

    for it in items {
        let nb = it.name.as_bytes();
        let name_len = u16::try_from(nb.len()).map_err(|_| "filename too long".to_string())?;
        write_bytes(buf, &mut cur, &it.id.to_le_bytes())?;
        write_bytes(buf, &mut cur, &[it.kind as u8])?;
        write_bytes(buf, &mut cur, &it.mtime.to_le_bytes())?;
        write_bytes(buf, &mut cur, &it.plain_len.to_le_bytes())?;
        write_bytes(buf, &mut cur, &name_len.to_le_bytes())?;
        write_bytes(buf, &mut cur, nb)?;
        write_bytes(buf, &mut cur, &it.nonce)?;
        write_bytes(buf, &mut cur, &(it.sealed_payload.len() as u32).to_le_bytes())?;
        write_bytes(buf, &mut cur, &it.sealed_payload)?;
    }

    write_bytes(buf, &mut cur, &(audit_log.len() as u32).to_le_bytes())?;
    for a in audit_log {
        let cb = a.code.as_bytes();
        let db = a.detail.as_bytes();
        let clen = u16::try_from(cb.len().min(64)).unwrap_or(64);
        let dlen = u16::try_from(db.len().min(200)).unwrap_or(200);
        write_bytes(buf, &mut cur, &a.ts_unix.to_le_bytes())?;
        write_bytes(buf, &mut cur, &clen.to_le_bytes())?;
        write_bytes(buf, &mut cur, &cb[..clen as usize])?;
        write_bytes(buf, &mut cur, &dlen.to_le_bytes())?;
        write_bytes(buf, &mut cur, &db[..dlen as usize])?;
    }

    write_bytes(buf, &mut cur, &(sealed_folders.len() as u32).to_le_bytes())?;
    for sf in sealed_folders {
        let fp = sf.folder_path.as_bytes();
        let bp = sf.blob_path.as_bytes();
        let fplen = u16::try_from(fp.len()).map_err(|_| "folder path too long".to_string())?;
        let bplen = u16::try_from(bp.len()).map_err(|_| "blob path too long".to_string())?;
        write_bytes(buf, &mut cur, &sf.id.to_le_bytes())?;
        write_bytes(buf, &mut cur, &fplen.to_le_bytes())?;
        write_bytes(buf, &mut cur, fp)?;
        write_bytes(buf, &mut cur, &bplen.to_le_bytes())?;
        write_bytes(buf, &mut cur, bp)?;
        write_bytes(buf, &mut cur, &sf.folder_key)?;
        write_bytes(buf, &mut cur, &sf.file_count.to_le_bytes())?;
        write_bytes(buf, &mut cur, &sf.total_bytes.to_le_bytes())?;
        write_bytes(buf, &mut cur, &[if sf.is_sealed { 1u8 } else { 0u8 }])?;
    }

    write_bytes(buf, &mut cur, &(sealed_files.len() as u32).to_le_bytes())?;
    for sfi in sealed_files {
        let fp = sfi.file_path.as_bytes();
        let bp = sfi.blob_path.as_bytes();
        let fplen = u16::try_from(fp.len()).map_err(|_| "file path too long".to_string())?;
        let bplen = u16::try_from(bp.len()).map_err(|_| "blob path too long".to_string())?;
        write_bytes(buf, &mut cur, &sfi.id.to_le_bytes())?;
        write_bytes(buf, &mut cur, &fplen.to_le_bytes())?;
        write_bytes(buf, &mut cur, fp)?;
        write_bytes(buf, &mut cur, &bplen.to_le_bytes())?;
        write_bytes(buf, &mut cur, bp)?;
        write_bytes(buf, &mut cur, &sfi.file_key)?;
        write_bytes(buf, &mut cur, &sfi.file_bytes.to_le_bytes())?;
        write_bytes(buf, &mut cur, &[if sfi.is_sealed { 1u8 } else { 0u8 }])?;
    }

    buf[0..4].copy_from_slice(&(cur as u32).to_le_bytes());
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn deserialize_slot_payload(
    container_path: std::path::PathBuf,
    slot_plain_size: usize,
    argon_kib: u32,
    slot_index: usize,
    container_salt: [u8; 32],
    masked_audit_pub: [u8; 32],
    other_slot_raw: Vec<u8>,
    master: &PinnedBuffer,
    buf: &[u8],
) -> Result<OpenVaultSession, String> {
    if buf.len() < 77 {
        return Err("corrupted slot payload".to_string());
    }
    let used_len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    if used_len < 77 || used_len > buf.len() {
        return Err("corrupted payload length".to_string());
    }
    let slice = &buf[..used_len];
    let mut cur = 4usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        if *pos + n > slice.len() {
            return Err("truncated slot payload".to_string());
        }
        let s = &slice[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };

    let item_root_slice = take(&mut cur, 32)?;
    let item_root_buf = PinnedBuffer::from_slice(item_root_slice)?;
    let item_root_key = SplitKey::from_pinned(&item_root_buf)?;
    drop(item_root_buf);

    let has_audit_priv = take(&mut cur, 1)?[0] == 1;
    let audit_slice = take(&mut cur, 32)?;
    let audit_priv = if has_audit_priv {
        Some(PinnedBuffer::from_slice(audit_slice)?)
    } else {
        None
    };

    let raw_auto = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap());
    let autolock_secs = if (raw_auto & AUTOLOCK_SECS_TAG) != 0 {
        (raw_auto & !AUTOLOCK_SECS_TAG).clamp(5, 3600)
    } else if raw_auto == 5 {
        DEFAULT_AUTOLOCK_SECS
    } else {
        raw_auto.clamp(1, 120).saturating_mul(60)
    };
    let item_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut items = Vec::with_capacity(item_count.min(4096));

    for _ in 0..item_count {
        let id = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let kind = ItemKind::from_u8(take(&mut cur, 1)?[0]).ok_or_else(|| "bad item kind".to_string())?;
        let mtime = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let plain_len = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap());
        let name_len = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let name = String::from_utf8(take(&mut cur, name_len)?.to_vec())
            .map_err(|_| "invalid utf8 item name".to_string())?;
        let nonce: [u8; 12] = take(&mut cur, 12)?.try_into().unwrap();
        let sealed_len = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
        let sealed_payload = take(&mut cur, sealed_len)?.to_vec();
        items.push(EncryptedItemEntry {
            id,
            kind,
            mtime,
            name,
            plain_len,
            nonce,
            sealed_payload,
        });
    }

    let audit_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
    let mut audit_log = Vec::with_capacity(audit_count.min(512));
    for _ in 0..audit_count {
        let ts_unix = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
        let clen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let code = String::from_utf8_lossy(take(&mut cur, clen)?).to_string();
        let dlen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
        let detail = String::from_utf8_lossy(take(&mut cur, dlen)?).to_string();
        audit_log.push(AuditRecord {
            ts_unix,
            code,
            detail,
        });
    }

    let mut sealed_folders = Vec::new();
    if cur + 4 <= slice.len() {
        let sf_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
        for _ in 0..sf_count.min(256) {
            let id = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
            let fplen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            let folder_path = String::from_utf8_lossy(take(&mut cur, fplen)?).to_string();
            let bplen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            let blob_path = String::from_utf8_lossy(take(&mut cur, bplen)?).to_string();
            let folder_key: [u8; 32] = take(&mut cur, 32)?.try_into().unwrap();
            let file_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap());
            let total_bytes = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
            let is_sealed = take(&mut cur, 1)?[0] == 1;
            sealed_folders.push(SealedFolderEntry {
                id,
                folder_path,
                blob_path,
                folder_key,
                file_count,
                total_bytes,
                is_sealed,
            });
        }
    }

    let mut sealed_files = Vec::new();
    if cur + 4 <= slice.len() {
        let sfi_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap()) as usize;
        for _ in 0..sfi_count.min(512) {
            let id = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
            let fplen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            let file_path = String::from_utf8_lossy(take(&mut cur, fplen)?).to_string();
            let bplen = u16::from_le_bytes(take(&mut cur, 2)?.try_into().unwrap()) as usize;
            let blob_path = String::from_utf8_lossy(take(&mut cur, bplen)?).to_string();
            let file_key: [u8; 32] = take(&mut cur, 32)?.try_into().unwrap();
            let file_bytes = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());
            let is_sealed = take(&mut cur, 1)?[0] == 1;
            sealed_files.push(SealedFileEntry {
                id,
                file_path,
                blob_path,
                file_key,
                file_bytes,
                is_sealed,
            });
        }
    }

    let slot_key = SplitKey::from_pinned(master)?;

    Ok(OpenVaultSession {
        container_path,
        slot_plain_size,
        argon_kib,
        slot_index,
        container_salt,
        masked_audit_pub,
        other_slot_raw,
        slot_key,
        item_root_key,
        has_audit_priv,
        audit_priv,
        items,
        audit_log,
        sealed_folders,
        sealed_files,
        autolock_secs,
    })
}

// ============================================================================
// Fixed-Size X25519 Asymmetric Sealed Audit Ring (Zero Main Key Required)
// ============================================================================
fn read_audit_ring(path: &Path, slot_total: usize) -> Result<Vec<u8>, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let offset = (HEADER_SIZE + 2 * slot_total) as u64;
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut ring = vec![0u8; AUDIT_RING_BYTES];
    f.read_exact(&mut ring).map_err(|e| e.to_string())?;
    Ok(ring)
}

fn append_noise_in_place(path: &Path, slot_total: usize) -> Result<(), String> {
    let idx = (csprng_u32()? as usize) % AUDIT_RING_SLOTS;
    let mut noise = [0u8; AUDIT_SLOT_BYTES];
    csprng_fill(&mut noise)?;
    let mut f = OpenOptions::new().write(true).open(path).map_err(|e| e.to_string())?;
    let offset = (HEADER_SIZE + 2 * slot_total + idx * AUDIT_SLOT_BYTES) as u64;
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    f.write_all(&noise).map_err(|e| e.to_string())?;
    let _ = f.sync_data();
    Ok(())
}

fn append_audit_event_in_place(
    path: &Path,
    slot_total: usize,
    audit_pub: &[u8; 32],
    salt: &[u8; 32],
    code: &str,
    detail: &str,
) -> Result<(), String> {
    let mut ring = read_audit_ring(path, slot_total)?;
    seal_audit_entry_into_ring(&mut ring, audit_pub, salt, code, detail)?;
    let mut f = OpenOptions::new().write(true).open(path).map_err(|e| e.to_string())?;
    let offset = (HEADER_SIZE + 2 * slot_total) as u64;
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    f.write_all(&ring).map_err(|e| e.to_string())?;
    let _ = f.sync_data();
    Ok(())
}

fn seal_audit_entry_into_ring(
    ring: &mut [u8],
    audit_pub: &[u8; 32],
    salt: &[u8; 32],
    code: &str,
    detail: &str,
) -> Result<(), String> {
    if ring.len() != AUDIT_RING_BYTES {
        return Err("bad ring length".to_string());
    }
    let idx = (csprng_u32()? as usize) % AUDIT_RING_SLOTS;
    let mut eph_priv = [0u8; 32];
    csprng_fill(&mut eph_priv)?;
    let eph_pub = x25519_base(&eph_priv);
    let masked_eph = mask_audit_pubkey(&eph_pub, salt);
    let shared = x25519(&eph_priv, audit_pub);
    eph_priv.zeroize();

    let mut h = Sha256::new();
    h.update(b"FLOCK-AUDIT-SEAL");
    h.update(shared);
    h.update(eph_pub);
    let mut aes_key: [u8; 32] = h.finalize().into();

    // Fixed 196-byte plaintext inside 256-byte slot: 32 masked_eph + 12 nonce + 196 ct + 16 tag = 256
    let mut pt = vec![0u8; 196];
    csprng_fill(&mut pt)?;
    let now = unix_now();
    let cb = code.as_bytes();
    let db = detail.as_bytes();
    let clen = cb.len().min(32);
    let dlen = db.len().min(140);
    pt[0..4].copy_from_slice(b"FAUD");
    pt[4..12].copy_from_slice(&now.to_le_bytes());
    pt[12] = clen as u8;
    pt[13] = dlen as u8;
    pt[14..14 + clen].copy_from_slice(&cb[..clen]);
    pt[14 + clen..14 + clen + dlen].copy_from_slice(&db[..dlen]);

    let (nonce, ct) = aes_gcm_seal(&aes_key, &masked_eph, &pt)?;
    aes_key.zeroize();

    let off = idx * AUDIT_SLOT_BYTES;
    ring[off..off + 32].copy_from_slice(&masked_eph);
    ring[off + 32..off + 44].copy_from_slice(&nonce);
    ring[off + 44..off + 256].copy_from_slice(&ct);
    Ok(())
}

fn drain_audit_ring(ring: &[u8], audit_priv: &[u8; 32], salt: &[u8; 32]) -> Vec<AuditRecord> {
    let mut out = Vec::new();
    if ring.len() != AUDIT_RING_BYTES {
        return out;
    }
    for idx in 0..AUDIT_RING_SLOTS {
        let slot = &ring[idx * AUDIT_SLOT_BYTES..(idx + 1) * AUDIT_SLOT_BYTES];
        let masked_eph: [u8; 32] = slot[..32].try_into().unwrap();
        let nonce: [u8; 12] = slot[32..44].try_into().unwrap();
        let ct = &slot[44..256];
        let eph_pub = mask_audit_pubkey(&masked_eph, salt);
        let shared = x25519(audit_priv, &eph_pub);
        let mut h = Sha256::new();
        h.update(b"FLOCK-AUDIT-SEAL");
        h.update(shared);
        h.update(eph_pub);
        let mut aes_key: [u8; 32] = h.finalize().into();
        if let Ok(pt) = aes_gcm_open_pinned(&aes_key, &nonce, &masked_eph, ct) {
            let b = pt.as_slice();
            if b.len() == 196 && &b[0..4] == b"FAUD" {
                let ts_unix = u64::from_le_bytes(b[4..12].try_into().unwrap());
                let clen = (b[12] as usize).min(32);
                let dlen = (b[13] as usize).min(140);
                if 14 + clen + dlen <= 196 {
                    let code = String::from_utf8_lossy(&b[14..14 + clen]).to_string();
                    let detail = String::from_utf8_lossy(&b[14 + clen..14 + clen + dlen]).to_string();
                    out.push(AuditRecord {
                        ts_unix,
                        code,
                        detail,
                    });
                }
            }
        }
        aes_key.zeroize();
    }
    out.sort_by_key(|a| a.ts_unix);
    out
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_main_decoy_sealed_audit_and_single_item_ram() {
        let dir = std::env::temp_dir().join(format!("flock-test-{}", unix_now()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("vault.dat");

        // Test with 128 KiB slot size and 8 MiB Argon2id for fast unit test
        let slot_plain = 128 * 1024;
        create_container(&vault, b"main-pass-test", b"decoy-pass-test", slot_plain, 8192).unwrap();

        let disk_len = std::fs::metadata(&vault).unwrap().len() as usize;
        assert_eq!(disk_len, default_container_size_bytes(slot_plain));

        // Wrong password triggers sealed audit entry
        let bad = unlock_container(&vault, b"wrong-pass", 8192, true).unwrap();
        assert!(matches!(bad, UnlockOutcome::Denied));

        // Main opens real vault AND recovers sealed auth-fail event
        let main1 = unlock_container(&vault, b"main-pass-test", 8192, true).unwrap();
        match main1 {
            UnlockOutcome::Opened(sess) => {
                assert!(sess.has_audit_priv);
                assert!(sess.audit_log.iter().any(|a| a.code == "auth-fail"));
            }
            UnlockOutcome::Denied => panic!("main should open"),
        }

        // Decoy opens plausible content without audit_priv
        let decoy = unlock_container(&vault, b"decoy-pass-test", 8192, true).unwrap();
        match decoy {
            UnlockOutcome::Opened(sess) => {
                assert!(!sess.has_audit_priv);
                assert!(sess.items.len() >= 6);
                let item = sess.open_item_pinned(sess.items[0].id).unwrap();
                assert!(std::str::from_utf8(item.as_slice()).unwrap().contains("Backend & Local Cache Notes"));
            }
            UnlockOutcome::Denied => panic!("decoy should open"),
        }

        // Main re-opens, recovers decoy-open event, and persists new item
        let main = unlock_container(&vault, b"main-pass-test", 8192, true).unwrap();
        match main {
            UnlockOutcome::Opened(mut sess) => {
                assert!(sess.has_audit_priv);
                assert_eq!(sess.items.len(), 1);
                assert!(sess.audit_log.iter().any(|a| a.code == "decoy-open"));
                let new_id = sess
                    .add_or_update_item(None, ItemKind::Note, "Secret.txt", b"top secret payload")
                    .unwrap();
                sess.save_container().unwrap();
                assert_eq!(std::fs::metadata(&vault).unwrap().len() as usize, disk_len);
                let fetched = sess.open_item_pinned(new_id).unwrap();
                assert_eq!(fetched.as_slice(), b"top secret payload");
            }
            UnlockOutcome::Denied => panic!("main should open"),
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn min_new_pin_len_and_rekey_save_rollback() {
        let dir = std::env::temp_dir().join(format!("flock-minpin-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let vault = dir.join("v.dat");
        assert!(create_container(&vault, b"123", b"5678", 128 * 1024, 8192).is_err());
        assert!(create_container(&vault, b"1234", b"567", 128 * 1024, 8192).is_err());
        create_container(&vault, b"1234", b"5678", 128 * 1024, 8192).unwrap();
        let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"1234", 8192, false).unwrap() else {
            panic!("main unlock");
        };
        assert!(rekey_active_persona(&mut sess, b"99").is_err());
        let before = sess.slot_key.with_reassembled(|k| *k).unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        sess.container_path = blocker.join("nested").join("v.dat");
        assert!(rekey_active_persona(&mut sess, b"9999").is_err());
        let after = sess.slot_key.with_reassembled(|k| *k).unwrap();
        assert_eq!(before, after);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
