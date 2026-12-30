use std::ptr::{self, NonNull};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::System::Memory::{
    GetProcessWorkingSetSizeEx, SetProcessWorkingSetSizeEx, VirtualAlloc, VirtualFree,
    VirtualLock, VirtualUnlock, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

struct ActiveRegion {
    ptr: usize,
    len: usize,
}

static ACTIVE_REGIONS: OnceLock<Mutex<Vec<ActiveRegion>>> = OnceLock::new();
static WORKING_SET_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn registry() -> &'static Mutex<Vec<ActiveRegion>> {
    ACTIVE_REGIONS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Serializes `GetProcessWorkingSetSizeEx` -> `SetProcessWorkingSetSizeEx` -> `VirtualLock`
/// under a single mutex and restores the prior working-set limits if the retry lock fails.
/// Stays non-fatal (`false`) when a job object or policy refuses working-set raises.
fn lock_pages(ptr: *const core::ffi::c_void, len: usize) -> bool {
    let _ws_guard = WORKING_SET_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    unsafe {
        if VirtualLock(ptr, len) != 0 {
            return true;
        }
        let process = GetCurrentProcess();
        let (mut orig_min, mut orig_max, mut orig_flags) = (0usize, 0usize, 0u32);
        if GetProcessWorkingSetSizeEx(process, &mut orig_min, &mut orig_max, &mut orig_flags) == 0 {
            return false;
        }
        let new_min = orig_min.saturating_add(len).saturating_add(64 * 1024);
        let new_max = orig_max.max(new_min.saturating_add(1024 * 1024));
        if SetProcessWorkingSetSizeEx(process, new_min, new_max, orig_flags) == 0 {
            return false;
        }
        if VirtualLock(ptr, len) != 0 {
            return true;
        }
        let _ = SetProcessWorkingSetSizeEx(process, orig_min, orig_max, orig_flags);
        false
    }
}

/// Overwrites memory using volatile stores so the compiler cannot elide wiping.
#[inline(never)]
pub fn volatile_zero(slice: &mut [u8]) {
    for b in slice.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Fills a slice from the Windows kernel CSPRNG (BCryptGenRandom).
pub fn csprng_fill(dst: &mut [u8]) -> Result<(), String> {
    if dst.is_empty() {
        return Ok(());
    }
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            dst.as_mut_ptr(),
            dst.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed: 0x{:08X}", status as u32));
    }
    Ok(())
}

pub fn csprng_u32() -> Result<u32, String> {
    let mut b = [0u8; 4];
    csprng_fill(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

/// Fisher-Yates shuffle seeded exclusively from Windows CSPRNG.
pub fn csprng_shuffle<T>(items: &mut [T]) -> Result<(), String> {
    let n = items.len();
    if n <= 1 {
        return Ok(());
    }
    for i in (1..n).rev() {
        let bound = (i + 1) as u32;
        // Rejection sampling eliminates modulo bias.
        let threshold = u32::MAX - (u32::MAX % bound);
        let j = loop {
            let r = csprng_u32()?;
            if r < threshold {
                break (r % bound) as usize;
            }
        };
        items.swap(i, j);
    }
    Ok(())
}

/// A heap-pinned, VirtualLock'd secret buffer that never moves its contents on the Rust stack
/// and registers itself for emergency SCRAM zeroization on crash, suspend, or session lock.
pub struct PinnedBuffer {
    ptr: NonNull<u8>,
    len: usize,
    cap: usize,
    locked: bool,
}

unsafe impl Send for PinnedBuffer {}

impl PinnedBuffer {
    pub fn new(len: usize) -> Result<Self, String> {
        let alloc_len = len.max(1);
        let raw = unsafe {
            VirtualAlloc(
                ptr::null(),
                alloc_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        } as *mut u8;
        let ptr = NonNull::new(raw).ok_or_else(|| "VirtualAlloc failed".to_string())?;
        let locked = lock_pages(ptr.as_ptr() as *const _, alloc_len);
        if let Ok(mut reg) = registry().lock() {
            reg.push(ActiveRegion {
                ptr: ptr.as_ptr() as usize,
                len: alloc_len,
            });
        }
        let mut buf = Self {
            ptr,
            len,
            cap: alloc_len,
            locked,
        };
        buf.as_mut_slice().fill(0);
        Ok(buf)
    }

    pub fn from_slice(data: &[u8]) -> Result<Self, String> {
        let mut buf = Self::new(data.len())?;
        buf.as_mut_slice().copy_from_slice(data);
        Ok(buf)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_locked_in_ram(&self) -> bool {
        self.locked
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    pub fn wipe_now(&mut self) {
        let full = unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.cap) };
        volatile_zero(full);
    }
}

impl Drop for PinnedBuffer {
    fn drop(&mut self) {
        self.wipe_now();
        if let Ok(mut reg) = registry().lock() {
            let addr = self.ptr.as_ptr() as usize;
            reg.retain(|r| r.ptr != addr);
        }
        unsafe {
            if self.locked {
                VirtualUnlock(self.ptr.as_ptr() as *const _, self.cap);
            }
            VirtualFree(self.ptr.as_ptr() as *mut _, 0, MEM_RELEASE);
        }
    }
}

/// Stores a 32-byte key across 3 separate VirtualLock'd allocations (key = A ^ B ^ C).
/// The contiguous key only exists inside an ephemeral PinnedBuffer during single-item crypto.
pub struct SplitKey {
    s0: PinnedBuffer,
    s1: PinnedBuffer,
    s2: PinnedBuffer,
}

impl SplitKey {
    pub fn from_pinned(secret: &PinnedBuffer) -> Result<Self, String> {
        if secret.len() != 32 {
            return Err("SplitKey requires 32 bytes".to_string());
        }
        let mut s0 = PinnedBuffer::new(32)?;
        let mut s1 = PinnedBuffer::new(32)?;
        let mut s2 = PinnedBuffer::new(32)?;
        csprng_fill(s0.as_mut_slice())?;
        csprng_fill(s1.as_mut_slice())?;
        let src = secret.as_slice();
        let a = s0.as_slice();
        let b = s1.as_slice();
        let c = s2.as_mut_slice();
        for i in 0..32 {
            c[i] = src[i] ^ a[i] ^ b[i];
        }
        Ok(Self { s0, s1, s2 })
    }

    pub fn with_reassembled<R>(&self, f: impl FnOnce(&[u8; 32]) -> R) -> Result<R, String> {
        let mut tmp = PinnedBuffer::new(32)?;
        let a = self.s0.as_slice();
        let b = self.s1.as_slice();
        let c = self.s2.as_slice();
        let out = tmp.as_mut_slice();
        for i in 0..32 {
            out[i] = a[i] ^ b[i] ^ c[i];
        }
        let key_ref: &[u8; 32] = (&*out)
            .try_into()
            .map_err(|_| "split key length mismatch".to_string())?;
        Ok(f(key_ref))
    }
}

/// Emergency SCRAM wipe across all live PinnedBuffers. Safe to invoke from crash/suspend handlers.
pub fn scram_all_pinned_memory() {
    if let Some(m) = ACTIVE_REGIONS.get() {
        if let Ok(reg) = m.try_lock() {
            for r in reg.iter() {
                if r.ptr != 0 && r.len > 0 {
                    let slice = unsafe { std::slice::from_raw_parts_mut(r.ptr as *mut u8, r.len) };
                    volatile_zero(slice);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_and_split_key_roundtrip_and_wipe() {
        let mut raw = [0x42u8; 32];
        let p = PinnedBuffer::from_slice(&raw).unwrap();
        volatile_zero(&mut raw);
        let split = SplitKey::from_pinned(&p).unwrap();
        assert_ne!(split.s0.as_slice(), &[0x42u8; 32]);
        assert_ne!(split.s1.as_slice(), &[0x42u8; 32]);
        let ok = split
            .with_reassembled(|k| k == &[0x42u8; 32])
            .unwrap();
        assert!(ok);
        drop(p);
        assert!(registry().lock().unwrap().len() >= 3);
        drop(split);
    }

    #[test]
    fn slot_sized_buffers_two_concurrent_do_not_panic_and_check_lock() {
        let a = PinnedBuffer::new(4 * 1024 * 1024).unwrap();
        let b = PinnedBuffer::new(4 * 1024 * 1024).unwrap();
        assert_eq!(a.len(), 4 * 1024 * 1024);
        assert_eq!(b.len(), 4 * 1024 * 1024);
        if std::env::var_os("FLOCK_REQUIRE_PAGE_LOCK").is_some() {
            assert!(a.is_locked_in_ram(), "first 4 MiB slot must lock when elevated");
            assert!(b.is_locked_in_ram(), "second 4 MiB slot must lock when elevated");
        }
    }
}
