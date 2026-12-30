use std::fmt;
use std::sync::Mutex;

use zeroize::Zeroize;

use crate::error::CryptoError;

pub const KEY_LEN: usize = 32;

/// A 256-bit key held in locked, protected memory and zeroized on drop.
///
/// Platform protections:
/// - **Windows**: Locks the backing memory page with `VirtualLock` to prevent swapping
///   and encrypts the key bytes in-place at rest using `CryptProtectMemory`
///   (`CRYPTPROTECTMEMORY_SAME_PROCESS`). Bytes are decrypted only for the duration of
///   `with_key` and immediately re-protected before returning.
/// - **Unix (Linux/macOS)**: Locks the backing memory with `libc::mlock` (best-effort
///   depending on `RLIMIT_MEMLOCK`) and unlocks + zeroizes on drop.
pub struct ProtectedKey {
    inner: Mutex<KeyBuffer>,
    mem_locked: bool,
    #[cfg(windows)]
    encrypted_at_rest: bool,
}

struct KeyBuffer {
    // Heap-allocated fixed 32-byte array (32 is a multiple of CRYPTPROTECTMEMORY_BLOCK_SIZE = 16).
    bytes: Box<[u8; KEY_LEN]>,
}

impl ProtectedKey {
    /// Creates a new `ProtectedKey` from raw 32-byte key material, zeroizing the caller's copy.
    pub fn new(mut raw: [u8; KEY_LEN]) -> Result<Self, CryptoError> {
        let mut bytes = Box::new(raw);
        raw.zeroize();

        let mem_locked = platform::lock_memory(bytes.as_mut_ptr(), KEY_LEN);

        #[cfg(windows)]
        let encrypted_at_rest = {
            platform::protect_memory(bytes.as_mut_ptr(), KEY_LEN)?;
            true
        };

        Ok(Self {
            inner: Mutex::new(KeyBuffer { bytes }),
            mem_locked,
            #[cfg(windows)]
            encrypted_at_rest,
        })
    }

    /// Generates a cryptographically random 256-bit `ProtectedKey`.
    pub fn random() -> Result<Self, CryptoError> {
        use rand::RngCore;
        let mut raw = [0u8; KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        Self::new(raw)
    }

    /// Returns whether the OS memory lock (`VirtualLock` / `mlock`) succeeded.
    pub fn is_mem_locked(&self) -> bool {
        self.mem_locked
    }

    /// Returns whether in-memory encryption (`CryptProtectMemory`) is active.
    pub fn is_encrypted_at_rest(&self) -> bool {
        #[cfg(windows)]
        {
            self.encrypted_at_rest
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Temporarily exposes the unprotected key bytes to closure `f`.
    /// On Windows, calls `CryptUnprotectMemory` before invoking `f` and
    /// `CryptProtectMemory` immediately afterwards (even if `f` returns early).
    pub fn with_key<R>(&self, f: impl FnOnce(&[u8; KEY_LEN]) -> R) -> Result<R, CryptoError> {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CryptoError::MemoryProtection("key mutex poisoned".into()))?;

        #[cfg(windows)]
        {
            if self.encrypted_at_rest {
                platform::unprotect_memory(guard.bytes.as_mut_ptr(), KEY_LEN)?;
            }
        }

        let result = f(&guard.bytes);

        #[cfg(windows)]
        {
            if self.encrypted_at_rest {
                platform::protect_memory(guard.bytes.as_mut_ptr(), KEY_LEN)?;
            }
        }

        Ok(result)
    }

    /// Clones the key into a new `ProtectedKey` instance.
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        let mut copy = [0u8; KEY_LEN];
        self.with_key(|k| copy.copy_from_slice(k))?;
        Self::new(copy)
    }
}

impl Drop for ProtectedKey {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.bytes.zeroize();
            if self.mem_locked {
                platform::unlock_memory(guard.bytes.as_mut_ptr(), KEY_LEN);
            }
        }
    }
}

impl fmt::Debug for ProtectedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedKey")
            .field("bytes", &"[REDACTED]")
            .field("mem_locked", &self.mem_locked)
            .field("encrypted_at_rest", &self.is_encrypted_at_rest())
            .finish()
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;

    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectMemory, CryptUnprotectMemory, CRYPTPROTECTMEMORY_SAME_PROCESS,
    };
    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};

    use crate::error::CryptoError;

    pub fn lock_memory(ptr: *mut u8, len: usize) -> bool {
        // SAFETY: `ptr` points to a valid heap allocation of `len` bytes.
        unsafe { VirtualLock(ptr as *const c_void, len) != 0 }
    }

    pub fn unlock_memory(ptr: *mut u8, len: usize) {
        // SAFETY: `ptr` was previously locked with `VirtualLock`.
        unsafe {
            let _ = VirtualUnlock(ptr as *const c_void, len);
        }
    }

    pub fn protect_memory(ptr: *mut u8, len: usize) -> Result<(), CryptoError> {
        // SAFETY: `len` is 32 bytes, an exact multiple of CRYPTPROTECTMEMORY_BLOCK_SIZE (16).
        let ok = unsafe {
            CryptProtectMemory(ptr as *mut c_void, len as u32, CRYPTPROTECTMEMORY_SAME_PROCESS)
        };
        if ok == 0 {
            Err(CryptoError::MemoryProtection(
                "CryptProtectMemory failed".into(),
            ))
        } else {
            Ok(())
        }
    }

    pub fn unprotect_memory(ptr: *mut u8, len: usize) -> Result<(), CryptoError> {
        // SAFETY: `ptr` was protected with `CryptProtectMemory` using SAME_PROCESS.
        let ok = unsafe {
            CryptUnprotectMemory(ptr as *mut c_void, len as u32, CRYPTPROTECTMEMORY_SAME_PROCESS)
        };
        if ok == 0 {
            Err(CryptoError::MemoryProtection(
                "CryptUnprotectMemory failed".into(),
            ))
        } else {
            Ok(())
        }
    }
}

#[cfg(unix)]
mod platform {
    use std::ffi::c_void;

    pub fn lock_memory(ptr: *mut u8, len: usize) -> bool {
        // SAFETY: `ptr` points to a valid heap allocation of `len` bytes.
        unsafe { libc::mlock(ptr as *const c_void, len) == 0 }
    }

    pub fn unlock_memory(ptr: *mut u8, len: usize) {
        // SAFETY: `ptr` was previously locked with `mlock`.
        unsafe {
            let _ = libc::munlock(ptr as *const c_void, len);
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    pub fn lock_memory(_ptr: *mut u8, _len: usize) -> bool {
        false
    }

    pub fn unlock_memory(_ptr: *mut u8, _len: usize) {}
}
