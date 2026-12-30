use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Protects sensitive bytes for the current OS user using Windows DPAPI (`CryptProtectData`),
/// optionally bound to caller-supplied `entropy` (e.g., a PIN-derived key) so malware running
/// under the same Windows user account cannot unseal the blob without the PIN.
#[cfg(windows)]
pub fn protect_for_current_user_with_entropy(
    plaintext: &[u8],
    entropy: Option<&[u8]>,
) -> Result<Vec<u8>, CryptoError> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: e.len() as u32,
        pbData: e.as_ptr() as *mut u8,
    });
    let entropy_ptr = entropy_blob
        .as_ref()
        .map_or(ptr::null(), |b| b as *const CRYPT_INTEGER_BLOB);

    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: `input` and optional `entropy_blob` point to valid slices for the duration of the call;
    // `output` is allocated by DPAPI and freed with `LocalFree` below.
    let ok = unsafe {
        CryptProtectData(
            &input,
            ptr::null(),
            entropy_ptr,
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(CryptoError::MemoryProtection(
            "CryptProtectData (DPAPI) failed".into(),
        ));
    }

    let protected = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(output.pbData as *mut _);
        vec
    };
    Ok(protected)
}

/// Unprotects bytes previously sealed with `protect_for_current_user_with_entropy`.
#[cfg(windows)]
pub fn unprotect_for_current_user_with_entropy(
    protected: &[u8],
    entropy: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: protected.len() as u32,
        pbData: protected.as_ptr() as *mut u8,
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: e.len() as u32,
        pbData: e.as_ptr() as *mut u8,
    });
    let entropy_ptr = entropy_blob
        .as_ref()
        .map_or(ptr::null(), |b| b as *const CRYPT_INTEGER_BLOB);

    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: `input` and optional `entropy_blob` point to valid slices; `output` is zeroized and freed.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            entropy_ptr,
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(CryptoError::MemoryProtection(
            "CryptUnprotectData (DPAPI) failed — wrong PIN or corrupted key".into(),
        ));
    }

    let plain = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let vec = Zeroizing::new(slice.to_vec());
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        LocalFree(output.pbData as *mut _);
        vec
    };
    Ok(plain)
}

#[cfg(not(windows))]
pub fn protect_for_current_user_with_entropy(
    plaintext: &[u8],
    _entropy: Option<&[u8]>,
) -> Result<Vec<u8>, CryptoError> {
    Ok(plaintext.to_vec())
}

#[cfg(not(windows))]
pub fn unprotect_for_current_user_with_entropy(
    protected: &[u8],
    _entropy: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    Ok(Zeroizing::new(protected.to_vec()))
}

pub fn protect_for_current_user(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    protect_for_current_user_with_entropy(plaintext, None)
}

pub fn unprotect_for_current_user(protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    unprotect_for_current_user_with_entropy(protected, None)
}
