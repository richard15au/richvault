//! Windows-specific OS security hardening:
//! - Anti-DLL-Hijacking (`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`)
//! - Anti-Crash-Dump (`SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS)`)
//! - Anti-Debug (`IsDebuggerPresent` + `CheckRemoteDebuggerPresent`)
//! - Anti-Screen-Capture (`SetWindowDisplayAffinity` with `WDA_EXCLUDEFROMCAPTURE`)
//! - Anti-Clipboard-Sniffing (sets `ExcludeClipboardContentFromMonitorProcessing`,
//!   `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0` + `EmptyClipboard`)

/// Applies process-wide Windows exploit/malware hardening at startup.
#[cfg(windows)]
pub fn apply_process_hardening() {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    unsafe {
        // 1. Anti-DLL-Hijacking: restrict default DLL search strictly to System32.
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

        // 2. Anti-Crash-Dump: prevent Windows Error Reporting from dumping process RAM to disk.
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
}

#[cfg(not(windows))]
pub fn apply_process_hardening() {}

/// Anti-Debug: returns `true` if a local or remote debugger is attached to `richvault.exe`.
#[cfg(windows)]
pub fn is_debugger_attached() -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CheckRemoteDebuggerPresent, IsDebuggerPresent,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        if IsDebuggerPresent() != 0 {
            return true;
        }
        let mut remote: i32 = 0;
        if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) != 0 && remote != 0 {
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
pub fn is_debugger_attached() -> bool {
    false
}

/// Enables or disables screen-capture / screen-share protection for the current RichVault window.
/// Returns `true` if applied successfully on Windows.
#[cfg(windows)]
pub fn set_screen_capture_protection(enabled: bool) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
    };

    // SAFETY: Queries the foreground window of this process and sets its display affinity.
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return false;
        }
        let affinity = if enabled {
            WDA_EXCLUDEFROMCAPTURE
        } else {
            WDA_NONE
        };
        SetWindowDisplayAffinity(hwnd, affinity) != 0
    }
}

#[cfg(not(windows))]
pub fn set_screen_capture_protection(_enabled: bool) -> bool {
    false
}

/// Copies a secret to the Windows clipboard while marking it private so Windows `Win+V`
/// Clipboard History, Microsoft Cloud Clipboard Sync, and compliant clipboard monitors ignore it.
/// Returns `true` if handled natively on Windows.
#[cfg(windows)]
pub fn copy_secret_private_clipboard(text: &str) -> bool {
    use std::ptr;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    const CF_UNICODETEXT: u32 = 13;

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn set_dword_format(name: &str, val: u32) {
        let wname = to_wide(name);
        let fmt = RegisterClipboardFormatW(wname.as_ptr());
        if fmt == 0 {
            return;
        }
        let hmem = GlobalAlloc(GMEM_MOVEABLE, 4);
        if hmem.is_null() {
            return;
        }
        let ptr = GlobalLock(hmem) as *mut u32;
        if !ptr.is_null() {
            *ptr = val;
            GlobalUnlock(hmem);
            let _ = SetClipboardData(fmt, hmem);
        }
    }

    unsafe {
        if OpenClipboard(ptr::null_mut()) == 0 {
            return false;
        }
        let _ = EmptyClipboard();

        let wide = to_wide(text);
        let byte_len = wide.len() * 2;
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        let mut ok = false;
        if !hmem.is_null() {
            let dst = GlobalLock(hmem) as *mut u16;
            if !dst.is_null() {
                ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                GlobalUnlock(hmem);
                ok = !SetClipboardData(CF_UNICODETEXT, hmem).is_null();
            }
        }

        if ok {
            // Official Windows privacy formats: exclude from Win+V history, Cloud Sync & monitors.
            set_dword_format("CanIncludeInClipboardHistory", 0);
            set_dword_format("CanUploadToCloudClipboard", 0);
            set_dword_format("ExcludeClipboardContentFromMonitorProcessing", 1);
        }

        let _ = CloseClipboard();
        ok
    }
}

#[cfg(not(windows))]
pub fn copy_secret_private_clipboard(_text: &str) -> bool {
    false
}

/// Immediately empties the OS clipboard so copied secrets do not linger.
#[cfg(windows)]
pub fn clear_os_clipboard() {
    use std::ptr;
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard};

    // SAFETY: Standard Win32 clipboard open -> empty -> close sequence.
    unsafe {
        if OpenClipboard(ptr::null_mut()) != 0 {
            let _ = EmptyClipboard();
            let _ = CloseClipboard();
        }
    }
}

#[cfg(not(windows))]
pub fn clear_os_clipboard() {}
