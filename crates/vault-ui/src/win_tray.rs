//! Native Windows System Tray icon, customizable Global Hotkey,
//! window hide/restore/maximize, and "Start with Windows" registry toggle.

use std::sync::mpsc::{self, Receiver};

use serde::{Deserialize, Serialize};

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    Toggle,
    Show,
    Lock,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HotkeyMod {
    CtrlShift,
    CtrlAlt,
    AltShift,
}

impl HotkeyMod {
    pub fn label(self) -> &'static str {
        match self {
            Self::CtrlShift => "Ctrl+Shift",
            Self::CtrlAlt => "Ctrl+Alt",
            Self::AltShift => "Alt+Shift",
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::CtrlShift, Self::CtrlAlt, Self::AltShift]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyConfig {
    pub modifiers: HotkeyMod,
    /// Single uppercase ASCII letter (`'A'..='Z'`).
    pub key: char,
}

impl Default for HotkeyConfig {
    fn default() -> Self {
        Self {
            modifiers: HotkeyMod::CtrlShift,
            key: 'V',
        }
    }
}

impl HotkeyConfig {
    pub fn display_label(&self) -> String {
        format!("{}+{}", self.modifiers.label(), self.key.to_ascii_uppercase())
    }
}

/// Starts the Windows System Tray icon + customizable global hotkey listener on a background thread.
pub fn start_system_tray(initial_hotkey: HotkeyConfig) -> Receiver<TrayCommand> {
    let (tx, rx) = mpsc::channel();
    #[cfg(windows)]
    windows_impl::spawn_tray_thread(tx, initial_hotkey);
    #[cfg(not(windows))]
    {
        let _ = (tx, initial_hotkey);
    }
    rx
}

/// Updates the active Windows global hotkey live without restarting RichVault.
#[cfg(windows)]
pub fn update_global_hotkey(cfg: &HotkeyConfig) {
    windows_impl::update_global_hotkey(cfg);
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn update_global_hotkey(_cfg: &HotkeyConfig) {}

/// Hides the RichVault window to the system tray (Windows).
#[cfg(windows)]
pub fn hide_to_tray() {
    windows_impl::set_main_window_visible(false);
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn hide_to_tray() {}

/// Restores, centers, and focuses the RichVault window from the system tray (Windows).
#[cfg(windows)]
pub fn restore_from_tray() {
    windows_impl::set_main_window_visible(true);
}

#[cfg(not(windows))]
pub fn restore_from_tray() {}

/// Centers the RichVault window at the sleek default floating size (~88% x 86% of work area).
#[cfg(windows)]
pub fn center_main_window() {
    windows_impl::center_main_window();
}

#[cfg(not(windows))]
pub fn center_main_window() {}

/// Checks if RichVault is registered to auto-start on Windows login (`HKCU\...\Run\RichVault`).
#[cfg(windows)]
pub fn is_autostart_enabled() -> bool {
    windows_impl::is_autostart_enabled()
}

#[cfg(not(windows))]
pub fn is_autostart_enabled() -> bool {
    false
}

/// Enables or disables auto-start with Windows (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).
#[cfg(windows)]
pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
    windows_impl::set_autostart_enabled(enabled)
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn set_autostart_enabled(_enabled: bool) -> Result<(), String> {
    Err("Start with Windows is only available on Windows".into())
}

#[cfg(windows)]
mod windows_impl {
    use std::ptr;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::mpsc::Sender;
    use std::sync::OnceLock;
    use std::thread;

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT,
    };
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DispatchMessageW, FindWindowW, GetCursorPos, GetMessageW, IsWindowVisible, LoadIconW,
        MoveWindow, PostMessageW, RegisterClassW, SetForegroundWindow, ShowWindow,
        SystemParametersInfoW, TrackPopupMenu, TranslateMessage, IDI_SHIELD, MF_STRING, MSG,
        SPI_GETWORKAREA, SW_HIDE, SW_RESTORE, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD,
        WM_HOTKEY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WM_USER, WNDCLASSW,
    };

    use super::{HotkeyConfig, HotkeyMod, TrayCommand};

    const WM_TRAYICON: u32 = WM_USER + 101;
    const WM_UPDATE_HOTKEY: u32 = WM_USER + 102;
    const HOTKEY_ID: i32 = 1;
    const CMD_SHOW: usize = 1001;
    const CMD_LOCK: usize = 1002;
    const CMD_QUIT: usize = 1003;

    static TRAY_TX: OnceLock<Sender<TrayCommand>> = OnceLock::new();
    static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn encode_mods(m: HotkeyMod) -> u32 {
        match m {
            HotkeyMod::CtrlShift => MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT,
            HotkeyMod::CtrlAlt => MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
            HotkeyMod::AltShift => MOD_ALT | MOD_SHIFT | MOD_NOREPEAT,
        }
    }

    pub fn update_global_hotkey(cfg: &HotkeyConfig) {
        let hwnd_raw = TRAY_HWND.load(Ordering::SeqCst);
        if hwnd_raw == 0 {
            return;
        }
        let mods = encode_mods(cfg.modifiers) as usize;
        let vk = (cfg.key.to_ascii_uppercase() as u32) as isize;
        unsafe {
            let _ = PostMessageW(hwnd_raw as HWND, WM_UPDATE_HOTKEY, mods, vk);
        }
    }

    fn center_hwnd_in_work_area(hwnd: HWND) {
        unsafe {
            let mut wa: RECT = std::mem::zeroed();
            if SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                &mut wa as *mut RECT as *mut _,
                0,
            ) != 0
            {
                let wa_w = (wa.right - wa.left).max(900);
                let wa_h = (wa.bottom - wa.top).max(600);
                let win_w = ((wa_w as f32) * 0.88).round() as i32;
                let win_h = ((wa_h as f32) * 0.86).round() as i32;
                let x = wa.left + (wa_w - win_w) / 2;
                let y = wa.top + (wa_h - win_h) / 2;
                MoveWindow(hwnd, x, y, win_w, win_h, 1);
            }
        }
    }

    pub fn center_main_window() {
        let title = to_wide("RichVault");
        unsafe {
            let hwnd = FindWindowW(ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                center_hwnd_in_work_area(hwnd);
            }
        }
    }

    pub fn set_main_window_visible(visible: bool) {
        let title = to_wide("RichVault");
        unsafe {
            let hwnd = FindWindowW(ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                if visible {
                    ShowWindow(hwnd, SW_RESTORE);
                    center_hwnd_in_work_area(hwnd);
                    SetForegroundWindow(hwnd);
                } else {
                    ShowWindow(hwnd, SW_HIDE);
                }
            }
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_UPDATE_HOTKEY {
            let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
            let _ = RegisterHotKey(hwnd, HOTKEY_ID, wparam as u32, lparam as u32);
            return 0;
        }

        if msg == WM_HOTKEY && wparam as i32 == HOTKEY_ID {
            let title = to_wide("RichVault");
            let main_hwnd = FindWindowW(ptr::null(), title.as_ptr());
            if !main_hwnd.is_null() {
                if IsWindowVisible(main_hwnd) != 0 {
                    ShowWindow(main_hwnd, SW_HIDE);
                } else {
                    ShowWindow(main_hwnd, SW_RESTORE);
                    center_hwnd_in_work_area(main_hwnd);
                    SetForegroundWindow(main_hwnd);
                }
            }
            if let Some(tx) = TRAY_TX.get() {
                let _ = tx.send(TrayCommand::Toggle);
            }
            return 0;
        }

        if msg == WM_TRAYICON {
            let ev = lparam as u32;
            if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                set_main_window_visible(true);
                if let Some(tx) = TRAY_TX.get() {
                    let _ = tx.send(TrayCommand::Show);
                }
                return 0;
            }
            if ev == WM_RBUTTONUP {
                let hmenu = CreatePopupMenu();
                if !hmenu.is_null() {
                    let show_txt = to_wide("Show RichVault");
                    let lock_txt = to_wide("Lock Vault");
                    let quit_txt = to_wide("Quit RichVault");
                    AppendMenuW(hmenu, MF_STRING, CMD_SHOW, show_txt.as_ptr());
                    AppendMenuW(hmenu, MF_STRING, CMD_LOCK, lock_txt.as_ptr());
                    AppendMenuW(hmenu, MF_STRING, CMD_QUIT, quit_txt.as_ptr());

                    let mut pt = POINT { x: 0, y: 0 };
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    let cmd = TrackPopupMenu(
                        hmenu,
                        TPM_RETURNCMD | TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        ptr::null(),
                    ) as usize;
                    DestroyMenu(hmenu);

                    if let Some(tx) = TRAY_TX.get() {
                        match cmd {
                            CMD_SHOW => {
                                set_main_window_visible(true);
                                let _ = tx.send(TrayCommand::Show);
                            }
                            CMD_LOCK => {
                                let _ = tx.send(TrayCommand::Lock);
                            }
                            CMD_QUIT => {
                                let _ = tx.send(TrayCommand::Quit);
                            }
                            _ => {}
                        }
                    }
                }
                return 0;
            }
        }

        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    pub fn spawn_tray_thread(tx: Sender<TrayCommand>, initial_hotkey: HotkeyConfig) {
        let _ = TRAY_TX.set(tx);
        let _ = thread::Builder::new()
            .name("richvault-tray".into())
            .spawn(move || unsafe {
                let class_name = to_wide("RichVaultTrayClass");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(tray_wnd_proc),
                    lpszClassName: class_name.as_ptr(),
                    ..std::mem::zeroed()
                };
                RegisterClassW(&wc);

                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                );
                if hwnd.is_null() {
                    return;
                }
                TRAY_HWND.store(hwnd as isize, Ordering::SeqCst);

                let _ = RegisterHotKey(
                    hwnd,
                    HOTKEY_ID,
                    encode_mods(initial_hotkey.modifiers),
                    initial_hotkey.key.to_ascii_uppercase() as u32,
                );

                let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = 1;
                nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
                nid.uCallbackMessage = WM_TRAYICON;
                let hinst = GetModuleHandleW(ptr::null());
                let embedded_icon = LoadIconW(hinst, 1 as *const u16);
                nid.hIcon = if !embedded_icon.is_null() {
                    embedded_icon
                } else {
                    LoadIconW(ptr::null_mut(), IDI_SHIELD)
                };
                let tip = to_wide("RichVault — Click to open");
                let copy_len = tip.len().min(nid.szTip.len());
                nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
                Shell_NotifyIconW(NIM_ADD, &nid);

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, hwnd, 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                Shell_NotifyIconW(NIM_DELETE, &nid);
                let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
            });
    }

    pub fn is_autostart_enabled() -> bool {
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
        let val_name = to_wide("RichVault");
        unsafe {
            let mut hkey = ptr::null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                return false;
            }
            let exists = RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0;
            RegCloseKey(hkey);
            exists
        }
    }

    pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
        let val_name = to_wide("RichVault");
        unsafe {
            let mut hkey = ptr::null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) != 0 {
                return Err("failed to open HKCU Run registry key".into());
            }
            let status = if enabled {
                let exe = std::env::current_exe()
                    .map_err(|e| e.to_string())?
                    .display()
                    .to_string();
                let cmd = to_wide(&format!("\"{exe}\""));
                RegSetValueExW(
                    hkey,
                    val_name.as_ptr(),
                    0,
                    REG_SZ,
                    cmd.as_ptr() as *const u8,
                    (cmd.len() * 2) as u32,
                )
            } else {
                RegDeleteValueW(hkey, val_name.as_ptr())
            };
            RegCloseKey(hkey);
            if status == 0 {
                Ok(())
            } else {
                Err(format!("registry update returned code {status}"))
            }
        }
    }
}
