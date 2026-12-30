use std::sync::mpsc::{self, Receiver, Sender};

use crate::error::GuardError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    /// OS workstation locked (`Win+L` on Windows, screensaver/logind lock on Linux).
    SessionLocked,
    /// OS workstation unlocked.
    SessionUnlocked,
}

/// Handle allowing tests or UI dev controls to trigger synthetic session lock events.
#[derive(Clone)]
pub struct SessionLockTrigger {
    tx: Sender<SessionEvent>,
}

impl SessionLockTrigger {
    pub fn simulate_os_lock(&self) {
        let _ = self.tx.send(SessionEvent::SessionLocked);
    }

    pub fn simulate_os_unlock(&self) {
        let _ = self.tx.send(SessionEvent::SessionUnlocked);
    }
}

/// Watches for OS workstation lock events (`Win+L` via `WTSRegisterSessionNotification` on Windows).
pub struct SessionLockWatcher {
    rx: Receiver<SessionEvent>,
    trigger: SessionLockTrigger,
}

impl SessionLockWatcher {
    /// Starts listening for OS session lock events.
    pub fn start() -> Result<Self, GuardError> {
        let (tx, rx) = mpsc::channel();
        let trigger = SessionLockTrigger { tx: tx.clone() };

        #[cfg(windows)]
        windows_impl::spawn_wts_listener(tx)?;

        #[cfg(not(windows))]
        {
            let _ = tx;
            tracing::debug!("SessionLockWatcher started in cross-platform/dev mode");
        }

        Ok(Self { rx, trigger })
    }

    /// Returns a cloneable trigger for simulating `Win+L` in dev/test environments.
    pub fn trigger(&self) -> SessionLockTrigger {
        self.trigger.clone()
    }

    /// Non-blocking poll for any pending OS session events.
    pub fn poll_events(&self) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            events.push(ev);
        }
        events
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::sync::mpsc::Sender;
    use std::sync::OnceLock;
    use std::thread;

    use windows::core::w;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, HWND_MESSAGE, MSG, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
        WTS_SESSION_UNLOCK,
    };

    use crate::error::GuardError;
    use crate::session_lock::SessionEvent;

    static EVENT_TX: OnceLock<Sender<SessionEvent>> = OnceLock::new();

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_WTSSESSION_CHANGE {
            if let Some(tx) = EVENT_TX.get() {
                match wparam.0 as u32 {
                    WTS_SESSION_LOCK => {
                        let _ = tx.send(SessionEvent::SessionLocked);
                    }
                    WTS_SESSION_UNLOCK => {
                        let _ = tx.send(SessionEvent::SessionUnlocked);
                    }
                    _ => {}
                }
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    pub fn spawn_wts_listener(tx: Sender<SessionEvent>) -> Result<(), GuardError> {
        let _ = EVENT_TX.set(tx);
        thread::Builder::new()
            .name("richvault-wts-watcher".into())
            .spawn(|| unsafe {
                let class_name = w!("RichVaultSessionWatcher");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(wnd_proc),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                RegisterClassW(&wc);

                let Ok(hwnd) = CreateWindowExW(
                    Default::default(),
                    class_name,
                    w!("RichVaultSessionWatcher"),
                    Default::default(),
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    None,
                    None,
                    None,
                ) else {
                    tracing::error!("failed to create hidden HWND_MESSAGE window for Win+L watcher");
                    return;
                };

                if let Err(err) = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) {
                    tracing::error!(?err, "WTSRegisterSessionNotification failed");
                    return;
                }

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, hwnd, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = WTSUnRegisterSessionNotification(hwnd);
            })
            .map_err(|e| GuardError::SessionWatcher(e.to_string()))?;

        Ok(())
    }
}
