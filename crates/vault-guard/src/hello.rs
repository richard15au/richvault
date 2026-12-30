use crate::error::GuardError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloAvailability {
    Available,
    NotConfigured,
    DeviceBusy,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloVerification {
    Verified,
    Canceled,
    Rejected,
}

/// Abstraction over Windows Hello (`UserConsentVerifier`) with a cross-platform dev fallback.
pub trait HelloProvider: Send + Sync {
    fn check_availability(&self) -> HelloAvailability;
    fn request_verification(&self, prompt: &str) -> Result<HelloVerification, GuardError>;
}

/// Returns the default platform `HelloProvider`.
pub fn default_hello_provider() -> Box<dyn HelloProvider> {
    #[cfg(windows)]
    {
        Box::new(WindowsHelloProvider)
    }
    #[cfg(not(windows))]
    {
        Box::new(DevHelloProvider::auto_approve())
    }
}

#[cfg(windows)]
pub struct WindowsHelloProvider;

#[cfg(windows)]
impl HelloProvider for WindowsHelloProvider {
    fn check_availability(&self) -> HelloAvailability {
        // Run on a short-lived MTA worker thread so we never block an STA UI thread.
        std::thread::spawn(|| {
            use windows::Security::Credentials::UI::{
                UserConsentVerifier, UserConsentVerifierAvailability,
            };
            use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

            let com_ok = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).is_ok() };
            let availability = match UserConsentVerifier::CheckAvailabilityAsync() {
                Ok(op) => match op.get() {
                    Ok(UserConsentVerifierAvailability::Available) => HelloAvailability::Available,
                    Ok(UserConsentVerifierAvailability::DeviceNotPresent)
                    | Ok(UserConsentVerifierAvailability::NotConfiguredForUser) => {
                        HelloAvailability::NotConfigured
                    }
                    Ok(UserConsentVerifierAvailability::DeviceBusy) => {
                        HelloAvailability::DeviceBusy
                    }
                    _ => HelloAvailability::Unsupported,
                },
                Err(_) => HelloAvailability::Unsupported,
            };
            if com_ok {
                unsafe { CoUninitialize() };
            }
            availability
        })
        .join()
        .unwrap_or(HelloAvailability::Unsupported)
    }

    fn request_verification(&self, prompt: &str) -> Result<HelloVerification, GuardError> {
        // Capture the foreground HWND on the calling thread, then run the WinRT async
        // call on an MTA worker thread (callers on an STA UI thread should prefer
        // `request_verification_async` so the UI message pump keeps running).
        let hwnd_raw = capture_foreground_hwnd();
        run_windows_hello_on_mta(hwnd_raw, prompt.to_string())
    }
}

#[cfg(windows)]
pub fn capture_foreground_hwnd() -> isize {
    use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
    unsafe { GetForegroundWindow().0 as isize }
}

#[cfg(windows)]
pub fn run_windows_hello_on_mta(
    hwnd_raw: isize,
    prompt: String,
) -> Result<HelloVerification, GuardError> {
    use windows::core::{factory, HSTRING};
    use windows::Foundation::IAsyncOperation;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier,
    };
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;

    let com_ok = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).is_ok() };
    let msg = HSTRING::from(prompt.as_str());

    let result = (|| {
        let op: IAsyncOperation<UserConsentVerificationResult> = unsafe {
            let hwnd = HWND(hwnd_raw as *mut _);
            if !hwnd.0.is_null() {
                if let Ok(interop) = factory::<UserConsentVerifier, IUserConsentVerifierInterop>() {
                    interop
                        .RequestVerificationForWindowAsync(hwnd, &msg)
                        .map_err(|e| GuardError::HelloUnavailable(e.to_string()))?
                } else {
                    UserConsentVerifier::RequestVerificationAsync(&msg)
                        .map_err(|e| GuardError::HelloUnavailable(e.to_string()))?
                }
            } else {
                UserConsentVerifier::RequestVerificationAsync(&msg)
                    .map_err(|e| GuardError::HelloUnavailable(e.to_string()))?
            }
        };

        let res = op
            .get()
            .map_err(|e| GuardError::HelloUnavailable(e.to_string()))?;

        match res {
            UserConsentVerificationResult::Verified => Ok(HelloVerification::Verified),
            UserConsentVerificationResult::Canceled => Ok(HelloVerification::Canceled),
            _ => Ok(HelloVerification::Rejected),
        }
    })();

    if com_ok {
        unsafe { CoUninitialize() };
    }
    result
}

/// Spawns a non-blocking Windows Hello verification on a background MTA thread and
/// returns a channel receiver so the UI thread's Win32 message loop never deadlocks.
pub fn request_hello_async(
    prompt: &str,
) -> std::sync::mpsc::Receiver<Result<HelloVerification, GuardError>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let prompt_owned = prompt.to_string();

    #[cfg(windows)]
    {
        let hwnd_raw = capture_foreground_hwnd();
        std::thread::spawn(move || {
            let res = run_windows_hello_on_mta(hwnd_raw, prompt_owned);
            let _ = tx.send(res);
        });
    }

    #[cfg(not(windows))]
    {
        std::thread::spawn(move || {
            let provider = default_hello_provider();
            let res = provider.request_verification(&prompt_owned);
            let _ = tx.send(res);
        });
    }

    rx
}

/// Development / Linux fallback provider for testing Windows Hello flows without WinRT.
pub struct DevHelloProvider {
    availability: HelloAvailability,
    outcome: HelloVerification,
}

impl DevHelloProvider {
    pub fn auto_approve() -> Self {
        Self {
            availability: HelloAvailability::Available,
            outcome: HelloVerification::Verified,
        }
    }

    pub fn always_reject() -> Self {
        Self {
            availability: HelloAvailability::Available,
            outcome: HelloVerification::Rejected,
        }
    }

    pub fn unavailable() -> Self {
        Self {
            availability: HelloAvailability::Unsupported,
            outcome: HelloVerification::Rejected,
        }
    }
}

impl HelloProvider for DevHelloProvider {
    fn check_availability(&self) -> HelloAvailability {
        self.availability
    }

    fn request_verification(&self, _prompt: &str) -> Result<HelloVerification, GuardError> {
        if self.availability != HelloAvailability::Available {
            return Err(GuardError::HelloUnavailable(
                "dev provider configured as unavailable".into(),
            ));
        }
        Ok(self.outcome)
    }
}
