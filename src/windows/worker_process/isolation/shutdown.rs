//! Keep normal process exit from cutting off asynchronous worker cleanup.
//! No GUI callback waits here. This also covers a peer still in startup.
use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
const CLOSING: usize = 1 << (usize::BITS - 1);

unsafe extern "C" {
    fn atexit(callback: extern "C" fn()) -> i32;
}

extern "C" fn finish() {
    // Do not use Rust TLS, allocate or acquire locks during CRT teardown.
    ACTIVE.fetch_or(CLOSING, Ordering::AcqRel);
    // SAFETY: these calls take only values and have no initialization requirements.
    unsafe {
        use windows_sys::Win32::System::{SystemInformation::GetTickCount64, Threading::Sleep};
        let start = GetTickCount64();
        while ACTIVE.load(Ordering::Acquire) != CLOSING
            && GetTickCount64().wrapping_sub(start) < 10_000
        {
            Sleep(10);
        }
    }
}

pub(super) struct Lifetime;

impl Lifetime {
    pub(super) fn begin() -> io::Result<Self> {
        static REGISTERED: OnceLock<bool> = OnceLock::new();
        // SAFETY: finish has static lifetime, C ABI, no arguments and cannot unwind.
        if !*REGISTERED.get_or_init(|| unsafe { atexit(finish) == 0 }) {
            return Err(io::Error::other("Cannot register isolation cleanup"));
        }
        ACTIVE
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                (value < CLOSING - 1).then(|| value + 1)
            })
            .map_err(|_| io::Error::other("Isolation host is closing"))?;
        Ok(Self)
    }
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Release);
    }
}
