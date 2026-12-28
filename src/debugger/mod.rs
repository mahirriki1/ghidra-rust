//! The simulator is confined to development builds. Live sessions never use
//! the static worker, project paths, cached addresses or extracted images.
#[cfg(feature = "test-hooks")]
mod simulator;
#[cfg(feature = "test-hooks")]
pub use simulator::{Action, State, run_simulator};
#[cfg(feature = "test-hooks")]
use simulator::{read_frame, send_frame};
#[cfg(feature = "test-hooks")]
mod transport;
#[cfg(feature = "test-hooks")]
pub use transport::Session;
#[cfg(feature = "test-hooks")]
mod panel;
#[cfg(feature = "test-hooks")]
pub(crate) use panel::Panel;

#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
pub mod live;
#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
pub mod trace;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use live as linux;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use live as windows;
#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
pub(crate) mod live_panel;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "test-hooks",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct X64Registers {
    pub rip: u64,
    pub rsp: u64,
    pub rax: u64,
}
