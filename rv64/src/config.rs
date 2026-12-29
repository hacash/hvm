//! Host-only build knobs for the calc micro-VM.
//!
//! The ISA profile, HALT, memory layout and read-only regions are part
//! of the guest ABI. Host configuration cannot change these rules.
//!
//! The only admission parameter is the chain's own
//! [`SpaceCap::calc_mem_kib_max`](crate::rt::SpaceCap::calc_mem_kib_max),
//! passed directly to the verifier and to the packers. Chain caps only rise,
//! so a kernel that passed admission still loads after an upgrade.
//!
//! [`CalcHostConfig`] carries host choices that do **not** change guest
//! semantics. It controls whether to mount the x86-64 image for the
//! lockstep check.

/// Host options applied when a container is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalcHostConfig {
    /// Mount the x86-64 image beside the interpreter.
    /// Official builds default this on; the two engines must agree or the
    /// call is rejected as [`CalcAbortKind::EngineMismatch`](crate::CalcAbortKind::EngineMismatch).
    pub aot_mount: bool,
}

impl Default for CalcHostConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl CalcHostConfig {
    /// All x86-64 builds check both engines unless explicitly disabled.
    pub const fn new() -> Self {
        Self {
            aot_mount: cfg!(all(target_arch = "x86_64", not(feature = "close-rv64-aot"))),
        }
    }

    pub const fn with_aot_mount(self, on: bool) -> Self {
        Self { aot_mount: on }
    }
}
