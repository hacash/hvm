//! Execution of validated RV64 kernels. The only native-code boundary is the private AOT backend.
#![deny(unsafe_code)]
pub use config::CalcHostConfig;
pub use vmwire::rt;
use vmwire::rt::VmrtRes;
pub use vmwire::rt::calc::*;
#[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
use vmwire::rt::{ItrErr, ItrErrCode};
#[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
#[allow(unsafe_code)]
mod aot;
mod config;

pub mod interp;

/// Deterministic call receipt shared by the interpreter and AOT backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcReceipt {
    pub image_id: [u8; 32],
    pub input_hash: [u8; 32],
    /// SHA-256 of the output bytes; SHA-256 of empty on any abort.
    pub output_hash: [u8; 32],
    /// 0 on success or architectural abort; guest-reported nonzero halt
    /// code otherwise.
    pub exit_code: u64,
    /// `None` on a successful halt (exit_code = 0). Guest nonzero halt is
    /// classified as [`CalcAbortKind::Trap`].
    pub abort: Option<CalcAbortKind>,
    pub cycles_used: u64,
}

/// Result of one calc invocation through the HVM call layer, carrying the
/// gas actually consumed so the caller can charge it on both the success
/// and the abort path (failures charge up to the stop point).
///
/// The SHA-256 proof statement is **not** computed here: hashing input and
/// output on every consensus call would be uncharged host work. Callers
/// that need a receipt use [`CalcFnObj::receipt`].
#[derive(Debug, Clone)]
pub struct CalcExec {
    /// Output bytes on success; abort classification otherwise.
    pub result: Result<Vec<u8>, CalcAbortKind>,
    /// Cycles consumed up to the stop point (exact on success).
    pub cycles_used: u64,
    /// Resource charge: ceil(in/16) + ceil(out/16) + 2 per declared KiB.
    pub resource: i64,
    /// 0 on success or architectural abort; guest HALT nonzero `a0`
    /// otherwise (mapped to [`CalcAbortKind::Trap`] in `result`).
    pub exit_code: u64,
}

/// Abort classification mirroring `interp::CalcAbort` without the message
/// payload (mapped to `ItrErr` by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalcAbortKind {
    Trap,
    OutOfGas,
    /// The host machine's wall-clock deadline elapsed mid-run. Only the
    /// interpreter observes a deadline (see [`CalcFnObj::run`]).
    Deadline,
    /// The pre-run resource budget cannot cover the minimum charge.
    OutOfResource,
    /// Interpreter and AOT disagreed on gas or the result. Fatal for the
    /// transaction; not a guest-visible abort.
    EngineMismatch,
}

/// Per-call execution limits. `resource < 0` means the resource budget is
/// unlimited; `deadline` is only set by non-consensus builders.
#[derive(Debug, Clone, Copy)]
pub struct CalcRunLimits {
    pub cycles: u64,
    pub resource: i64,
    pub deadline: Option<std::time::Instant>,
}

/// A verified calc function attached to a contract (built once at load).
pub struct CalcFnObj {
    container: container::CalcContainer,
    module: verify::CalcModule,
    /// Lazily hashed canonical image ID. `OnceLock` keeps the build path
    /// free of uncharged hashing while avoiding a second code path.
    image_id: std::sync::OnceLock<[u8; 32]>,
    /// Mounted x86-64 image. `None` means this object runs on the interpreter
    /// only (feature off, or the host turned AOT off). The consensus call
    /// path holds an `Arc`, so the image stays mounted there.
    #[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
    aot: Option<aot::AotFunc>,
}

impl std::fmt::Debug for CalcFnObj {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalcFnObj")
            .field("container", &self.container)
            .field("image_id", &self.image_id())
            .field("module", &"<verified>")
            .finish()
    }
}

impl CalcFnObj {
    /// Verify a container under the chain's current `SpaceCap` and build the
    /// executable object. This is the production deploy/load entry: the only
    /// chain input is `cap.calc_mem_kib_max`, and `host.aot_mount` selects
    /// the lockstep check.
    pub fn build(
        c: container::CalcContainer,
        cap: &SpaceCap,
        host: CalcHostConfig,
    ) -> VmrtRes<Self> {
        Self::prepare(verify::VerifiedKernel::new(c, cap)?, host)
    }

    pub fn prepare(kernel: verify::VerifiedKernel, host: CalcHostConfig) -> VmrtRes<Self> {
        let (c, module) = kernel.into_parts();
        #[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
        let aot =
            if host.aot_mount {
                Some(aot::aot_compile(&module, &c).ok_or_else(|| {
                    ItrErr::new(ItrErrCode::ContractError, "calc aot compile failed")
                })?)
            } else {
                None
            };
        #[cfg(not(all(not(feature = "close-rv64-aot"), target_arch = "x86_64")))]
        let _ = host;
        Ok(Self {
            container: c,
            module,
            image_id: std::sync::OnceLock::new(),
            #[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
            aot,
        })
    }

    /// [`Self::build`] under the default chain caps. Tests and the testkit
    /// only: production deploy/load pass the live `SpaceCap`.
    pub fn build_default(c: container::CalcContainer) -> VmrtRes<Self> {
        Self::build(c, &SpaceCap::new(0), CalcHostConfig::new())
    }

    /// [`Self::build_default`] with host-only knobs applied. Tests only.
    pub fn build_with_host(
        c: container::CalcContainer,
        host: config::CalcHostConfig,
    ) -> VmrtRes<Self> {
        Self::build(c, &SpaceCap::new(0), host)
    }

    /// Declared usable memory in KiB (resource/setup charge input).
    pub fn mem_kib(&self) -> u32 {
        self.container.mem_kib
    }

    pub fn output_max(&self) -> u16 {
        self.container.output_max
    }

    /// Canonical image ID of the attached container. Hashed on first use and
    /// cached; the value is fully determined by the container bytes.
    pub fn image_id(&self) -> [u8; 32] {
        *self.image_id.get_or_init(|| self.container.image_id())
    }

    /// Whether an AOT image is mounted on this object.
    #[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
    pub fn aot_mounted(&self) -> bool {
        self.aot.is_some()
    }

    /// Whether an AOT image is mounted on this object. Always false on
    /// targets without the x86-64 backend.
    #[cfg(not(all(not(feature = "close-rv64-aot"), target_arch = "x86_64")))]
    pub fn aot_mounted(&self) -> bool {
        false
    }

    /// Derived proof statement for a completed [`CalcExec`]. SHA-256 of
    /// input/output is charged to the caller that asks, not to consensus
    /// execution.
    pub fn receipt(&self, input: &[u8], exec: &CalcExec) -> CalcReceipt {
        let abort = match &exec.result {
            Ok(_) => None,
            Err(a) => Some(*a),
        };
        let output: &[u8] = match &exec.result {
            Ok(o) => o,
            Err(_) => &[],
        };
        CalcReceipt {
            image_id: self.image_id(),
            input_hash: sha256_bytes(input),
            output_hash: if abort.is_none() {
                sha256_bytes(output)
            } else {
                sha256_bytes(&[])
            },
            exit_code: exec.exit_code,
            abort,
            cycles_used: exec.cycles_used,
        }
    }

    /// Run with the HVM gas rules; never touches host state.
    pub fn run(&self, input: &[u8], limits: CalcRunLimits) -> CalcExec {
        let lay = self.container.layout();
        let in_res = ceil_div(input.len() as u64, 16) as i64;
        // Resource/setup charges use declared usable memory (mem_kib), not
        // the unmapped [0, CODE_BASE) page.
        let mem_res = (lay.usable_len / 1024) as i64 * CALC_MEM_RESOURCE_PER_KIB;
        // The whole resource charge is known before the run: input bytes,
        // declared memory, and `output_max` (the container's declared
        // maximum, even when a smaller output is returned). Admission caps
        // reserve the same maximum, so a call that passes this pre-flight can
        // never exceed the resource budget after the run. There is no
        // post-run resource check.
        let out_res_max = ceil_div(lay.output_max, 16) as i64;
        // Pre-flight checks charge base gas only: they run before any cycle.
        if input.len() as u64 > lay.input_max {
            return calc_exec(Err(CalcAbortKind::Trap), 0, 0, 0, 0);
        }
        if limits.resource >= 0
            && in_res.saturating_add(mem_res).saturating_add(out_res_max) > limits.resource
        {
            return calc_exec(Err(CalcAbortKind::OutOfResource), 0, 0, 0, 0);
        }
        // The per-call setup charge (memory allocation + zeroing + image
        // copies) is deducted up front and always kept, even on traps.
        let setup = CALC_SETUP_BASE_CYCLES + (lay.usable_len / 1024) * CALC_SETUP_PER_KIB_CYCLES;
        if limits.cycles < setup {
            // Terminal OutOfGas: report the attempted setup charge only, not
            // the whole remaining budget. A tx reaching this abort cannot be
            // included, so nothing beyond setup is burned; if ceil(setup/CYCLES_PER_COMPUTE)
            // then exceeds the compute bucket, settle fails with the same
            // ItrErrCode::OutOfGas — the failure class never changes.
            return calc_exec(Err(CalcAbortKind::OutOfGas), setup, 0, in_res, mem_res);
        }
        // Compare the entire stop state, including registers and memory that
        // are invisible to the guest caller. Charge only one execution.
        // A deadline is a host-side stop and cannot be compared against AOT.
        #[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
        if let Some(aot) = self.aot.as_ref() {
            let budget = limits.cycles - setup;
            let interpreted = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (r, regs, mem) = interp::run_lockstep(
                    &self.module,
                    &self.container,
                    input,
                    budget,
                    limits.deadline,
                );
                (engine_from_interp(setup, r), regs, mem)
            })) {
                Ok(out) => out,
                Err(_) => return calc_exec(Err(CalcAbortKind::EngineMismatch), 0, 0, 0, 0),
            };
            let native = || {
                let (out, regs, mem) =
                    aot.run_with_state(&self.module, &self.container, input, budget);
                (engine_from_aot(setup, out), regs, mem)
            };
            return checked_execution(interpreted, native, in_res, mem_res);
        }
        let out = engine_from_interp(
            setup,
            interp::run(
                &self.module,
                &self.container,
                input,
                limits.cycles - setup,
                limits.deadline,
            ),
        );
        calc_exec(out.result, out.cycles_used, out.exit_code, in_res, mem_res)
    }
}

/// One engine's gas and consensus-observable outcome, compared by the
/// lockstep check.
#[derive(Clone, PartialEq, Eq)]
struct EngineOut {
    result: Result<Vec<u8>, CalcAbortKind>,
    cycles_used: u64,
    exit_code: u64,
}

#[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
type StopState = (EngineOut, [u64; 32], Vec<u8>);

#[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
fn checked_execution(
    interpreted: StopState,
    run_native: impl FnOnce() -> StopState,
    input: i64,
    mem: i64,
) -> CalcExec {
    // An expired sandbox has no comparable guest stop. Starting the native
    // run here could spend the entire remaining budget after cancellation.
    if !matches!(interpreted.0.result, Err(CalcAbortKind::Deadline)) {
        let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run_native));
        if !matches!(native, Ok(state) if state == interpreted) {
            return calc_exec(Err(CalcAbortKind::EngineMismatch), 0, 0, 0, 0);
        }
    }
    let out = interpreted.0;
    calc_exec(out.result, out.cycles_used, out.exit_code, input, mem)
}

fn engine_from_interp(
    setup: u64,
    exec: Result<interp::CalcRun, (interp::CalcAbort, u64)>,
) -> EngineOut {
    match exec {
        Ok(r) => EngineOut {
            result: Ok(r.output),
            cycles_used: setup + r.cycles_used,
            exit_code: 0,
        },
        Err((abort, used)) => {
            let (cls, exit_code) = match abort {
                interp::CalcAbort::Trap(_) => (CalcAbortKind::Trap, 0),
                interp::CalcAbort::GuestExit(code) => (CalcAbortKind::Trap, code),
                interp::CalcAbort::OutOfGas => (CalcAbortKind::OutOfGas, 0),
                interp::CalcAbort::Deadline => (CalcAbortKind::Deadline, 0),
            };
            EngineOut {
                result: Err(cls),
                cycles_used: setup + used,
                exit_code,
            }
        }
    }
}

#[cfg(all(not(feature = "close-rv64-aot"), target_arch = "x86_64"))]
fn engine_from_aot(setup: u64, out: aot::AotOutcome) -> EngineOut {
    EngineOut {
        result: match out.abort {
            None => Ok(out.output.unwrap_or_default()),
            Some(a) => Err(a),
        },
        cycles_used: setup + out.cycles_used,
        exit_code: out.exit_code,
    }
}

/// Assemble one [`CalcExec`]: the resource charge is the input, actual output
/// and declared-memory terms (an abort has no output term).
fn calc_exec(
    result: Result<Vec<u8>, CalcAbortKind>,
    cycles_used: u64,
    exit_code: u64,
    in_res: i64,
    mem_res: i64,
) -> CalcExec {
    let out_res = match &result {
        Ok(o) => ceil_div(o.len() as u64, 16) as i64,
        Err(_) => 0,
    };
    CalcExec {
        result,
        cycles_used,
        resource: in_res.saturating_add(out_res).saturating_add(mem_res),
        exit_code,
    }
}
