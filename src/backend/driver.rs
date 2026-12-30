//! Drive nested calls, splice replacements and tail returns. Each active frame owns its prepared image.

use super::{CheckedCall, Program};
use crate::calc::run_calc;
use crate::contract::policy;
use crate::contract::resolve::plan_user_call;
use crate::frame::boundary;
use crate::frame::Frame;
use crate::gas::settle_compute_gas;
use crate::gas::{GasExtra, StepGas};
use crate::hosts::map_host_fault;
use crate::machine::VmEntry;
use crate::machine::SANDBOX_DEADLINE;
use hvm_exec::{Executor, Poll, Rules, Run, Stop};
use vmwire::rt::Bytecode;
use vmwire::rt::{CallSpec, CallTarget, EffectMode, SpaceCap, Value, VmrtRes};

enum SegmentExit {
    Call(CheckedCall),
    Return(Value),
}

/// Active function frames, with the current frame last.
struct CallFrameStack<I> {
    frames: Vec<(Frame, I)>,
    // IR payment can fail before the new frame receives an image.
    failed_activation: Option<crate::diag::FrameSite>,
}

impl<I> CallFrameStack<I> {
    fn new() -> Self {
        Self {
            frames: Vec::new(),
            failed_activation: None,
        }
    }

    fn top(&mut self) -> &mut Frame {
        &mut self.frames.last_mut().expect("call stack never empty").0
    }

    fn prepare_image(
        executor: &impl Executor<Image = I>,
        host: &mut VmEntry<'_>,
        rules: &Rules<'_>,
        frame: &mut Frame,
    ) -> VmrtRes<I> {
        if frame.ir_format_fee_pending > 0 {
            settle_compute_gas(host, frame.ir_format_fee_pending)?;
            frame.ir_format_fee_pending = 0;
        }
        Ok(executor.prepare(&frame.code, rules))
    }

    fn activate(
        &mut self,
        executor: &impl Executor<Image = I>,
        host: &mut VmEntry<'_>,
        rules: &Rules<'_>,
        mut frame: Frame,
    ) -> vmwire::rt::VmrtErr {
        let image = Self::prepare_image(executor, host, rules, &mut frame).inspect_err(|_| {
            if rules.diagnostics {
                self.failed_activation = Some((&frame).into());
            }
        })?;
        self.frames.push((frame, image));
        Ok(())
    }

    /// Check the result against every returning frame, including callers already at
    /// the end of their code. Resume the first caller with instructions left.
    fn settle_return(
        &mut self,
        mut value: Value,
        cap: &SpaceCap,
        policy: &chain_policy::ChainPolicy,
    ) -> vmwire::rt::VmrtRes<Option<Value>> {
        loop {
            self.top().check_output_type(&mut value, cap, policy)?;
            self.frames.pop();
            let Some((caller, _)) = self.frames.last_mut() else {
                return Ok(Some(value));
            };
            if caller.work.pc != caller.code.len() {
                caller.work.push(value)?;
                return Ok(None);
            }
        }
    }

    fn settle_immediate(
        &mut self,
        value: Value,
        cap: &SpaceCap,
        policy: &chain_policy::ChainPolicy,
    ) -> vmwire::rt::VmrtRes<Option<Value>> {
        let frame = self.top();
        if frame.work.pc == frame.code.len() {
            return self.settle_return(value, cap, policy);
        }
        frame.work.push(value)?;
        Ok(None)
    }

    /// Start at the root. On each call, resolve the target and choose a new frame,
    /// a splice or an RV64IM computation.
    fn start_call(
        &mut self,
        executor: &impl Executor<Image = I>,
        host: &mut VmEntry<'_>,
        program: Program<'_>,
        policy: &chain_policy::ChainPolicy,
    ) -> VmrtRes<Value> {
        let Program {
            exec,
            function: code,
            bindings,
            sign,
            param,
        } = program;
        debug_assert!(self.frames.is_empty());
        let cap = host.cap();
        let gst = host.gst();

        exec.ensure_call_depth(cap)?;
        // The root entry checks the argv shape first.
        if let Some(p) = &param {
            boundary::check_func_argv(p)?;
        }
        let root = Frame::prepare(None, exec, bindings, code, sign, param, (cap, gst), policy)?;

        let deadline = if host.ledger().env().mode == base::ExecMode::Pending {
            SANDBOX_DEADLINE.get()
        } else {
            None
        };
        let rules = Rules {
            policy,
            cap,
            table: host.gas_table(),
            prices: &gst.local,
            fitsh: host.flags().has(crate::UPGRADE_FITSH_OPCODES),
            diagnostics: host.diagnostics().is_some(),
        };
        self.activate(executor, host, &rules, root)?;
        loop {
            let (frame, image) = self.frames.last_mut().expect("call stack never empty");
            let exit = run_segment(executor, host, frame, image, rules, gst, deadline)?;
            match exit {
                SegmentExit::Call(CheckedCall(spec)) => {
                    let curr_exec = self.top().exec;
                    let next_effect = policy::callee_effect(&spec, curr_exec.effect);
                    let next_exec = curr_exec.enter_call(next_effect, cap)?;
                    // Keep arguments on the stack until target resolution succeeds.
                    self.top().check_call_argument(cap)?;
                    // Intercept claimed Ext/Use indexes before the library
                    // table lookup, with the packed argv in a single slot.
                    if let CallSpec::Invoke {
                        target: CallTarget::Ext(lib) | CallTarget::Use(lib),
                        effect,
                        selector,
                    } = spec
                    {
                        if let Some(binding) =
                            host.sandbox_host().filter(|binding| binding.claims(lib))
                        {
                            let param = self.top().work.pop()?;
                            let effect = match effect {
                                EffectMode::Edit => 0,
                                EffectMode::View => 1,
                                EffectMode::Pure => 2,
                            };
                            let value = binding
                                .external_call(lib, selector, effect, param)
                                .map_err(|error| map_host_fault(&error))?;
                            if let Some(value) = self.settle_immediate(value, cap, policy)? {
                                return Ok(value);
                            }
                            continue;
                        }
                    }
                    let mut plan = plan_user_call(host, &spec, &self.top().bindings, policy)?;
                    // The callee's base scope inherits
                    // the CALLER's current intent binding stack top.
                    plan.next_bindings.intent_scope = self.top().intent_state.current_scope();
                    if let Some(calcfn) = plan.fnobj.rv64im_fn() {
                        let value = run_calc(
                            host,
                            calcfn,
                            &plan.fnobj,
                            self.top().work.pop()?,
                            cap,
                            gst,
                            deadline,
                            policy,
                        )?;
                        if let Some(value) = self.settle_immediate(value, cap, policy)? {
                            return Ok(value);
                        }
                        continue;
                    }
                    match spec {
                        CallSpec::Splice { .. } => {
                            let (frame, image) =
                                self.frames.last_mut().expect("splice requires a frame");
                            frame.prepare_splice(
                                next_exec,
                                plan.next_bindings,
                                plan.fnobj.as_ref(),
                                plan.sign,
                                cap,
                                gst,
                                policy,
                            )?;
                            // On IR fee failure the new site is already on the stack.
                            // Do not duplicate it in failed_activation or resume the old image.
                            *image = Self::prepare_image(executor, host, &rules, frame)?;
                        }
                        CallSpec::Invoke { .. } => {
                            let param = self.top().work.pop()?;
                            let next = Frame::prepare(
                                self.frames.last().map(|(frame, _)| frame),
                                next_exec,
                                plan.next_bindings,
                                &plan.fnobj,
                                Some(plan.sign),
                                Some(param),
                                (cap, gst),
                                policy,
                            )?;
                            self.activate(executor, host, &rules, next)?;
                        }
                    }
                }
                SegmentExit::Return(retv) => {
                    if let Some(retv) = self.settle_return(retv, cap, policy)? {
                        return Ok(retv);
                    }
                }
            }
        }
    }
}

pub(super) fn drive(
    executor: &impl Executor,
    host: &mut VmEntry<'_>,
    program: Program<'_>,
    policy: &chain_policy::ChainPolicy,
) -> VmrtRes<Value> {
    let mut stack = CallFrameStack::new();
    let result = stack.start_call(executor, host, program, policy);
    if result.is_err() {
        if let Some(diag) = host.diagnostics() {
            diag.frames = stack
                .failed_activation
                .into_iter()
                .chain(
                    stack
                        .frames
                        .iter()
                        .rev()
                        .map(|(frame, _)| crate::diag::FrameSite::from(frame)),
                )
                .collect();
        }
    }
    result
}

/// One deadline window spans ordinary host yields. A user call returns to
/// the frame stack and starts a fresh window, including immediate returns.
fn run_segment<E: Executor>(
    executor: &E,
    host: &mut VmEntry<'_>,
    frame: &mut Frame,
    image: &E::Image,
    rules: Rules<'_>,
    gst: &GasExtra,
    deadline: Option<std::time::Instant>,
) -> VmrtRes<SegmentExit> {
    let mut poll = Poll::new(deadline);
    loop {
        let mut run = Run::new(&frame.code, rules, &mut poll, |cost| {
            let (compute, resource) = cost.into_parts();
            let mut step = StepGas::new(compute);
            step.buckets.resource = resource;
            super::settle_instruction(host, &step, gst, Ok(()))
        });
        let body = executor.resume(image, &mut frame.work, &mut run);
        let (result, trap) = run.finish(body);
        if let Some((kind, value)) = trap {
            if let Some(diag) = host.diagnostics() {
                diag.stage(frame, kind, value);
            }
        }
        if result.is_err() {
            if let Some(diag) = host.diagnostics() {
                diag.commit_pending();
            }
        }
        match result? {
            Stop::Host => {
                if let Some(call) = handle_host(host, frame, rules.cap, gst)? {
                    return Ok(SegmentExit::Call(call));
                }
            }
            Stop::Return(value) => return Ok(SegmentExit::Return(value)),
        }
    }
}

fn handle_host(
    host: &mut VmEntry<'_>,
    frame: &mut Frame,
    cap: &SpaceCap,
    gst: &GasExtra,
) -> VmrtRes<Option<CheckedCall>> {
    // An invalid exit violates the trusted executor contract. Never turn a
    // backend bug into a new consensus error.
    let inst = Bytecode::try_from_u8(frame.code[frame.work.pc]).expect("invalid host exit");
    let kind = hvm_exec::host_kind(inst).expect("executor yielded at a local opcode");
    // Begin only after opcode classification, even when operand decoding fails.
    let mut step = StepGas::new(host.gas_table().gas(inst as u8));
    frame.work.pc += 1;
    let result = super::services::execute(kind, inst, host, frame, cap, gst, &mut step);
    let result = super::settle_instruction(host, &step, gst, result);
    if result.is_err() {
        if let Some(diag) = host.diagnostics() {
            diag.commit_pending();
        }
    }
    result
}
