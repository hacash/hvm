use crate::{LocalCost, Prices, Trap, Work};
use std::time::Instant;
use vmwire::rt::{itr_err_fmt, Bytecode, GasTable, ItrErrCode, SpaceCap, Value, VmrtErr, VmrtRes};

/// Trusted, chain-selected frame engine. Images cannot borrow a transaction.
/// An unavailable optimization must fall back inside this engine.
pub trait Executor: Send + Sync + 'static {
    type Image: 'static;
    fn prepare(&self, code: &[u8], rules: &Rules<'_>) -> Self::Image;
    fn resume(
        &self,
        image: &Self::Image,
        work: &mut Work,
        run: &mut Run<'_, impl FnMut(LocalCost) -> VmrtErr>,
    ) -> VmrtRes<Stop>;
}

pub enum Stop {
    /// PC still points to the opcode. No operands consumed or gas charged.
    Host,
    Return(Value),
}

#[derive(Clone, Copy)]
pub struct Rules<'a> {
    pub policy: &'a chain_policy::ChainPolicy,
    pub cap: &'a SpaceCap,
    pub table: &'a GasTable,
    pub prices: &'a Prices,
    pub fitsh: bool,
    pub diagnostics: bool,
}

/// A user call ends a segment. Ordinary host exits do not.
pub struct Poll {
    deadline: Option<Instant>,
    count: u8,
}

impl Poll {
    pub fn new(deadline: Option<Instant>) -> Self {
        Self { deadline, count: 0 }
    }
}

pub struct Run<'a, F> {
    code: &'a [u8],
    rules: Rules<'a>,
    poll: &'a mut Poll,
    settle: F,
    trap: Option<Trap>,
}

impl<'a, F: FnMut(LocalCost) -> VmrtErr> Run<'a, F> {
    pub fn new(code: &'a [u8], rules: Rules<'a>, poll: &'a mut Poll, settle: F) -> Self {
        Self {
            code,
            rules,
            poll,
            settle,
            trap: None,
        }
    }
    /// Exact bytes of the current activation, also used by the host at a yield.
    #[inline]
    pub fn code(&self) -> &'a [u8] {
        self.code
    }

    #[inline]
    pub fn rules(&self) -> Rules<'a> {
        self.rules
    }

    /// Call once before fetching each logical instruction, including Host and falloff.
    #[inline]
    pub fn poll(&mut self) -> VmrtErr {
        if let Some(until) = self.poll.deadline {
            if self.poll.count == 0 && Instant::now() >= until {
                return itr_err_fmt!(
                    ItrErrCode::ExecutionDeadline,
                    "sandbox execution deadline exceeded"
                );
            }
            self.poll.count = self.poll.count.wrapping_add(1);
        }
        Ok(())
    }

    /// Execute one checked local opcode. Even on failure, settle its full cost first.
    #[inline]
    pub fn local<T>(
        &mut self,
        op: Bytecode,
        body: impl FnOnce(&mut LocalCost, Option<&mut Option<Trap>>) -> VmrtRes<T>,
    ) -> VmrtRes<T> {
        let mut cost = LocalCost::new(self.rules.table.gas(op as u8));
        let result = body(&mut cost, self.rules.diagnostics.then_some(&mut self.trap));
        if let Err(e) = (self.settle)(cost) {
            self.trap = None;
            return Err(e);
        }
        result
    }

    pub fn finish(self, result: VmrtRes<Stop>) -> (VmrtRes<Stop>, Option<Trap>) {
        (result, self.trap)
    }
}
