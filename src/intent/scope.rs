//! Bind an intent to a frame and restore the previous binding on pop.

use crate::rt::{BoundIntentId, IntentScope};

/// Per-frame intent binding stack with the
/// entry base scope. `current_scope` is the innermost pushed binding or the
/// base; `current_bound_intent_id` flattens it to the bound id.
#[derive(Debug, Clone, Default)]
pub struct IntentScopeState {
    base: IntentScope,
    stack: Vec<BoundIntentId>,
}

impl IntentScopeState {
    pub fn current_scope(&self) -> IntentScope {
        if self.stack.is_empty() {
            self.base
        } else {
            self.stack.last().cloned()
        }
    }

    pub fn current_bound_intent_id(&self) -> BoundIntentId {
        self.current_scope().flatten()
    }

    pub fn base_scope(&self) -> IntentScope {
        self.base
    }

    pub fn len(&self) -> usize {
        self.stack.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stack.is_empty()
    }

    pub fn reset(&mut self, base: IntentScope) {
        self.base = base;
        self.stack.clear();
    }

    pub fn push(&mut self, binding: BoundIntentId) {
        self.stack.push(binding);
    }

    pub fn pop(&mut self) -> Option<BoundIntentId> {
        self.stack.pop()
    }
}
