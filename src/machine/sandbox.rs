//! Thread-local deadlines apply only to sandbox runs.

// A synchronous sandbox can enter nested VM frames. Scope the host deadline
// to that worker and restore it even on unwinding. Consensus never consults it.
thread_local! {
    pub(crate) static SANDBOX_DEADLINE: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

pub fn with_sandbox_deadline<T>(until: std::time::Instant, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<std::time::Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SANDBOX_DEADLINE.set(self.0);
        }
    }
    let previous = SANDBOX_DEADLINE.get();
    let _restore = Restore(previous);
    SANDBOX_DEADLINE.set(Some(previous.map_or(until, |old| old.min(until))));
    run()
}
