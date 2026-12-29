//! Check native instruction indices against the environment, control and function
//! tables.

use super::super::native::{NativeCtl, NativeEnv, NativeFunc};

pub fn has_env(idx: u8) -> bool {
    NativeEnv::has_idx(idx)
}

pub fn has_ctl(idx: u8) -> bool {
    NativeCtl::has_idx(idx)
}

pub fn has_func(idx: u8) -> bool {
    NativeFunc::has_idx(idx)
}

/// The exact defined-idx sets, exposed for tests and tools.
pub fn env_idxs() -> Vec<u8> {
    (0..=255u8).filter(|i| NativeEnv::has_idx(*i)).collect()
}

pub fn ctl_idxs() -> Vec<u8> {
    (0..=255u8).filter(|i| NativeCtl::has_idx(*i)).collect()
}

pub fn func_idxs() -> Vec<u8> {
    (0..=255u8).filter(|i| NativeFunc::has_idx(*i)).collect()
}
