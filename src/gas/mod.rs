//! Fees accumulate in compute, resource and storage buckets. A single
//! instruction records its deltas before settlement against the ledger.

mod buckets;

pub mod schedule;
mod settlement;

pub use buckets::GasBuckets;
pub(crate) use buckets::StepGas;

pub use schedule::GasExtra;
pub(crate) use settlement::{
    charge_and_commit_buckets, current_buckets, settle_compute_gas, settle_resource_gas,
    settle_step,
};
