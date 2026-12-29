//! Transaction accounting and loaded contracts survive a VM rollback.

use crate::contract::ContractCache;
use crate::gas::GasBuckets;

#[derive(Default)]
pub struct WarmState {
    pub(crate) contracts: ContractCache,
    pub(crate) gas: GasBuckets,
    pub(crate) log_bytes_total: usize,
}
