//! Accumulate charges and rebates before committing a step.

use vmwire::rt::{ItrErr, ItrErrCode};

/// One step's compute/resource/storage gas.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GasBuckets {
    pub compute: i64,
    pub resource: i64,
    pub storage: i64,
}

impl GasBuckets {
    pub fn total(&self) -> i64 {
        self.compute
            .saturating_add(self.resource)
            .saturating_add(self.storage)
    }

    /// Charging rejects overflow. The public total used for reporting saturates.
    pub(super) fn checked_total(&self) -> Option<i64> {
        self.compute
            .checked_add(self.resource)?
            .checked_add(self.storage)
    }

    pub fn checked_add(&self, other: &Self) -> Option<Self> {
        Some(Self {
            compute: self.compute.checked_add(other.compute)?,
            resource: self.resource.checked_add(other.resource)?,
            storage: self.storage.checked_add(other.storage)?,
        })
    }

    pub fn checked_sub(self, base: Self) -> Option<Self> {
        Some(Self {
            compute: self.compute.checked_sub(base.compute)?,
            resource: self.resource.checked_sub(base.resource)?,
            storage: self.storage.checked_sub(base.storage)?,
        })
    }
}

pub(crate) struct StepGas {
    pub(crate) buckets: GasBuckets,
    pub(crate) rebate: i64,
}

impl StepGas {
    pub(crate) fn new(base_compute: i64) -> Self {
        Self {
            buckets: GasBuckets {
                compute: base_compute,
                ..GasBuckets::default()
            },
            rebate: 0,
        }
    }

    pub(crate) fn resource(&mut self, n: i64) {
        self.buckets.resource = self.buckets.resource.wrapping_add(n);
    }
    pub(crate) fn storage(&mut self, n: i64) {
        self.buckets.storage = self.buckets.storage.wrapping_add(n);
    }
    pub(crate) fn rebate_add(&mut self, n: i64) -> vmwire::rt::VmrtRes<()> {
        self.rebate = self
            .rebate
            .checked_add(n)
            .ok_or_else(|| ItrErr::new(ItrErrCode::GasError, "gas refund overflow"))?;
        Ok(())
    }
}
