//! On-chain schedules, their exact wire representation and activation rules.

use super::discount::{calculate_discount_periods, capacity_for_rate};
use super::{ContractDiscountEnv, ContractStorageFeeEnv};
use crate::budget::transient::discount_quota;

use base::params::{ParamSection, ParamTable};

use field::{Decode, Encode, Reader, Uint1, Uint12, Uint8};
use sys::{codes, errc, Error, Rerr, Ret};

/// Rule identifier of the linear limited-capacity storage discount curve.
pub const CONTRACT_STORAGE_RULE_V1: u8 = 1;

/// Optional per-operation storage fee allowances, in bytes.
/// Wire format: two big-endian u64 values, deploy followed by update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContractStorageFreeBytes {
    pub deploy: u64,
    pub update: u64,
}

impl ParamSection for ContractStorageFreeBytes {
    const SECTION_NAME: &'static str = "contract_storage_free_bytes";
}

impl Encode for ContractStorageFreeBytes {
    fn size(&self) -> usize {
        2 * Uint8::SIZE
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint8::from(self.deploy).encode_to(out);
        Uint8::from(self.update).encode_to(out);
    }
}

impl<C: Copy> Decode<C> for ContractStorageFreeBytes {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut cursor = Reader::new(buf, ());
        let deploy: Uint8 = cursor.read()?;
        let update: Uint8 = cursor.read()?;
        Ok((
            Self {
                deploy: deploy.uint(),
                update: update.uint(),
            },
            cursor.used(),
        ))
    }
}

#[derive(Clone, Copy)]
pub enum ContractStorageOperation {
    Deploy,
    Update,
}

impl ContractStorageFreeBytes {
    pub fn read(params: &ParamTable) -> Ret<Self> {
        if params.has(Self::SECTION_NAME) {
            Ok(*params.get_shared::<Self>()?)
        } else {
            Ok(Self::default())
        }
    }

    pub fn billed_bytes(self, operation: ContractStorageOperation, raw_bytes: usize) -> usize {
        let free = match operation {
            ContractStorageOperation::Deploy => self.deploy,
            ContractStorageOperation::Update => self.update,
        };
        raw_bytes.saturating_sub(usize::try_from(free).unwrap_or(usize::MAX))
    }
}

/// The `contract_storage_fee` param section shared by execution and fee quoting.
/// `[rule_version u8][5×u64 BE: T, N, P_min, K_max, P_max][u32 BE count][count × (u64 BE, u64 BE)]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractStorageFeeParams {
    /// Curve/rule version identifier; only v1 exists.
    pub rule_version: u8,
    /// `T`: target fill period in blocks (mainnet v1: 1000).
    pub target_capacity_blocks: u64,
    /// `N`: linear curve steps (mainnet v1: 1000).
    pub curve_steps: u64,
    /// `P_min`: discount floor in periods (mainnet v1: 10).
    pub period_floor: u64,
    /// `K_max`: per-block cap on discount-consumed billed bytes (mainnet v1:
    /// 16384).
    pub max_block_discount_bytes: u64,
    /// `P_max`: full price in periods (mainnet v1: 10000).
    pub store_perm_periods_max: u64,
    /// Append-only `(activation_height, R)` supplement schedule; an EMPTY
    /// schedule disables the mechanism (legacy fixed-price rule).
    pub supplement_schedule: Vec<(u64, u64)>,
}

impl base::params::ParamSection for ContractStorageFeeParams {
    const SECTION_NAME: &'static str = Self::SECTION;
}

impl Encode for ContractStorageFeeParams {
    fn size(&self) -> usize {
        1 + 5 * 8 + 4 + self.supplement_schedule.len() * 16
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint1::from(self.rule_version).encode_to(out);
        for v in [
            self.target_capacity_blocks,
            self.curve_steps,
            self.period_floor,
            self.max_block_discount_bytes,
            self.store_perm_periods_max,
        ] {
            Uint8::from(v).encode_to(out);
        }
        out.extend_from_slice(&(self.supplement_schedule.len() as u32).to_be_bytes());
        for (h, r) in &self.supplement_schedule {
            Uint8::from(*h).encode_to(out);
            Uint8::from(*r).encode_to(out);
        }
    }
}

impl<C: Copy> Decode<C> for ContractStorageFeeParams {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let rule_version: field::Uint1 = r.read()?;
        let mut words = [0u64; 5];
        for slot in words.iter_mut() {
            let v: field::Uint8 = r.read()?;
            *slot = v.uint();
        }
        if r.remaining() < 4 {
            return Err(errc(
                codes::INVALID_FORMAT,
                "storage fee schedule length truncated",
            ));
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&buf[r.used()..r.used() + 4]);
        r.skip(4)?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > r.remaining() / (2 * Uint8::SIZE) {
            return Err(errc(
                codes::INVALID_FORMAT,
                "storage fee schedule entries truncated",
            ));
        }
        let mut schedule = Vec::with_capacity(len);
        for _ in 0..len {
            let h: field::Uint8 = r.read()?;
            let rate: field::Uint8 = r.read()?;
            schedule.push((h.uint(), rate.uint()));
        }
        Ok((
            ContractStorageFeeParams {
                rule_version: rule_version.uint(),
                target_capacity_blocks: words[0],
                curve_steps: words[1],
                period_floor: words[2],
                max_block_discount_bytes: words[3],
                store_perm_periods_max: words[4],
                supplement_schedule: schedule,
            },
            r.used(),
        ))
    }
}

impl ContractStorageFeeParams {
    /// The section name inside the kit parameter table.
    pub const SECTION: &'static str = "contract_storage_fee";

    /// Disabled profile: empty schedule (the legacy fixed-price rule).
    pub fn disabled() -> Self {
        Self {
            rule_version: CONTRACT_STORAGE_RULE_V1,
            target_capacity_blocks: 0,
            curve_steps: 0,
            period_floor: 0,
            max_block_discount_bytes: 0,
            store_perm_periods_max: 10_000,
            supplement_schedule: Vec::new(),
        }
    }

    /// Whether the discount rules apply at all (empty schedule = disabled).
    pub fn is_disabled(&self) -> bool {
        self.supplement_schedule.is_empty()
    }

    /// An enabled schedule is active from genesis.
    pub fn is_active_at(&self, _height: u64) -> bool {
        !self.is_disabled()
    }

    /// Active `(height, R)` schedule entry at `height`: the latest entry at
    /// or before `height`, else the first entry.
    pub fn active_entry(&self, height: u64) -> Option<(u64, u64)> {
        if self.is_disabled() {
            return None;
        }
        self.supplement_schedule
            .iter()
            .rev()
            .find(|(h, _)| *h <= height)
            .copied()
            .or_else(|| self.supplement_schedule.first().copied())
    }

    /// The active per-block supplement rate `R` (the legs' `schedule_rate`).
    pub fn active_rate(&self, height: u64) -> Option<u64> {
        self.active_entry(height).map(|(_, r)| r)
    }

    /// Derived capacity ceiling `C = T × R` at `height` (checked).
    pub fn capacity_at(&self, height: u64) -> Ret<u128> {
        let Some((_, rate)) = self.active_entry(height) else {
            return Err(Error::fault(format!(
                "contract storage fee schedule has no active entry at height {height}"
            )));
        };
        Ok(capacity_for_rate(self.target_capacity_blocks, rate))
    }

    /// Block-level discount quota `K = min(B_start, K_max)`.
    pub fn block_quota(&self, remaining_bytes: u128) -> u128 {
        discount_quota(remaining_bytes, self.max_block_discount_bytes)
    }

    /// Linear integer discount price in storage periods.
    pub fn discount_periods(
        &self,
        remaining_bytes: u128,
        capacity_bytes: u128,
        max_periods: u64,
    ) -> Ret<u64> {
        calculate_discount_periods(
            self.curve_steps,
            self.period_floor,
            remaining_bytes,
            capacity_bytes,
            max_periods,
        )
        .map_err(|error| Error::fault(error.msg))
    }

    /// Consensus validation of the profile (old section 8.A2): v1 freezes
    /// the curve at 1000 steps of 10 periods and requires
    /// `period_floor × curve_steps == P_max`.
    pub fn validate(&self) -> Rerr {
        if self.is_disabled() {
            if self.store_perm_periods_max == 0 {
                return Err(sys::errf!(
                    "fixed contract storage periods must be positive"
                ));
            }
            return Ok(());
        }
        if self.rule_version != CONTRACT_STORAGE_RULE_V1 {
            return Err(sys::errf!(
                "unsupported contract storage rule version {}",
                self.rule_version
            ));
        }
        if self.curve_steps != 1000 || self.period_floor != 10 {
            return Err(sys::errf!(
                "contract storage rule v1 requires curve_steps=1000 and period_floor=10, got {}/{}",
                self.curve_steps,
                self.period_floor
            ));
        }
        if self.period_floor.checked_mul(self.curve_steps) != Some(self.store_perm_periods_max) {
            return Err(sys::errf!(
                "contract storage period_floor {} × curve_steps {} must equal P_max {}",
                self.period_floor,
                self.curve_steps,
                self.store_perm_periods_max
            ));
        }
        if self.target_capacity_blocks == 0 {
            return Err(sys::errf!("contract storage capacity is zero"));
        }
        for &(height, rate) in &self.supplement_schedule {
            if rate == 0 {
                return Err(sys::errf!(
                    "contract storage supplement rate must be positive at height {height}"
                ));
            }
            if Uint12::from_checked(capacity_for_rate(self.target_capacity_blocks, rate)).is_none()
            {
                return Err(sys::errf!(
                    "contract storage capacity overflows Uint12 at height {height}"
                ));
            }
        }
        for pair in self.supplement_schedule.windows(2) {
            let (height, rate) = pair[0];
            let (next_height, next_rate) = pair[1];
            if next_height <= height {
                return Err(sys::errf!(
                    "contract storage activation heights must be strictly increasing"
                ));
            }
            if next_rate < rate {
                return Err(sys::errf!(
                    "contract storage supplement rate decreases at height {next_height}"
                ));
            }
        }
        Ok(())
    }

    /// The legs fee environment at `height`: the discount face when the
    /// schedule is enabled (always the engine's active-from-genesis rule),
    /// `P_max` as the full price.
    pub fn to_env(&self, height: u64) -> ContractStorageFeeEnv {
        ContractStorageFeeEnv {
            perm_periods_max: self.store_perm_periods_max,
            fee_purity_floor: 0, // overlaid by the purity section caller-side
            discount: if self.is_active_at(height) {
                Some(ContractDiscountEnv {
                    target_capacity_blocks: self.target_capacity_blocks,
                    curve_steps: self.curve_steps,
                    period_floor: self.period_floor,
                    max_block_discount_bytes: self.max_block_discount_bytes,
                })
            } else {
                None
            },
        }
    }
}
