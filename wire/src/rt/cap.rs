//! Runtime space caps, ported from `old/vm/src/rt/cap.rs`. The L1 (mainnet)
//! defaults are consensus constants; a sidechain raises fields through its
//! own configuration. Same values and comments as the old tree.

/// Max materialized call-data body (ACTION bodies, Concat-NTFUNC argv, and
/// calc kernel input). Consensus runtime rule, not height-gated.
pub const CALL_DATA_MAX: usize = 5120;

/// Number of guest heap bytes allocated per HGROW segment.
pub const HEAP_SEGMENT_BYTES: usize = 256;

/// Default of `SpaceCap::calc_mem_kib_max` (64 KiB on L1).
pub const CALC_MEM_KIB_MAX: u32 = 64;

/// Default of `SpaceCap::heap_grow_segment` (per-grow HGROW segment cap).
pub const HEAP_GROW_SEGMENT_DEFAULT: usize = 16;

#[derive(Debug, Clone)]
pub struct SpaceCap {
    pub loaded_contract: usize, // 20
    pub call_depth: usize,      // 32

    pub value_size: usize, // 1280
    /// Max materialized ACTION / Concat-NTFUNC / calc input length.
    pub call_data_size: usize, // 5120
    pub tuple_length: usize,
    pub compo_length: usize,

    pub storage_period: u64,
    pub storage_live_max_periods: u64,
    pub storage_recv_max_periods: u64,

    pub stack_slot: usize, // 256
    pub local_slot: usize, // 256

    pub heap_segment: usize, // 64 segments

    /// Max segments of one single HGROW (per-grow cap).
    pub heap_grow_segment: usize, // 16

    pub global: usize,           // 40
    pub memory: usize,           // 24
    pub kv_key_size: usize,      // 128
    pub status_pure_size: usize, // 128

    /// Max total log bytes per execution context.
    pub log_size: usize, // 9600

    pub contract_size: usize,         // 65535
    pub function_size: usize,         // 65535 / 4
    pub inherit: usize,               // 12
    pub library: usize,               // 64
    pub p2sh_set: usize,              // 128
    pub p2sh_merkle_depth_max: usize, // 8
    pub p2sh_lockbox_size_max: usize, // 4096
    pub reentry_level: u32,           // 1 (ACTION re-entry limit)

    pub intent_bind_depth: usize, // 10
    pub intent_new: usize,        // 128
    pub intent_key: usize,        // 32

    /// Deploy admission for a calc kernel's `mem_kib` (L1: 64).
    pub calc_mem_kib_max: u32,
    /// Max encoded calc container (header + code + rodata + init).
    pub calc_image_max: usize,
}

/// Execution context for NTFUNC dispatch (old `rt::NativeFnEnv`): the
/// interpreter supplies the active `SpaceCap`.
#[derive(Clone, Copy)]
pub struct NativeFnEnv<'a> {
    pub policy: &'a chain_policy::ChainPolicy,
    pub cap: &'a SpaceCap,
}

impl<'a> NativeFnEnv<'a> {
    #[inline]
    pub fn new(cap: &'a SpaceCap, policy: &'a chain_policy::ChainPolicy) -> Self {
        Self { cap, policy }
    }
}

impl Default for SpaceCap {
    fn default() -> Self {
        Self::new(0)
    }
}

impl SpaceCap {
    /// Old `DEFAULT_TUPLE_LENGTH`.
    pub const DEFAULT_TUPLE_LENGTH: usize = 32;

    /// Old runtime compo length default (`cap.compo_length`, 128), exposed
    /// as a named constant for construction sites outside a cap context.
    pub const DEFAULT_COMPO_LEN_MAX: usize = 128;

    /// Upper bound on scalar payload bytes for storage `Value` serialization.
    pub const FIELD_BYTES_SERIALIZE_MAX: usize = u16::MAX as usize - 1;

    #[allow(clippy::too_many_arguments)]
    pub fn new(_hei: u64) -> SpaceCap {
        const U16M: usize = u16::MAX as usize;

        SpaceCap {
            loaded_contract: 20,
            call_depth: 32,
            value_size: 1280,
            call_data_size: CALL_DATA_MAX,
            tuple_length: Self::DEFAULT_TUPLE_LENGTH,
            compo_length: Self::DEFAULT_COMPO_LEN_MAX,
            storage_period: 100,
            storage_live_max_periods: 30000,
            storage_recv_max_periods: 3000,
            stack_slot: 256,
            local_slot: 256,
            heap_segment: 64,
            heap_grow_segment: HEAP_GROW_SEGMENT_DEFAULT,
            global: 40,
            memory: 24,
            kv_key_size: 128,
            status_pure_size: 128,
            log_size: 9600,
            contract_size: U16M,
            function_size: U16M / 4,
            inherit: 12,
            library: 64,
            p2sh_set: 128,
            p2sh_merkle_depth_max: 8,
            p2sh_lockbox_size_max: 4096,
            reentry_level: 1,
            intent_bind_depth: 10,
            intent_new: 128,
            intent_key: 32,
            calc_mem_kib_max: CALC_MEM_KIB_MAX,
            calc_image_max: (u16::MAX as usize) / 4,
        }
    }

    /// Whether an encoded scalar length is allowed for persistence under
    /// `value_max` (old `scalar_field_len_fits`).
    #[inline(always)]
    pub fn scalar_field_len_fits(len: usize, value_max: usize) -> bool {
        len < u16::MAX as usize && len <= value_max
    }

    #[inline(always)]
    pub fn field_scalar_len_ok(&self, len: usize) -> bool {
        Self::scalar_field_len_fits(len, self.value_size)
    }

    /// Injected runtime configs must not use `storage_period == 0`
    /// (division / rent math); normalize to the default.
    pub fn normalize_zero_storage_period(&mut self, height: u64) {
        if self.storage_period == 0 {
            self.storage_period = SpaceCap::new(height).storage_period;
        }
    }

    #[inline(always)]
    pub fn storage_live_max_blocks(&self) -> u64 {
        self.storage_period
            .saturating_mul(self.storage_live_max_periods)
    }

    #[inline(always)]
    pub fn storage_recv_max_blocks(&self) -> u64 {
        self.storage_period
            .saturating_mul(self.storage_recv_max_periods)
    }
}
