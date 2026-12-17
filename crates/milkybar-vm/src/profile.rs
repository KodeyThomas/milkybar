//! Resource profiles and hard ceilings, spec §6.

use std::fmt;

/// Absolute gas representability ceiling; never overridable.
pub const GAS_ABS_MAX: u64 = (1u64 << 63) - 1;
pub const HARD_MAX_STACK_WORDS_PER_FRAME: u64 = 1 << 20;
pub const HARD_MAX_CALL_DEPTH: u64 = 1 << 16;
pub const HARD_MAX_MEMORY_BYTES: u64 = 4 * (1 << 30);

/// Unmeasured defaults carried from spec §6.2 and §11.1.
pub const DEFAULT_GAS_LIMIT: u64 = 10_000_000_000;
pub const DEFAULT_STACK_WORDS_PER_FRAME: u64 = 1_024;
pub const DEFAULT_CALL_DEPTH: u64 = 256;
pub const DEFAULT_MEMORY_BYTES: u64 = 64 * (1 << 20);
pub const RESEARCHER_STACK_WORDS_PER_FRAME: u64 = 65_536;
pub const RESEARCHER_CALL_DEPTH: u64 = 2_048;
pub const RESEARCHER_MEMORY_BYTES: u64 = 4 * (1 << 30);

/// Verifier constants, spec §3.5.
pub const MAX_CODE_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_FUNC_COUNT: u32 = 65_536;
pub const MAX_ARTIFACT_BYTES: u32 = 32 * 1024 * 1024;

/// Fixed per-frame hidden-metadata charge, spec §2.4 (unmeasured default).
pub const FRAME_OVERHEAD_BYTES: u64 = 64;

/// Recorded host overhead constant used by the in-memory admission check
/// (unmeasured default, spec §6.5).
pub const HOST_OVERHEAD_BYTES: u64 = 256 * (1 << 20);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProfileName {
    Default,
    Researcher,
    Custom,
}

impl ProfileName {
    pub fn as_str(self) -> &'static str {
        match self {
            ProfileName::Default => "default",
            ProfileName::Researcher => "researcher",
            ProfileName::Custom => "custom",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cap {
    StackWordsPerFrame,
    CallDepth,
    MemoryBytes,
}

impl Cap {
    pub fn as_str(self) -> &'static str {
        match self {
            Cap::StackWordsPerFrame => "stack_words_per_frame",
            Cap::CallDepth => "call_depth",
            Cap::MemoryBytes => "memory_bytes",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: ProfileName,
    pub base_profile: Option<ProfileName>,
    pub stack_words_per_frame: u64,
    pub call_depth: u64,
    pub memory_bytes: u64,
    pub gas_limit: u64,
    pub gas_schedule_id: u32,
    pub hard_cap_override: bool,
    pub overridden_caps: Vec<Cap>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileError {
    ZeroLimit(&'static str),
    HardCapExceeded(Cap),
    GasAboveAbsMax(u64),
    WrongSchedule(u32),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProfileError::ZeroLimit(field) => write!(f, "profile field {field} must be positive"),
            ProfileError::HardCapExceeded(cap) => {
                write!(f, "profile exceeds hard ceiling {}", cap.as_str())
            }
            ProfileError::GasAboveAbsMax(g) => write!(f, "gas_limit {g} exceeds 2^63-1"),
            ProfileError::WrongSchedule(id) => write!(f, "unknown gas_schedule_id {id}"),
        }
    }
}

impl std::error::Error for ProfileError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    /// Refused before execution as `Unknown { reason: MemoryUnavailable }`.
    MemoryUnavailable {
        required: u64,
        available: u64,
    },
    Invalid(ProfileError),
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdmissionError::MemoryUnavailable {
                required,
                available,
            } => write!(
                f,
                "admission refused: MemoryUnavailable (needs {required} bytes, {available} available)"
            ),
            AdmissionError::Invalid(e) => write!(f, "admission refused: {e}"),
        }
    }
}

impl std::error::Error for AdmissionError {}

impl Profile {
    pub fn default_profile() -> Profile {
        Profile {
            name: ProfileName::Default,
            base_profile: None,
            stack_words_per_frame: DEFAULT_STACK_WORDS_PER_FRAME,
            call_depth: DEFAULT_CALL_DEPTH,
            memory_bytes: DEFAULT_MEMORY_BYTES,
            gas_limit: DEFAULT_GAS_LIMIT,
            gas_schedule_id: 1,
            hard_cap_override: false,
            overridden_caps: Vec::new(),
        }
    }

    pub fn researcher(gas_limit: u64) -> Profile {
        Profile {
            name: ProfileName::Researcher,
            base_profile: None,
            stack_words_per_frame: RESEARCHER_STACK_WORDS_PER_FRAME,
            call_depth: RESEARCHER_CALL_DEPTH,
            memory_bytes: RESEARCHER_MEMORY_BYTES,
            gas_limit,
            gas_schedule_id: 1,
            hard_cap_override: false,
            overridden_caps: Vec::new(),
        }
    }

    /// A `custom` profile with `base`'s limits overridden field by field.
    /// Exceeding a hard ceiling requires `allow_over_hard_cap`, which records
    /// the override on the effective profile.
    pub fn custom(
        base: &Profile,
        stack_words_per_frame: Option<u64>,
        call_depth: Option<u64>,
        memory_bytes: Option<u64>,
        gas_limit: Option<u64>,
        allow_over_hard_cap: bool,
    ) -> Result<Profile, ProfileError> {
        let mut p = Profile {
            name: ProfileName::Custom,
            base_profile: Some(base.name),
            ..base.clone()
        };
        if let Some(v) = stack_words_per_frame {
            p.stack_words_per_frame = v;
        }
        if let Some(v) = call_depth {
            p.call_depth = v;
        }
        if let Some(v) = memory_bytes {
            p.memory_bytes = v;
        }
        if let Some(v) = gas_limit {
            p.gas_limit = v;
        }
        p.hard_cap_override = false;
        p.overridden_caps = Vec::new();
        let mut over = Vec::new();
        if p.stack_words_per_frame > HARD_MAX_STACK_WORDS_PER_FRAME {
            over.push(Cap::StackWordsPerFrame);
        }
        if p.call_depth > HARD_MAX_CALL_DEPTH {
            over.push(Cap::CallDepth);
        }
        if p.memory_bytes > HARD_MAX_MEMORY_BYTES {
            over.push(Cap::MemoryBytes);
        }
        if !over.is_empty() {
            if !allow_over_hard_cap {
                return Err(ProfileError::HardCapExceeded(over[0]));
            }
            p.hard_cap_override = true;
            p.overridden_caps = over;
        }
        p.validate()?;
        Ok(p)
    }

    /// Validates limits against the hard ceilings and the gas ceiling.
    /// `--allow-over-hard-cap` only ever raises the configured ceilings; the
    /// runtime limit checks stay authoritative.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.gas_schedule_id != 1 {
            return Err(ProfileError::WrongSchedule(self.gas_schedule_id));
        }
        if self.stack_words_per_frame == 0 {
            return Err(ProfileError::ZeroLimit("stack_words_per_frame"));
        }
        if self.call_depth == 0 {
            return Err(ProfileError::ZeroLimit("call_depth"));
        }
        if self.memory_bytes == 0 {
            return Err(ProfileError::ZeroLimit("memory_bytes"));
        }
        if self.gas_limit == 0 {
            return Err(ProfileError::ZeroLimit("gas_limit"));
        }
        if self.gas_limit > GAS_ABS_MAX {
            return Err(ProfileError::GasAboveAbsMax(self.gas_limit));
        }
        if !self.hard_cap_override {
            if self.stack_words_per_frame > HARD_MAX_STACK_WORDS_PER_FRAME {
                return Err(ProfileError::HardCapExceeded(Cap::StackWordsPerFrame));
            }
            if self.call_depth > HARD_MAX_CALL_DEPTH {
                return Err(ProfileError::HardCapExceeded(Cap::CallDepth));
            }
            if self.memory_bytes > HARD_MAX_MEMORY_BYTES {
                return Err(ProfileError::HardCapExceeded(Cap::MemoryBytes));
            }
        }
        Ok(())
    }

    /// In-memory admission: the logical VM reservation (profile memory plus
    /// bounded artifact/verification and host overhead) must fit committed
    /// memory before execution starts. Never partially starts a run.
    pub fn admit(&self, available_bytes: u64) -> Result<(), AdmissionError> {
        self.validate().map_err(AdmissionError::Invalid)?;
        let required = self
            .memory_bytes
            .saturating_add(HOST_OVERHEAD_BYTES)
            .saturating_add(MAX_ARTIFACT_BYTES as u64);
        if required > available_bytes {
            return Err(AdmissionError::MemoryUnavailable {
                required,
                available: available_bytes,
            });
        }
        Ok(())
    }

    /// Canonical profile record carried by every report and verdict.
    pub fn record(&self) -> String {
        let base = match self.base_profile {
            Some(b) => b.as_str(),
            None => "null",
        };
        let over: Vec<&str> = self.overridden_caps.iter().map(|c| c.as_str()).collect();
        format!(
            "profile_version=1 name={} base_profile={} stack_words_per_frame={} call_depth={} memory_bytes={} gas_limit={} gas_schedule_id={} hard_cap_override={} overridden_caps=[{}]",
            self.name.as_str(),
            base,
            self.stack_words_per_frame,
            self.call_depth,
            self.memory_bytes,
            self.gas_limit,
            self.gas_schedule_id,
            self.hard_cap_override,
            over.join(",")
        )
    }
}

impl Default for Profile {
    fn default() -> Self {
        Profile::default_profile()
    }
}
