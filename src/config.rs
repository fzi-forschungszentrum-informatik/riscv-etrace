// Copyright (C) 2025, 2026 FZI Forschungszentrum Informatik
// SPDX-License-Identifier: Apache-2.0
//! Configuration and utilities

#[cfg(feature = "serde")]
mod serde_utils;

#[cfg(test)]
mod tests;

use core::fmt;
use core::num::NonZeroU8;

/// Encoder parameters
///
/// These parameters to the encoder are defined in the specification. They
/// define the widths, and in some cases the presence or absence, of various
/// fields in [packets and payloads][crate::packet] and sizes of state that
/// needs to be preserved by the [tracer][crate::tracer].
///
/// # Serde
///
/// If the `serde` feature is enabled, this type supports (de)serialization.
/// Note that flags of type `bool` such as [`notime_p`][Self::notime_p] are
/// (de)serialized to/from the numerical values `0` and `1` to be in line with
/// the specification.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Parameters {
    pub cache_size_p: u8,
    pub call_counter_size_p: u8,
    pub context_width_p: NonZeroU8,
    pub time_width_p: NonZeroU8,
    pub ecause_width_p: NonZeroU8,
    pub f0s_width_p: u8,
    pub iaddress_lsb_p: u8,
    pub iaddress_width_p: NonZeroU8,
    #[cfg_attr(feature = "serde", serde(with = "serde_utils::Flag"))]
    pub nocontext_p: bool,
    #[cfg_attr(feature = "serde", serde(with = "serde_utils::Flag"))]
    pub notime_p: bool,
    pub privilege_width_p: NonZeroU8,
    pub return_stack_size_p: u8,
    #[cfg_attr(feature = "serde", serde(with = "serde_utils::Flag"))]
    pub sijump_p: bool,
}

/// See [`PARAMETERS`] for default values of individual fields
impl Default for Parameters {
    fn default() -> Self {
        PARAMETERS
    }
}

/// Default [`Parameters`]
pub const PARAMETERS: Parameters = Parameters {
    cache_size_p: 0,
    call_counter_size_p: 0,
    context_width_p: NonZeroU8::MIN,
    time_width_p: NonZeroU8::MIN,
    ecause_width_p: NonZeroU8::new(6).unwrap(),
    f0s_width_p: 0,
    iaddress_lsb_p: 1,
    iaddress_width_p: NonZeroU8::new(32).unwrap(),
    nocontext_p: true,
    notime_p: true,
    privilege_width_p: NonZeroU8::new(2).unwrap(),
    return_stack_size_p: 0,
    sijump_p: false,
};

/// Optional feature selection
///
/// This type represents the selection of active optional E-Trace features.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Features {
    /// Sequentially inferred jumps
    ///
    /// Jumps with a target that depends on a register (other than the `zero`
    /// register) can not be inferred on the instruction alone. This flag being
    /// `true` indicates that those jumps are inferred if the jump is preceeded
    /// directly by an `lui`, `c.lui` or `auipc` instruction initializing the
    /// register the jump target depends on.
    pub sequentially_inferred_jumps: bool,
    /// Implicit returns
    ///
    /// A value of `true` indicates that function returns may be inferred based
    /// on the assumption that the traces program is well-behaved and follows
    /// the common risc-v calling conventions.
    pub implicit_returns: bool,
    /// Version of the implicit return feature
    ///
    /// Selects the version of the implicit return feature enabled by
    /// [`implicit_returns`][Self::implicit_returns].
    pub implicit_return_version: IRetVersion,
}

impl Features {
    /// Retrieve the active implicit return feature version
    ///
    /// Returns the selected version of the implicit return feature if it is
    /// active, `None` otherwise.
    pub fn implicit_returns(&self) -> Option<IRetVersion> {
        self.implicit_returns
            .then_some(self.implicit_return_version)
    }
}

/// Address mode
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub enum AddressMode {
    /// Any addresses is assumed to be a full, absolute addresses
    Full,
    /// An addresses is assumed to be relative to the previous address
    #[default]
    Delta,
}

impl AddressMode {
    /// Create an address mode from a [`bool`] indicating full address mode
    pub const fn from_full(full: bool) -> Self {
        if full { Self::Full } else { Self::Delta }
    }
}

impl fmt::Display for AddressMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => write!(f, "full"),
            Self::Delta => write!(f, "delta"),
        }
    }
}

/// Trace protocol version
#[derive(Copy, Clone, Default, Debug, PartialEq, PartialOrd, Eq, Ord)]
pub enum Version {
    V1,
    #[default]
    V2_0,
}

impl Version {
    /// Construct a version from a major and minor number
    ///
    /// Returns [`None`] for unrecognized versions.
    ///
    /// # Example
    ///
    /// ```
    /// use riscv_etrace::config::Version;
    ///
    /// assert_eq!(Version::new(1, 0), Some(Version::V1));
    /// assert_eq!(Version::new(2, 0), Some(Version::V2_0));
    /// assert_eq!(Version::new(1, 3), None);
    /// ```
    pub fn new(major: u8, minor: u8) -> Option<Self> {
        match (major, minor) {
            (1, 0) => Some(Self::V1),
            (2, 0) => Some(Self::V2_0),
            _ => None,
        }
    }

    /// Retrieve this version's major number
    ///
    /// # Example
    ///
    /// ```
    /// use riscv_etrace::config::Version;
    ///
    /// assert_eq!(Version::V1.major().get(), 1);
    /// assert_eq!(Version::V2_0.major().get(), 2);
    /// ```
    pub fn major(self) -> NonZeroU8 {
        match self {
            Self::V1 => NonZeroU8::new(1),
            Self::V2_0 => NonZeroU8::new(2),
        }
        .expect("Invalid version")
    }

    /// Retrieve this version's minor number
    ///
    /// # Example
    ///
    /// ```
    /// use riscv_etrace::config::Version;
    ///
    /// assert_eq!(Version::V1.minor(), 0);
    /// assert_eq!(Version::V2_0.minor(), 0);
    /// ```
    pub fn minor(self) -> u8 {
        match self {
            Self::V1 => 0,
            Self::V2_0 => 0,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V1 => write!(f, "1"),
            Self::V2_0 => write!(f, "2.0"),
        }
    }
}

/// Version of the implicit return feature
///
/// Multiple versions/variants of the implicit return feature exist.
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub enum IRetVersion {
    /// Feature as defined in the original specification
    ///
    /// This version is known to be broken by specification.
    #[default]
    Legacy,
    /// Implicit return extension
    ///
    /// The feature is implemented as defined by chapter 15 of version 2.0.5 of
    /// the specification.
    Extension,
}

impl fmt::Display for IRetVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Legacy => write!(f, "legacy"),
            Self::Extension => write!(f, "extension"),
        }
    }
}
