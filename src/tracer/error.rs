// Copyright (C) 2025 FZI Forschungszentrum Informatik
// SPDX-License-Identifier: Apache-2.0
//! Tracing specific errors

use core::fmt;

use crate::types::{branch, stack};

/// Tracing specific errors
#[derive(Debug, PartialEq, Eq)]
pub enum Error<I> {
    /// Invalid input at start of trace
    ///
    /// The tracer requires a synchronization packet as the first packet.
    StartOfTrace,
    /// Some (named) feature is not supported
    UnsupportedFeature(&'static str),
    /// Some instructions were not yet processed
    ///
    /// The trace items need to be depleted before the operation.
    UnprocessedInstructions,
    /// Branch(es) could not be added to a [`branch::Map`]
    CannotAddBranches(branch::Error),
    /// Unprocessed branches left
    ///
    /// Some number of branches which should have been processed are still
    /// unprocessed.
    UnprocessedBranches(core::num::NonZeroU8),
    /// An unexpected uninferable discontinuity was encountered
    UnexpectedUninferableDiscon,
    /// The tracer cannot resolve some branch
    ///
    /// The tracer has exhausted all availible branch information.
    UnresolvableBranch,
    /// Allocation for required maximum depth failed
    CannotAllocateIrStack(stack::AllocationError),
    /// We could not fetch an `Instruction` from a given address
    CannotGetInstruction(I, u64),
}

impl<I> core::error::Error for Error<I>
where
    I: fmt::Debug + core::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::CannotAddBranches(inner) => Some(inner),
            Self::CannotGetInstruction(inner, _) => Some(inner),
            Self::CannotAllocateIrStack(inner) => Some(inner),
            _ => None,
        }
    }
}

impl<I> fmt::Display for Error<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartOfTrace => write!(f, "expected sync packet"),
            Self::UnsupportedFeature(feat) => write!(f, "feature \"{feat}\" not supported"),
            Self::UnprocessedInstructions => write!(f, "unprocessed instructions"),
            Self::CannotAddBranches(_) => write!(f, "cannot add branches to branch map"),
            Self::UnprocessedBranches(c) => write!(f, "{c} unprocessed branches"),
            Self::UnexpectedUninferableDiscon => write!(f, "unexpected uninferable discontinuity"),
            Self::UnresolvableBranch => write!(f, "unresolvable branch"),
            Self::CannotAllocateIrStack(_) => {
                write!(f, "Cannot allocate required entries for return stack")
            }
            Self::CannotGetInstruction(_, addr) => {
                write!(f, "Cannot get the instruction at {addr:#0x}")
            }
        }
    }
}

impl<I> From<stack::AllocationError> for Error<I> {
    fn from(err: stack::AllocationError) -> Self {
        Self::CannotAllocateIrStack(err)
    }
}
