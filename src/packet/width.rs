// Copyright (C) 2025 FZI Forschungszentrum Informatik
// SPDX-License-Identifier: Apache-2.0
//! Types and utilities related to widths

use core::num::NonZeroU8;

use crate::config::Parameters;

/// Widths of various [`Payload`][super::payload::Payload] fields
#[derive(Copy, Clone)]
pub struct Widths {
    /// Bitwidth of subformat in [`extension payloads`][super::ext::Extension]
    pub format0_subformat: u8,
    /// Bitwidth of cache index fields
    pub cache_index: u8,
    /// Bitwidth of fields communicating privilege levels
    pub privilege: NonZeroU8,
    /// Bitwidth of timestamps
    pub time: Option<NonZeroU8>,
    /// Bitidth of context (indentifier) fields
    pub context: Option<NonZeroU8>,
    /// Bitwidth of fields communicating an exception or interrupt cause
    pub ecause: NonZeroU8,
    /// Number of least significant bits omitted from addresses
    pub iaddress_lsb: u8,
    /// Bitwidth of (instruction) addresses
    ///
    /// Denotes the bitwidth of both absolute and relative addresses of
    /// instructions including the least significant bits that are omitted
    /// from payloads ([`iaddress_lsb`][Self::iaddress_lsb]).
    pub iaddress: NonZeroU8,
    /// Bitwidth of fields related to stack depth and iret in address payloads
    pub stack_depth: Option<NonZeroU8>,
}

impl Default for Widths {
    fn default() -> Self {
        (&Parameters::default()).into()
    }
}

impl From<&Parameters> for Widths {
    fn from(params: &Parameters) -> Self {
        let stack_depth = params.return_stack_size_p
            + params.call_counter_size_p
            + if params.return_stack_size_p > 0 { 1 } else { 0 };
        Self {
            format0_subformat: params.f0s_width_p,
            cache_index: params.cache_size_p,
            privilege: params.privilege_width_p,
            time: (!params.notime_p).then_some(params.time_width_p),
            context: (!params.nocontext_p).then_some(params.context_width_p),
            ecause: params.ecause_width_p,
            iaddress_lsb: params.iaddress_lsb_p,
            iaddress: params.iaddress_width_p,
            stack_depth: NonZeroU8::new(stack_depth),
        }
    }
}
