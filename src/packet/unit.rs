// Copyright (C) 2025, 2026 FZI Forschungszentrum Informatik
// SPDX-License-Identifier: Apache-2.0
//! Trace unit implementation specific definitions and utilities
//!
//! This module provides traits for capturing some specifics of trace unit
//! implementations not captured by [`config::Parameters`], as well as
//! implementations of those traits.

#[cfg(feature = "alloc")]
use alloc::sync::Arc;
use core::fmt;
use core::num::NonZeroU8;

use crate::config;

use super::decoder::{Decode, Decoder};
use super::encoder::{Encode, Encoder};
use super::error::Error;
use super::width::Widths;

use config::{AddressMode, IRetVersion};

/// Specifics about a trace unit implementation
pub trait Unit<U = Self> {
    /// Instruction trace options
    type IOptions: IOptions + 'static;

    /// Data trace options
    type DOptions: DOptions + 'static;

    /// Width of the encoder mode field
    fn encoder_mode_width(&self) -> u8;

    /// Decode instruction trace options
    fn decode_ioptions(decoder: &mut Decoder<U>) -> Result<Self::IOptions, Error>;

    /// Decode data trace options
    fn decode_doptions(decoder: &mut Decoder<U>) -> Result<Self::DOptions, Error>;

    /// Create a [`Plug`] for this unit
    #[cfg(feature = "alloc")]
    fn as_plug(&self) -> Plug
    where
        Self: Unit<Plug> + Sized,
        <Self as Unit<Plug>>::IOptions: fmt::Debug,
        <Self as Unit<Plug>>::DOptions: fmt::Debug,
    {
        Plug::new(self)
    }
}

/// Instruction trace options that may be communicated via support packets
///
/// This trait features fns that return either [`Some`] value reflecting an
/// option or [`None`] if the type does not contain any information on the
/// specific option.
pub trait IOptions: Send + Sync {
    /// Retrieve the encoder's address mode
    fn address_mode(&self) -> Option<AddressMode> {
        None
    }

    /// Retrieve whether the encoder reports sequentially inferable jumps
    ///
    /// Returns `Some(true)` if the encoder signals that it does _not_ report
    /// sequentially inferable jumps and `Some(false)` if it signals that it
    /// _does_ report them.
    fn sequentially_inferred_jumps(&self) -> Option<bool> {
        None
    }

    /// Retrieve whether the encoder reports function return addresses
    ///
    /// Returns `Some(true)` if the encoder signals that it does _not_ report
    /// function return addresses and `Some(false)` if it signals that it _does_
    /// report them.
    fn implicit_return(&self) -> Option<bool> {
        None
    }

    /// Retrieve the version of the implicit return feature
    ///
    /// Returns `Some` `IRetVersion` if the encoder signals a specific version,
    /// regardless of whether the feature is active or not.
    fn implicit_return_version(&self) -> Option<IRetVersion> {
        None
    }

    /// Retrieve the maximum depth for the implicit return feature
    ///
    /// Returns `Some(d)` if the encoder signals a (new) maximum return stack
    /// depth `1 << d`. Implementations may return `None` if the implicit return
    /// feature is deactivated ([`implicit_return`][Self::implicit_return]
    /// returns `Some(false)`.
    fn implicit_return_depth(&self) -> Option<NonZeroU8> {
        None
    }

    /// Retrieve whether the encoder may omit trap vector addresses
    ///
    /// Returns `Some(true)` if the encoder signals that it omits addresses from
    /// packets reporting traps if that address can be determined from `ecause`.
    /// Returns `Some(false)` if the encoder signals that it always includes the
    /// address.
    fn implicit_exception(&self) -> Option<bool> {
        None
    }

    /// Retrieve whether branch prediction is enabled
    fn branch_prediction(&self) -> Option<bool> {
        None
    }

    /// Retrieve whether jump target caching is enabled
    fn jump_target_cache(&self) -> Option<bool> {
        None
    }

    /// Update the active [`Features`][config::Features] based on these ioptions
    ///
    /// On success, the given [`Features`][config::Features] reflect the
    /// configuration conveyed by these ioptions. If any of the activated
    /// options is not supported, the name of the feature is returned as an
    /// error. It is the responsibility of the caller to wrap that `&str` into
    /// an appropriate error type if neccessary.
    fn update_features(&self, features: &mut config::Features) -> Result<(), &'static str> {
        // Before touching any state, we need to assert no unsupported option is
        // active.
        if self.implicit_exception() == Some(true) {
            return Err("implicit exceptions");
        }
        if self.branch_prediction() == Some(true) {
            return Err("branch prediction");
        }
        if self.jump_target_cache() == Some(true) {
            return Err("jump target cache");
        }

        if let Some(jumps) = self.sequentially_inferred_jumps() {
            features.sequentially_inferred_jumps = jumps;
        }
        if let Some(returns) = self.implicit_return() {
            features.implicit_returns = returns;
        }
        if let Some(version) = self.implicit_return_version() {
            features.implicit_return_version = version;
        }

        Ok(())
    }

    /// Update the given payload field [`Widths`] based on these ioptions
    fn update_widths(&self, _widths: &mut Widths) -> Result<(), &'static str> {
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl<T: IOptions + ?Sized> IOptions for Arc<T> {
    fn address_mode(&self) -> Option<AddressMode> {
        T::address_mode(self.as_ref())
    }

    fn sequentially_inferred_jumps(&self) -> Option<bool> {
        T::sequentially_inferred_jumps(self.as_ref())
    }

    fn implicit_return(&self) -> Option<bool> {
        T::implicit_return(self.as_ref())
    }

    fn implicit_return_version(&self) -> Option<IRetVersion> {
        T::implicit_return_version(self.as_ref())
    }

    fn implicit_return_depth(&self) -> Option<NonZeroU8> {
        T::implicit_return_depth(self.as_ref())
    }

    fn implicit_exception(&self) -> Option<bool> {
        T::implicit_exception(self.as_ref())
    }

    fn branch_prediction(&self) -> Option<bool> {
        T::branch_prediction(self.as_ref())
    }

    fn jump_target_cache(&self) -> Option<bool> {
        T::jump_target_cache(self.as_ref())
    }

    fn update_features(&self, features: &mut config::Features) -> Result<(), &'static str> {
        T::update_features(self.as_ref(), features)
    }

    fn update_widths(&self, widths: &mut Widths) -> Result<(), &'static str> {
        T::update_widths(self.as_ref(), widths)
    }
}

#[cfg(feature = "alloc")]
impl<T: IOptions + ?Sized> IOptions for alloc::boxed::Box<T> {
    fn address_mode(&self) -> Option<AddressMode> {
        T::address_mode(self.as_ref())
    }

    fn sequentially_inferred_jumps(&self) -> Option<bool> {
        T::sequentially_inferred_jumps(self.as_ref())
    }

    fn implicit_return(&self) -> Option<bool> {
        T::implicit_return(self.as_ref())
    }

    fn implicit_return_version(&self) -> Option<IRetVersion> {
        T::implicit_return_version(self.as_ref())
    }

    fn implicit_return_depth(&self) -> Option<NonZeroU8> {
        T::implicit_return_depth(self.as_ref())
    }

    fn implicit_exception(&self) -> Option<bool> {
        T::implicit_exception(self.as_ref())
    }

    fn branch_prediction(&self) -> Option<bool> {
        T::branch_prediction(self.as_ref())
    }

    fn jump_target_cache(&self) -> Option<bool> {
        T::jump_target_cache(self.as_ref())
    }

    fn update_features(&self, features: &mut config::Features) -> Result<(), &'static str> {
        T::update_features(self.as_ref(), features)
    }

    fn update_widths(&self, widths: &mut Widths) -> Result<(), &'static str> {
        T::update_widths(self.as_ref(), widths)
    }
}

#[cfg(feature = "either")]
impl<L: IOptions, R: IOptions> IOptions for either::Either<L, R> {
    fn address_mode(&self) -> Option<AddressMode> {
        either::for_both!(self, o => o.address_mode())
    }

    fn sequentially_inferred_jumps(&self) -> Option<bool> {
        either::for_both!(self, o => o.sequentially_inferred_jumps())
    }

    fn implicit_return(&self) -> Option<bool> {
        either::for_both!(self, o => o.implicit_return())
    }

    fn implicit_return_version(&self) -> Option<IRetVersion> {
        either::for_both!(self, o => o.implicit_return_version())
    }

    fn implicit_return_depth(&self) -> Option<NonZeroU8> {
        either::for_both!(self, o => o.implicit_return_depth())
    }

    fn implicit_exception(&self) -> Option<bool> {
        either::for_both!(self, o => o.implicit_exception())
    }

    fn branch_prediction(&self) -> Option<bool> {
        either::for_both!(self, o => o.branch_prediction())
    }

    fn jump_target_cache(&self) -> Option<bool> {
        either::for_both!(self, o => o.jump_target_cache())
    }

    fn update_features(&self, features: &mut config::Features) -> Result<(), &'static str> {
        either::for_both!(self, o => o.update_features(features))
    }

    fn update_widths(&self, widths: &mut Widths) -> Result<(), &'static str> {
        either::for_both!(self, o => o.update_widths(widths))
    }
}

/// An [`IOptions`] that is [`Debug`][fmt::Debug]
pub trait DebugIOptions: IOptions + fmt::Debug {}

impl<T: IOptions + fmt::Debug> DebugIOptions for T {}

/// Data trace options that may be communicated via support packets
pub trait DOptions: Send + Sync {}

#[cfg(feature = "alloc")]
impl<T: DOptions + ?Sized> DOptions for Arc<T> {}

#[cfg(feature = "alloc")]
impl<T: DOptions + ?Sized> DOptions for alloc::boxed::Box<T> {}

#[cfg(feature = "either")]
impl<L: DOptions, R: DOptions> DOptions for either::Either<L, R> {}

/// An `doptions` that are [`Debug`][fmt::Debug]
pub trait DebugDOptions: DOptions + fmt::Debug {}

impl<T: DOptions + fmt::Debug> DebugDOptions for T {}

/// Reference trace [`Unit`]
///
/// This unit is used in the reference flow (in the form of a model).
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct Reference;

impl<U> Unit<U> for Reference {
    type IOptions = ReferenceIOptions;
    type DOptions = ReferenceDOptions;

    fn encoder_mode_width(&self) -> u8 {
        1
    }

    fn decode_ioptions(decoder: &mut Decoder<U>) -> Result<Self::IOptions, Error> {
        Decode::decode(decoder)
    }

    fn decode_doptions(decoder: &mut Decoder<U>) -> Result<Self::DOptions, Error> {
        Decode::decode(decoder)
    }
}

/// [`IOptions`] for the [`Reference`] [`Unit`]
#[derive(Copy, Clone, Default, Debug, PartialEq)]
pub struct ReferenceIOptions {
    pub implicit_return: bool,
    pub implicit_exception: bool,
    pub full_address: bool,
    pub jump_target_cache: bool,
    pub branch_prediction: bool,
}

impl<U> Decode<'_, U> for ReferenceIOptions {
    fn decode(decoder: &mut Decoder<U>) -> Result<Self, Error> {
        let implicit_return = decoder.read_bit()?;
        let implicit_exception = decoder.read_bit()?;
        let full_address = decoder.read_bit()?;
        let jump_target_cache = decoder.read_bit()?;
        let branch_prediction = decoder.read_bit()?;
        Ok(Self {
            implicit_return,
            implicit_exception,
            full_address,
            jump_target_cache,
            branch_prediction,
        })
    }
}

impl<U> Encode<'_, U> for ReferenceIOptions {
    fn encode(&self, encoder: &mut Encoder<U>) -> Result<(), Error> {
        encoder.write_bit(self.implicit_return)?;
        encoder.write_bit(self.implicit_exception)?;
        encoder.write_bit(self.full_address)?;
        encoder.write_bit(self.jump_target_cache)?;
        encoder.write_bit(self.branch_prediction)
    }
}

impl IOptions for ReferenceIOptions {
    fn address_mode(&self) -> Option<AddressMode> {
        Some(AddressMode::from_full(self.full_address))
    }

    fn implicit_return(&self) -> Option<bool> {
        Some(self.implicit_return)
    }

    fn implicit_exception(&self) -> Option<bool> {
        Some(self.implicit_exception)
    }

    fn branch_prediction(&self) -> Option<bool> {
        Some(self.branch_prediction)
    }

    fn jump_target_cache(&self) -> Option<bool> {
        Some(self.jump_target_cache)
    }
}

/// DOptions for the [`Reference`] [`Unit`]
#[derive(Copy, Clone, Default, Debug, PartialEq)]
pub struct ReferenceDOptions {
    pub no_address: bool,
    pub no_data: bool,
    pub full_address: bool,
    pub full_data: bool,
}

impl<U> Decode<'_, U> for ReferenceDOptions {
    fn decode(decoder: &mut Decoder<U>) -> Result<Self, Error> {
        let no_address = decoder.read_bit()?;
        let no_data = decoder.read_bit()?;
        let full_address = decoder.read_bit()?;
        let full_data = decoder.read_bit()?;
        Ok(Self {
            no_address,
            no_data,
            full_address,
            full_data,
        })
    }
}

impl<U> Encode<'_, U> for ReferenceDOptions {
    fn encode(&self, encoder: &mut Encoder<U>) -> Result<(), Error> {
        encoder.write_bit(self.no_address)?;
        encoder.write_bit(self.no_data)?;
        encoder.write_bit(self.full_address)?;
        encoder.write_bit(self.full_data)
    }
}

impl DOptions for ReferenceDOptions {}

/// Standard trace [`Unit`]
///
/// Unit compatible with the standard support packet defined in chapter 13 of
/// the specification (version 2.1.0).
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct Standard;

impl<U> Unit<U> for Standard {
    type IOptions = StandardIOptions;
    type DOptions = StandardDOptions;

    fn encoder_mode_width(&self) -> u8 {
        2
    }

    fn decode_ioptions(decoder: &mut Decoder<U>) -> Result<Self::IOptions, Error> {
        Decode::decode(decoder)
    }

    fn decode_doptions(decoder: &mut Decoder<U>) -> Result<Self::DOptions, Error> {
        Decode::decode(decoder)
    }
}

/// [`IOptions`] for the [`Standard`] [`Unit`]
#[derive(Copy, Clone, Default, Debug, PartialEq)]
pub struct StandardIOptions {
    pub sijump: bool,
    pub implicit_return: bool,
    pub branch_predictior: bool,
    pub jump_target_cache: bool,
    pub implicit_exception: bool,
    pub full_address: bool,
    pub resync_disabled: bool,
    pub iret_ext: bool,
    pub time_width: u8,
    pub f0s_width: u8,
    pub return_stack_size: u8,
    pub call_counter_size: u8,
    pub bpred_size: u8,
    pub cache_size: u8,
}

impl<U> Decode<'_, U> for StandardIOptions {
    fn decode(decoder: &mut Decoder<U>) -> Result<Self, Error> {
        let sijump = decoder.read_bit()?;
        let implicit_return = decoder.read_bit()?;
        let branch_predictior = decoder.read_bit()?;
        let jump_target_cache = decoder.read_bit()?;
        let implicit_exception = decoder.read_bit()?;
        let full_address = decoder.read_bit()?;
        let resync_disabled = decoder.read_bit()?;
        let iret_ext = decoder.read_bit()?;
        let time_width = decoder.read_bits(3)?;
        let f0s_width = decoder.read_bits(2)?;
        let return_stack_size = decoder.read_bits(3)?;
        let call_counter_size = decoder.read_bits(4)?;
        let bpred_size = decoder.read_bits(3)?;
        let cache_size = decoder.read_bits(3)?;
        Ok(Self {
            sijump,
            implicit_return,
            branch_predictior,
            jump_target_cache,
            implicit_exception,
            full_address,
            resync_disabled,
            iret_ext,
            time_width,
            f0s_width,
            return_stack_size,
            call_counter_size,
            bpred_size,
            cache_size,
        })
    }
}

impl<U> Encode<'_, U> for StandardIOptions {
    fn encode(&self, encoder: &mut Encoder<U>) -> Result<(), Error> {
        encoder.write_bit(self.sijump)?;
        encoder.write_bit(self.implicit_return)?;
        encoder.write_bit(self.branch_predictior)?;
        encoder.write_bit(self.jump_target_cache)?;
        encoder.write_bit(self.implicit_exception)?;
        encoder.write_bit(self.full_address)?;
        encoder.write_bit(self.resync_disabled)?;
        encoder.write_bit(self.iret_ext)?;
        encoder.write_bits(self.time_width, 3)?;
        encoder.write_bits(self.f0s_width, 2)?;
        encoder.write_bits(self.return_stack_size, 3)?;
        encoder.write_bits(self.call_counter_size, 4)?;
        encoder.write_bits(self.bpred_size, 3)?;
        encoder.write_bits(self.cache_size, 3)
    }
}

impl IOptions for StandardIOptions {
    fn address_mode(&self) -> Option<AddressMode> {
        Some(AddressMode::from_full(self.full_address))
    }

    fn sequentially_inferred_jumps(&self) -> Option<bool> {
        Some(self.sijump)
    }

    fn implicit_return(&self) -> Option<bool> {
        Some(self.implicit_return)
    }

    fn implicit_return_version(&self) -> Option<IRetVersion> {
        if self.iret_ext {
            Some(IRetVersion::Extension)
        } else {
            Some(IRetVersion::Legacy)
        }
    }

    fn implicit_return_depth(&self) -> Option<NonZeroU8> {
        NonZeroU8::new(self.return_stack_size).or(NonZeroU8::new(self.call_counter_size))
    }

    fn implicit_exception(&self) -> Option<bool> {
        Some(self.implicit_exception)
    }

    fn branch_prediction(&self) -> Option<bool> {
        Some(self.branch_predictior)
    }

    fn jump_target_cache(&self) -> Option<bool> {
        Some(self.jump_target_cache)
    }

    fn update_widths(&self, widths: &mut Widths) -> Result<(), &'static str> {
        use core::num::NonZeroU8;

        let time = self.time_width.checked_shl(4).ok_or("Invalid time width")?;
        let stack_depth = if self.iret_ext {
            8
        } else {
            self.return_stack_size
                + if self.return_stack_size > 0 { 1 } else { 0 }
                + self.call_counter_size
        };
        widths.format0_subformat = self.f0s_width;
        widths.time = NonZeroU8::new(time);
        widths.stack_depth = NonZeroU8::new(stack_depth);
        Ok(())
    }
}

/// [`DOptions`] for the [`Standard`] [`Unit`]
#[derive(Copy, Clone, Default, Debug, PartialEq)]
pub struct StandardDOptions {
    pub mmacas_ext: bool,
    pub no_address: bool,
    pub no_data: bool,
    pub full_address: bool,
    pub full_data: bool,
}

impl<U> Decode<'_, U> for StandardDOptions {
    fn decode(decoder: &mut Decoder<U>) -> Result<Self, Error> {
        let mmacas_ext = decoder.read_bit()?;
        let no_address = decoder.read_bit()?;
        let no_data = decoder.read_bit()?;
        let full_address = decoder.read_bit()?;
        let full_data = decoder.read_bit()?;
        Ok(Self {
            mmacas_ext,
            no_address,
            no_data,
            full_address,
            full_data,
        })
    }
}

impl<U> Encode<'_, U> for StandardDOptions {
    fn encode(&self, encoder: &mut Encoder<U>) -> Result<(), Error> {
        encoder.write_bit(self.mmacas_ext)?;
        encoder.write_bit(self.no_address)?;
        encoder.write_bit(self.no_data)?;
        encoder.write_bit(self.full_address)?;
        encoder.write_bit(self.full_data)
    }
}

impl DOptions for StandardDOptions {}

/// PULP trace [`Unit`]
///
/// Supports the [PULP rv tracer](https://github.com/pulp-platform/rv_tracer)
/// and compatible trace units.
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct PULP;

impl<U> Unit<U> for PULP {
    type IOptions = PULPIOptions;
    type DOptions = NoOptions;

    fn encoder_mode_width(&self) -> u8 {
        1
    }

    fn decode_ioptions(decoder: &mut Decoder<U>) -> Result<Self::IOptions, Error> {
        Decode::decode(decoder)
    }

    fn decode_doptions(decoder: &mut Decoder<U>) -> Result<Self::DOptions, Error> {
        Decode::decode(decoder)
    }
}

/// [`IOptions`] for the [`PULP`] [`Unit`]
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct PULPIOptions {
    pub delta_address: bool,
    pub full_address: bool,
    pub implicit_exception: bool,
    pub sijump: bool,
    pub implicit_return: bool,
    pub branch_prediction: bool,
    pub jump_target_cache: bool,
}

impl<U> Decode<'_, U> for PULPIOptions {
    fn decode(decoder: &mut Decoder<U>) -> Result<Self, Error> {
        let jump_target_cache = decoder.read_bit()?;
        let branch_prediction = decoder.read_bit()?;
        let implicit_return = decoder.read_bit()?;
        let sijump = decoder.read_bit()?;
        let implicit_exception = decoder.read_bit()?;
        let full_address = decoder.read_bit()?;
        let delta_address = decoder.read_bit()?;
        Ok(Self {
            delta_address,
            full_address,
            implicit_exception,
            sijump,
            implicit_return,
            branch_prediction,
            jump_target_cache,
        })
    }
}

impl<U> Encode<'_, U> for PULPIOptions {
    fn encode(&self, encoder: &mut Encoder<U>) -> Result<(), Error> {
        encoder.write_bit(self.jump_target_cache)?;
        encoder.write_bit(self.branch_prediction)?;
        encoder.write_bit(self.implicit_return)?;
        encoder.write_bit(self.sijump)?;
        encoder.write_bit(self.implicit_exception)?;
        encoder.write_bit(self.full_address)?;
        encoder.write_bit(self.delta_address)
    }
}

impl IOptions for PULPIOptions {
    fn address_mode(&self) -> Option<AddressMode> {
        match (self.delta_address, self.full_address) {
            (true, false) => Some(AddressMode::Delta),
            (false, true) => Some(AddressMode::Full),
            _ => None,
        }
    }

    fn sequentially_inferred_jumps(&self) -> Option<bool> {
        Some(self.sijump)
    }

    fn implicit_return(&self) -> Option<bool> {
        Some(self.implicit_return)
    }

    fn implicit_exception(&self) -> Option<bool> {
        Some(self.implicit_exception)
    }

    fn branch_prediction(&self) -> Option<bool> {
        Some(self.branch_prediction)
    }

    fn jump_target_cache(&self) -> Option<bool> {
        Some(self.jump_target_cache)
    }
}

/// A [`Unit`] allowing plugging any [`Unit`] into a [`Decoder`]
///
/// [`Decoder`] is generic over its [`Unit`], and may thus be constructed with
/// any [`Unit`]. However , this choice is reflected in the [`Decoder`]'s type.
/// This helper allows erasing the type of the specific [`Unit`] used, serving
/// as a "plug" for arbitrary [`Unit`]s.
#[cfg(feature = "alloc")]
#[allow(clippy::type_complexity)]
#[derive(Copy, Clone, Debug)]
pub struct Plug {
    encoder_mode_width: u8,
    decode_ioptions: fn(&mut Decoder<Self>) -> Result<Arc<dyn DebugIOptions>, Error>,
    decode_doptions: fn(&mut Decoder<Self>) -> Result<Arc<dyn DebugDOptions>, Error>,
}

#[cfg(feature = "alloc")]
impl Plug {
    /// Create a new plug for the given [`Unit`]
    pub fn new<U>(inner: &U) -> Self
    where
        U: Unit<Self>,
        U::IOptions: fmt::Debug,
        U::DOptions: fmt::Debug,
    {
        fn decode_ioptions<U>(decoder: &mut Decoder<Plug>) -> Result<Arc<dyn DebugIOptions>, Error>
        where
            U: Unit<Plug>,
            U::IOptions: fmt::Debug,
        {
            U::decode_ioptions(decoder).map(|r| -> Arc<dyn DebugIOptions> { Arc::new(r) })
        }

        fn decode_doptions<U>(decoder: &mut Decoder<Plug>) -> Result<Arc<dyn DebugDOptions>, Error>
        where
            U: Unit<Plug>,
            U::DOptions: fmt::Debug,
        {
            U::decode_doptions(decoder).map(|r| -> Arc<dyn DebugDOptions> { Arc::new(r) })
        }

        Self {
            encoder_mode_width: inner.encoder_mode_width(),
            decode_ioptions: decode_ioptions::<U>,
            decode_doptions: decode_doptions::<U>,
        }
    }
}

#[cfg(feature = "alloc")]
impl Default for Plug {
    fn default() -> Self {
        Self::new(&Reference)
    }
}

#[cfg(feature = "alloc")]
impl Unit for Plug {
    type IOptions = Arc<dyn DebugIOptions>;
    type DOptions = Arc<dyn DebugDOptions>;

    fn encoder_mode_width(&self) -> u8 {
        self.encoder_mode_width
    }

    fn decode_ioptions(decoder: &mut Decoder<Self>) -> Result<Self::IOptions, Error> {
        (decoder.unit().decode_ioptions)(decoder)
    }

    fn decode_doptions(decoder: &mut Decoder<Self>) -> Result<Self::DOptions, Error> {
        (decoder.unit().decode_doptions)(decoder)
    }
}

/// List of [`Plug`] constructors for all [`Unit`]s provided by this library
#[cfg(feature = "alloc")]
pub const PLUGS: &[PlugsEntry<'static>] = &[
    PlugsEntry::new(
        "reference",
        "Reference flow's original encoder model",
        || Plug::new(&Reference),
    ),
    PlugsEntry::new("standard", "Standard support packet format", || {
        Plug::new(&Standard)
    }),
    PlugsEntry::new("pulp", "PULP plattform's rv_tracer", || Plug::new(&PULP)),
];

/// A single entry in a list of [`Plug`]s
#[cfg(feature = "alloc")]
#[derive(Copy, Clone, Debug)]
pub struct PlugsEntry<'a> {
    name: &'a str,
    description: &'a str,
    ctor: fn() -> Plug,
}

#[cfg(feature = "alloc")]
impl<'a> PlugsEntry<'a> {
    /// Create a new entry
    pub const fn new(name: &'a str, description: &'a str, ctor: fn() -> Plug) -> Self {
        Self {
            name,
            description,
            ctor,
        }
    }

    /// Retrieve the name associated to the [`Plug`]
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// Retrieve a description of the [`Plug`]
    pub fn description(&self) -> &'a str {
        self.description
    }

    /// Create the [`Plug`] associated to this entry
    pub fn plug(&self) -> Plug {
        (self.ctor)()
    }
}

#[cfg(feature = "alloc")]
impl Default for PlugsEntry<'_> {
    fn default() -> Self {
        PLUGS[0]
    }
}

/// Type representing an empty set, zero-bit wide set of options
#[derive(Copy, Clone, Debug, Default)]
pub struct NoOptions;

impl<U> Decode<'_, U> for NoOptions {
    fn decode(_decoder: &mut Decoder<U>) -> Result<Self, Error> {
        Ok(Self)
    }
}

impl<U> Encode<'_, U> for NoOptions {
    fn encode(&self, _encoder: &mut Encoder<U>) -> Result<(), Error> {
        Ok(())
    }
}

impl IOptions for NoOptions {}
impl DOptions for NoOptions {}
