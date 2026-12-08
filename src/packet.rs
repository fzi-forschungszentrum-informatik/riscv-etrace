// Copyright (C) 2024 - 2026 FZI Forschungszentrum Informatik
// SPDX-License-Identifier: Apache-2.0
//! Packet decoder and entities it can decode (packets and payloads)
//!
//! This module provides definitions for [payloads][payload] and packets as well
//! as an [`Encoder`] and a [`Decoder`] for decoding them from raw trace data.

pub mod decoder;
pub mod encap;
pub mod encoder;
pub mod error;
pub mod esp32;
pub mod ext;
pub mod payload;
pub mod smi;
pub mod sync;
pub mod truncate;
pub mod unit;
mod util;
pub mod width;

#[cfg(test)]
mod tests;

pub use decoder::Decoder;
pub use encoder::Encoder;
pub use error::Error;

use crate::config;

/// Create a new [`Builder`] for [`Encoder`]s and [`Decoder`]s
pub fn builder() -> Builder<unit::Reference> {
    Default::default()
}

/// Builder for [`Encoder`]s and [`Decoder`]s
///
/// A builder will build a single encoder or decoder for a specific slice of
/// bytes. If the trace data is read in chunks, it may thus be neccessary to
/// build [`Encoder`]s/[`Decoder`]s repeatedly. For this purpose, [`Builder`]
/// implements [`Copy`] and [`Clone`] as long as the [`Unit`][unit::Unit] used
/// does.
#[derive(Copy, Clone, Default)]
pub struct Builder<U = unit::Reference> {
    field_widths: width::Widths,
    unit: U,
    hart_index_width: u8,
    timestamp_width: u8,
    trace_type_width: u8,
    no_compress: bool,
}

impl Builder<unit::Reference> {
    /// Create a new builder
    pub fn new() -> Self {
        Default::default()
    }
}

impl<U> Builder<U> {
    /// Build [`Encoder`]/[`Decoder`] for the given [`config::Parameters`]
    pub fn with_params(self, params: &config::Parameters) -> Self {
        Self {
            field_widths: params.into(),
            ..self
        }
    }

    /// Build [`Encoder`]/[`Decoder`] for the given field [`width::Widths`]
    pub fn with_widths(self, field_widths: width::Widths) -> Self {
        Self {
            field_widths,
            ..self
        }
    }

    /// Build [`Encoder`]/[`Decoder`] for the given [`Unit`][unit::Unit] type
    pub fn for_unit<V>(self, unit: V) -> Builder<V> {
        Builder {
            field_widths: self.field_widths,
            unit,
            hart_index_width: self.hart_index_width,
            timestamp_width: self.timestamp_width,
            trace_type_width: self.trace_type_width,
            no_compress: self.no_compress,
        }
    }

    /// Build [`Encoder`]/[`Decoder`] for the given source index field width
    ///
    /// Set the width of fields containing source indices in applicable types of
    /// packets.
    pub fn with_hart_index_width(self, hart_index_width: u8) -> Self {
        Self {
            hart_index_width,
            ..self
        }
    }

    /// Build [`Encoder`]/[`Decoder`] for the given packet timestamp width
    ///
    /// Set the width of timestamps in applicable types of encapsulations, e.g.
    /// packet headers. This does not affect the width of the `time` field in
    /// context payloads.
    ///
    /// # Note
    ///
    /// For [`encap::Packet`]/[`encap::Normal`], this value denotes the field
    /// width in bytes rather than in bits.
    pub fn with_timestamp_width(self, timestamp_width: u8) -> Self {
        Self {
            timestamp_width,
            ..self
        }
    }

    /// Build [`Encoder`]/[`Decoder`] for the given trace type field width
    ///
    /// Set the width of fields identifying the trace type (e.g. "instruction"
    /// or "data") in applicable types of packets.
    pub fn with_trace_type_width(self, trace_type_width: u8) -> Self {
        Self {
            trace_type_width,
            ..self
        }
    }

    /// Build [`Encoder`]s with compression activated or deactivated
    ///
    /// Set whether or not [`Encoder`]s build by this builder are configured to
    /// transparently compress data. Compression is activated by default.
    ///
    /// # Note
    ///
    /// [`Decoder`]s always decompress.
    pub fn with_compression(self, compress: bool) -> Self {
        Self {
            no_compress: !compress,
            ..self
        }
    }

    /// Build a [`Decoder`] for the given data
    pub fn decoder(self, data: &[u8]) -> decoder::Decoder<'_, U> {
        let mut res = decoder::Decoder::new(
            self.field_widths,
            self.unit,
            self.hart_index_width,
            self.timestamp_width,
            self.trace_type_width,
        );
        res.reset(data);
        res
    }

    /// Build an [`Encoder`] for this configuration
    pub fn encoder(self, buffer: &mut [u8]) -> encoder::Encoder<'_, U> {
        let mut res = encoder::Encoder::new(
            self.field_widths,
            self.unit,
            self.hart_index_width,
            self.timestamp_width,
            self.trace_type_width,
            !self.no_compress,
        );
        res.reset(buffer);
        res
    }
}
