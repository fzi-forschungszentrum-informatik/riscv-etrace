# Decoder and tracer for RISC-V E-Traces

This library provides a decoder and a tracer for the instruction tracing
defined in the [Efficient Trace for RISC-V](https://github.com/riscv-non-isa/riscv-trace-spec/)
specification. It provides:
* a decoder and an encoder for instruction trace payloads as well as a few
  relevant packet formats,
* a software trace encoder implementation, which produces payloads from
  user-defined steps of execution,
* a tracer which processes these payloads and generates a sequence of tracing
  items, each corresponding to a single traced instruction,
* a specialized instruction database with limited decoding capabilities,
* support for user-provided and external instruction types and
* various utilities, including types for handling trace encoder parameters.

## Supported trace features

The specification defines a number of trace features, many of which are
optional. The following table lists which features are implemented for the
software trace encoder implementation ("Generator") and the trace decoder
("Tracer") as well as basic support for the associated packet formats
("Packets").

| Feature                                   | Generator | Tracer    | Packets   |
|-------------------------------------------|-----------|-----------|-----------|
| Basic instruction tracing                 | [x]       | [x]       | [x]       |
| Delta and full address mode               | [x]       | [x]       |           |
| Implicit exceptions                       | [ ]       | [ ]       | [x]       |
| Sequentially inferred jumps               | [x]       | [x]       | [x]       |
| Implicit returns                          | [ ]       | [x]       | [x]       |
| Branch predeiction                        | [ ]       | [ ]       | [x]       |
| Jump target cache                         | [ ]       | [ ]       | [x]       |
| Basic data tracing                        | [ ]       | [ ]       | [ ]       |
| Standard Support Packet v1.0 extension    | [x]       | [x]       | [x]       |
| Implicit Return v1.0 extension            | [ ]       | [x]       |           |

> [!NOTE]
> The absence of a checkbox indicates that the component does not differentiate
> between the traces with or without a feature.

## Supported packet formats

The following packet formats are supported directly by this library:

* [Unformatted Trace & Diagnostic Data Packet Encapsulation for
  RISC-V](https://github.com/riscv-non-isa/e-trace-encap/),
* Siemens Messaging Infrastructure and
* Packets emitted by the trace unit found on the ESP32-C6 (experimental).

## Supported external instruction information types

In addition to a built-in type for instruction information, the following
libraries are supported:

* [`riscv-isa`](https://crates.io/crates/riscv-isa).

## Supported trace encoders

Some aspects of support packets are defined by trace encoder implementations.
This library provides an interface for abstracting them and support for the
followng specific encoders (and, of course, compatible units):
* the reference encoder implementation,
* encoders issuing standart support packets and
* the [PULP rv tracer](https://github.com/pulp-platform/rv_tracer).

## License

This library is licensed under the [Apache License 2.0](./LICENSE).

## Acknowledgment

<img src="./doc/BMFTR_sponsored.jpg" alt="drawing" height="150" align="left">

Development of this library was partially funded by the German Federal Ministry
of Research, Technology, and Space (BMFTR) within the project Scale4Edge (grant
number 16ME0126).
