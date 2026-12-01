//! Geneva-style evolvable packet-manipulation strategies.
//!
//! Upstream: <https://github.com/Kkevsterrr/geneva> (BSD-3-Clause),
//! Copyright (c) 2020, University of Maryland College Park.
//! See the packaged NOTICE for attribution and the complete upstream license.
//! The proposed comparison baseline and known differences are in UPSTREAM.md.
//!
//! A *strategy* is a small program — triggers matched against packet header
//! fields, each firing a tree of packet actions (duplicate, fragment, tamper,
//! drop). Rather than hand-writing evasions for one censor, strategies are
//! **evolved** against a model of it, which is what makes the approach
//! interesting: it finds evasions nobody thought to write.
//!
//! The library engine/trainer is offline: strategies are values and execution
//! operates on packet models or explicit wire images. The optional `live-linux`
//! feature also builds a separate, bounded AF_PACKET bridge executable; it is
//! opt-in; library calls never start the bridge.
//!
//! Module map, split small on purpose:
//! - [`packet`]   — the packet model and `PROTO:field` addressing.
//! - [`syntax`]   — the strategy DSL: triggers, action trees, parser, printer.
//! - [`actions`]  — what each primitive does to a packet.
//! - [`engine`]   — applying a strategy to a packet stream.
//! - [`censor`]   — censor models to evolve against.
//! - [`evolve`]   — the genetic algorithm.
//!
//! ```
//! use frivane_geneva::{Strategy, engine::apply::run, packet::model::Packet};
//! use rand::{rngs::StdRng, SeedableRng};
//!
//! let strategy = Strategy::parse("[IP:ttl:64]-duplicate(,)-| \\/")?;
//! let packets = run(&strategy, vec![Packet::tcp_data(b"sample")],
//!                   &mut StdRng::seed_from_u64(7));
//! assert_eq!(packets.len(), 2);
//! # Ok::<(), frivane_geneva::Error>(())
//! ```

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod actions;
pub mod censor;
pub mod engine;
pub mod error;
pub mod evolve;
pub mod packet;
pub mod syntax;

pub use error::{Error, Result};
pub use syntax::strategy::Strategy;

pub mod live;
