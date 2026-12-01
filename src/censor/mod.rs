//! Censor models to evolve against.
//!
//! These simplified, deterministic models support censorship-circumvention
//! research. Success against a model does not establish effectiveness against
//! a deployed censor or network.
//!
//! - [`model`]      — the `Censor` trait and its outcome type.
//! - [`inspection`] — how a censor looks: reassembly, checksums, RST handling.
//! - [`path`]       — a censor placed on the path by hop distance (TTL games).

pub mod inspection;
pub mod model;
pub mod path;

pub use model::{Censor, Outcome};
pub use path::PathCensor;
