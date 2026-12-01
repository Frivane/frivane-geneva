//! Errors from parsing and applying strategies.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
/// A strategy parsing or validation failure.
pub enum Error {
    #[error("strategy syntax: {0}")]
    /// Malformed strategy text.
    Syntax(String),
    #[error("unknown field {proto}:{field}")]
    /// An unknown field name in a protocol layer.
    UnknownField {
        /// Protocol spelling from the input.
        proto: String,
        /// Unsupported field spelling from the input.
        field: String,
    },
    #[error("field {0} does not accept value {1}")]
    /// A field name and its invalid textual value.
    BadFieldValue(String, String),
    #[error("action tree exceeds the maximum depth of {0}")]
    /// An action tree exceeded this depth limit.
    TooDeep(usize),
}

/// Result of parsing or validating a model strategy.
pub type Result<T> = std::result::Result<T, Error>;
