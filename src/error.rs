//! Error handling for OpenCleaner.
//!
//! This module defines the error types used throughout the crate.

use std::error::Error as StdError;
use std::fmt;

/// Error type for `OpenCleaner` operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Filesystem I/O error
    Io(std::io::Error),
    /// Configuration error
    Config(String),
    /// Junk detection error
    Detection(String),
    /// Plugin error
    Plugin(String),
    /// Operation not explicitly approved
    NotApproved(String),
    /// Platform-specific error
    Platform(String),
    /// Unsupported operation
    Unsupported(String),
    /// Invalid path or path operation
    InvalidPath(String),
    /// Permission denied
    PermissionDenied(String),
    /// File is locked or in use
    FileLocked(String),
    /// Scan cancellation
    Cancelled,
    /// Unknown/error not fitting other categories
    Unknown(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "IO error: {err}"),
            Error::Config(msg) => write!(f, "Configuration error: {msg}"),
            Error::Detection(msg) => write!(f, "Detection error: {msg}"),
            Error::Plugin(msg) => write!(f, "Plugin error: {msg}"),
            Error::NotApproved(msg) => write!(f, "Operation not approved: {msg}"),
            Error::Platform(msg) => write!(f, "Platform error: {msg}"),
            Error::Unsupported(msg) => write!(f, "Unsupported operation: {msg}"),
            Error::InvalidPath(msg) => write!(f, "Invalid path: {msg}"),
            Error::PermissionDenied(msg) => write!(f, "Permission denied: {msg}"),
            Error::FileLocked(msg) => write!(f, "File locked: {msg}"),
            Error::Cancelled => write!(f, "Scan cancelled"),
            Error::Unknown(msg) => write!(f, "Unknown error: {msg}"),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(err)
    }
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error::Unknown(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Error::Unknown(s.to_string())
    }
}

/// Alias for `std::result::Result<T, Error>`, the standard result type for
/// all `OpenCleaner` functions.
pub type Result<T> = std::result::Result<T, Error>;
