//! Error handling for `OpenCleaner`.
//!
//! This module defines the error types used throughout the crate, plus the
//! [`IoResultExt`] helper for attaching filesystem context to I/O errors.

use std::error::Error as StdError;
use std::fmt;
use std::path::{Path, PathBuf};

/// Error type for `OpenCleaner` operations.
///
/// The enum is `#[non_exhaustive]`: new variants may be added in minor
/// releases, so matches outside this crate should include a wildcard arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Filesystem I/O error without path context.
    Io(std::io::Error),
    /// Filesystem error with the operation and path that failed.
    Filesystem {
        /// The operation that failed (e.g. `"read metadata"`).
        operation: &'static str,
        /// The affected path.
        path: PathBuf,
        /// The underlying I/O error.
        source: std::io::Error,
    },
    /// Configuration error.
    Config(String),
    /// Junk detection error.
    Detection(String),
    /// Plugin error.
    Plugin(String),
    /// Operation not explicitly approved.
    NotApproved(String),
    /// Platform-specific error.
    Platform(String),
    /// Unsupported operation.
    Unsupported(String),
    /// Invalid path or path operation.
    InvalidPath(String),
    /// Permission denied.
    PermissionDenied(String),
    /// File is locked or in use.
    FileLocked(String),
    /// Operation was cancelled.
    Cancelled,
    /// Error not fitting any other category.
    Unknown(String),
}

impl Error {
    /// Create a filesystem error with context.
    pub fn filesystem(
        operation: &'static str,
        path: impl Into<PathBuf>,
        source: std::io::Error,
    ) -> Self {
        Error::Filesystem {
            operation,
            path: path.into(),
            source,
        }
    }

    /// Whether this error originates from the filesystem or I/O layer.
    pub fn is_io(&self) -> bool {
        matches!(self, Error::Io(_) | Error::Filesystem { .. })
    }

    /// Whether this error represents a cancellation.
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Error::Cancelled)
    }

    /// Whether this error originates from the plugin subsystem.
    pub fn is_plugin(&self) -> bool {
        matches!(self, Error::Plugin(_))
    }

    /// The path associated with this error, when known.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Error::Filesystem { path, .. } => Some(path.as_path()),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "I/O error: {err}"),
            Error::Filesystem {
                operation,
                path,
                source,
            } => write!(f, "failed to {operation} {}: {source}", path.display()),
            Error::Config(msg) => write!(f, "configuration error: {msg}"),
            Error::Detection(msg) => write!(f, "detection error: {msg}"),
            Error::Plugin(msg) => write!(f, "plugin error: {msg}"),
            Error::NotApproved(msg) => write!(f, "operation not approved: {msg}"),
            Error::Platform(msg) => write!(f, "platform error: {msg}"),
            Error::Unsupported(msg) => write!(f, "unsupported operation: {msg}"),
            Error::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            Error::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Error::FileLocked(msg) => write!(f, "file locked: {msg}"),
            Error::Cancelled => write!(f, "operation cancelled"),
            Error::Unknown(msg) => write!(f, "unknown error: {msg}"),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            Error::Filesystem { source, .. } => Some(source),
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
    fn from(message: String) -> Self {
        Error::Unknown(message)
    }
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Error::Unknown(message.to_string())
    }
}

impl From<Error> for std::io::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::Io(io) => io,
            Error::Filesystem { source, .. } => source,
            other => std::io::Error::other(other.to_string()),
        }
    }
}

/// Extension trait adding filesystem context to I/O results.
///
/// # Examples
///
/// ```
/// use opencleaner::error::IoResultExt;
///
/// let error = std::fs::metadata("/definitely/not/here")
///     .with_fs_context("read metadata", "/definitely/not/here")
///     .unwrap_err();
///
/// assert!(error.is_io());
/// assert_eq!(error.path().unwrap(), std::path::Path::new("/definitely/not/here"));
/// ```
pub trait IoResultExt<T> {
    /// Attach the operation and path to an I/O error.
    fn with_fs_context(self, operation: &'static str, path: impl Into<PathBuf>) -> Result<T>;
}

impl<T> IoResultExt<T> for std::io::Result<T> {
    fn with_fs_context(self, operation: &'static str, path: impl Into<PathBuf>) -> Result<T> {
        self.map_err(|source| Error::filesystem(operation, path, source))
    }
}

/// Alias for `std::result::Result<T, Error>`, the standard result type for
/// all `OpenCleaner` functions.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn filesystem_error_reports_operation_and_path() {
        let error = Error::filesystem(
            "read metadata",
            "/tmp/example",
            std::io::Error::new(ErrorKind::NotFound, "missing"),
        );

        let message = error.to_string();
        assert!(message.contains("read metadata"));
        assert!(message.contains("/tmp/example"));
        assert!(message.contains("missing"));

        assert!(error.is_io());
        assert!(!error.is_cancelled());
        assert_eq!(error.path().unwrap(), Path::new("/tmp/example"));
    }

    #[test]
    fn io_error_is_wrapped_and_exposed_as_source() {
        let error: Error = std::io::Error::new(ErrorKind::PermissionDenied, "denied").into();

        assert!(error.is_io());
        assert!(error.path().is_none());
        assert!(StdError::source(&error).is_some());
    }

    #[test]
    fn converts_back_into_io_error() {
        let error = Error::filesystem(
            "delete file",
            "/tmp/example",
            std::io::Error::new(ErrorKind::PermissionDenied, "denied"),
        );

        let io_error: std::io::Error = error.into();
        assert_eq!(io_error.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn non_io_error_converts_to_other_io_kind() {
        let io_error: std::io::Error = Error::Cancelled.into();
        assert_eq!(io_error.kind(), ErrorKind::Other);
        assert!(io_error.to_string().contains("cancelled"));
    }

    #[test]
    fn with_fs_context_attaches_path() {
        let result: Result<()> = Err(std::io::Error::new(ErrorKind::NotFound, "missing"))
            .with_fs_context("open file", "/tmp/example");

        match result {
            Err(Error::Filesystem {
                operation, path, ..
            }) => {
                assert_eq!(operation, "open file");
                assert_eq!(path, PathBuf::from("/tmp/example"));
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn with_fs_context_passes_success_through() {
        let value = Ok::<_, std::io::Error>(42)
            .with_fs_context("read", "/tmp/example")
            .unwrap();
        assert_eq!(value, 42);
    }

    #[test]
    fn cancelled_error_is_detected() {
        assert!(Error::Cancelled.is_cancelled());
        assert!(!Error::Config("x".to_string()).is_cancelled());
    }

    #[test]
    fn plugin_errors_are_detected() {
        let plugin = Error::Plugin("load failed".to_string());

        assert!(plugin.is_plugin());
        assert!(!plugin.is_io());
        assert!(!Error::Cancelled.is_plugin());
    }
}
