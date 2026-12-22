//! OpenCleaner - Cross-platform, headless junk-cleaning engine written in Rust.
//!
//! # Overview
//!
//! OpenCleaner is a reusable library crate that other Rust applications can integrate
//! to provide system cleaning, junk detection, storage analysis, and safe file removal.
//!
//! # Features
//!
//! - Pure Rust implementation
//! - Cross-platform support (Windows, Linux, macOS)
//! - Hybrid junk detection (rule-based + file analysis)
//! - Extensible native plugin architecture
//! - Safe file handling with explicit approval workflow
//! - Dry-run functionality
//!
//! # Quick Start
//!
//! ```
//! use opencleaner::Engine;
//! use opencleaner::config::CleaningConfig;
//!
//! // Initialize the engine
//! let engine = Engine::new(
//!     CleaningConfig::default(),
//! ).expect("Failed to create engine");
//!
//! // Scan a directory for potential junk
//! let scan_result = engine.scan_dir("/path/to/scan").expect("Scan failed");
//! println!("Found {} potential junk items", scan_result.junk_count());
//! ```
//!
//! # Safety
//!
//! OpenCleaner follows strict safety guidelines:
//! - Never deletes files without explicit approval
//! - Separates detection from deletion
//! - Validates permissions before any operation
//! - Handles symbolic links and filesystem boundaries safely
#![deny(missing_docs)]
#![deny(unsafe_code)]

/// Module for platform-specific functionality.
pub mod platform;

/// Module for engine core functionality.
pub mod engine;

/// Module for junk detection rules and analysis.
pub mod rules;

/// Module for configuration management.
pub mod config;

/// Module for plugin architecture.
pub mod plugins;

/// Result type used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Error type for OpenCleaner operations.
#[derive(Debug)]
pub enum Error {
    /// Filesystem operation error
    Io(std::io::Error),
    /// Configuration error
    Config(String),
    /// Detection error
    Detection(String),
    /// Plugin error
    Plugin(String),
    /// Operation not approved
    NotApproved(String),
    /// Unknown error
    Unknown(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(err) => write!(f, "IO error: {err}"),
            Error::Config(msg) => write!(f, "Configuration error: {msg}"),
            Error::Detection(msg) => write!(f, "Detection error: {msg}"),
            Error::Plugin(msg) => write!(f, "Plugin error: {msg}"),
            Error::NotApproved(msg) => write!(f, "Operation not approved: {msg}"),
            Error::Unknown(msg) => write!(f, "Unknown error: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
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

/// Minimum Supported Rust Version
pub const MSRV: &str = "1.72";

/// Project version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Plugin API version
pub mod plugin_version {
    /// Current plugin API version
    pub const CURRENT: u32 = 1;
    /// Maximum supported plugin API version (for backward compatibility)
    pub const MAX_SUPPORTED: u32 = 2;
}

pub use engine::*;
pub use config::*;
pub use rules::*;
pub use platform::*;

mod private {
    /// Private marker trait to prevent external implementation
    pub trait Sealed {}
    impl Sealed for crate::engine::Engine {}
}