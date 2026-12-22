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

/// Module declarations
pub mod error;
pub mod config;
pub mod rules;
pub mod engine;
pub mod platform;
pub mod plugins;

pub use engine::*;
pub use config::*;
pub use rules::*;
pub use platform::*;

mod private {
    /// Private marker trait to prevent external implementation
    pub trait Sealed {}
    impl Sealed for crate::engine::Engine {}
}