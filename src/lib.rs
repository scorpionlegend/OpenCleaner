//! `OpenCleaner` - Cross-platform, headless junk-cleaning engine written in Rust.
//!
//! # Overview
//!
//! `OpenCleaner` is a reusable library crate that other Rust applications can integrate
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
//! ```no_run
//! use opencleaner::Engine;
//! use opencleaner::config::OpenCleanerConfig;
//!
//! // Initialize the engine
//! let engine = Engine::new(
//!     OpenCleanerConfig::default(),
//! ).expect("Failed to create engine");
//!
//! // Scan a directory for potential junk
//! engine.scan_dir("/path/to/scan").expect("Scan failed");
//! ```
//!
//! # Safety
//!
//! `OpenCleaner` follows strict safety guidelines:
//! - Never deletes files without explicit approval
//! - Separates detection from deletion
//! - Validates permissions before any operation
//! - Handles symbolic links and filesystem boundaries safely
#![deny(missing_docs)]
#![deny(unsafe_code)]

/// Minimum Supported Rust Version
///
/// Edition 2024 requires Rust 1.85.0 or newer.
pub const MSRV: &str = "1.85";

/// Project version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Plugin API version
pub mod plugin_version {
    /// Current plugin API version
    pub const CURRENT: u32 = 1;
    /// Maximum supported plugin API version (for backward compatibility)
    pub const MAX_SUPPORTED: u32 = 2;
}

pub mod config;
pub mod engine;
/// Module declarations
pub mod error;
pub mod platform;
pub mod plugins;
pub mod rules;

pub use config::*;
pub use engine::*;
pub use platform::*;
pub use rules::*;
