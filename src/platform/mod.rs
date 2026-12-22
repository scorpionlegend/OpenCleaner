//! Platform-specific functionality for `OpenCleaner`.
//!
//! This module provides cross-platform abstractions for operating-system-specific
//! functionality including path handling, directory discovery, and permission checks.

pub mod linux;
pub mod macos;
pub mod windows;

use crate::error::Error;
use std::path::{Path, PathBuf};

/// Platform detection.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Platform {
    /// Windows operating system
    Windows,
    /// Linux operating system
    Linux,
    /// macOS operating system
    Macos,
}

/// Current platform detection.
pub fn current_platform() -> std::result::Result<Platform, Error> {
    #[cfg(target_os = "windows")]
    return Ok(Platform::Windows);
    #[cfg(target_os = "linux")]
    return Ok(Platform::Linux);
    #[cfg(target_os = "macos")]
    return Ok(Platform::Macos);
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Err(Error::Platform(format!(
            "Unsupported platform: {}",
            std::env::consts::OS
        )))
    }
}

/// Get the platform name as a string.
pub fn platform_name() -> &'static str {
    match current_platform() {
        Ok(Platform::Windows) => "windows",
        Ok(Platform::Linux) => "linux",
        Ok(Platform::Macos) => "macos",
        Err(_) => "unknown",
    }
}

/// Trait for platform-specific operations.
pub trait PlatformOperations: Send + Sync {
    /// Discover temporary directories relevant for junk cleaning.
    fn temp_dirs() -> Vec<PathBuf>;
    /// Discover cache directories relevant for junk cleaning.
    fn cache_dirs() -> Vec<PathBuf>;
    /// Discover log directories relevant for junk cleaning.
    fn log_dirs() -> Vec<PathBuf>;
    /// Handle platform-specific path operations.
    fn normalize_path(path: &Path) -> PathBuf;
    /// Check if a path is a system directory that should be avoided.
    fn is_system_dir(_path: &Path) -> bool {
        false
    }
    /// Get platform-specific permission requirements.
    fn permission_requirements() -> Vec<&'static str>;
}

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(target_os = "windows")]
pub use windows::*;

// Dispatch helpers for the platform's `PlatformOperations` implementation.

/// Temporary directories for the current platform.
pub fn temp_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        windows::Windows::temp_dirs()
    }
    #[cfg(target_os = "linux")]
    {
        linux::Linux::temp_dirs()
    }
    #[cfg(target_os = "macos")]
    {
        macos::Macos::temp_dirs()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Cache directories for the current platform.
pub fn cache_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        windows::Windows::cache_dirs()
    }
    #[cfg(target_os = "linux")]
    {
        linux::Linux::cache_dirs()
    }
    #[cfg(target_os = "macos")]
    {
        macos::Macos::cache_dirs()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Log directories for the current platform.
pub fn log_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        windows::Windows::log_dirs()
    }
    #[cfg(target_os = "linux")]
    {
        linux::Linux::log_dirs()
    }
    #[cfg(target_os = "macos")]
    {
        macos::Macos::log_dirs()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}
