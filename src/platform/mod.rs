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
    /// An unsupported or unrecognized platform
    Other,
}

impl Platform {
    /// Short lowercase name: `"windows"`, `"linux"`, `"macos"` or `"other"`.
    pub fn name(&self) -> &'static str {
        match self {
            Platform::Windows => "windows",
            Platform::Linux => "linux",
            Platform::Macos => "macos",
            Platform::Other => "other",
        }
    }

    /// Whether this platform is officially supported.
    pub fn is_supported(&self) -> bool {
        !matches!(self, Platform::Other)
    }

    /// The operations implementation for this platform, independent of the
    /// host that is running.
    pub fn operations(&self) -> &'static dyn PlatformOperations {
        match self {
            Platform::Windows => &windows::Windows,
            Platform::Linux => &linux::Linux,
            Platform::Macos => &macos::Macos,
            Platform::Other => &UnsupportedPlatform,
        }
    }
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
        Ok(Platform::Other) | Err(_) => "unknown",
    }
}

/// The host operating system name (`std::env::consts::OS`).
pub fn os() -> &'static str {
    std::env::consts::OS
}

/// The host CPU architecture (`std::env::consts::ARCH`).
pub fn architecture() -> &'static str {
    std::env::consts::ARCH
}

/// Platform-specific operations.
///
/// The trait is object-safe: use [`operations`] to obtain the implementation
/// for the current platform without any `cfg` at the call site.
pub trait PlatformOperations: Send + Sync {
    /// The platform this implementation serves.
    fn platform(&self) -> Platform;
    /// Discover temporary directories relevant for junk cleaning.
    fn temp_dirs(&self) -> Vec<PathBuf>;
    /// Discover cache directories relevant for junk cleaning.
    fn cache_dirs(&self) -> Vec<PathBuf>;
    /// Discover log directories relevant for junk cleaning.
    fn log_dirs(&self) -> Vec<PathBuf>;
    /// Handle platform-specific path normalization.
    fn normalize_path(&self, path: &Path) -> PathBuf;
    /// Check whether a path is a system directory that must not be cleaned.
    fn is_system_dir(&self, path: &Path) -> bool;
    /// Platform-specific permission requirements.
    fn permission_requirements(&self) -> Vec<&'static str>;
}

/// The platform operations implementation for the current platform.
pub fn operations() -> &'static dyn PlatformOperations {
    match current_platform() {
        Ok(platform) => platform.operations(),
        Err(_) => &UnsupportedPlatform,
    }
}

/// Fallback implementation for unsupported platforms.
struct UnsupportedPlatform;

impl PlatformOperations for UnsupportedPlatform {
    fn platform(&self) -> Platform {
        Platform::Other
    }

    fn temp_dirs(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    fn cache_dirs(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    fn log_dirs(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    fn normalize_path(&self, path: &Path) -> PathBuf {
        path.to_path_buf()
    }

    fn is_system_dir(&self, _path: &Path) -> bool {
        true
    }

    fn permission_requirements(&self) -> Vec<&'static str> {
        vec!["unsupported platform: no cleaning is permitted"]
    }
}

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(target_os = "windows")]
pub use windows::*;

/// Temporary directories for the current platform.
pub fn temp_dirs() -> Vec<PathBuf> {
    operations().temp_dirs()
}

/// Cache directories for the current platform.
pub fn cache_dirs() -> Vec<PathBuf> {
    operations().cache_dirs()
}

/// Log directories for the current platform.
pub fn log_dirs() -> Vec<PathBuf> {
    operations().log_dirs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_match_detected_platform() {
        assert_eq!(
            operations().platform(),
            current_platform().expect("supported host")
        );
    }

    #[test]
    fn system_directories_are_guarded() {
        let ops = operations();

        #[cfg(target_os = "windows")]
        assert!(ops.is_system_dir(Path::new("C:\\Windows\\System32")));
        #[cfg(target_os = "linux")]
        assert!(ops.is_system_dir(Path::new("/usr/lib")));
        #[cfg(target_os = "macos")]
        assert!(ops.is_system_dir(Path::new("/System/Library")));

        assert!(!ops.is_system_dir(Path::new("opencleaner-test-relative-path")));
    }

    #[test]
    fn temp_dirs_are_discovered() {
        let dirs = operations().temp_dirs();
        assert_ne!(dirs.len(), 0, "at least one temp directory is expected");
    }

    #[test]
    fn permission_requirements_are_documented() {
        let requirements = operations().permission_requirements();
        assert_ne!(requirements.len(), 0);
    }

    #[test]
    fn normalize_path_returns_absolute_or_unchanged_path() {
        let normalized = operations().normalize_path(Path::new("."));
        assert!(!normalized.as_os_str().is_empty());
    }

    #[test]
    fn operations_dispatch_by_variant_on_any_host() {
        for platform in [Platform::Windows, Platform::Linux, Platform::Macos] {
            assert_eq!(platform.operations().platform(), platform);
        }
        assert_eq!(
            Platform::Other.operations().platform(),
            Platform::Other,
            "unsupported platforms must be refused"
        );
    }

    #[test]
    fn platform_names_and_support_flags() {
        assert_eq!(Platform::Windows.name(), "windows");
        assert_eq!(Platform::Linux.name(), "linux");
        assert_eq!(Platform::Macos.name(), "macos");
        assert_eq!(Platform::Other.name(), "other");

        assert!(Platform::Windows.is_supported());
        assert!(Platform::Linux.is_supported());
        assert!(Platform::Macos.is_supported());
        assert!(!Platform::Other.is_supported());
    }

    #[test]
    fn unsupported_platform_refuses_cleaning() {
        let ops = Platform::Other.operations();
        assert!(ops.is_system_dir(Path::new("anywhere")));
        assert_eq!(ops.temp_dirs().len(), 0);
    }

    #[test]
    fn detected_platform_is_supported() {
        let platform = current_platform().expect("supported host");
        assert!(platform.is_supported());
        assert_eq!(platform_name(), platform.name());
    }

    #[test]
    fn os_and_architecture_are_reported() {
        assert_ne!(os().len(), 0);
        assert_ne!(architecture().len(), 0);
    }
}
