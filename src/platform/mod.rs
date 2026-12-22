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
    /// Compare two paths using the platform's rules.
    fn paths_equal(&self, a: &Path, b: &Path) -> bool;
    /// Whether `candidate` is equal to or inside `base`.
    ///
    /// Used to keep cleaning inside an approved filesystem boundary.
    fn is_within(&self, base: &Path, candidate: &Path) -> bool;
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

    fn paths_equal(&self, a: &Path, b: &Path) -> bool {
        a == b
    }

    fn is_within(&self, _base: &Path, _candidate: &Path) -> bool {
        false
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
///
/// Paths are normalized and free of duplicates, even when several
/// environment variables point to the same directory.
pub fn temp_dirs() -> Vec<PathBuf> {
    normalized_unique(operations().temp_dirs())
}

/// Temporary directories for the current platform that exist on this machine.
pub fn existing_temp_dirs() -> Vec<PathBuf> {
    temp_dirs()
        .into_iter()
        .filter(|directory| directory.is_dir())
        .collect()
}

/// Cache directories for the current platform (normalized, deduplicated).
pub fn cache_dirs() -> Vec<PathBuf> {
    normalized_unique(operations().cache_dirs())
}

/// Cache directories for the current platform that exist on this machine.
pub fn existing_cache_dirs() -> Vec<PathBuf> {
    cache_dirs()
        .into_iter()
        .filter(|directory| directory.is_dir())
        .collect()
}

/// Log directories for the current platform (normalized, deduplicated).
pub fn log_dirs() -> Vec<PathBuf> {
    normalized_unique(operations().log_dirs())
}

/// Normalize a path for the current platform.
pub fn normalize_path(path: &Path) -> PathBuf {
    operations().normalize_path(path)
}

/// Whether two paths refer to the same location on the current platform.
///
/// Case-insensitive on Windows and macOS, case-sensitive on Linux.
pub fn paths_equal(a: &Path, b: &Path) -> bool {
    operations().paths_equal(a, b)
}

/// Whether `candidate` is equal to or inside `base` on the current platform.
///
/// Used to keep cleaning operations inside an approved filesystem boundary.
pub fn is_within(base: &Path, candidate: &Path) -> bool {
    operations().is_within(base, candidate)
}

/// Normalize paths and remove duplicates while preserving order.
fn normalized_unique(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let ops = operations();
    let mut unique: Vec<PathBuf> = Vec::with_capacity(paths.len());

    for path in paths {
        let normalized = ops.normalize_path(&path);
        if !unique.contains(&normalized) {
            unique.push(normalized);
        }
    }

    unique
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

    #[test]
    fn temp_dirs_are_normalized_and_unique() {
        let dirs = temp_dirs();
        let ops = operations();

        let mut deduped = dirs.clone();
        deduped.dedup();
        assert_eq!(dirs, deduped, "no duplicate temp directories");

        for directory in &dirs {
            assert_eq!(*directory, ops.normalize_path(directory));
        }
    }

    #[test]
    fn existing_temp_dirs_are_real_directories() {
        let existing = existing_temp_dirs();

        for directory in &existing {
            assert!(directory.is_dir(), "{} must exist", directory.display());
        }
        assert_ne!(
            existing.len(),
            0,
            "the host always has at least one existing temp directory"
        );
    }

    #[test]
    fn existing_temp_dirs_are_a_subset_of_discovered() {
        let discovered = temp_dirs();
        for directory in existing_temp_dirs() {
            assert!(discovered.contains(&directory));
        }
    }

    #[test]
    fn cache_and_log_dirs_are_unique() {
        for dirs in [cache_dirs(), log_dirs()] {
            let mut deduped = dirs.clone();
            deduped.dedup();
            assert_eq!(dirs, deduped);
        }
    }

    #[test]
    fn existing_cache_dirs_are_real_directories() {
        for directory in existing_cache_dirs() {
            assert!(directory.is_dir(), "{} must exist", directory.display());
        }
    }

    #[test]
    fn existing_cache_dirs_are_a_subset_of_discovered() {
        let discovered = cache_dirs();
        for directory in existing_cache_dirs() {
            assert!(discovered.contains(&directory));
        }
    }

    #[test]
    fn cache_dirs_are_normalized() {
        let ops = operations();
        for directory in cache_dirs() {
            assert_eq!(directory, ops.normalize_path(&directory));
        }
    }

    #[test]
    fn path_normalization_is_idempotent() {
        let once = normalize_path(Path::new("./some/../path"));
        assert_eq!(once, normalize_path(&once));
    }

    #[test]
    fn paths_equal_ignores_trailing_separators() {
        assert!(paths_equal(Path::new("/tmp/"), Path::new("/tmp")));
        assert!(!paths_equal(Path::new("/tmp"), Path::new("/var")));
    }

    #[test]
    fn containment_respects_component_boundaries() {
        let base = Path::new("opencleaner-base");

        assert!(is_within(base, base), "a path contains itself");
        assert!(is_within(base, &base.join("child")));
        assert!(
            !is_within(base, Path::new("opencleaner-base-other")),
            "sibling with a shared prefix is not contained"
        );
        assert!(!is_within(base, Path::new("elsewhere")));
    }

    #[test]
    fn empty_base_contains_nothing() {
        assert!(!is_within(Path::new(""), Path::new("anything")));
    }

    #[test]
    fn unsupported_platform_is_conservative() {
        let ops = Platform::Other.operations();
        assert!(!ops.is_within(Path::new("/"), Path::new("/anything")));
        assert!(ops.is_system_dir(Path::new("anywhere")));
    }
}
