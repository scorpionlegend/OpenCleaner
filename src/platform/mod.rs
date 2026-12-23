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
    /// Whether a single path component (file or directory name) is valid.
    fn is_valid_component(&self, name: &str) -> bool;
    /// Maximum path length in bytes, when the platform has a fixed limit.
    fn max_path_length(&self) -> Option<usize>;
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

    fn is_valid_component(&self, name: &str) -> bool {
        !name.is_empty()
    }

    fn max_path_length(&self) -> Option<usize> {
        None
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

/// Maximum path length in bytes on the current platform, if any.
pub fn max_path_length() -> Option<usize> {
    operations().max_path_length()
}

/// Whether a path fits within the platform's path length limit.
pub fn path_fits(path: &Path) -> bool {
    max_path_length().is_none_or(|max| path.as_os_str().len() <= max)
}

/// Whether a path is structurally valid on the current platform.
///
/// Rejects empty paths, NUL bytes, and components the platform forbids
/// (reserved names, illegal characters, trailing dots or spaces on Windows).
pub fn is_valid_path(path: &Path) -> bool {
    use std::path::Component;

    if path.as_os_str().is_empty() || path.to_string_lossy().contains('\0') {
        return false;
    }

    path.components().all(|component| match component {
        Component::Normal(name) => operations().is_valid_component(&name.to_string_lossy()),
        _ => true,
    })
}

/// Read and write access rights for a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathAccess {
    /// The path can be read.
    pub readable: bool,
    /// The path can be written to (or created).
    pub writable: bool,
}

impl PathAccess {
    /// Both rights granted.
    pub fn full() -> Self {
        PathAccess {
            readable: true,
            writable: true,
        }
    }

    /// No rights granted.
    pub fn none() -> Self {
        PathAccess {
            readable: false,
            writable: false,
        }
    }

    /// Whether both rights are granted.
    pub fn is_full(&self) -> bool {
        self.readable && self.writable
    }
}

/// Inspect read and write access for `path`.
pub fn path_access(path: &Path) -> PathAccess {
    PathAccess {
        readable: can_read(path),
        writable: can_write(path),
    }
}

/// Whether the current process can read `path`.
pub fn can_read(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => std::fs::read_dir(path).is_ok(),
        Ok(_) => std::fs::File::open(path).is_ok(),
        Err(_) => false,
    }
}

/// Whether the current process can write to `path`, or create it.
///
/// For existing files this opens the file for writing without truncating it.
/// For directories the check is best-effort and based on permissions, since
/// probing would require creating an entry.
pub fn can_write(path: &Path) -> bool {
    if path.exists() {
        let readonly =
            std::fs::metadata(path).map_or(true, |metadata| metadata.permissions().readonly());
        if readonly {
            return false;
        }

        if path.is_dir() {
            true
        } else {
            std::fs::OpenOptions::new().write(true).open(path).is_ok()
        }
    } else {
        path.parent()
            .and_then(|parent| std::fs::metadata(parent).ok())
            .is_some_and(|metadata| metadata.is_dir() && !metadata.permissions().readonly())
    }
}

/// Whether `path` is a symbolic link (the link itself is inspected, not its target).
pub fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

/// Canonicalize an existing path, attaching the path to any error.
///
/// # Errors
///
/// Returns [`Error::Filesystem`] when the path cannot be resolved.
pub fn canonicalize(path: &Path) -> crate::error::Result<PathBuf> {
    use crate::error::IoResultExt;
    path.canonicalize().with_fs_context("canonicalize", path)
}

/// Whether two paths reside on the same filesystem or volume.
///
/// Unreadable paths are reported as not sharing a filesystem.
pub fn same_filesystem(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(metadata_a), Ok(metadata_b)) => metadata_a.dev() == metadata_b.dev(),
            _ => false,
        }
    }
    #[cfg(windows)]
    {
        fn volume(path: &Path) -> Option<std::ffi::OsString> {
            use std::path::Component;
            let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            match resolved.components().next() {
                Some(Component::Prefix(prefix)) => Some(prefix.as_os_str().to_os_string()),
                _ => None,
            }
        }

        match (volume(a), volume(b)) {
            (Some(volume_a), Some(volume_b)) => volume_a.eq_ignore_ascii_case(&volume_b),
            _ => false,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (a, b);
        false
    }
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

/// Whether a path is protected against automatic cleaning.
///
/// Protected paths are system directories, filesystem roots, the home
/// directory itself, and the platform's temp/cache/log roots (their contents
/// may be cleaned, the roots themselves may not).
pub fn is_protected_path(path: &Path) -> bool {
    let operations = operations();

    // System directories.
    if operations.is_system_dir(path) {
        return true;
    }

    // Filesystem roots have no parent.
    if path.parent().is_none() {
        return true;
    }

    // The home directory itself.
    for variable in ["HOME", "USERPROFILE"] {
        if let Some(home) = std::env::var_os(variable).map(PathBuf::from) {
            if operations.paths_equal(path, &home) {
                return true;
            }
        }
    }

    // Platform temp/cache/log roots: clean their contents, never the root.
    let roots = temp_dirs()
        .into_iter()
        .chain(cache_dirs())
        .chain(log_dirs());

    roots
        .into_iter()
        .any(|root| operations.paths_equal(path, &root))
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

    #[test]
    fn path_validity_uses_platform_rules() {
        assert!(is_valid_path(Path::new(".")));
        assert!(!is_valid_path(Path::new("")));

        assert!(
            Platform::Windows
                .operations()
                .is_valid_component("normal.txt")
        );
        assert!(!Platform::Windows.operations().is_valid_component("CON"));
        assert!(Platform::Linux.operations().is_valid_component("CON"));
        assert!(Platform::Macos.operations().is_valid_component("CON"));
        assert!(!Platform::Linux.operations().is_valid_component("a/b"));
    }

    #[test]
    fn path_length_limits_per_platform() {
        assert_eq!(Platform::Windows.operations().max_path_length(), Some(260));
        assert_eq!(Platform::Linux.operations().max_path_length(), Some(4096));
        assert_eq!(Platform::Macos.operations().max_path_length(), Some(1024));

        let long = PathBuf::from("x".repeat(5000));
        assert!(
            !path_fits(&long),
            "5000 bytes exceeds every supported limit"
        );
        assert!(path_fits(Path::new("short/relative/path")));
    }

    #[test]
    fn permission_checks_on_existing_and_missing_paths() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(can_read(&manifest));
        assert!(path_access(&manifest).readable);

        let missing = manifest.with_file_name("does-not-exist.xyz");
        assert!(!can_read(&missing));
    }

    #[test]
    #[allow(clippy::permissions_set_readonly_false)]
    fn writable_and_readonly_files_are_distinguished() {
        let path =
            std::env::temp_dir().join(format!("opencleaner-access-{}.tmp", std::process::id()));
        std::fs::write(&path, b"probe").expect("write temp file");

        assert!(can_write(&path));

        let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).expect("set readonly");
        assert!(!can_write(&path), "read-only file is not writable");

        let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
        permissions.set_readonly(false);
        std::fs::set_permissions(&path, permissions).expect("restore permissions");
        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn symlinks_are_not_followed() {
        assert!(!is_symlink(Path::new("definitely-not-a-symlink")));
    }

    #[test]
    fn canonicalize_resolves_existing_paths() {
        let resolved = canonicalize(&std::env::temp_dir()).expect("temp dir exists");
        assert!(resolved.is_absolute());
    }

    #[test]
    fn canonicalize_reports_missing_paths() {
        let missing =
            std::env::temp_dir().join(format!("opencleaner-missing-{}", std::process::id()));
        assert!(canonicalize(&missing).is_err());
    }

    #[test]
    fn identical_paths_share_a_filesystem() {
        let dir = std::env::temp_dir();
        assert!(same_filesystem(&dir, &dir));
    }
}
