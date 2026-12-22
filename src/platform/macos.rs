//! macOS-specific platform functionality for `OpenCleaner`.
//!
//! Uses the standard macOS locations (`$TMPDIR`, `~/Library/Caches`,
//! `~/Library/Logs`, `/Library/...`) and honors `XDG_CACHE_HOME` when set.

use crate::platform::{Platform, PlatformOperations};
use std::env;
use std::path::{Path, PathBuf};

/// Directory prefixes that must never be cleaned automatically.
///
/// `/var` (and its `/private/var` target) is intentionally not guarded:
/// per-user temporary directories and logs live below it.
const SYSTEM_PREFIXES: &[&str] = &[
    "/System",
    "/Library",
    "/bin",
    "/cores",
    "/dev",
    "/etc",
    "/opt",
    "/private/etc",
    "/sbin",
    "/usr",
];

/// macOS platform-specific operations.
#[derive(Debug, Default, Clone, Copy)]
pub struct Macos;

impl PlatformOperations for Macos {
    fn platform(&self) -> Platform {
        Platform::Macos
    }

    /// Temporary directories relevant for junk cleaning on macOS.
    fn temp_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // Per-user temporary directory, e.g. /var/folders/.../T/
        if let Some(tmp) = env_path("TMPDIR") {
            push_unique(&mut dirs, tmp);
        }

        push_unique(&mut dirs, PathBuf::from("/tmp"));
        push_unique(&mut dirs, PathBuf::from("/private/tmp"));
        push_unique(&mut dirs, PathBuf::from("/var/tmp"));

        dirs
    }

    /// Cache directories relevant for junk cleaning on macOS.
    fn cache_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        if let Some(cache) = macos_cache_dir() {
            push_unique(&mut dirs, cache);
        }

        // System-wide cache.
        push_unique(&mut dirs, PathBuf::from("/Library/Caches"));

        dirs
    }

    /// Log directories relevant for junk cleaning on macOS.
    fn log_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        if let Some(library) = macos_library_dir() {
            push_unique(&mut dirs, library.join("Logs"));
            push_unique(&mut dirs, library.join("Logs").join("DiagnosticReports"));
        }

        push_unique(&mut dirs, PathBuf::from("/Library/Logs"));
        push_unique(&mut dirs, PathBuf::from("/var/log"));

        dirs
    }

    /// Normalize a macOS path.
    ///
    /// Rebuilds the path from its components, collapsing redundant
    /// separators and `.` segments.
    fn normalize_path(&self, path: &Path) -> PathBuf {
        path.components().collect()
    }

    /// Compare two paths ignoring case.
    ///
    /// APFS and HFS+ are case-insensitive (but case-preserving) by default.
    fn paths_equal(&self, a: &Path, b: &Path) -> bool {
        normalize_for_compare(&self.normalize_path(a))
            == normalize_for_compare(&self.normalize_path(b))
    }

    /// Whether `candidate` is equal to or inside `base` (case-insensitive).
    fn is_within(&self, base: &Path, candidate: &Path) -> bool {
        let base = normalize_for_compare(&self.normalize_path(base));
        let base = base.trim_end_matches('/');
        if base.is_empty() {
            return false;
        }

        let candidate = normalize_for_compare(&self.normalize_path(candidate));
        candidate == base || candidate.starts_with(&format!("{base}/"))
    }

    /// Check whether a path belongs to a protected macOS system location.
    ///
    /// The match is boundary-aware: `/Library` is protected but `/LibraryFoo`
    /// is not.
    fn is_system_dir(&self, path: &Path) -> bool {
        let candidate = normalize_for_compare(path);

        SYSTEM_PREFIXES.iter().any(|prefix| {
            let prefix = prefix.to_lowercase();
            candidate == prefix || candidate.starts_with(&format!("{prefix}/"))
        })
    }

    /// Platform-specific permission requirements.
    fn permission_requirements(&self) -> Vec<&'static str> {
        vec![
            "Read permission required for file analysis",
            "Write permission required for file deletion",
            "Administrator privileges may be required for system directories",
            "File locking is common on macOS and may prevent deletion of in-use files",
            "Full Disk Access may be required to inspect some protected locations",
        ]
    }

    /// Validate a macOS path component.
    ///
    /// Only `/` and NUL are forbidden in names; `:` is legal at the POSIX layer.
    fn is_valid_component(&self, name: &str) -> bool {
        !name.is_empty() && !name.contains('/') && !name.contains('\0')
    }

    /// `PATH_MAX` on macOS.
    fn max_path_length(&self) -> Option<usize> {
        Some(1024)
    }
}

/// Read an environment variable as a path.
fn env_path(variable: &str) -> Option<PathBuf> {
    env::var_os(variable).map(PathBuf::from)
}

/// Lowercase a path for case-insensitive comparison.
fn normalize_for_compare(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// Append a path if it is not present yet.
fn push_unique(dirs: &mut Vec<PathBuf>, path: PathBuf) {
    if !dirs.contains(&path) {
        dirs.push(path);
    }
}

/// The user's home directory (`$HOME`).
pub fn macos_home_dir() -> Option<PathBuf> {
    env_path("HOME")
}

/// The user's `~/Library` directory.
pub fn macos_library_dir() -> Option<PathBuf> {
    macos_home_dir().map(|home| home.join("Library"))
}

/// Cache directory: `$XDG_CACHE_HOME` or `~/Library/Caches`.
pub fn macos_cache_dir() -> Option<PathBuf> {
    env_path("XDG_CACHE_HOME").or_else(|| macos_library_dir().map(|library| library.join("Caches")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ops() -> Macos {
        Macos
    }

    #[test]
    fn platform_is_macos() {
        assert_eq!(ops().platform(), Platform::Macos);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn temp_dirs_are_discovered() {
        assert_ne!(ops().temp_dirs().len(), 0);
    }

    #[test]
    fn system_directories_are_protected() {
        assert!(ops().is_system_dir(Path::new("/System/Library")));
        assert!(ops().is_system_dir(Path::new("/Library/Logs")));
        assert!(ops().is_system_dir(Path::new("/usr/bin")));
        assert!(ops().is_system_dir(Path::new("/etc")));
        assert!(ops().is_system_dir(Path::new("/private/etc")));
    }

    #[test]
    fn boundary_aware_prefix_matching() {
        assert!(!ops().is_system_dir(Path::new("/LibraryFoo")));
        assert!(!ops().is_system_dir(Path::new("/Users/alice")));
        assert!(!ops().is_system_dir(Path::new("relative/path")));
        // Temporary and log locations below /var remain cleanable.
        assert!(!ops().is_system_dir(Path::new("/var/folders/abc/T")));
        assert!(!ops().is_system_dir(Path::new("/var/log")));
    }

    #[test]
    fn normalize_path_is_idempotent() {
        let normalized = ops().normalize_path(Path::new("/tmp//dir/./file.txt"));

        assert!(!normalized.as_os_str().is_empty());
        assert_eq!(normalized, ops().normalize_path(&normalized));
    }

    #[test]
    fn cache_dir_prefers_xdg_when_set() {
        if let Some(xdg) = env_path("XDG_CACHE_HOME") {
            assert_eq!(macos_cache_dir(), Some(xdg));
        } else if macos_library_dir().is_some() {
            let cache = macos_cache_dir().expect("Library implies a cache dir");
            assert!(cache.ends_with("Caches"));
        }
    }

    #[test]
    fn permission_requirements_are_documented() {
        let requirements = ops().permission_requirements();
        assert_ne!(requirements.len(), 0);
        assert!(requirements.iter().any(|r| r.contains("locking")));
    }

    #[test]
    fn path_components_allow_posix_names() {
        let ops = ops();
        assert!(ops.is_valid_component("CON"), "reserved on Windows only");
        assert!(ops.is_valid_component("a:b"));
        assert!(!ops.is_valid_component(""));
        assert!(!ops.is_valid_component("a/b"));
        assert!(!ops.is_valid_component("a\0b"));
    }

    #[test]
    fn path_max_is_reported() {
        assert_eq!(ops().max_path_length(), Some(1024));
    }
}
