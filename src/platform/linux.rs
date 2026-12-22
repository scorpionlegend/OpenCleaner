//! Linux-specific platform functionality for `OpenCleaner`.
//!
//! Follows the XDG Base Directory specification where applicable
//! (`XDG_CACHE_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR`),
//! with the documented fallbacks below `$HOME`.

use crate::platform::{Platform, PlatformOperations};
use std::env;
use std::path::{Path, PathBuf};

/// Directory prefixes that must never be cleaned automatically.
const SYSTEM_PREFIXES: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/sys",
    "/usr", "/var",
];

/// Linux platform-specific operations.
#[derive(Debug, Default, Clone, Copy)]
pub struct Linux;

impl PlatformOperations for Linux {
    fn platform(&self) -> Platform {
        Platform::Linux
    }

    /// Temporary directories relevant for junk cleaning on Linux.
    fn temp_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // User-scoped variables first.
        for variable in ["TMPDIR", "TMP", "TEMP"] {
            if let Some(path) = env_path(variable) {
                push_unique(&mut dirs, path);
            }
        }

        // System-wide temporary directories.
        push_unique(&mut dirs, PathBuf::from("/tmp"));
        push_unique(&mut dirs, PathBuf::from("/var/tmp"));

        dirs
    }

    /// Cache directories relevant for junk cleaning on Linux.
    fn cache_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        if let Some(cache) = linux_cache_home() {
            push_unique(&mut dirs, cache);
        }

        push_unique(&mut dirs, PathBuf::from("/var/cache"));

        dirs
    }

    /// Log directories relevant for junk cleaning on Linux.
    fn log_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // System logs.
        push_unique(&mut dirs, PathBuf::from("/var/log"));

        // systemd journal (persistent and runtime).
        push_unique(&mut dirs, PathBuf::from("/var/log/journal"));
        push_unique(&mut dirs, PathBuf::from("/run/log"));
        push_unique(&mut dirs, PathBuf::from("/run/log/journal"));

        // Per-user state (application logs, crash reports).
        if let Some(state) = linux_state_home() {
            push_unique(&mut dirs, state);
        }

        dirs
    }

    /// Normalize a Linux path.
    ///
    /// Rebuilds the path from its components, collapsing redundant
    /// separators and `.` segments.
    fn normalize_path(&self, path: &Path) -> PathBuf {
        path.components().collect()
    }

    /// Compare two paths exactly (Linux filesystems are case-sensitive).
    fn paths_equal(&self, a: &Path, b: &Path) -> bool {
        self.normalize_path(a) == self.normalize_path(b)
    }

    /// Whether `candidate` is equal to or inside `base`, by path components.
    fn is_within(&self, base: &Path, candidate: &Path) -> bool {
        let base = self.normalize_path(base);
        if base.as_os_str().is_empty() {
            return false;
        }
        self.normalize_path(candidate).starts_with(&base)
    }

    /// Check whether a path belongs to a protected Linux system location.
    ///
    /// The match is boundary-aware: `/etc` is protected but `/etcetera` is not.
    fn is_system_dir(&self, path: &Path) -> bool {
        let candidate = path.to_string_lossy();

        SYSTEM_PREFIXES
            .iter()
            .any(|prefix| candidate == *prefix || candidate.starts_with(&format!("{prefix}/")))
    }

    /// Platform-specific permission requirements.
    fn permission_requirements(&self) -> Vec<&'static str> {
        vec![
            "Read permission required for file analysis",
            "Write permission required for file deletion",
            "Root privileges may be required for system directories",
            "File locking may prevent deletion of in-use files",
        ]
    }

    /// Validate a Linux path component.
    ///
    /// Only `/` and NUL are forbidden in names; almost everything else is legal.
    fn is_valid_component(&self, name: &str) -> bool {
        !name.is_empty() && !name.contains('/') && !name.contains('\0')
    }

    /// `PATH_MAX` on Linux.
    fn max_path_length(&self) -> Option<usize> {
        Some(4096)
    }
}

/// Read an environment variable as a path.
fn env_path(variable: &str) -> Option<PathBuf> {
    env::var_os(variable).map(PathBuf::from)
}

/// Append a path if it is not present yet.
fn push_unique(dirs: &mut Vec<PathBuf>, path: PathBuf) {
    if !dirs.contains(&path) {
        dirs.push(path);
    }
}

/// The user's home directory (`$HOME`).
pub fn linux_home_dir() -> Option<PathBuf> {
    env_path("HOME")
}

/// Cache home: `$XDG_CACHE_HOME` or `~/.cache`.
pub fn linux_cache_home() -> Option<PathBuf> {
    env_path("XDG_CACHE_HOME").or_else(|| linux_home_dir().map(|home| home.join(".cache")))
}

/// Data home: `$XDG_DATA_HOME` or `~/.local/share`.
pub fn linux_data_home() -> Option<PathBuf> {
    env_path("XDG_DATA_HOME").or_else(|| linux_home_dir().map(|home| home.join(".local/share")))
}

/// State home: `$XDG_STATE_HOME` or `~/.local/state`.
pub fn linux_state_home() -> Option<PathBuf> {
    env_path("XDG_STATE_HOME").or_else(|| linux_home_dir().map(|home| home.join(".local/state")))
}

/// Runtime directory: `$XDG_RUNTIME_DIR` (per-user, ephemeral).
pub fn linux_runtime_dir() -> Option<PathBuf> {
    env_path("XDG_RUNTIME_DIR")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ops() -> Linux {
        Linux
    }

    #[test]
    fn platform_is_linux() {
        assert_eq!(ops().platform(), Platform::Linux);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn temp_dirs_are_discovered() {
        assert_ne!(ops().temp_dirs().len(), 0);
    }

    #[test]
    fn system_directories_are_protected() {
        assert!(ops().is_system_dir(Path::new("/usr/lib")));
        assert!(ops().is_system_dir(Path::new("/etc")));
        assert!(ops().is_system_dir(Path::new("/var/log")));
        assert!(ops().is_system_dir(Path::new("/proc/self")));
    }

    #[test]
    fn boundary_aware_prefix_matching() {
        // `/etcetera` is not inside `/etc`.
        assert!(!ops().is_system_dir(Path::new("/etcetera")));
        // User directories are not protected.
        assert!(!ops().is_system_dir(Path::new("/home/user")));
        assert!(!ops().is_system_dir(Path::new("relative/path")));
    }

    #[test]
    fn normalize_path_is_idempotent() {
        let normalized = ops().normalize_path(Path::new("/tmp//dir/./file.txt"));

        assert!(!normalized.as_os_str().is_empty());
        assert_eq!(normalized, ops().normalize_path(&normalized));
    }

    #[test]
    fn xdg_helpers_respect_environment() {
        if let Some(xdg) = env_path("XDG_CACHE_HOME") {
            assert_eq!(linux_cache_home(), Some(xdg.clone()));
            assert!(linux_cache_home().is_some());
        } else if linux_home_dir().is_some() {
            let cache = linux_cache_home().expect("HOME implies a cache home");
            assert!(cache.ends_with(".cache"));
        }
    }

    #[test]
    fn permission_requirements_are_documented() {
        let requirements = ops().permission_requirements();
        assert_ne!(requirements.len(), 0);
        assert!(requirements.iter().any(|r| r.contains("Root")));
    }

    #[test]
    fn path_components_allow_unix_names() {
        let ops = ops();
        assert!(ops.is_valid_component("CON"), "reserved on Windows only");
        assert!(ops.is_valid_component("a:b"));
        assert!(ops.is_valid_component("with spaces"));
        assert!(!ops.is_valid_component(""));
        assert!(!ops.is_valid_component("a/b"));
        assert!(!ops.is_valid_component("a\0b"));
    }

    #[test]
    fn path_max_is_reported() {
        assert_eq!(ops().max_path_length(), Some(4096));
    }
}
