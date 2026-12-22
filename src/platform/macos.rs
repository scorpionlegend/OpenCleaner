//! macOS-specific platform functionality for `OpenCleaner`.

use crate::platform::{Platform, PlatformOperations};
use std::env;
use std::path::{Path, PathBuf};

/// macOS platform-specific operations.
pub struct Macos;

impl PlatformOperations for Macos {
    fn platform(&self) -> Platform {
        Platform::Macos
    }

    /// Discover temporary directories relevant for junk cleaning on macOS.
    fn temp_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // $TMPDIR environment variable
        if let Some(tmpdir) = env::var_os("TMPDIR") {
            dirs.push(PathBuf::from(tmpdir));
        }

        // /tmp
        dirs.push(PathBuf::from("/tmp"));

        // ~/Library/Caches (user cache)
        if let Some(home) = home_dir() {
            dirs.push(home.join("Library").join("Caches"));
        }

        // /private/tmp
        dirs.push(PathBuf::from("/private/tmp"));

        dirs
    }

    /// Discover cache directories relevant for junk cleaning on macOS.
    fn cache_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // $XDG_CACHE_HOME if set, otherwise ~/Library/Caches
        if let Some(cachehome) = env::var_os("XDG_CACHE_HOME") {
            dirs.push(PathBuf::from(cachehome));
        } else if let Some(home) = home_dir() {
            dirs.push(home.join("Library").join("Caches"));
        }

        // /tmp (also used for cache)
        dirs.push(PathBuf::from("/tmp"));

        dirs
    }

    /// Discover log directories relevant for junk cleaning on macOS.
    fn log_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // ~/Library/Logs
        if let Some(home) = home_dir() {
            dirs.push(home.join("Library").join("Logs"));
        }

        // /var/log
        dirs.push(PathBuf::from("/var/log"));

        // Apple System logs
        dirs.push(PathBuf::from("/Library/Logs"));

        dirs
    }

    /// Normalize a macOS path.
    fn normalize_path(&self, path: &Path) -> PathBuf {
        // macOS paths are already normalized
        path.to_path_buf()
    }

    /// Check if a path is a system directory that should be avoided.
    fn is_system_dir(&self, path: &Path) -> bool {
        let system_prefixes = ["/System", "/Library", "/usr", "/bin", "/sbin"];

        system_prefixes
            .iter()
            .any(|prefix| path.to_string_lossy().starts_with(prefix))
    }

    /// Get platform-specific permission requirements.
    fn permission_requirements(&self) -> Vec<&'static str> {
        vec![
            "Read permission required for file analysis",
            "Write permission required for file deletion",
            "May require admin privileges for system directory cleaning",
            "File locking may prevent deletion of in-use files (common on macOS)",
        ]
    }
}

/// Get the user's home directory on macOS.
pub fn home_dir() -> Option<PathBuf> {
    env::var("HOME").ok().map(PathBuf::from)
}
