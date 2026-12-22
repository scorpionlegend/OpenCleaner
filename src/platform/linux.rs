//! Linux-specific platform functionality for `OpenCleaner`.

use crate::platform::{Platform, PlatformOperations};
use std::env;
use std::path::{Path, PathBuf};

/// Linux platform-specific operations.
pub struct Linux;

impl PlatformOperations for Linux {
    fn platform(&self) -> Platform {
        Platform::Linux
    }

    /// Discover temporary directories relevant for junk cleaning on Linux.
    fn temp_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // $TMPDIR environment variable
        if let Some(tmpdir) = env::var_os("TMPDIR") {
            dirs.push(PathBuf::from(tmpdir));
        }

        // $TMP environment variable
        if let Some(tmp) = env::var_os("TMP") {
            dirs.push(PathBuf::from(tmp));
        }

        // $TEMP environment variable
        if let Some(temp) = env::var_os("TEMP") {
            dirs.push(PathBuf::from(temp));
        }

        // /tmp
        dirs.push(PathBuf::from("/tmp"));

        // /var/tmp
        dirs.push(PathBuf::from("/var/tmp"));

        dirs
    }

    /// Discover cache directories relevant for junk cleaning on Linux.
    fn cache_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // $XDG_CACHE_HOME if set, otherwise ~/.cache
        if let Some(cachehome) = env::var_os("XDG_CACHE_HOME") {
            dirs.push(PathBuf::from(cachehome));
        }

        // /var/cache
        dirs.push(PathBuf::from("/var/cache"));

        dirs
    }

    /// Discover log directories relevant for junk cleaning on Linux.
    fn log_dirs(&self) -> Vec<PathBuf> {
        vec![
            // System log directories
            PathBuf::from("/var/log"),
            // /run/log (runtime logs)
            PathBuf::from("/run/log"),
        ]
    }

    /// Normalize a Linux path.
    fn normalize_path(&self, path: &Path) -> PathBuf {
        // Linux paths are already normalized
        path.to_path_buf()
    }

    /// Check if a path is a system directory that should be avoided.
    fn is_system_dir(&self, path: &Path) -> bool {
        let system_prefixes = ["/bin", "/sbin", "/usr", "/etc", "/var", "/proc", "/sys"];

        system_prefixes
            .iter()
            .any(|prefix| path.to_string_lossy().starts_with(prefix))
    }

    /// Get platform-specific permission requirements.
    fn permission_requirements(&self) -> Vec<&'static str> {
        vec![
            "Read permission required for file analysis",
            "Write permission required for file deletion",
            "May require root privileges for system directory cleaning",
            "File locking may prevent deletion of in-use files",
        ]
    }
}
