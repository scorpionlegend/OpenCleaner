//! Windows-specific platform functionality for `OpenCleaner`.

use crate::platform::{Platform, PlatformOperations};
use std::env;
use std::path::{Path, PathBuf};

/// Windows platform-specific operations.
pub struct Windows;

impl PlatformOperations for Windows {
    fn platform(&self) -> Platform {
        Platform::Windows
    }

    /// Discover temporary directories relevant for junk cleaning on Windows.
    fn temp_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // %TEMP% environment variable
        if let Some(temp) = env::var_os("TEMP") {
            dirs.push(PathBuf::from(temp));
        }

        // %TMP% environment variable
        if let Some(tmp) = env::var_os("TMP") {
            dirs.push(PathBuf::from(tmp));
        }

        // Windows-specific temp locations
        // %USERPROFILE%\AppData\Local\Temp
        if let Some(userprofile) = env::var_os("USERPROFILE") {
            let profile_path = PathBuf::from(userprofile);
            dirs.push(profile_path.join("AppData").join("Local").join("Temp"));
        }

        // System temp directory
        dirs.push(PathBuf::from("C:\\Windows\\Temp"));

        dirs
    }

    /// Discover cache directories relevant for junk cleaning on Windows.
    fn cache_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // %LOCALAPPDATA%\Temp (often used by apps for cache)
        if let Some(localappdata) = env::var_os("LOCALAPPDATA") {
            dirs.push(PathBuf::from(localappdata));
        }

        // User's AppData\Local\Cache
        if let Some(userprofile) = env::var_os("USERPROFILE") {
            let profile_path = PathBuf::from(userprofile);
            dirs.push(profile_path.join("AppData").join("Local").join("Cache"));
        }

        dirs
    }

    /// Discover log directories relevant for junk cleaning on Windows.
    fn log_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // %APPDATA%\..\Local\Microsoft\Windows\WER\ReportQueue
        if let Some(appdata) = env::var_os("APPDATA") {
            dirs.push(
                PathBuf::from(appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("WER"),
            );
        }

        // Event logs
        dirs.push(PathBuf::from("C:\\Windows\\System32\\winevt\\Logs"));

        dirs
    }

    /// Normalize a Windows path.
    fn normalize_path(&self, path: &Path) -> PathBuf {
        // Convert forward slashes to backslashes, handle long paths, etc.
        let display = path.to_string_lossy().replace('\\', "\\\\");
        Path::new(&display).to_path_buf()
    }

    /// Check if a path is a system directory that should be avoided.
    fn is_system_dir(&self, path: &Path) -> bool {
        // Check if path starts with system directories
        let system_prefixes = [
            "C:\\Windows",
            "C:\\Program Files",
            "C:\\Program Files (x86)",
        ];

        system_prefixes
            .iter()
            .any(|prefix| path.to_string_lossy().starts_with(prefix))
    }

    /// Get platform-specific permission requirements.
    fn permission_requirements(&self) -> Vec<&'static str> {
        vec![
            "Read permission required for file analysis",
            "Write permission required for file deletion",
            "Administrator privileges may be required for system directories",
            "File locking may prevent deletion of in-use files",
        ]
    }
}

/// Get the Windows-specific temp directory path.
pub fn windows_temp_dir() -> Option<PathBuf> {
    std::env::var_os("TEMP").map(PathBuf::from)
}

/// Get the Windows app data directory.
pub fn windows_app_data_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(PathBuf::from)
}

/// Get the Windows local app data directory.
pub fn windows_local_app_data_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
}
