//! Windows-specific platform functionality for `OpenCleaner`.
//!
//! Known folders are resolved from environment variables (`TEMP`, `TMP`,
//! `LOCALAPPDATA`, `APPDATA`, `USERPROFILE`, `SystemRoot`, `ProgramFiles`, ...)
//! so the implementation follows the user's actual configuration.

use crate::platform::{Platform, PlatformOperations};
use std::env;
use std::path::{Path, PathBuf};

/// Windows platform-specific operations.
#[derive(Debug, Default, Clone, Copy)]
pub struct Windows;

impl PlatformOperations for Windows {
    fn platform(&self) -> Platform {
        Platform::Windows
    }

    /// Temporary directories relevant for junk cleaning on Windows.
    fn temp_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        // User-scoped variables set by Windows (%TEMP%, %TMP%).
        for variable in ["TEMP", "TMP"] {
            if let Some(path) = env_path(variable) {
                push_unique(&mut dirs, path);
            }
        }

        if let Some(local) = env_path("LOCALAPPDATA") {
            push_unique(&mut dirs, local.join("Temp"));
        }

        if let Some(root) = windows_system_root() {
            push_unique(&mut dirs, root.join("Temp"));
        }

        dirs
    }

    /// Cache directories relevant for junk cleaning on Windows.
    fn cache_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        if let Some(local) = env_path("LOCALAPPDATA") {
            // Windows Explorer thumbnail cache.
            push_unique(
                &mut dirs,
                local.join("Microsoft").join("Windows").join("Explorer"),
            );
            // WinINet / legacy browser cache.
            push_unique(
                &mut dirs,
                local.join("Microsoft").join("Windows").join("INetCache"),
            );
            // Application caches live below LocalAppData.
            push_unique(&mut dirs, local);
        }

        dirs
    }

    /// Log directories relevant for junk cleaning on Windows.
    fn log_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        if let Some(appdata) = env_path("APPDATA") {
            let wer = appdata.join("Microsoft").join("Windows").join("WER");
            push_unique(&mut dirs, wer.join("ReportArchive"));
            push_unique(&mut dirs, wer.join("ReportQueue"));
        }

        if let Some(root) = windows_system_root() {
            push_unique(&mut dirs, root.join("Logs"));
            push_unique(&mut dirs, root.join("System32").join("winevt").join("Logs"));
        }

        dirs
    }

    /// Normalize a Windows path.
    ///
    /// Rebuilds the path from its components, which collapses redundant
    /// separators and `.` segments.
    fn normalize_path(&self, path: &Path) -> PathBuf {
        path.components().collect()
    }

    /// Compare two paths case-insensitively.
    fn paths_equal(&self, a: &Path, b: &Path) -> bool {
        normalize_for_compare(&self.normalize_path(a))
            == normalize_for_compare(&self.normalize_path(b))
    }

    /// Whether `candidate` is equal to or inside `base` (case-insensitive).
    fn is_within(&self, base: &Path, candidate: &Path) -> bool {
        let base = normalize_for_compare(&self.normalize_path(base));
        let base = base.trim_end_matches('\\');
        if base.is_empty() {
            return false;
        }

        let candidate = normalize_for_compare(&self.normalize_path(candidate));
        candidate == base || candidate.starts_with(&format!("{base}\\"))
    }

    /// Check whether a path belongs to a protected Windows system location.
    ///
    /// The comparison is case-insensitive and accepts either separator.
    fn is_system_dir(&self, path: &Path) -> bool {
        let candidate = normalize_for_compare(path);

        system_dir_prefixes().iter().any(|prefix| {
            let prefix = prefix.trim_end_matches('\\');
            candidate == prefix || candidate.starts_with(&format!("{prefix}\\"))
        })
    }

    /// Platform-specific permission requirements.
    fn permission_requirements(&self) -> Vec<&'static str> {
        vec![
            "Read permission required for file analysis",
            "Write permission required for file deletion",
            "Administrator privileges may be required for system directories",
            "File locking may prevent deletion of in-use files",
        ]
    }

    /// Validate a Windows path component.
    ///
    /// Rejects reserved device names (`CON`, `NUL`, `COM1`, ...), forbidden
    /// characters and trailing dots or spaces (which Windows silently strips).
    fn is_valid_component(&self, name: &str) -> bool {
        if name.is_empty() || name.contains('\0') {
            return false;
        }
        if name
            .chars()
            .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        {
            return false;
        }
        if name.ends_with(' ') || name.ends_with('.') {
            return false;
        }

        let stem = name.split('.').next().unwrap_or(name).trim_end();
        !is_reserved_device_name(stem)
    }

    /// Windows historically limits paths to `MAX_PATH` (260) unless long-path
    /// support is enabled.
    fn max_path_length(&self) -> Option<usize> {
        Some(260)
    }
}

/// Windows reserved device names, case-insensitive.
fn is_reserved_device_name(name: &str) -> bool {
    let name = name.to_ascii_uppercase();

    matches!(name.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (name.len() == 4
            && (name.starts_with("COM") || name.starts_with("LPT"))
            && name[3..].chars().all(|c| ('1'..='9').contains(&c)))
}

/// Prefixes of directories that must never be cleaned automatically.
fn system_dir_prefixes() -> Vec<String> {
    let mut prefixes = Vec::new();

    let root = windows_system_root().unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    prefixes.push(normalize_for_compare(&root));

    for variable in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Some(path) = env_path(variable) {
            prefixes.push(normalize_for_compare(&path));
        }
    }

    prefixes
}

/// Lowercase a path and use `\` separators for comparison.
fn normalize_for_compare(path: &Path) -> String {
    path.to_string_lossy().to_lowercase().replace('/', "\\")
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

/// Windows system directory (`%SystemRoot%`, usually `C:\Windows`).
pub fn windows_system_root() -> Option<PathBuf> {
    env_path("SystemRoot").or_else(|| env_path("WINDIR"))
}

/// Windows temp directory (`%TEMP%`).
pub fn windows_temp_dir() -> Option<PathBuf> {
    env_path("TEMP")
}

/// Windows roaming app data directory (`%APPDATA%`).
pub fn windows_app_data_dir() -> Option<PathBuf> {
    env_path("APPDATA")
}

/// Windows local app data directory (`%LOCALAPPDATA%`).
pub fn windows_local_app_data_dir() -> Option<PathBuf> {
    env_path("LOCALAPPDATA")
}

/// Windows program data directory (`%ProgramData%`).
pub fn windows_program_data_dir() -> Option<PathBuf> {
    env_path("ProgramData")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ops() -> Windows {
        Windows
    }

    #[test]
    fn platform_is_windows() {
        assert_eq!(ops().platform(), Platform::Windows);
    }

    #[test]
    fn temp_dirs_are_discovered() {
        // Windows environment variables only exist on Windows hosts.
        #[cfg(target_os = "windows")]
        {
            let dirs = ops().temp_dirs();
            assert_ne!(dirs.len(), 0, "at least the system temp dir is known");
        }
    }

    #[test]
    fn known_folders_are_unique() {
        let dirs = ops().temp_dirs();
        let mut deduped = dirs.clone();
        deduped.dedup();
        assert_eq!(dirs, deduped, "no duplicate entries");
    }

    #[test]
    fn system_directories_are_protected() {
        let root = windows_system_root().unwrap_or_else(|| PathBuf::from(r"C:\Windows"));

        assert!(ops().is_system_dir(&root));
        assert!(ops().is_system_dir(&root.join("System32")));
        assert!(ops().is_system_dir(&root.join("Temp")));
        assert!(!ops().is_system_dir(Path::new("opencleaner-relative")));
    }

    #[test]
    fn system_dir_check_is_case_insensitive_and_separator_agnostic() {
        let root = windows_system_root().unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let slashed = format!("{}/system32", root.to_string_lossy().replace('\\', "/"));

        assert!(ops().is_system_dir(Path::new(&slashed)));
    }

    #[test]
    fn normalize_path_is_idempotent() {
        let normalized = ops().normalize_path(Path::new("some/dir/./file.txt"));

        assert!(!normalized.as_os_str().is_empty());
        assert_eq!(normalized, ops().normalize_path(&normalized));
    }

    #[test]
    fn permission_requirements_are_documented() {
        let requirements = ops().permission_requirements();
        assert_ne!(requirements.len(), 0);
        assert!(requirements.iter().any(|r| r.contains("Administrator")));
    }

    #[test]
    fn reserved_device_names_are_rejected() {
        let ops = ops();
        for name in ["CON", "con", "NUL.txt", "COM1", "lpt9.log"] {
            assert!(!ops.is_valid_component(name), "{name} must be rejected");
        }
        for name in ["console.txt", "COM0", "my-file.txt"] {
            assert!(ops.is_valid_component(name), "{name} must be accepted");
        }
    }

    #[test]
    fn forbidden_characters_and_trailing_dots_are_rejected() {
        let ops = ops();
        for name in [
            "a<b",
            "a>b",
            "a:b",
            "a\"b",
            "a|b",
            "a?b",
            "a*b",
            "trailing.",
            "trailing ",
            "",
        ] {
            assert!(!ops.is_valid_component(name), "{name} must be rejected");
        }
    }

    #[test]
    fn max_path_length_is_max_path() {
        assert_eq!(ops().max_path_length(), Some(260));
    }
}
