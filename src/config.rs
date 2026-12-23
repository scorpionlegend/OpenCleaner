//! Configuration for `OpenCleaner`.
//!
//! This module defines the configuration structures used engine operation.

use crate::error::{Error, Result};
use serde::Deserialize;
use std::path::PathBuf;

/// Configuration for cleaning operations.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct CleaningConfig {
    /// Whether to run in dry-run mode (simulate without actual deletion)
    #[serde(default = "default_true")]
    pub dry_run: bool,
    /// Whether to ask for approval before each deletion
    #[serde(default = "default_true")]
    pub require_approval: bool,
    /// Maximum file size to consider for cleaning (in bytes, 0 = no limit)
    #[serde(default = "default_max_size")]
    pub max_file_size: u64,
    /// Maximum directory size to consider for cleaning (in bytes, 0 = no limit)
    #[serde(default = "default_max_size")]
    pub max_dir_size: u64,
    /// Whether to include temporary files in cleaning
    #[serde(default = "default_true")]
    pub include_temp: bool,
    /// Whether to include cache files in cleaning
    #[serde(default = "default_true")]
    pub include_cache: bool,
    /// Whether to include log files in cleaning
    #[serde(default = "default_true")]
    pub include_logs: bool,
    /// Whether to include application leftovers in cleaning
    #[serde(default = "default_true")]
    pub include_app_leftovers: bool,
    /// Custom exclusion patterns (file paths or names to skip)
    #[serde(default)]
    pub exclusions: Vec<String>,
    /// Whether to generate cleaning reports
    #[serde(default = "default_true")]
    pub generate_reports: bool,
    /// Declarative custom detection rules, one rule per entry.
    ///
    /// See [`crate::rules::JunkRule::parse`] for the format. Rules are added
    /// to the built-in set when the engine initializes.
    #[serde(default)]
    pub custom_rules: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_max_size() -> u64 {
    1024 * 1024 // 1 MB default
}

/// Configuration for scanning operations.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct ScanConfig {
    /// Whether to scan recursively
    #[serde(default = "default_true")]
    pub recursive: bool,
    /// File extension whitelist (if empty, all extensions considered)
    #[serde(default)]
    pub extension_whitelist: Vec<String>,
    /// File extension blacklist (extensions to always skip)
    #[serde(default)]
    pub extension_blacklist: Vec<String>,
    /// Maximum levels below the scan root (`usize::MAX` = unlimited).
    ///
    /// A value of `0` inspects only the root itself, `1` adds its direct
    /// children, and so on.
    #[serde(default = "default_usize")]
    pub max_depth: usize,
    /// Maximum file size to consider, in bytes (0 = no limit)
    #[serde(default)]
    pub max_file_size: u64,
    /// Maximum number of entries to visit (0 = no limit)
    #[serde(default)]
    pub max_entries: u64,
    /// Whether hidden entries (names starting with `.`) are scanned
    #[serde(default = "default_true")]
    pub include_hidden: bool,
    /// Whether to follow symbolic links
    #[serde(default = "default_false")]
    pub follow_symlinks: bool,
    /// Custom exclusion rules
    #[serde(default)]
    pub exclusion_rules: Vec<String>,
}

fn default_usize() -> usize {
    usize::MAX
}

fn default_false() -> bool {
    false
}

/// Overall `OpenCleaner` configuration.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct OpenCleanerConfig {
    /// Cleaning configuration
    #[serde(default)]
    pub cleaning: CleaningConfig,
    /// Scanning configuration
    #[serde(default)]
    pub scanning: ScanConfig,
    /// Platform-specific settings
    #[serde(default)]
    pub platform: PlatformConfig,
}

/// Platform-specific configuration.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct PlatformConfig {
    /// Temporary directory paths to consider for cleaning
    #[serde(default)]
    pub temp_dirs: Vec<PathBuf>,
    /// Cache directory paths to consider for cleaning
    #[serde(default)]
    pub cache_dirs: Vec<PathBuf>,
    /// Log directory paths to consider for cleaning
    #[serde(default)]
    pub log_dirs: Vec<PathBuf>,
}

impl Default for CleaningConfig {
    fn default() -> Self {
        CleaningConfig {
            dry_run: true,
            require_approval: true,
            max_file_size: 1024 * 1024,
            max_dir_size: 1024 * 1024,
            include_temp: true,
            include_cache: true,
            include_logs: true,
            include_app_leftovers: true,
            exclusions: vec![],
            generate_reports: true,
            custom_rules: vec![],
        }
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            recursive: true,
            extension_whitelist: vec![],
            extension_blacklist: vec![],
            max_depth: usize::MAX,
            max_file_size: 0,
            max_entries: 0,
            include_hidden: true,
            follow_symlinks: false,
            exclusion_rules: vec![],
        }
    }
}

impl ScanConfig {
    /// Safe default configuration.
    pub fn safe() -> Self {
        ScanConfig::default()
    }

    /// Non-recursive configuration that only inspects the root's children.
    pub fn shallow() -> Self {
        ScanConfig {
            recursive: false,
            max_depth: 1,
            ..ScanConfig::default()
        }
    }

    /// Set the maximum depth.
    #[must_use]
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Set the maximum number of visited entries (0 = no limit).
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: u64) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Set the maximum file size in bytes (0 = no limit).
    #[must_use]
    pub fn with_max_file_size(mut self, max_file_size: u64) -> Self {
        self.max_file_size = max_file_size;
        self
    }

    /// Enable or disable following symbolic links.
    #[must_use]
    pub fn with_follow_symlinks(mut self, follow_symlinks: bool) -> Self {
        self.follow_symlinks = follow_symlinks;
        self
    }

    /// Add exclusion rules.
    #[must_use]
    pub fn with_exclusion_rules(mut self, rules: impl IntoIterator<Item = String>) -> Self {
        self.exclusion_rules.extend(rules);
        self
    }
}

impl OpenCleanerConfig {
    /// Validate the configuration before engine initialization.
    ///
    /// Checks that exclusion patterns are non-empty and well-formed.
    pub fn validate(&self) -> Result<()> {
        self.cleaning.validate()?;
        self.scanning.validate()?;
        Ok(())
    }

    /// Merge `other` over this configuration.
    ///
    /// Scalar options are taken from `other`. Pattern and path lists are
    /// combined, keeping existing entries and adding new ones without
    /// duplicates.
    pub fn merge(&mut self, other: OpenCleanerConfig) {
        let OpenCleanerConfig {
            cleaning,
            scanning,
            platform,
        } = other;

        // Cleaning: scalars from `other`, list union.
        self.cleaning.dry_run = cleaning.dry_run;
        self.cleaning.require_approval = cleaning.require_approval;
        self.cleaning.max_file_size = cleaning.max_file_size;
        self.cleaning.max_dir_size = cleaning.max_dir_size;
        self.cleaning.include_temp = cleaning.include_temp;
        self.cleaning.include_cache = cleaning.include_cache;
        self.cleaning.include_logs = cleaning.include_logs;
        self.cleaning.include_app_leftovers = cleaning.include_app_leftovers;
        self.cleaning.generate_reports = cleaning.generate_reports;
        extend_unique(&mut self.cleaning.exclusions, cleaning.exclusions);

        // Scanning: scalars from `other`, list union.
        self.scanning.recursive = scanning.recursive;
        self.scanning.max_depth = scanning.max_depth;
        self.scanning.follow_symlinks = scanning.follow_symlinks;
        extend_unique(
            &mut self.scanning.extension_whitelist,
            scanning.extension_whitelist,
        );
        extend_unique(
            &mut self.scanning.extension_blacklist,
            scanning.extension_blacklist,
        );
        extend_unique(&mut self.scanning.exclusion_rules, scanning.exclusion_rules);

        // Platform directories: union.
        extend_unique_paths(&mut self.platform.temp_dirs, platform.temp_dirs);
        extend_unique_paths(&mut self.platform.cache_dirs, platform.cache_dirs);
        extend_unique_paths(&mut self.platform.log_dirs, platform.log_dirs);
    }
}

/// Append items from `extra` that are not already present.
fn extend_unique(target: &mut Vec<String>, extra: Vec<String>) {
    for item in extra {
        if !target.contains(&item) {
            target.push(item);
        }
    }
}

/// Append paths from `extra` that are not already present.
fn extend_unique_paths(target: &mut Vec<PathBuf>, extra: Vec<PathBuf>) {
    for item in extra {
        if !target.contains(&item) {
            target.push(item);
        }
    }
}

impl PlatformConfig {
    /// Discover the default temporary, cache and log directories for the
    /// current platform.
    pub fn discover() -> Self {
        PlatformConfig {
            temp_dirs: crate::platform::temp_dirs(),
            cache_dirs: crate::platform::cache_dirs(),
            log_dirs: crate::platform::log_dirs(),
        }
    }

    /// Whether no directories are configured.
    pub fn is_empty(&self) -> bool {
        self.temp_dirs.is_empty() && self.cache_dirs.is_empty() && self.log_dirs.is_empty()
    }
}

impl From<CleaningConfig> for OpenCleanerConfig {
    fn from(cleaning: CleaningConfig) -> Self {
        OpenCleanerConfig {
            cleaning,
            ..OpenCleanerConfig::default()
        }
    }
}

impl From<ScanConfig> for OpenCleanerConfig {
    fn from(scanning: ScanConfig) -> Self {
        OpenCleanerConfig {
            scanning,
            ..OpenCleanerConfig::default()
        }
    }
}

impl CleaningConfig {
    /// Validate the cleaning configuration.
    pub fn validate(&self) -> Result<()> {
        validate_patterns("exclusion", &self.exclusions)
    }
}

impl ScanConfig {
    /// Validate the scanning configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for empty patterns, or when an extension is
    /// both whitelisted and blacklisted (an ambiguous configuration).
    pub fn validate(&self) -> Result<()> {
        validate_patterns("exclusion rule", &self.exclusion_rules)?;
        validate_patterns("extension whitelist", &self.extension_whitelist)?;
        validate_patterns("extension blacklist", &self.extension_blacklist)?;

        for allowed in &self.extension_whitelist {
            let allowed = normalize_extension(allowed);
            if self
                .extension_blacklist
                .iter()
                .any(|blocked| normalize_extension(blocked) == allowed)
            {
                return Err(Error::Config(format!(
                    "extension `{allowed}` is both whitelisted and blacklisted"
                )));
            }
        }

        Ok(())
    }
}

/// Extension without a leading dot, lowercased.
fn normalize_extension(extension: &str) -> String {
    extension.trim_start_matches('.').to_lowercase()
}

/// Reject empty or whitespace-only patterns.
fn validate_patterns(kind: &str, patterns: &[String]) -> Result<()> {
    for pattern in patterns {
        if pattern.trim().is_empty() {
            return Err(Error::Config(format!("{kind} patterns must not be empty")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with_exclusions(exclusions: Vec<&str>) -> OpenCleanerConfig {
        OpenCleanerConfig {
            cleaning: CleaningConfig {
                exclusions: exclusions.into_iter().map(String::from).collect(),
                ..CleaningConfig::default()
            },
            ..OpenCleanerConfig::default()
        }
    }

    #[test]
    fn merge_combines_patterns_without_duplicates() {
        let mut base = config_with_exclusions(vec!["*.bak"]);
        let overrides = config_with_exclusions(vec!["*.bak", "*.tmp"]);

        base.merge(overrides);

        assert_eq!(base.cleaning.exclusions, vec!["*.bak", "*.tmp"]);
    }

    #[test]
    fn merge_takes_scalars_from_overrides() {
        let mut base = OpenCleanerConfig::default();
        let overrides = OpenCleanerConfig {
            cleaning: CleaningConfig {
                dry_run: false,
                ..CleaningConfig::default()
            },
            ..OpenCleanerConfig::default()
        };

        base.merge(overrides);

        assert!(!base.cleaning.dry_run);
    }

    #[test]
    fn validate_rejects_empty_patterns() {
        assert!(config_with_exclusions(vec![""]).validate().is_err());
        assert!(config_with_exclusions(vec!["*.bak"]).validate().is_ok());
    }

    #[test]
    fn shallow_preset_is_non_recursive() {
        let config = ScanConfig::shallow();

        assert!(!config.recursive);
        assert_eq!(config.max_depth, 1);
        assert_eq!(config.max_file_size, 0);
        assert!(config.include_hidden);
    }

    #[test]
    fn scan_config_setters_chain() {
        let config = ScanConfig::safe()
            .with_max_depth(3)
            .with_max_entries(100)
            .with_max_file_size(1024)
            .with_follow_symlinks(true)
            .with_exclusion_rules(vec!["target".to_string()]);

        assert_eq!(config.max_depth, 3);
        assert_eq!(config.max_entries, 100);
        assert_eq!(config.max_file_size, 1024);
        assert!(config.follow_symlinks);
        assert_eq!(config.exclusion_rules, vec!["target"]);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validate_rejects_ambiguous_extension_lists() {
        let config = ScanConfig {
            extension_whitelist: vec![".TMP".to_string()],
            extension_blacklist: vec!["tmp".to_string()],
            ..ScanConfig::default()
        };

        let error = config.validate().expect_err("ambiguous lists must fail");
        assert!(matches!(error, Error::Config(message) if message.contains("tmp")));
    }

    #[test]
    fn validate_accepts_disjoint_extension_lists() {
        let config = ScanConfig {
            extension_whitelist: vec!["log".to_string()],
            extension_blacklist: vec!["tmp".to_string()],
            ..ScanConfig::default()
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn platform_config_discover_finds_temp_dirs() {
        let discovered = PlatformConfig::discover();

        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
        assert!(
            !discovered.temp_dirs.is_empty(),
            "temp dirs should be discovered"
        );
        assert!(!discovered.is_empty());
    }
}
