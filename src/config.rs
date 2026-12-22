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
    /// Maximum scan depth (0 = unlimited)
    #[serde(default = "default_usize")]
    pub max_depth: usize,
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
            follow_symlinks: false,
            exclusion_rules: vec![],
        }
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
}

impl CleaningConfig {
    /// Validate the cleaning configuration.
    pub fn validate(&self) -> Result<()> {
        validate_patterns("exclusion", &self.exclusions)
    }
}

impl ScanConfig {
    /// Validate the scanning configuration.
    pub fn validate(&self) -> Result<()> {
        validate_patterns("exclusion rule", &self.exclusion_rules)?;
        validate_patterns("extension whitelist", &self.extension_whitelist)?;
        validate_patterns("extension blacklist", &self.extension_blacklist)
    }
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
