//! Junk detection rules for OpenCleaner.
//!
//! This module provides rule-based junk detection capabilities.
//! Detection combines predefined rules with file metadata analysis.

use std::path::Path;

/// A rule for detecting junk files.
#[derive(Debug, Clone)]
pub struct JunkRule {
    /// Rule name/identifier
    pub name: String,
    /// Description of what the rule detects
    pub description: String,
    /// Whether the rule matches by file extension
    pub by_extension: bool,
    /// The extension or pattern to match (if by_extension=true)
    pub pattern: String,
    /// Minimum file size in bytes for the rule to apply
    pub min_size: u64,
    /// Maximum file size in bytes for the rule to apply (0 = no limit)
    pub max_size: u64,
    /// Whether this is a negative rule (exclude rather than include)
    pub negative: bool,
}

impl JunkRule {
    /// Create a new junk detection rule.
    pub fn new(name: &str, description: &str, pattern: &str) -> Self {
        JunkRule {
            name: name.to_string(),
            description: description.to_string(),
            by_extension: pattern.starts_with('.'),
            pattern: pattern.to_string(),
            min_size: 0,
            max_size: 0,
            negative: false,
        }
    }

    /// Check if this rule applies to the given file.
    pub fn applies_to(&self, path: &Path, file_size: u64) -> bool {
        if self.negative {
            return !self.matches(path, file_size);
        }
        self.matches(path, file_size)
    }

    /// Check if the file matches this rule.
    fn matches(&self, path: &Path, file_size: u64) -> bool {
        if self.by_extension {
            // Check extension match
            if let Some(ext) = path.extension() {
                let ext_str = ext.to_string_lossy().to_lowercase();
                let pattern_lower = self.pattern.trim_start_matches('.').to_lowercase();
                ext_str == pattern_lower
            } else {
                false
            }
        } else {
            // Size-based matching
            let within_bounds = if self.max_size > 0 {
                file_size <= self.max_size
            } else {
                true
            };
            let above_min = if self.min_size > 0 {
                file_size >= self.min_size
            } else {
                true
            };
            within_bounds && above_min
        }
    }
}

/// A collection of junk detection rules.
#[derive(Debug, Clone)]
pub struct RuleSet {
    /// Internal list of rules
    rules: Vec<JunkRule>,
}

impl RuleSet {
    /// Create a new empty rule set.
    pub fn new() -> Self {
        RuleSet { rules: vec![] }
    }

    /// Add a rule to the set.
    pub fn add_rule(&mut self, rule: JunkRule) {
        self.rules.push(rule);
    }

    /// Get all rules.
    pub fn rules(&self) -> &[JunkRule] {
        &self.rules
    }

    /// Check if a file matches any rule in the set.
    pub fn matches_any(&self, path: &Path, file_size: u64) -> bool {
        self.rules.iter().any(|rule| rule.applies_to(path, file_size))
    }

    /// Check if a file matches no rules (useful for exclusion).
    pub fn matches_none(&self, path: &Path, file_size: u64) -> bool {
        self.rules.iter().all(|rule| !rule.applies_to(path, file_size))
    }
}

/// Predefined rules for common junk file types.
impl Default for RuleSet {
    fn default() -> Self {
        let mut rules = RuleSet::new();

        // Temporary files
        rules.add_rule(JunkRule::new(
            "temp_files",
            "Temporary files",
            ".tmp",
        ));

        // Cache files
        rules.add_rule(JunkRule::new(
            "cache_files",
            "Cache files",
            ".cache",
        ));

        // Log files
        rules.add_rule(JunkRule::new(
            "log_files",
            "Log files",
            ".log",
        ));

        // Browser cache
        rules.add_rule(JunkRule::new(
            "browser_cache",
            "Browser cache",
            "cache",
        ));

        // Downloaded files
        rules.add_rule(JunkRule::new(
            "downloads",
            "Downloaded files",
            ".download",
        ));

        // Thumbnail cache
        rules.add_rule(JunkRule::new(
            "thumbnails",
            "Thumbnail cache",
            ".thumbnail",
        ));

        rules
    }
}

/// Trait for detection rule providers.
pub trait DetectionRuleProvider: Send + Sync {
    /// Get the rule set for this provider.
    fn rules(&self) -> RuleSet;
    /// Check if a file should be flagged as junk based on additional metadata.
    fn should_flag(&self, _path: &std::path::Path, _metadata: &FileMetadata) -> bool {
        false
    }
}

/// Metadata about a file used in detection.
#[derive(Debug, Clone)]
pub struct FileMetadata {
    /// File path
    pub path: std::path::PathBuf,
    /// File size in bytes
    pub size: u64,
    /// Last modified time (when available)
    pub modified: Option<std::time::SystemTime>,
    /// File creation time (when available)
    pub created: Option<std::time::SystemTime>,
    /// Access count or other usage metadata
    pub usage_info: UsageInfo,
}

/// Usage/access information for a file.
#[derive(Debug, Clone, Default)]
pub struct UsageInfo {
    /// Number of times accessed
    pub access_count: u64,
    /// Last access time
    pub last_access: Option<std::time::SystemTime>,
    /// Whether file is currently in use
    pub currently_in_use: bool,
}

impl FileMetadata {
    /// Create new file metadata from a path and metadata.
    pub fn from_path(path: &std::path::Path) -> std::io::Result<Self> {
        use std::fs::Metadata;

        let metadata = path.metadata()?;
        let len = metadata.len();
        let modified = metadata.modified().ok();

        let created = metadata.created().ok();

        let access_count = 0u64; // Would need platform-specific info
        let last_access = None; // Would need platform-specific info
        let currently_in_use = false;

        Ok(FileMetadata {
            path: path.to_path_buf(),
            size: len,
            modified,
            created,
            usage_info: UsageInfo {
                access_count,
                last_access,
                currently_in_use,
            },
        })
    }
}