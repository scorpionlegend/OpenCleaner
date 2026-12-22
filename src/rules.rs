//! Junk detection rules for `OpenCleaner`.
//!
//! This module provides rule-based junk detection. Detection combines
//! predefined [`RuleSet`] rules with file metadata analysis; every match
//! carries a [`JunkCategory`], a [`DetectionConfidence`] and a reason.
//!
//! Rules never delete anything. A match is a suggestion that the cleaning API
//! must present for approval.

use crate::model::{DetectionConfidence, JunkCategory};
use std::path::Path;

/// What a rule matches against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulePattern {
    /// File extension, with or without a leading dot (case-insensitive).
    Extension(String),
    /// Exact file name (case-insensitive).
    FileName(String),
    /// File name prefix, e.g. `~` for editor backup files.
    NamePrefix(String),
    /// File name suffix.
    NameSuffix(String),
    /// Substring of the file name.
    NameContains(String),
    /// Substring of a directory component of the path.
    DirectoryContains(String),
    /// File size in bytes; `max` of 0 means no upper bound.
    Size {
        /// Minimum size (inclusive).
        min: u64,
        /// Maximum size (inclusive), 0 = unbounded.
        max: u64,
    },
}

impl RulePattern {
    /// Whether this pattern matches `path` with the given size.
    fn matches(&self, path: &Path, size: u64) -> bool {
        match self {
            RulePattern::Extension(extension) => path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(extension.trim_start_matches('.'))),
            RulePattern::FileName(name) => path
                .file_name()
                .is_some_and(|file| file.eq_ignore_ascii_case(name)),
            RulePattern::NamePrefix(prefix) => {
                file_name_lower(path).is_some_and(|name| name.starts_with(&prefix.to_lowercase()))
            }
            RulePattern::NameSuffix(suffix) => {
                file_name_lower(path).is_some_and(|name| name.ends_with(&suffix.to_lowercase()))
            }
            RulePattern::NameContains(needle) => {
                file_name_lower(path).is_some_and(|name| name.contains(&needle.to_lowercase()))
            }
            RulePattern::DirectoryContains(needle) => {
                let needle = needle.to_lowercase();
                path.components().any(|component| {
                    matches!(component, std::path::Component::Normal(name)
                        if name.to_string_lossy().to_lowercase().contains(&needle))
                })
            }
            RulePattern::Size { min, max } => size >= *min && (*max == 0 || size <= *max),
        }
    }
}

/// Lowercased file name of a path.
fn file_name_lower(path: &Path) -> Option<String> {
    path.file_name()
        .map(|name| name.to_string_lossy().to_lowercase())
}

/// A rule for detecting junk files.
#[derive(Debug, Clone)]
pub struct JunkRule {
    /// Rule name/identifier.
    pub name: String,
    /// Description of what the rule detects.
    pub description: String,
    /// Pattern the rule matches.
    pub pattern: RulePattern,
    /// Category assigned to matching items.
    pub category: JunkCategory,
    /// Confidence assigned to matching items.
    pub confidence: DetectionConfidence,
    /// Whether this is an exclusion rule: matching items are never junk.
    pub negative: bool,
}

impl JunkRule {
    /// Create a positive rule with category [`JunkCategory::Other`] and
    /// confidence [`DetectionConfidence::Medium`].
    pub fn new(name: &str, description: &str, pattern: RulePattern) -> Self {
        JunkRule {
            name: name.to_string(),
            description: description.to_string(),
            pattern,
            category: JunkCategory::Other,
            confidence: DetectionConfidence::Medium,
            negative: false,
        }
    }

    /// Set the category assigned to matches.
    #[must_use]
    pub fn with_category(mut self, category: JunkCategory) -> Self {
        self.category = category;
        self
    }

    /// Set the confidence assigned to matches.
    #[must_use]
    pub fn with_confidence(mut self, confidence: DetectionConfidence) -> Self {
        self.confidence = confidence;
        self
    }

    /// Turn this into an exclusion rule.
    #[must_use]
    pub fn as_negative(mut self) -> Self {
        self.negative = true;
        self
    }

    /// Whether the rule matches `path` with the given size.
    pub fn matches(&self, path: &Path, size: u64) -> bool {
        self.pattern.matches(path, size)
    }
}

/// A rule that matched an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    /// Name of the matched rule.
    pub rule: String,
    /// Category of the item.
    pub category: JunkCategory,
    /// Detection confidence.
    pub confidence: DetectionConfidence,
    /// Human-readable reason.
    pub reason: String,
}

/// A collection of junk detection rules.
#[derive(Debug, Clone)]
pub struct RuleSet {
    rules: Vec<JunkRule>,
}

impl RuleSet {
    /// Create an empty rule set.
    pub fn new() -> Self {
        RuleSet { rules: Vec::new() }
    }

    /// Create a rule set from the given rules.
    pub fn from_rules(rules: Vec<JunkRule>) -> Self {
        RuleSet { rules }
    }

    /// Add a rule.
    pub fn add_rule(&mut self, rule: JunkRule) {
        self.rules.push(rule);
    }

    /// All rules, in evaluation order.
    pub fn rules(&self) -> &[JunkRule] {
        &self.rules
    }

    /// Evaluate the rules against `path` (with `size` in bytes).
    ///
    /// Exclusion rules win: if any negative rule matches, the item is not
    /// junk. Otherwise the highest-confidence positive match is returned;
    /// ties keep the earlier rule. Returns `None` when nothing matches.
    pub fn evaluate(&self, path: &Path, size: u64) -> Option<RuleMatch> {
        let mut best: Option<&JunkRule> = None;

        for rule in &self.rules {
            if !rule.matches(path, size) {
                continue;
            }
            if rule.negative {
                return None;
            }
            if best.is_none_or(|current| rule.confidence > current.confidence) {
                best = Some(rule);
            }
        }

        best.map(|rule| RuleMatch {
            rule: rule.name.clone(),
            category: rule.category,
            confidence: rule.confidence,
            reason: rule.description.clone(),
        })
    }

    /// Whether any positive rule matches and no exclusion rule does.
    pub fn matches_any(&self, path: &Path, size: u64) -> bool {
        self.evaluate(path, size).is_some()
    }
}

/// Built-in rules for common junk file types.
impl Default for RuleSet {
    fn default() -> Self {
        RuleSet::from_rules(vec![
            JunkRule::new(
                "temp_extension",
                "temporary file extension",
                RulePattern::Extension(".tmp".to_string()),
            )
            .with_category(JunkCategory::Temporary)
            .with_confidence(DetectionConfidence::High),
            JunkRule::new(
                "log_extension",
                "log file extension",
                RulePattern::Extension(".log".to_string()),
            )
            .with_category(JunkCategory::Log)
            .with_confidence(DetectionConfidence::Medium),
            JunkRule::new(
                "cache_extension",
                "cache file extension",
                RulePattern::Extension(".cache".to_string()),
            )
            .with_category(JunkCategory::Cache)
            .with_confidence(DetectionConfidence::Medium),
            JunkRule::new(
                "editor_backup",
                "editor backup file (~ prefix)",
                RulePattern::NamePrefix("~".to_string()),
            )
            .with_category(JunkCategory::Temporary)
            .with_confidence(DetectionConfidence::Medium),
            JunkRule::new(
                "backup_suffix",
                "backup file (.bak suffix)",
                RulePattern::NameSuffix(".bak".to_string()),
            )
            .with_category(JunkCategory::Temporary)
            .with_confidence(DetectionConfidence::Low),
            JunkRule::new(
                "temp_directory",
                "file inside a temporary directory",
                RulePattern::DirectoryContains("temp".to_string()),
            )
            .with_category(JunkCategory::Temporary)
            .with_confidence(DetectionConfidence::Medium),
            JunkRule::new(
                "cache_directory",
                "file inside a cache directory",
                RulePattern::DirectoryContains("cache".to_string()),
            )
            .with_category(JunkCategory::Cache)
            .with_confidence(DetectionConfidence::Medium),
            JunkRule::new(
                "thumbnail_cache",
                "thumbnail cache directory",
                RulePattern::DirectoryContains("thumbnails".to_string()),
            )
            .with_category(JunkCategory::Cache)
            .with_confidence(DetectionConfidence::Medium),
        ])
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
    ///
    /// # Errors
    ///
    /// Returns an [`Error::Filesystem`](crate::error::Error::Filesystem)
    /// carrying the path when the file metadata cannot be read.
    pub fn from_path(path: &std::path::Path) -> crate::error::Result<Self> {
        use crate::error::IoResultExt;

        let metadata = path.metadata().with_fs_context("read metadata", path)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(pattern: RulePattern, confidence: DetectionConfidence) -> JunkRule {
        JunkRule::new("test", "test rule", pattern).with_confidence(confidence)
    }

    #[test]
    fn extension_matching_is_case_insensitive() {
        let set = RuleSet::from_rules(vec![rule(
            RulePattern::Extension("TMP".to_string()),
            DetectionConfidence::High,
        )]);

        assert!(set.evaluate(Path::new("a.tmp"), 0).is_some());
        assert!(set.evaluate(Path::new("A.TMP"), 0).is_some());
        assert!(set.evaluate(Path::new("a.txt"), 0).is_none());
    }

    #[test]
    fn highest_confidence_wins() {
        let set = RuleSet::from_rules(vec![
            rule(
                RulePattern::Extension("log".to_string()),
                DetectionConfidence::Low,
            ),
            rule(
                RulePattern::Extension("log".to_string()),
                DetectionConfidence::High,
            ),
            rule(
                RulePattern::Extension("log".to_string()),
                DetectionConfidence::Medium,
            ),
        ]);

        let matched = set.evaluate(Path::new("x.log"), 10).expect("match");
        assert_eq!(matched.confidence, DetectionConfidence::High);
    }

    #[test]
    fn negative_rules_take_precedence() {
        let set = RuleSet::from_rules(vec![
            rule(
                RulePattern::Extension("log".to_string()),
                DetectionConfidence::High,
            ),
            JunkRule::new(
                "keep_important",
                "important files are never junk",
                RulePattern::NamePrefix("important".to_string()),
            )
            .as_negative(),
        ]);

        assert!(set.evaluate(Path::new("x.log"), 0).is_some());
        assert!(set.evaluate(Path::new("important.log"), 0).is_none());
    }

    #[test]
    fn directory_component_matching() {
        let set = RuleSet::from_rules(vec![rule(
            RulePattern::DirectoryContains("temp".to_string()),
            DetectionConfidence::Medium,
        )]);

        assert!(
            set.evaluate(Path::new("/home/u/Temp/file.bin"), 0)
                .is_some()
        );
        assert!(
            set.evaluate(Path::new("/home/u/documents/file.bin"), 0)
                .is_none()
        );
    }

    #[test]
    fn size_rules_respect_bounds() {
        let set = RuleSet::from_rules(vec![rule(
            RulePattern::Size { min: 10, max: 20 },
            DetectionConfidence::Medium,
        )]);

        assert!(set.evaluate(Path::new("small"), 9).is_none());
        assert!(set.evaluate(Path::new("small"), 10).is_some());
        assert!(set.evaluate(Path::new("small"), 20).is_some());
        assert!(set.evaluate(Path::new("small"), 21).is_none());
    }

    #[test]
    fn name_matching_variants() {
        let prefix = RuleSet::from_rules(vec![rule(
            RulePattern::NamePrefix("~".to_string()),
            DetectionConfidence::Medium,
        )]);
        assert!(prefix.evaluate(Path::new("~draft.md"), 0).is_some());
        assert!(prefix.evaluate(Path::new("draft.md"), 0).is_none());

        let suffix = RuleSet::from_rules(vec![rule(
            RulePattern::NameSuffix(".swp".to_string()),
            DetectionConfidence::Medium,
        )]);
        assert!(suffix.evaluate(Path::new(".index.swp"), 0).is_some());

        let contains = RuleSet::from_rules(vec![rule(
            RulePattern::NameContains("crash".to_string()),
            DetectionConfidence::Medium,
        )]);
        assert!(
            contains
                .evaluate(Path::new("app-crash-report.txt"), 0)
                .is_some()
        );

        let exact = RuleSet::from_rules(vec![rule(
            RulePattern::FileName("Thumbs.db".to_string()),
            DetectionConfidence::Medium,
        )]);
        assert!(exact.evaluate(Path::new("dir/thumbs.db"), 0).is_some());
        assert!(exact.evaluate(Path::new("dir/other.db"), 0).is_none());
    }

    #[test]
    fn match_carries_category_and_reason() {
        let set = RuleSet::default();
        let matched = set
            .evaluate(Path::new("session.tmp"), 10)
            .expect("tmp files match by default");

        assert_eq!(matched.category, JunkCategory::Temporary);
        assert_eq!(matched.confidence, DetectionConfidence::High);
        assert_ne!(matched.reason.len(), 0);
        assert_eq!(matched.rule, "temp_extension");
    }

    #[test]
    fn default_rules_flag_common_junk_but_not_source_files() {
        let set = RuleSet::default();

        assert!(set.evaluate(Path::new("/tmp/session.tmp"), 10).is_some());
        assert!(set.evaluate(Path::new("/home/u/.cache/data"), 10).is_some());
        assert!(
            set.evaluate(Path::new("/home/u/project/main.rs"), 10)
                .is_none()
        );
        assert!(set.evaluate(Path::new("/home/u/photo.jpg"), 10).is_none());

        let log = set.evaluate(Path::new("app.log"), 100).expect("log match");
        assert_eq!(log.category, JunkCategory::Log);
    }

    #[test]
    fn empty_rule_set_matches_nothing() {
        let set = RuleSet::new();
        assert!(set.evaluate(Path::new("anything.tmp"), 0).is_none());
        assert!(!set.matches_any(Path::new("anything.tmp"), 0));
    }
}
