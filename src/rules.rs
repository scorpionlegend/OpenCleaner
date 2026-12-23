//! Junk detection rules for `OpenCleaner`.
//!
//! This module provides rule-based junk detection. Detection combines
//! predefined [`RuleSet`] rules with file metadata analysis; every match
//! carries a [`JunkCategory`], a [`DetectionConfidence`] and a reason.
//!
//! Rules never delete anything. A match is a suggestion that the cleaning API
//! must present for approval.

use crate::error::Error;
use crate::model::{DetectionConfidence, JunkCategory};
use std::path::{Path, PathBuf};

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

    /// Parse a declarative rule line.
    ///
    /// Format:
    ///
    /// ```text
    /// <kind> <value> [category=<category>] [confidence=<level>] [exclude]
    /// ```
    ///
    /// Kinds: `extension`, `name`, `prefix`, `suffix`, `contains`,
    /// `directory`, `size` (value `min:max`, `max` 0 = unbounded).
    /// Categories: `temporary`, `cache`, `log`, `application-leftover`,
    /// `residual`, `other`. Levels: `low`, `medium`, `high`.
    /// `exclude` turns the rule into an exclusion rule.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for unknown kinds, options or values.
    pub fn parse(line: &str) -> Result<JunkRule, Error> {
        let mut tokens = line.split_whitespace();
        let kind = tokens
            .next()
            .ok_or_else(|| Error::Config("rule is empty".to_string()))?;
        let value = tokens
            .next()
            .ok_or_else(|| Error::Config(format!("rule `{kind}` is missing a value")))?;

        let pattern = match kind {
            "extension" => RulePattern::Extension(value.to_string()),
            "name" => RulePattern::FileName(value.to_string()),
            "prefix" => RulePattern::NamePrefix(value.to_string()),
            "suffix" => RulePattern::NameSuffix(value.to_string()),
            "contains" => RulePattern::NameContains(value.to_string()),
            "directory" => RulePattern::DirectoryContains(value.to_string()),
            "size" => {
                let (min, max) = value
                    .split_once(':')
                    .ok_or_else(|| Error::Config("size value must be `min:max`".to_string()))?;
                RulePattern::Size {
                    min: min
                        .parse()
                        .map_err(|_| Error::Config(format!("invalid size `{min}`")))?,
                    max: max
                        .parse()
                        .map_err(|_| Error::Config(format!("invalid size `{max}`")))?,
                }
            }
            other => return Err(Error::Config(format!("unknown rule kind `{other}`"))),
        };

        let mut rule = JunkRule::new(kind, line, pattern);

        for option in tokens {
            if option == "exclude" {
                rule.negative = true;
                continue;
            }

            let (key, raw) = option
                .split_once('=')
                .ok_or_else(|| Error::Config(format!("invalid rule option `{option}`")))?;

            match key {
                "category" => {
                    rule.category = JunkCategory::from_label(raw)
                        .ok_or_else(|| Error::Config(format!("unknown category `{raw}`")))?;
                }
                "confidence" => {
                    rule.confidence = DetectionConfidence::from_label(raw)
                        .ok_or_else(|| Error::Config(format!("unknown confidence `{raw}`")))?;
                }
                other => return Err(Error::Config(format!("unknown rule option `{other}`"))),
            }
        }

        Ok(rule)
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

    /// Parse a rule configuration.
    ///
    /// One rule per line (see [`JunkRule::parse`]); blank lines and lines
    /// starting with `#` are ignored. The resulting set contains only the
    /// configured rules - combine with [`RuleSet::default`] when the built-in
    /// rules should stay active.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] with the line number for invalid rules.
    pub fn from_config(text: &str) -> Result<Self, Error> {
        let mut rules = Vec::new();

        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            rules.push(
                JunkRule::parse(line)
                    .map_err(|error| Error::Config(format!("line {}: {error}", index + 1)))?,
            );
        }

        Ok(RuleSet { rules })
    }

    /// Append all rules of `other` to this set.
    pub fn merge(&mut self, other: RuleSet) {
        self.rules.extend(other.rules);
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
///
/// Built with [`FileMetadata::from_path`], which inspects the entry itself
/// (via `symlink_metadata`) and never follows symbolic links.
#[derive(Debug, Clone)]
pub struct FileMetadata {
    /// File path
    pub path: std::path::PathBuf,
    /// File size in bytes
    pub size: u64,
    /// Last modified time (when available)
    pub modified: Option<std::time::SystemTime>,
    /// Last access time (when available)
    pub accessed: Option<std::time::SystemTime>,
    /// File creation time (when available)
    pub created: Option<std::time::SystemTime>,
    /// Whether the entry is a directory
    pub is_dir: bool,
    /// Whether the entry is a symbolic link
    pub is_symlink: bool,
    /// Whether the entry is read-only
    pub readonly: bool,
    /// Access count or other usage metadata
    pub usage_info: UsageInfo,
}

/// Derived analysis of [`FileMetadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataAnalysis {
    /// Age since last modification, when known.
    pub age: Option<std::time::Duration>,
    /// Whether the entry is an empty regular file.
    pub empty: bool,
    /// Whether the entry is a directory.
    pub directory: bool,
    /// Whether the entry is a symbolic link.
    pub symlink: bool,
    /// Whether the entry is read-only.
    pub readonly: bool,
    /// Lowercased file extension, if any.
    pub extension: Option<String>,
    /// Classification of the extension, if any.
    pub extension_class: Option<ExtensionClass>,
    /// Classification of the directory name, when the entry is a directory.
    pub directory_class: Option<DirectoryClass>,
    /// Whether the entry looks like a temporary file.
    pub temporary: bool,
    /// Whether the entry looks like cache data.
    pub cache: bool,
    /// Whether the entry looks like a log file.
    pub log: bool,
    /// Kind of application data directory the entry lives in, if any.
    pub leftover: Option<LeftoverKind>,
}

/// Classification of a file extension.
///
/// An extension is a hint, never proof: callers must combine it with
/// metadata before treating a file as junk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtensionClass {
    /// Temporary or in-progress files (`tmp`, `swp`, `part`, ...).
    Temporary,
    /// Log and crash-dump files (`log`, `dmp`, ...).
    Log,
    /// Cache and thumbnail files (`cache`, `thumb`, ...).
    Cache,
    /// Backup files (`bak`, `old`, `orig`, ...).
    Backup,
    /// Unknown or unremarkable extension.
    Other,
}

impl ExtensionClass {
    /// Classify an extension, with or without a leading dot (case-insensitive).
    pub fn classify(extension: &str) -> Self {
        let extension = extension.trim_start_matches('.').to_lowercase();

        match extension.as_str() {
            "tmp" | "temp" | "swp" | "swo" | "part" | "partial" | "crdownload" => {
                ExtensionClass::Temporary
            }
            "log" | "dmp" | "mdmp" => ExtensionClass::Log,
            "cache" | "thumb" | "thumbdata" => ExtensionClass::Cache,
            "bak" | "old" | "orig" | "rej" => ExtensionClass::Backup,
            _ => ExtensionClass::Other,
        }
    }

    /// Short lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            ExtensionClass::Temporary => "temporary",
            ExtensionClass::Log => "log",
            ExtensionClass::Cache => "cache",
            ExtensionClass::Backup => "backup",
            ExtensionClass::Other => "other",
        }
    }

    /// Base confidence suggested by this class alone.
    pub fn confidence(self) -> DetectionConfidence {
        match self {
            ExtensionClass::Temporary => DetectionConfidence::High,
            ExtensionClass::Log | ExtensionClass::Cache => DetectionConfidence::Medium,
            ExtensionClass::Backup | ExtensionClass::Other => DetectionConfidence::Low,
        }
    }
}

/// Result of analyzing a file extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionInfo {
    /// Lowercased extension without the dot.
    pub extension: String,
    /// Classification of the extension.
    pub class: ExtensionClass,
    /// Confidence suggested by the extension alone.
    pub confidence: DetectionConfidence,
}

/// Analyze a path's extension.
///
/// Returns `None` when the path has no extension. The result is only a hint:
/// combine it with [`FileMetadata`] before treating a file as junk.
pub fn analyze_extension(path: &std::path::Path) -> Option<ExtensionInfo> {
    let extension = path.extension()?.to_string_lossy().to_lowercase();
    let class = ExtensionClass::classify(&extension);

    Some(ExtensionInfo {
        confidence: class.confidence(),
        extension,
        class,
    })
}

/// Classification of a directory name.
///
/// Like extensions, a directory name is a hint, never proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectoryClass {
    /// Temporary directories (`tmp`, `temp`).
    Temporary,
    /// Cache directories (`cache`, `caches`, `thumbnails`).
    Cache,
    /// Log directories (`log`, `logs`).
    Log,
    /// Any other directory.
    Other,
}

impl DirectoryClass {
    /// Classify a directory name (case-insensitive, leading dots ignored).
    pub fn from_name(name: &str) -> Self {
        let name = name.trim_start_matches('.').to_lowercase();

        match name.as_str() {
            "tmp" | "temp" => DirectoryClass::Temporary,
            "cache" | "caches" | "thumbnails" => DirectoryClass::Cache,
            "log" | "logs" => DirectoryClass::Log,
            _ => DirectoryClass::Other,
        }
    }

    /// Classify a directory by its final path component.
    pub fn classify(path: &std::path::Path) -> Self {
        directory_name(path).map_or(DirectoryClass::Other, |name| {
            DirectoryClass::from_name(&name)
        })
    }

    /// Short lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            DirectoryClass::Temporary => "temporary",
            DirectoryClass::Cache => "cache",
            DirectoryClass::Log => "log",
            DirectoryClass::Other => "other",
        }
    }

    /// Confidence suggested by this class alone.
    pub fn confidence(self) -> DetectionConfidence {
        match self {
            DirectoryClass::Temporary => DetectionConfidence::High,
            DirectoryClass::Cache | DirectoryClass::Log => DetectionConfidence::Medium,
            DirectoryClass::Other => DetectionConfidence::Low,
        }
    }

    /// Whether the class suggests a junk directory.
    pub fn is_junk(&self) -> bool {
        !matches!(self, DirectoryClass::Other)
    }
}

/// Result of analyzing a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryInfo {
    /// Classification of the directory.
    pub class: DirectoryClass,
    /// Confidence suggested by the name alone.
    pub confidence: DetectionConfidence,
    /// Human-readable reason.
    pub reason: String,
}

/// Analyze a directory path by name.
///
/// This is a pure path operation: it does not touch the filesystem. Combine
/// it with [`FileMetadata`] to confirm the entry is a directory.
pub fn analyze_directory(path: &std::path::Path) -> DirectoryInfo {
    let class = DirectoryClass::classify(path);
    let name = directory_name(path).unwrap_or_else(|| path.to_string_lossy().to_lowercase());

    let reason = match class {
        DirectoryClass::Temporary => format!("directory `{name}` holds temporary files"),
        DirectoryClass::Cache => format!("directory `{name}` holds cached files"),
        DirectoryClass::Log => format!("directory `{name}` holds log files"),
        DirectoryClass::Other => format!("directory `{name}` has no known junk purpose"),
    };

    DirectoryInfo {
        class,
        confidence: class.confidence(),
        reason,
    }
}

/// Lowercased final path component.
fn directory_name(path: &std::path::Path) -> Option<String> {
    path.file_name()
        .map(|name| name.to_string_lossy().to_lowercase())
}

/// Evidence that a path is a temporary file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporaryInfo {
    /// Combined confidence from all evidence.
    pub confidence: DetectionConfidence,
    /// Reasons supporting the classification.
    pub reasons: Vec<String>,
}

impl TemporaryInfo {
    /// Whether any evidence was found.
    pub fn is_temporary(&self) -> bool {
        !self.reasons.is_empty()
    }
}

/// Identify a path as a temporary file.
///
/// Combines extension, file-name and directory evidence. Returns `None` when
/// there is no evidence. A positive result is a hint for the cleaning API,
/// never a deletion instruction.
pub fn identify_temporary(path: &std::path::Path) -> Option<TemporaryInfo> {
    let mut reasons = Vec::new();
    let mut confidence = DetectionConfidence::Low;

    if let Some(info) = analyze_extension(path) {
        if info.class == ExtensionClass::Temporary {
            reasons.push(format!("temporary extension `.{}`", info.extension));
            confidence = confidence.max(DetectionConfidence::High);
        }
    }

    if let Some(name) = path.file_name().map(|name| name.to_string_lossy()) {
        if let Some(reason) = temporary_name_reason(&name) {
            reasons.push(reason.to_string());
            confidence = confidence.max(DetectionConfidence::Medium);
        }
    }

    let parent = path.parent().unwrap_or(path);
    if DirectoryClass::classify(parent) == DirectoryClass::Temporary {
        reasons.push("inside a temporary directory".to_string());
        confidence = confidence.max(DetectionConfidence::Medium);
    }

    if reasons.is_empty() {
        None
    } else {
        Some(TemporaryInfo {
            confidence,
            reasons,
        })
    }
}

/// Name-based temporary file patterns.
fn temporary_name_reason(name: &str) -> Option<&'static str> {
    let name = name.to_lowercase();

    if name.starts_with(".#") {
        return Some("editor lock file (dot-hash prefix)");
    }
    if name.starts_with(".~lock.") {
        return Some("office lock file (`.~lock.` prefix)");
    }
    if name.starts_with('~') || name.ends_with('~') {
        return Some("editor backup file (`~` marker)");
    }

    None
}

/// Evidence that a path is cache data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheInfo {
    /// Combined confidence from all evidence.
    pub confidence: DetectionConfidence,
    /// Reasons supporting the classification.
    pub reasons: Vec<String>,
}

impl CacheInfo {
    /// Whether any evidence was found.
    pub fn is_cache(&self) -> bool {
        !self.reasons.is_empty()
    }
}

/// Identify a path as cache data.
///
/// Combines extension, known cache file names and cache directories anywhere
/// in the path. Returns `None` when there is no evidence.
pub fn identify_cache(path: &std::path::Path) -> Option<CacheInfo> {
    let mut reasons = Vec::new();
    let mut confidence = DetectionConfidence::Low;

    if let Some(info) = analyze_extension(path) {
        if info.class == ExtensionClass::Cache {
            reasons.push(format!("cache extension `.{}`", info.extension));
            confidence = confidence.max(info.confidence);
        }
    }

    if let Some(name) = path.file_name().map(|name| name.to_string_lossy()) {
        if let Some(reason) = cache_name_reason(&name) {
            reasons.push(reason.to_string());
            confidence = confidence.max(DetectionConfidence::High);
        }
    }

    // Cache directories anywhere in the path, e.g. ~/.cache/pip/... .
    if let Some(component) = cache_component(path) {
        reasons.push(format!("inside cache directory `{component}`"));
        confidence = confidence.max(DetectionConfidence::Medium);
    }

    if reasons.is_empty() {
        None
    } else {
        Some(CacheInfo {
            confidence,
            reasons,
        })
    }
}

/// First path component that names a cache directory.
fn cache_component(path: &std::path::Path) -> Option<String> {
    path.components().find_map(|component| match component {
        std::path::Component::Normal(name)
            if DirectoryClass::from_name(&name.to_string_lossy()) == DirectoryClass::Cache =>
        {
            Some(name.to_string_lossy().into_owned())
        }
        _ => None,
    })
}

/// Name-based cache file patterns.
// The input is lowercased before comparison, so the case-sensitive
// extension check is intentional.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn cache_name_reason(name: &str) -> Option<&'static str> {
    let name = name.to_lowercase();

    match name.as_str() {
        "thumbs.db" => Some("thumbnail cache (`Thumbs.db`)"),
        "iconcache.db" => Some("icon cache (`IconCache.db`)"),
        _ if name.starts_with("thumbcache_") && name.ends_with(".db") => {
            Some("thumbnail cache (`thumbcache_*.db`)")
        }
        _ => None,
    }
}

/// Evidence that a path is a log file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogInfo {
    /// Combined confidence from all evidence.
    pub confidence: DetectionConfidence,
    /// Reasons supporting the classification.
    pub reasons: Vec<String>,
}

impl LogInfo {
    /// Whether any evidence was found.
    pub fn is_log(&self) -> bool {
        !self.reasons.is_empty()
    }
}

/// Identify a path as a log file.
///
/// Combines extension, file-name and directory evidence. Returns `None` when
/// there is no evidence. Logs are not automatically junk: the result is a
/// hint for the cleaning API.
pub fn identify_log(path: &std::path::Path) -> Option<LogInfo> {
    let mut reasons = Vec::new();
    let mut confidence = DetectionConfidence::Low;

    if let Some(info) = analyze_extension(path) {
        if info.class == ExtensionClass::Log {
            reasons.push(format!("log extension `.{}`", info.extension));
            confidence = confidence.max(info.confidence);
        }
    }

    if let Some(name) = path.file_name().map(|name| name.to_string_lossy()) {
        if let Some(reason) = log_name_reason(&name) {
            reasons.push(reason.to_string());
            confidence = confidence.max(DetectionConfidence::Medium);
        }
    }

    // Log directories anywhere in the path, e.g. /var/log or ~/Library/Logs.
    if let Some(component) = log_component(path) {
        reasons.push(format!("inside log directory `{component}`"));
        confidence = confidence.max(DetectionConfidence::Medium);
    }

    if reasons.is_empty() {
        None
    } else {
        Some(LogInfo {
            confidence,
            reasons,
        })
    }
}

/// First path component that names a log directory.
fn log_component(path: &std::path::Path) -> Option<String> {
    path.components().find_map(|component| match component {
        std::path::Component::Normal(name)
            if DirectoryClass::from_name(&name.to_string_lossy()) == DirectoryClass::Log =>
        {
            Some(name.to_string_lossy().into_owned())
        }
        _ => None,
    })
}

/// Name-based log file patterns, including rotated and compressed logs.
// The input is lowercased before comparison, so the case-sensitive
// extension checks are intentional.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn log_name_reason(name: &str) -> Option<&'static str> {
    let name = name.to_lowercase();

    if name.contains(".log.") {
        return Some("rotated or compressed log (`*.log.*`)");
    }
    if name.ends_with(".etl") {
        return Some("Windows event trace log (`.etl`)");
    }
    if name.ends_with(".evtx") {
        return Some("Windows event log (`.evtx`)");
    }

    None
}

/// Kind of application data a leftover lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeftoverKind {
    /// Configuration.
    Config,
    /// Cache.
    Cache,
    /// Application data.
    Data,
    /// Logs.
    Logs,
}

impl LeftoverKind {
    /// Short lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            LeftoverKind::Config => "config",
            LeftoverKind::Cache => "cache",
            LeftoverKind::Data => "data",
            LeftoverKind::Logs => "logs",
        }
    }
}

/// Evidence that a path belongs to an application's data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftoverInfo {
    /// Confidence that this is a *leftover*. Always low for now: a path
    /// alone cannot prove the application is uninstalled.
    pub confidence: DetectionConfidence,
    /// Kind of application data.
    pub kind: LeftoverKind,
    /// Application name derived from the first directory below the root.
    pub application: Option<String>,
    /// Reasons supporting the classification.
    pub reasons: Vec<String>,
}

/// Identify a path as living in an application data directory.
///
/// This is evidence, not proof: a path below `%APPDATA%` or `~/.config` may
/// belong to an installed application. Confirming a leftover requires
/// checking that the application is no longer installed, so confidence is
/// low. The result is a hint for the cleaning API.
pub fn identify_leftover(path: &std::path::Path) -> Option<LeftoverInfo> {
    classify_under_roots(path, &application_data_roots())
}

/// Application data roots for the current user and platform.
///
/// Each root is paired with the kind of data stored below it.
pub fn application_data_roots() -> Vec<(PathBuf, LeftoverKind)> {
    let mut roots = Vec::new();

    for (variable, kind) in [
        ("APPDATA", LeftoverKind::Config),
        ("LOCALAPPDATA", LeftoverKind::Data),
        ("PROGRAMDATA", LeftoverKind::Data),
    ] {
        if let Some(directory) = env_path(variable) {
            roots.push((directory, kind));
        }
    }

    if let Some(home) = env_path("HOME") {
        for (relative, kind) in [
            (".config", LeftoverKind::Config),
            (".cache", LeftoverKind::Cache),
            (".local/share", LeftoverKind::Data),
            (".local/state", LeftoverKind::Logs),
            ("Library/Application Support", LeftoverKind::Data),
            ("Library/Caches", LeftoverKind::Cache),
            ("Library/Preferences", LeftoverKind::Config),
            ("Library/Logs", LeftoverKind::Logs),
        ] {
            roots.push((home.join(relative), kind));
        }
    }

    roots
}

/// Classify `path` against explicit roots.
///
/// The root list is a parameter so the logic is host-independent and testable.
fn classify_under_roots(
    path: &std::path::Path,
    roots: &[(PathBuf, LeftoverKind)],
) -> Option<LeftoverInfo> {
    for (root, kind) in roots {
        let Ok(relative) = path.strip_prefix(root) else {
            continue;
        };

        // Walk the relative components: `..` or an unexpected root/prefix
        // means the path escapes the root.
        let mut application: Option<String> = None;
        for component in relative.components() {
            match component {
                std::path::Component::Normal(name) => {
                    if application.is_none() {
                        application = Some(name.to_string_lossy().into_owned());
                    }
                }
                std::path::Component::CurDir => {}
                _ => return None,
            }
        }

        // The root itself is not an application directory.
        let Some(application) = application else {
            continue;
        };

        // Temporary directories are handled by temporary identification.
        if application.eq_ignore_ascii_case("temp") || application.eq_ignore_ascii_case("tmp") {
            continue;
        }

        return Some(LeftoverInfo {
            confidence: DetectionConfidence::Low,
            kind: *kind,
            application: Some(application.clone()),
            reasons: vec![format!(
                "inside application {} directory `{}` for `{application}`",
                kind.label(),
                root.display()
            )],
        });
    }

    None
}

/// Read an environment variable as a path.
fn env_path(variable: &str) -> Option<PathBuf> {
    std::env::var_os(variable).map(PathBuf::from)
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
    /// Read metadata for `path`.
    ///
    /// Symbolic links are inspected, not followed.
    ///
    /// # Errors
    ///
    /// Returns an [`Error::Filesystem`](crate::error::Error::Filesystem)
    /// carrying the path when the file metadata cannot be read.
    pub fn from_path(path: &std::path::Path) -> crate::error::Result<Self> {
        use crate::error::IoResultExt;

        let metadata = path
            .symlink_metadata()
            .with_fs_context("read metadata", path)?;

        Ok(Self::from_metadata(path, &metadata))
    }

    /// Build metadata from an already-obtained [`std::fs::Metadata`].
    ///
    /// Avoids an extra filesystem call when the caller already has metadata,
    /// for example from a directory entry.
    pub fn from_metadata(path: &std::path::Path, metadata: &std::fs::Metadata) -> Self {
        let file_type = metadata.file_type();

        FileMetadata {
            path: path.to_path_buf(),
            size: metadata.len(),
            modified: metadata.modified().ok(),
            accessed: metadata.accessed().ok(),
            created: metadata.created().ok(),
            is_dir: file_type.is_dir(),
            is_symlink: file_type.is_symlink(),
            readonly: metadata.permissions().readonly(),
            usage_info: UsageInfo::default(),
        }
    }

    /// Read metadata for many paths.
    ///
    /// Each result is independent: a failure for one path does not stop
    /// collection, and results keep the input order.
    pub fn collect(
        paths: impl IntoIterator<Item = impl AsRef<std::path::Path>>,
    ) -> Vec<crate::error::Result<Self>> {
        paths
            .into_iter()
            .map(|path| Self::from_path(path.as_ref()))
            .collect()
    }

    /// Lowercased file extension, if any.
    pub fn extension(&self) -> Option<String> {
        self.path
            .extension()
            .map(|extension| extension.to_string_lossy().to_lowercase())
    }

    /// Age since the last modification, if the time is known.
    pub fn age(&self) -> Option<std::time::Duration> {
        self.modified
            .and_then(|modified| std::time::SystemTime::now().duration_since(modified).ok())
    }

    /// Whether the entry was modified longer than `age` ago.
    ///
    /// Unknown modification times are treated as not old.
    pub fn is_older_than(&self, age: std::time::Duration) -> bool {
        self.age().is_some_and(|actual| actual > age)
    }

    /// Whether this is an empty regular file.
    pub fn is_empty_file(&self) -> bool {
        self.size == 0 && !self.is_dir
    }

    /// Whether the file is larger than `threshold` bytes.
    pub fn is_larger_than(&self, threshold: u64) -> bool {
        self.size > threshold
    }

    /// Evidence that this entry is a temporary file, if any.
    ///
    /// The result is a hint for the cleaning API; nothing is deleted.
    pub fn identify_temporary(&self) -> Option<TemporaryInfo> {
        identify_temporary(&self.path)
    }

    /// Evidence that this entry is cache data, if any.
    ///
    /// The result is a hint for the cleaning API; nothing is deleted.
    pub fn identify_cache(&self) -> Option<CacheInfo> {
        identify_cache(&self.path)
    }

    /// Evidence that this entry is a log file, if any.
    ///
    /// The result is a hint for the cleaning API; nothing is deleted.
    pub fn identify_log(&self) -> Option<LogInfo> {
        identify_log(&self.path)
    }

    /// Evidence that this entry lives in an application data directory.
    ///
    /// The result is a hint for the cleaning API; nothing is deleted and the
    /// application may still be installed.
    pub fn identify_leftover(&self) -> Option<LeftoverInfo> {
        identify_leftover(&self.path)
    }

    /// Derive the analysis facts used by detection.
    pub fn analyze(&self) -> MetadataAnalysis {
        MetadataAnalysis {
            age: self.age(),
            empty: self.is_empty_file(),
            directory: self.is_dir,
            symlink: self.is_symlink,
            readonly: self.readonly,
            extension: self.extension(),
            extension_class: analyze_extension(&self.path).map(|info| info.class),
            directory_class: self.is_dir.then(|| DirectoryClass::classify(&self.path)),
            temporary: identify_temporary(&self.path).is_some(),
            cache: identify_cache(&self.path).is_some(),
            log: identify_log(&self.path).is_some(),
            leftover: identify_leftover(&self.path).map(|info| info.kind),
        }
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
    fn declarative_rules_parse_all_kinds() {
        let extension = JunkRule::parse("extension .tmp").expect("parse");
        assert!(extension.matches(Path::new("a.tmp"), 0));

        let name = JunkRule::parse("name Thumbs.db").expect("parse");
        assert!(name.matches(Path::new("dir/Thumbs.db"), 0));

        let prefix = JunkRule::parse("prefix ~").expect("parse");
        assert!(prefix.matches(Path::new("~draft.md"), 0));

        let suffix = JunkRule::parse("suffix .swp").expect("parse");
        assert!(suffix.matches(Path::new("file.swp"), 0));

        let contains = JunkRule::parse("contains crash").expect("parse");
        assert!(contains.matches(Path::new("app-crash.txt"), 0));

        let directory = JunkRule::parse("directory cache").expect("parse");
        assert!(directory.matches(Path::new("/home/u/.cache/x"), 0));

        let size = JunkRule::parse("size 10:20").expect("parse");
        assert!(size.matches(Path::new("x"), 15));
        assert!(!size.matches(Path::new("x"), 9));
    }

    #[test]
    fn declarative_rules_support_options() {
        let rule =
            JunkRule::parse("extension .tmp category=cache confidence=low exclude").expect("parse");

        assert_eq!(rule.category, JunkCategory::Cache);
        assert_eq!(rule.confidence, DetectionConfidence::Low);
        assert!(rule.negative);
    }

    #[test]
    fn declarative_rules_reject_invalid_input() {
        for line in [
            "bogus value",
            "extension",
            "extension .tmp category=nonsense",
            "extension .tmp confidence=extreme",
            "extension .tmp unknown=1",
            "extension .tmp freeform",
            "size nope",
            "size a:b",
        ] {
            assert!(JunkRule::parse(line).is_err(), "{line} must be rejected");
        }
    }

    #[test]
    fn rule_set_parses_configuration_text() {
        let text = "# comment\n\nextension .tmp confidence=high\ndirectory cache\n";
        let set = RuleSet::from_config(text).expect("parse");

        assert_eq!(set.rules().len(), 2);
        assert!(set.evaluate(Path::new("a.tmp"), 0).is_some());
        assert!(set.evaluate(Path::new("/home/u/.cache/x"), 0).is_some());
    }

    #[test]
    fn rule_set_config_errors_have_line_numbers() {
        let error = RuleSet::from_config("extension .tmp\nbogus value\n").expect_err("must fail");

        match error {
            Error::Config(message) => assert!(message.contains("line 2")),
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn rule_sets_merge() {
        let mut set = RuleSet::from_config("contains crash").expect("parse");
        set.merge(RuleSet::default());

        assert!(set.rules().len() > 1);
    }

    #[test]
    fn empty_rule_set_matches_nothing() {
        let set = RuleSet::new();
        assert!(set.evaluate(Path::new("anything.tmp"), 0).is_none());
        assert!(!set.matches_any(Path::new("anything.tmp"), 0));
    }

    /// Unique temp path for a test file.
    fn temp_file(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("opencleaner-{}-{name}", std::process::id()))
    }

    #[test]
    fn from_path_reads_basic_metadata() {
        let path = temp_file("meta.txt");
        std::fs::write(&path, b"hello").expect("write");

        let metadata = FileMetadata::from_path(&path).expect("metadata");

        assert_eq!(metadata.size, 5);
        assert_eq!(metadata.extension().as_deref(), Some("txt"));
        assert!(!metadata.is_dir);
        assert!(!metadata.is_symlink);
        assert!(metadata.age().is_some());

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn empty_files_are_detected() {
        let path = temp_file("empty.log");
        std::fs::write(&path, b"").expect("write");

        let metadata = FileMetadata::from_path(&path).expect("metadata");

        assert!(metadata.is_empty_file());
        let analysis = metadata.analyze();
        assert!(analysis.empty);
        assert!(!analysis.directory);

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn old_files_are_detected_by_modification_time() {
        let path = temp_file("old.log");
        let file = std::fs::File::create(&path).expect("create");

        let month_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 86_400);
        let times = std::fs::FileTimes::new().set_modified(month_ago);
        file.set_times(times).expect("set times");
        drop(file);

        let metadata = FileMetadata::from_path(&path).expect("metadata");

        assert!(metadata.is_older_than(std::time::Duration::from_secs(7 * 86_400)));
        assert!(!metadata.is_older_than(std::time::Duration::from_secs(365 * 86_400)));

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn size_helpers_work() {
        let path = temp_file("sized.bin");
        std::fs::write(&path, vec![0u8; 32]).expect("write");

        let metadata = FileMetadata::from_path(&path).expect("metadata");

        assert!(metadata.is_larger_than(31));
        assert!(!metadata.is_larger_than(32));

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn missing_paths_return_filesystem_error() {
        let path = temp_file("missing.txt");

        let error = FileMetadata::from_path(&path).expect_err("must fail");

        assert!(error.is_io());
        assert_eq!(error.path(), Some(path.as_path()));
    }

    #[test]
    fn metadata_collection_is_independent_per_path() {
        let base = temp_file("collect");
        std::fs::create_dir_all(&base).expect("create dir");
        let existing = base.join("exists.txt");
        std::fs::write(&existing, b"data").expect("write");
        let missing = base.join("missing.txt");

        let results = FileMetadata::collect([&existing, &missing]);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].as_ref().expect("existing path").size, 4);
        assert!(results[1].is_err(), "missing path reports its own error");

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn extension_is_lowercased() {
        let path = temp_file("DATA.TMP");
        std::fs::write(&path, b"x").expect("write");

        let metadata = FileMetadata::from_path(&path).expect("metadata");

        assert_eq!(metadata.extension().as_deref(), Some("tmp"));

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn metadata_can_be_built_from_existing_metadata() {
        let path = temp_file("reuse.txt");
        std::fs::write(&path, b"hello").expect("write");

        let raw = path.symlink_metadata().expect("raw metadata");
        let reused = FileMetadata::from_metadata(&path, &raw);
        let read = FileMetadata::from_path(&path).expect("metadata");

        assert_eq!(reused.path, read.path);
        assert_eq!(reused.size, read.size);
        assert_eq!(reused.is_dir, read.is_dir);
        assert_eq!(reused.is_symlink, read.is_symlink);
        assert_eq!(reused.readonly, read.readonly);
        assert_eq!(reused.extension(), read.extension());

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let target = temp_file("link-target.txt");
        let link = temp_file("link.txt");
        std::fs::write(&target, b"target").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let metadata = FileMetadata::from_path(&link).expect("metadata");

        assert!(metadata.is_symlink);
        assert!(metadata.analyze().symlink);

        std::fs::remove_file(&link).expect("cleanup link");
        std::fs::remove_file(&target).expect("cleanup target");
    }

    #[test]
    fn extension_classification_is_case_insensitive() {
        assert_eq!(ExtensionClass::classify(".TMP"), ExtensionClass::Temporary);
        assert_eq!(ExtensionClass::classify("LOG"), ExtensionClass::Log);
        assert_eq!(ExtensionClass::classify("Cache"), ExtensionClass::Cache);
        assert_eq!(ExtensionClass::classify("bak"), ExtensionClass::Backup);
        assert_eq!(ExtensionClass::classify("rs"), ExtensionClass::Other);
    }

    #[test]
    fn extension_classes_have_labels_and_confidence() {
        assert_eq!(ExtensionClass::Temporary.label(), "temporary");
        assert_eq!(
            ExtensionClass::Temporary.confidence(),
            DetectionConfidence::High
        );
        assert_eq!(
            ExtensionClass::Other.confidence(),
            DetectionConfidence::Low,
            "an unknown extension is never high confidence"
        );
    }

    #[test]
    fn analyze_extension_returns_none_without_extension() {
        assert!(analyze_extension(Path::new("README")).is_none());
        assert!(analyze_extension(Path::new("archive.tar.gz")).is_some());
    }

    #[test]
    fn analyze_extension_reports_class_and_confidence() {
        let info = analyze_extension(Path::new("/tmp/session.TMP")).expect("has extension");

        assert_eq!(info.extension, "tmp");
        assert_eq!(info.class, ExtensionClass::Temporary);
        assert_eq!(info.confidence, DetectionConfidence::High);

        let unknown = analyze_extension(Path::new("main.rs")).expect("has extension");
        assert_eq!(unknown.class, ExtensionClass::Other);
        assert_eq!(unknown.confidence, DetectionConfidence::Low);
    }

    #[test]
    fn metadata_analysis_includes_extension_class() {
        let path = temp_file("analysis.tmp");
        std::fs::write(&path, b"x").expect("write");

        let analysis = FileMetadata::from_path(&path).expect("metadata").analyze();

        assert_eq!(analysis.extension.as_deref(), Some("tmp"));
        assert_eq!(analysis.extension_class, Some(ExtensionClass::Temporary));
        assert_eq!(analysis.directory_class, None, "files are not directories");

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn directory_classification_is_case_insensitive() {
        assert_eq!(
            DirectoryClass::classify(Path::new("/var/TEMP")),
            DirectoryClass::Temporary
        );
        assert_eq!(
            DirectoryClass::classify(Path::new("/home/u/.cache")),
            DirectoryClass::Cache
        );
        assert_eq!(
            DirectoryClass::classify(Path::new("/var/log/")),
            DirectoryClass::Log
        );
        assert_eq!(
            DirectoryClass::classify(Path::new("/home/u/Documents")),
            DirectoryClass::Other
        );
    }

    #[test]
    fn directory_classes_have_confidence_and_junk_flag() {
        assert!(DirectoryClass::Temporary.is_junk());
        assert!(DirectoryClass::Cache.is_junk());
        assert!(!DirectoryClass::Other.is_junk());
        assert_eq!(
            DirectoryClass::Temporary.confidence(),
            DetectionConfidence::High
        );
        assert_eq!(DirectoryClass::Other.confidence(), DetectionConfidence::Low);
        assert_eq!(DirectoryClass::Cache.label(), "cache");
    }

    #[test]
    fn analyze_directory_explains_its_classification() {
        let temp = analyze_directory(Path::new("/tmp"));
        assert_eq!(temp.class, DirectoryClass::Temporary);
        assert!(temp.reason.contains("tmp"));

        let other = analyze_directory(Path::new("/home/u/projects"));
        assert_eq!(other.class, DirectoryClass::Other);
        assert!(other.reason.contains("projects"));
    }

    #[test]
    fn metadata_analysis_includes_directory_class() {
        let base = temp_file("dirs");
        let temp_dir = base.join("Temp");
        std::fs::create_dir_all(&temp_dir).expect("create dir");

        let analysis = FileMetadata::from_path(&temp_dir)
            .expect("metadata")
            .analyze();

        assert!(analysis.directory);
        assert_eq!(analysis.directory_class, Some(DirectoryClass::Temporary));

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn temporary_extension_identifies_temporary_files() {
        let info = identify_temporary(Path::new("/home/u/notes.tmp")).expect("identified");

        assert!(info.is_temporary());
        assert_eq!(info.confidence, DetectionConfidence::High);
        assert!(info.reasons.iter().any(|r| r.contains("tmp")));
    }

    #[test]
    fn temporary_name_markers_are_identified() {
        for name in ["~draft.md", "draft.md~", ".#lock", ".~lock.doc#"] {
            let info = identify_temporary(Path::new(name))
                .unwrap_or_else(|| panic!("{name} should be identified"));
            assert_eq!(info.confidence, DetectionConfidence::Medium);
        }
    }

    #[test]
    fn files_inside_temp_directories_are_identified() {
        let info = identify_temporary(Path::new("/tmp/data.bin")).expect("identified");

        assert_eq!(info.confidence, DetectionConfidence::Medium);
        assert!(
            info.reasons
                .iter()
                .any(|r| r.contains("temporary directory"))
        );
    }

    #[test]
    fn combined_evidence_raises_confidence() {
        let info = identify_temporary(Path::new("/tmp/session.tmp")).expect("identified");

        assert_eq!(info.confidence, DetectionConfidence::High);
        assert!(
            info.reasons.len() >= 2,
            "extension and directory both apply: {:?}",
            info.reasons
        );
    }

    #[test]
    fn ordinary_files_are_not_temporary() {
        assert!(identify_temporary(Path::new("/home/u/projects/main.rs")).is_none());
        assert!(identify_temporary(Path::new("/home/u/photo.jpg")).is_none());
    }

    #[test]
    fn real_files_are_identified_through_metadata() {
        let base = temp_file("tmpdir");
        let projects = base.join("projects");
        std::fs::create_dir_all(&projects).expect("create dir");

        let temp_path = base.join("session.tmp");
        std::fs::write(&temp_path, b"x").expect("write tmp");
        let ordinary_path = projects.join("notes.txt");
        std::fs::write(&ordinary_path, b"x").expect("write ordinary");

        let temp_metadata = FileMetadata::from_path(&temp_path).expect("metadata");
        assert!(temp_metadata.identify_temporary().is_some());
        assert!(temp_metadata.analyze().temporary);

        let ordinary_metadata = FileMetadata::from_path(&ordinary_path).expect("metadata");
        assert!(ordinary_metadata.identify_temporary().is_none());
        assert!(!ordinary_metadata.analyze().temporary);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn cache_extension_identifies_cache_files() {
        let info = identify_cache(Path::new("/home/u/app/data.cache")).expect("identified");

        assert!(info.is_cache());
        assert_eq!(info.confidence, DetectionConfidence::Medium);
        assert!(info.reasons.iter().any(|r| r.contains("cache")));
    }

    #[test]
    fn known_cache_file_names_are_identified() {
        for name in ["Thumbs.db", "IconCache.db", "thumbcache_256.db"] {
            let info = identify_cache(Path::new(name))
                .unwrap_or_else(|| panic!("{name} should be identified"));
            assert_eq!(info.confidence, DetectionConfidence::High);
        }

        assert!(identify_cache(Path::new("thumbcache_256.txt")).is_none());
    }

    #[test]
    fn files_inside_cache_directories_are_identified() {
        for path in [
            "/home/u/.cache/pip/http-v2/abc",
            "/var/cache/apt/pkg.deb",
            "/home/u/Library/Caches/com.example/data",
        ] {
            let info = identify_cache(Path::new(path))
                .unwrap_or_else(|| panic!("{path} should be identified"));
            assert_eq!(info.confidence, DetectionConfidence::Medium);
        }
    }

    #[test]
    fn ordinary_files_are_not_cache() {
        assert!(identify_cache(Path::new("/home/u/projects/main.rs")).is_none());
        assert!(identify_cache(Path::new("/home/u/Cascades/photo.jpg")).is_none());
        assert!(identify_cache(Path::new("/home/u/photos/cacheable.png")).is_none());
    }

    #[test]
    fn real_cache_file_is_identified_through_metadata() {
        let base = temp_file("cachedir");
        let cache_dir = base.join("Cache");
        std::fs::create_dir_all(&cache_dir).expect("create dir");
        let path = cache_dir.join("data.bin");
        std::fs::write(&path, b"x").expect("write");

        let metadata = FileMetadata::from_path(&path).expect("metadata");

        assert!(metadata.identify_cache().is_some());
        assert!(metadata.analyze().cache);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn log_extension_identifies_logs() {
        let info = identify_log(Path::new("/home/u/app/output.log")).expect("identified");

        assert!(info.is_log());
        assert_eq!(info.confidence, DetectionConfidence::Medium);
        assert!(info.reasons.iter().any(|r| r.contains("log")));
    }

    #[test]
    fn rotated_and_compressed_logs_are_identified() {
        for name in ["app.log.1", "app.log.gz", "error.log.old"] {
            let info = identify_log(Path::new(name))
                .unwrap_or_else(|| panic!("{name} should be identified"));
            assert_eq!(info.confidence, DetectionConfidence::Medium);
        }
    }

    #[test]
    fn files_inside_log_directories_are_identified() {
        for path in [
            "/var/log/syslog",
            "/home/u/Library/Logs/app/data",
            "/run/log/journal/x",
        ] {
            let info = identify_log(Path::new(path))
                .unwrap_or_else(|| panic!("{path} should be identified"));
            assert_eq!(info.confidence, DetectionConfidence::Medium);
        }
    }

    #[test]
    fn ordinary_files_are_not_logs() {
        assert!(identify_log(Path::new("/home/u/projects/main.rs")).is_none());
        assert!(identify_log(Path::new("/home/u/project/logs.txt")).is_none());
        assert!(identify_log(Path::new("/home/u/photo.jpg")).is_none());
    }

    #[test]
    fn real_log_file_is_identified_through_metadata() {
        let base = temp_file("logdir");
        let log_dir = base.join("Logs");
        std::fs::create_dir_all(&log_dir).expect("create dir");
        let path = log_dir.join("app.log");
        std::fs::write(&path, b"x").expect("write");

        let metadata = FileMetadata::from_path(&path).expect("metadata");

        assert!(metadata.identify_log().is_some());
        assert!(metadata.analyze().log);

        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    fn synthetic_roots() -> Vec<(PathBuf, LeftoverKind)> {
        vec![
            (PathBuf::from("/fake/home/.config"), LeftoverKind::Config),
            (PathBuf::from("/fake/home/.cache"), LeftoverKind::Cache),
            (
                PathBuf::from("/fake/home/Library/Application Support"),
                LeftoverKind::Data,
            ),
        ]
    }

    #[test]
    fn leftover_classification_reports_app_and_kind() {
        let roots = synthetic_roots();

        let config = classify_under_roots(
            Path::new("/fake/home/.config/SomeApp/settings.json"),
            &roots,
        )
        .expect("identified");
        assert_eq!(config.kind, LeftoverKind::Config);
        assert_eq!(config.application.as_deref(), Some("SomeApp"));
        assert_eq!(
            config.confidence,
            DetectionConfidence::Low,
            "a path alone cannot prove an application is uninstalled"
        );

        let cache = classify_under_roots(Path::new("/fake/home/.cache/SomeApp/data"), &roots)
            .expect("identified");
        assert_eq!(cache.kind, LeftoverKind::Cache);

        let data = classify_under_roots(
            Path::new("/fake/home/Library/Application Support/SomeApp/db"),
            &roots,
        )
        .expect("identified");
        assert_eq!(data.kind, LeftoverKind::Data);
    }

    #[test]
    fn leftover_root_itself_is_not_a_leftover() {
        let roots = synthetic_roots();
        assert!(classify_under_roots(Path::new("/fake/home/.config"), &roots).is_none());
    }

    #[test]
    fn temp_directories_are_not_leftovers() {
        let roots = synthetic_roots();
        assert!(classify_under_roots(Path::new("/fake/home/.config/Temp/data"), &roots).is_none());
        assert!(classify_under_roots(Path::new("/fake/home/.cache/tmp/x"), &roots).is_none());
    }

    #[test]
    fn unrelated_paths_are_not_leftovers() {
        let roots = synthetic_roots();

        assert!(classify_under_roots(Path::new("/fake/home/projects/x"), &roots).is_none());
        assert!(classify_under_roots(Path::new("/fake/home/.config-other/x"), &roots).is_none());
        assert!(
            classify_under_roots(
                &Path::new("/fake/home/.config").join("..").join("x"),
                &roots
            )
            .is_none()
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn real_appdata_path_is_identified() {
        if let Some(appdata) = env_path("APPDATA") {
            let path = appdata.join("OpenCleanerTestApp").join("settings.json");
            let info = identify_leftover(&path).expect("identified");
            assert_eq!(info.kind, LeftoverKind::Config);
            assert_eq!(info.application.as_deref(), Some("OpenCleanerTestApp"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn real_home_config_path_is_identified() {
        if let Some(home) = env_path("HOME") {
            let path = home.join(".config").join("opencleaner-test-app");
            let info = identify_leftover(&path).expect("identified");
            assert_eq!(info.kind, LeftoverKind::Config);
        }
    }
}
