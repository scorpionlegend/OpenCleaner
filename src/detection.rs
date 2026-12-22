//! Consolidated junk detection.
//!
//! [`Detector`] combines every evidence source - [`RuleSet`] rules, extension
//! classification, directory classification and the temporary/cache/log/
//! leftover identifiers - into a single categorized [`Detection`] with a
//! combined confidence.
//!
//! Detection never deletes anything, and it refuses system directories.

use crate::model::{DetectionConfidence, JunkCategory, JunkItem};
use crate::rules::{
    DirectoryClass, ExtensionClass, FileMetadata, RuleSet, analyze_directory, analyze_extension,
    identify_cache, identify_leftover, identify_log, identify_temporary,
};
use std::path::{Path, PathBuf};

/// A categorized detection decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Assigned category.
    pub category: JunkCategory,
    /// Combined confidence (the strongest evidence).
    pub confidence: DetectionConfidence,
    /// Supporting reasons, strongest evidence first.
    pub reasons: Vec<String>,
}

impl Detection {
    /// One-line summary, e.g. `temporary (high, 2 pieces of evidence)`.
    pub fn summary(&self) -> String {
        format!(
            "{} ({}, {} pieces of evidence)",
            self.category.label(),
            self.confidence.label(),
            self.reasons.len()
        )
    }

    /// Build a [`JunkItem`] for `path` from this detection.
    pub fn to_junk_item(&self, path: impl Into<PathBuf>, size: u64) -> JunkItem {
        JunkItem::new(
            path,
            self.category,
            self.confidence,
            self.reasons.join("; "),
        )
        .with_size(size)
    }
}

/// Combines rule and metadata evidence into categorized detections.
#[derive(Debug, Clone)]
pub struct Detector {
    rules: RuleSet,
}

impl Detector {
    /// Create a detector with a custom rule set.
    pub fn new(rules: RuleSet) -> Self {
        Detector { rules }
    }

    /// Create a detector with the built-in rule set.
    pub fn with_default_rules() -> Self {
        Detector::new(RuleSet::default())
    }

    /// The detector's rule set.
    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Add a rule.
    pub fn add_rule(&mut self, rule: crate::rules::JunkRule) {
        self.rules.add_rule(rule);
    }

    /// Detect junk for a path, reading its metadata when possible.
    ///
    /// Returns `None` when there is no evidence or the path is a protected
    /// system directory.
    pub fn detect(&self, path: impl AsRef<Path>) -> Option<Detection> {
        let path = path.as_ref();
        let metadata = FileMetadata::from_path(path).ok();
        self.detect_with_metadata(path, metadata.as_ref())
    }

    /// Detect junk from already-collected metadata.
    ///
    /// Returns `None` when there is no evidence or the path is a protected
    /// system directory.
    pub fn detect_metadata(&self, metadata: &FileMetadata) -> Option<Detection> {
        self.detect_with_metadata(&metadata.path, Some(metadata))
    }

    fn detect_with_metadata(
        &self,
        path: &Path,
        metadata: Option<&FileMetadata>,
    ) -> Option<Detection> {
        // Safety: never flag a protected system directory.
        if crate::platform::operations().is_system_dir(path) {
            return None;
        }

        let size = metadata.map_or(0, |metadata| metadata.size);
        let mut evidence: Vec<(JunkCategory, DetectionConfidence, String)> = Vec::new();

        if let Some(matched) = self.rules.evaluate(path, size) {
            evidence.push((matched.category, matched.confidence, matched.reason));
        }

        if let Some(info) = analyze_extension(path) {
            if info.class != ExtensionClass::Other {
                evidence.push((
                    category_for_extension(info.class),
                    info.confidence,
                    format!(
                        "extension `.{}` classified as {}",
                        info.extension,
                        info.class.label()
                    ),
                ));
            }
        }

        if metadata.is_some_and(|metadata| metadata.is_dir) {
            let directory = analyze_directory(path);
            if directory.class != DirectoryClass::Other {
                evidence.push((
                    category_for_directory(directory.class),
                    directory.confidence,
                    directory.reason,
                ));
            }
        }

        if let Some(info) = identify_temporary(path) {
            evidence.push((
                JunkCategory::Temporary,
                info.confidence,
                info.reasons.join("; "),
            ));
        }
        if let Some(info) = identify_cache(path) {
            evidence.push((
                JunkCategory::Cache,
                info.confidence,
                info.reasons.join("; "),
            ));
        }
        if let Some(info) = identify_log(path) {
            evidence.push((JunkCategory::Log, info.confidence, info.reasons.join("; ")));
        }
        if let Some(info) = identify_leftover(path) {
            evidence.push((
                JunkCategory::ApplicationLeftover,
                info.confidence,
                info.reasons.join("; "),
            ));
        }

        // Strongest evidence decides both category and confidence; earlier
        // evidence wins ties (rules first, then identifiers).
        if evidence.is_empty() {
            return None;
        }
        let mut best_index = 0;
        for (index, entry) in evidence.iter().enumerate() {
            if entry.1 > evidence[best_index].1 {
                best_index = index;
            }
        }
        let (category, confidence) = (evidence[best_index].0, evidence[best_index].1);

        let mut ordered = evidence;
        ordered.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        let reasons = ordered.into_iter().map(|(_, _, reason)| reason).collect();

        Some(Detection {
            category,
            confidence,
            reasons,
        })
    }
}

impl Default for Detector {
    fn default() -> Self {
        Detector::with_default_rules()
    }
}

/// Category for an extension class.
fn category_for_extension(class: ExtensionClass) -> JunkCategory {
    match class {
        ExtensionClass::Temporary => JunkCategory::Temporary,
        ExtensionClass::Cache => JunkCategory::Cache,
        ExtensionClass::Log => JunkCategory::Log,
        ExtensionClass::Backup | ExtensionClass::Other => JunkCategory::Other,
    }
}

/// Category for a directory class.
fn category_for_directory(class: DirectoryClass) -> JunkCategory {
    match class {
        DirectoryClass::Temporary => JunkCategory::Temporary,
        DirectoryClass::Cache => JunkCategory::Cache,
        DirectoryClass::Log => JunkCategory::Log,
        DirectoryClass::Other => JunkCategory::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir()
    }

    #[test]
    fn temporary_files_are_detected_with_high_confidence() {
        let detector = Detector::default();

        let detection = detector
            .detect(temp_dir().join("session.tmp"))
            .expect("temporary file is detected");

        assert_eq!(detection.category, JunkCategory::Temporary);
        assert_eq!(detection.confidence, DetectionConfidence::High);
        assert_ne!(detection.reasons.len(), 0);
    }

    #[test]
    fn ordinary_files_are_not_detected() {
        let detector = Detector::default();

        // Files in the OS temp directory are intentionally flagged, so use
        // ordinary-looking paths here.
        assert!(detector.detect("/home/user/projects/main.rs").is_none());
        assert!(detector.detect("photo.jpg").is_none());
    }

    #[test]
    fn cache_and_log_files_are_categorized() {
        let detector = Detector::default();

        let cache = detector
            .detect(temp_dir().join("app").join("data.cache"))
            .expect("cache file is detected");
        assert_eq!(cache.category, JunkCategory::Cache);

        let log = detector
            .detect(temp_dir().join("app").join("output.log"))
            .expect("log file is detected");
        assert_eq!(log.category, JunkCategory::Log);
    }

    #[test]
    fn system_directories_are_never_flagged() {
        let detector = Detector::default();

        #[cfg(target_os = "windows")]
        assert!(
            detector
                .detect(Path::new("C:\\Windows\\System32"))
                .is_none()
        );
        #[cfg(target_os = "linux")]
        assert!(detector.detect(Path::new("/usr")).is_none());
        #[cfg(target_os = "macos")]
        assert!(detector.detect(Path::new("/System")).is_none());
    }

    #[test]
    fn detection_works_without_rules() {
        let detector = Detector::new(RuleSet::new());

        let detection = detector
            .detect(temp_dir().join("only-evidence.tmp"))
            .expect("identification alone detects the file");
        assert_eq!(detection.category, JunkCategory::Temporary);
    }

    #[test]
    fn custom_rules_are_used() {
        let mut detector = Detector::new(RuleSet::new());
        detector.add_rule(crate::rules::JunkRule::new(
            "custom",
            "custom pattern",
            crate::rules::RulePattern::NameContains("crash".to_string()),
        ));

        assert!(
            detector
                .detect(temp_dir().join("app-crash-report.txt"))
                .is_some()
        );
    }

    #[test]
    fn detection_from_metadata_includes_size() {
        let path = temp_dir().join(format!("opencleaner-detection-{}.tmp", std::process::id()));
        std::fs::write(&path, vec![0u8; 16]).expect("write");

        let metadata = FileMetadata::from_path(&path).expect("metadata");
        let detector = Detector::default();

        let detection = detector.detect_metadata(&metadata).expect("detected");
        let item = detection.to_junk_item(&path, metadata.size);

        assert_eq!(item.size(), 16);
        assert_eq!(item.category(), detection.category);
        assert_eq!(item.path(), path.as_path());

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn summary_describes_the_detection() {
        let detector = Detector::default();
        let detection = detector
            .detect(temp_dir().join("session.tmp"))
            .expect("detected");

        let summary = detection.summary();
        assert!(summary.contains("temporary"));
        assert!(summary.contains("high"));
    }
}
