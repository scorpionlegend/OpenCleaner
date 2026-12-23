//! Shared data structures used across the engine, scanner, cleaner and plugins.
//!
//! These types form the common vocabulary of the crate: detection produces
//! [`JunkItem`]s collected in a [`ScanResult`], and cleaning produces a
//! [`CleaningReport`].

use crate::rules::FileMetadata;
use std::path::{Path, PathBuf};

/// How confident the detection engine is that an item is junk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DetectionConfidence {
    /// Uncertain; requires user review.
    Low,
    /// Matches a weaker rule or metadata pattern.
    Medium,
    /// Matches a strong rule.
    High,
}

impl DetectionConfidence {
    /// Short lowercase label, e.g. `"high"`.
    pub fn label(self) -> &'static str {
        match self {
            DetectionConfidence::Low => "low",
            DetectionConfidence::Medium => "medium",
            DetectionConfidence::High => "high",
        }
    }

    /// Parse a label (`low`, `medium`, `high`), case-insensitive.
    pub fn from_label(label: &str) -> Option<Self> {
        match label.to_lowercase().as_str() {
            "low" => Some(DetectionConfidence::Low),
            "medium" => Some(DetectionConfidence::Medium),
            "high" => Some(DetectionConfidence::High),
            _ => None,
        }
    }
}

/// Category of detected junk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JunkCategory {
    /// Temporary files.
    Temporary,
    /// Cache files.
    Cache,
    /// Log files.
    Log,
    /// Files left behind by applications.
    ApplicationLeftover,
    /// Residual data of removed software.
    Residual,
    /// Anything not covered by the other categories.
    Other,
}

impl JunkCategory {
    /// Parse a label (`temporary`, `cache`, ...), case-insensitive.
    pub fn from_label(label: &str) -> Option<Self> {
        match label.to_lowercase().as_str() {
            "temporary" => Some(JunkCategory::Temporary),
            "cache" => Some(JunkCategory::Cache),
            "log" => Some(JunkCategory::Log),
            "application-leftover" => Some(JunkCategory::ApplicationLeftover),
            "residual" => Some(JunkCategory::Residual),
            "other" => Some(JunkCategory::Other),
            _ => None,
        }
    }

    /// Short lowercase label, e.g. `"cache"`.
    pub fn label(self) -> &'static str {
        match self {
            JunkCategory::Temporary => "temporary",
            JunkCategory::Cache => "cache",
            JunkCategory::Log => "log",
            JunkCategory::ApplicationLeftover => "application-leftover",
            JunkCategory::Residual => "residual",
            JunkCategory::Other => "other",
        }
    }
}

/// A file or directory identified as potential junk.
///
/// A `JunkItem` never implies deletion: detection is separate from cleaning,
/// and removal requires explicit approval.
#[derive(Debug, Clone)]
pub struct JunkItem {
    path: PathBuf,
    category: JunkCategory,
    confidence: DetectionConfidence,
    reason: String,
    size: u64,
    metadata: Option<Box<FileMetadata>>,
}

impl JunkItem {
    /// Create a junk item without size information.
    pub fn new(
        path: impl Into<PathBuf>,
        category: JunkCategory,
        confidence: DetectionConfidence,
        reason: impl Into<String>,
    ) -> Self {
        JunkItem {
            path: path.into(),
            category,
            confidence,
            reason: reason.into(),
            size: 0,
            metadata: None,
        }
    }

    /// Set the item's size in bytes.
    #[must_use]
    pub fn with_size(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    /// Attach already-collected metadata to the item.
    ///
    /// This avoids re-reading the filesystem when the scanner already has the
    /// metadata.
    #[must_use]
    pub fn with_metadata(mut self, metadata: FileMetadata) -> Self {
        self.metadata = Some(Box::new(metadata));
        self
    }

    /// The item's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The item's category.
    pub fn category(&self) -> JunkCategory {
        self.category
    }

    /// The detection confidence.
    pub fn confidence(&self) -> DetectionConfidence {
        self.confidence
    }

    /// Human-readable reason for the classification.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The item's size in bytes (0 if unknown).
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The item's file metadata.
    ///
    /// Returns the metadata attached during scanning when available, and
    /// otherwise reads it from disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata is not cached and cannot be read.
    pub fn metadata(&self) -> crate::error::Result<FileMetadata> {
        match &self.metadata {
            Some(metadata) => Ok((**metadata).clone()),
            None => FileMetadata::from_path(&self.path),
        }
    }

    /// Whether metadata is already attached to this item.
    pub fn has_metadata(&self) -> bool {
        self.metadata.is_some()
    }
}

/// Outcome of a scan.
#[derive(Debug, Default)]
pub struct ScanResult {
    items: Vec<JunkItem>,
    scanned_entries: u64,
    files: u64,
    directories: u64,
    scanned_bytes: u64,
    errors: Vec<(PathBuf, String)>,
    error_count: u64,
    cancelled: bool,
}

/// Maximum number of scan errors kept in memory.
///
/// Further errors are counted but not stored, so a scan with millions of
/// failures cannot exhaust memory.
pub const MAX_RECORDED_SCAN_ERRORS: usize = 1_000;

impl ScanResult {
    /// Create an empty scan result.
    pub fn new() -> Self {
        ScanResult::default()
    }

    /// Add a detected item.
    pub fn push(&mut self, item: JunkItem) {
        self.items.push(item);
    }

    /// Record that `count` entries were visited.
    pub fn record_scanned(&mut self, count: u64) {
        self.scanned_entries += count;
    }

    /// Record a visited file of `size` bytes.
    pub fn record_file(&mut self, size: u64) {
        self.scanned_entries += 1;
        self.files += 1;
        self.scanned_bytes += size;
    }

    /// Record a visited directory.
    pub fn record_directory(&mut self) {
        self.scanned_entries += 1;
        self.directories += 1;
    }

    /// Record an error encountered while scanning `path`.
    pub fn record_error(&mut self, path: impl Into<PathBuf>, message: impl Into<String>) {
        self.error_count += 1;
        if self.errors.len() < MAX_RECORDED_SCAN_ERRORS {
            self.errors.push((path.into(), message.into()));
        }
    }

    /// The detected items.
    pub fn items(&self) -> &[JunkItem] {
        &self.items
    }

    /// Number of detected items.
    pub fn junk_count(&self) -> usize {
        self.items.len()
    }

    /// Total size of all detected items in bytes.
    pub fn total_size(&self) -> u64 {
        self.items.iter().map(JunkItem::size).sum()
    }

    /// Number of entries visited during the scan.
    pub fn scanned_entries(&self) -> u64 {
        self.scanned_entries
    }

    /// Errors encountered during the scan.
    pub fn errors(&self) -> &[(PathBuf, String)] {
        &self.errors
    }

    /// Total number of errors, including ones not recorded in detail.
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// Mark the scan as cancelled (partial results are kept).
    pub fn mark_cancelled(&mut self) {
        self.cancelled = true;
    }

    /// Merge another result into this one.
    ///
    /// Counters are summed, errors respect the recorded cap, and the
    /// cancelled flag is combined with OR.
    pub fn merge(&mut self, other: ScanResult) {
        self.items.extend(other.items);
        self.scanned_entries += other.scanned_entries;
        self.files += other.files;
        self.directories += other.directories;
        self.scanned_bytes += other.scanned_bytes;
        self.error_count += other.error_count;
        for error in other.errors {
            if self.errors.len() < MAX_RECORDED_SCAN_ERRORS {
                self.errors.push(error);
            }
        }
        self.cancelled |= other.cancelled;
    }

    /// Whether the scan was cancelled before completing.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Whether nothing was detected.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Aggregate storage statistics for this scan.
    pub fn storage(&self) -> StorageStats {
        StorageStats {
            entries: self.scanned_entries,
            files: self.files,
            directories: self.directories,
            scanned_bytes: self.scanned_bytes,
            matched_bytes: self.total_size(),
        }
    }

    /// Per-category counts and sizes, sorted by category label.
    pub fn category_breakdown(&self) -> Vec<(JunkCategory, usize, u64)> {
        let mut grouped: std::collections::BTreeMap<&'static str, (JunkCategory, usize, u64)> =
            std::collections::BTreeMap::new();

        for item in &self.items {
            let entry = grouped
                .entry(item.category().label())
                .or_insert((item.category(), 0, 0));
            entry.1 += 1;
            entry.2 += item.size();
        }

        grouped.into_values().collect()
    }

    /// One-line summary, e.g. `2 junk items (1.5 KiB) of 10 entries scanned`.
    pub fn summary_line(&self) -> String {
        format!(
            "{} junk items ({}) of {} entries scanned",
            self.junk_count(),
            format_bytes(self.total_size()),
            self.scanned_entries
        )
    }

    /// Multi-line, human-readable report.
    pub fn report(&self) -> String {
        use std::fmt::Write;

        let mut report = String::new();
        let state = if self.cancelled {
            "cancelled"
        } else {
            "complete"
        };
        let _ = writeln!(report, "Scan {state}");
        let _ = writeln!(
            report,
            "  entries: {} ({} files, {} directories)",
            self.scanned_entries, self.files, self.directories
        );
        let _ = writeln!(report, "  scanned: {}", format_bytes(self.scanned_bytes));
        let _ = writeln!(
            report,
            "  junk: {} items, {} ({:.1}% of scanned bytes)",
            self.junk_count(),
            format_bytes(self.total_size()),
            self.storage().reclaimable_ratio() * 100.0
        );

        for (category, count, size) in self.category_breakdown() {
            let _ = writeln!(
                report,
                "    - {}: {} items, {}",
                category.label(),
                count,
                format_bytes(size)
            );
        }

        if self.error_count > 0 {
            let _ = writeln!(report, "  errors: {}", self.error_count);
            for (path, message) in self.errors.iter().take(10) {
                let _ = writeln!(report, "    - {}: {message}", path.display());
            }
            if self.error_count > 10 {
                let _ = writeln!(report, "    ... and {} more", self.error_count - 10);
            }
        }

        report
    }
}

impl std::fmt::Display for ScanResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.summary_line())
    }
}

/// Format a byte count as a human-readable string, e.g. `1.5 MiB`.
///
/// Uses binary units (1 KiB = 1024 B).
// Precision loss is irrelevant for a human-readable size.
#[allow(clippy::cast_precision_loss)]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Aggregate storage statistics for a scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageStats {
    /// Visited entries (files, directories and skipped entries).
    pub entries: u64,
    /// Visited files.
    pub files: u64,
    /// Visited directories.
    pub directories: u64,
    /// Bytes of all visited files.
    pub scanned_bytes: u64,
    /// Bytes of detected junk items.
    pub matched_bytes: u64,
}

impl StorageStats {
    /// Share of scanned bytes that are reclaimable, in `0.0..=1.0`.
    ///
    /// Returns `0.0` when nothing was scanned.
    // A ratio is approximate by nature; f64 precision is sufficient.
    #[allow(clippy::cast_precision_loss)]
    pub fn reclaimable_ratio(&self) -> f64 {
        if self.scanned_bytes == 0 {
            0.0
        } else {
            self.matched_bytes as f64 / self.scanned_bytes as f64
        }
    }

    /// Whether no entry was visited.
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
}

/// Progress of an in-flight scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanProgress {
    /// Entries visited so far.
    pub scanned: u64,
    /// Items matched so far.
    pub matched: u64,
    /// Bytes of matched items so far.
    pub bytes: u64,
}

/// A single cleaned (or, in dry-run mode, simulated) item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanedItem {
    /// Path that was (or would be) removed.
    pub path: PathBuf,
    /// Size in bytes.
    pub size: u64,
}

/// Category of a cleaning failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureKind {
    /// The target is locked or in use.
    Locked,
    /// Insufficient permissions, or a path refused by safety policy.
    PermissionDenied,
    /// The target no longer exists.
    NotFound,
    /// A directory could not be removed because it is not empty.
    DirectoryNotEmpty,
    /// Any other error.
    Other,
}

impl FailureKind {
    /// Short lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            FailureKind::Locked => "locked",
            FailureKind::PermissionDenied => "permission-denied",
            FailureKind::NotFound => "not-found",
            FailureKind::DirectoryNotEmpty => "directory-not-empty",
            FailureKind::Other => "other",
        }
    }

    /// Whether retrying the operation may succeed.
    pub fn is_retryable(self) -> bool {
        matches!(self, FailureKind::Locked)
    }
}

/// Why an approved item could not be cleaned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleaningFailure {
    /// Path that could not be cleaned.
    pub path: PathBuf,
    /// Category of the failure.
    pub kind: FailureKind,
    /// Reason for the failure.
    pub reason: String,
}

/// Outcome of a cleaning pass.
#[derive(Debug, Default)]
pub struct CleaningReport {
    removed: Vec<CleanedItem>,
    skipped: u64,
    failures: Vec<CleaningFailure>,
    dry_run: bool,
}

impl CleaningReport {
    /// Create an empty report. `dry_run` records whether removals were only
    /// simulated.
    pub fn new(dry_run: bool) -> Self {
        CleaningReport {
            dry_run,
            ..CleaningReport::default()
        }
    }

    /// Record a removed (or simulated) item.
    pub fn push_removed(&mut self, item: CleanedItem) {
        self.removed.push(item);
    }

    /// Record a failed removal.
    pub fn push_failure(&mut self, failure: CleaningFailure) {
        self.failures.push(failure);
    }

    /// Record `count` skipped items (not approved, excluded, ...).
    pub fn record_skipped(&mut self, count: u64) {
        self.skipped += count;
    }

    /// The removed (or simulated) items.
    pub fn removed(&self) -> &[CleanedItem] {
        &self.removed
    }

    /// Number of removed items.
    pub fn items_removed(&self) -> usize {
        self.removed.len()
    }

    /// Total bytes freed (or that would be freed).
    pub fn space_freed(&self) -> u64 {
        self.removed.iter().map(|item| item.size).sum()
    }

    /// Number of skipped items.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// Failed removals.
    pub fn failures(&self) -> &[CleaningFailure] {
        &self.failures
    }

    /// Whether any removal failed.
    pub fn has_failures(&self) -> bool {
        !self.failures.is_empty()
    }

    /// Failures grouped by kind, ordered by count (descending).
    pub fn failure_kinds(&self) -> Vec<(FailureKind, usize)> {
        let mut grouped: std::collections::BTreeMap<&'static str, (FailureKind, usize)> =
            std::collections::BTreeMap::new();
        for failure in &self.failures {
            let entry = grouped
                .entry(failure.kind.label())
                .or_insert((failure.kind, 0));
            entry.1 += 1;
        }

        let mut summary: Vec<(FailureKind, usize)> = grouped.into_values().collect();
        summary.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        summary
    }

    /// Number of failures that may succeed when retried.
    pub fn retryable_failures(&self) -> usize {
        self.failures
            .iter()
            .filter(|failure| failure.kind.is_retryable())
            .count()
    }

    /// Whether the report describes a dry run.
    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }

    /// Human-readable summary.
    pub fn summary(&self) -> String {
        format!(
            "{} {} items ({} bytes), {} skipped, {} failed",
            if self.dry_run {
                "would remove"
            } else {
                "removed"
            },
            self.items_removed(),
            self.space_freed(),
            self.skipped,
            self.failures.len()
        )
    }

    /// Whether the pass completed without failures.
    pub fn is_success(&self) -> bool {
        self.failures.is_empty()
    }

    /// Number of processed operations (removed + failed).
    pub fn processed(&self) -> usize {
        self.removed.len() + self.failures.len()
    }

    /// Multi-line, human-readable report.
    pub fn report(&self) -> String {
        use std::fmt::Write;

        let mut report = String::new();
        let mode = if self.dry_run {
            "Cleaning preview (dry run)"
        } else {
            "Cleaning report"
        };
        let _ = writeln!(report, "{mode}");
        let _ = writeln!(
            report,
            "  {}: {} items, {}",
            if self.dry_run {
                "would remove"
            } else {
                "removed"
            },
            self.items_removed(),
            format_bytes(self.space_freed())
        );
        let _ = writeln!(report, "  skipped: {}", self.skipped);
        let _ = writeln!(
            report,
            "  failed: {} ({} retryable)",
            self.failures.len(),
            self.retryable_failures()
        );

        for (kind, count) in self.failure_kinds() {
            let _ = writeln!(report, "    - {}: {}", kind.label(), count);
        }

        for failure in self.failures.iter().take(10) {
            let _ = writeln!(
                report,
                "    - {} [{}]: {}",
                failure.path.display(),
                failure.kind.label(),
                failure.reason
            );
        }
        if self.failures.len() > 10 {
            let _ = writeln!(report, "    ... and {} more", self.failures.len() - 10);
        }

        report
    }
}

impl std::fmt::Display for CleaningReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.summary())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_and_category_are_ordered_and_labelled() {
        assert!(DetectionConfidence::Low < DetectionConfidence::Medium);
        assert!(DetectionConfidence::Medium < DetectionConfidence::High);
        assert_eq!(DetectionConfidence::High.label(), "high");
        assert_eq!(JunkCategory::Cache.label(), "cache");
    }

    #[test]
    fn scan_result_aggregates_items() {
        let mut result = ScanResult::new();
        assert!(result.is_empty());

        result.push(
            JunkItem::new(
                "/tmp/a.tmp",
                JunkCategory::Temporary,
                DetectionConfidence::High,
                "temporary file",
            )
            .with_size(100),
        );
        result.push(
            JunkItem::new(
                "/tmp/b.log",
                JunkCategory::Log,
                DetectionConfidence::Medium,
                "log file",
            )
            .with_size(50),
        );
        result.record_scanned(10);
        result.record_error("/tmp/locked", "permission denied");

        assert_eq!(result.junk_count(), 2);
        assert_eq!(result.total_size(), 150);
        assert_eq!(result.scanned_entries(), 10);
        assert_eq!(result.errors().len(), 1);
        assert!(!result.is_empty());
    }

    #[test]
    fn cleaning_report_tracks_removals_and_failures() {
        let mut report = CleaningReport::new(true);
        report.push_removed(CleanedItem {
            path: PathBuf::from("/tmp/a.tmp"),
            size: 100,
        });
        report.push_failure(CleaningFailure {
            path: PathBuf::from("/tmp/locked"),
            kind: FailureKind::Locked,
            reason: "file locked".to_string(),
        });
        report.record_skipped(3);

        assert!(report.is_dry_run());
        assert_eq!(report.items_removed(), 1);
        assert_eq!(report.space_freed(), 100);
        assert_eq!(report.skipped(), 3);
        assert_eq!(report.failures().len(), 1);
        assert!(report.summary().starts_with("would remove 1 items"));
    }

    #[test]
    fn default_scan_progress_is_zero() {
        assert_eq!(
            ScanProgress::default(),
            ScanProgress {
                scanned: 0,
                matched: 0,
                bytes: 0
            }
        );
    }

    #[test]
    fn junk_item_caches_metadata() {
        let missing = PathBuf::from("/definitely/missing/opencleaner");
        let item = JunkItem::new(
            &missing,
            JunkCategory::Other,
            DetectionConfidence::Low,
            "test",
        );
        assert!(!item.has_metadata());
        assert!(
            item.metadata().is_err(),
            "uncached metadata of a missing path fails"
        );

        let base = std::env::temp_dir().join(format!("opencleaner-model-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("create dir");
        let file = base.join("cached.txt");
        std::fs::write(&file, b"x").expect("write");
        let metadata = FileMetadata::from_path(&file).expect("metadata");

        let cached = JunkItem::new(&file, JunkCategory::Other, DetectionConfidence::Low, "test")
            .with_metadata(metadata);
        assert!(cached.has_metadata());

        std::fs::remove_file(&file).expect("remove file");
        // The cached metadata stays available after the file is gone.
        assert!(cached.metadata().is_ok());

        std::fs::remove_dir(&base).expect("cleanup");
    }

    #[test]
    fn storage_statistics_aggregate_entries() {
        let mut result = ScanResult::new();
        result.record_file(100);
        result.record_file(50);
        result.record_directory();
        result.push(
            JunkItem::new(
                "/tmp/a.tmp",
                JunkCategory::Temporary,
                DetectionConfidence::High,
                "x",
            )
            .with_size(100),
        );

        let stats = result.storage();

        assert_eq!(stats.entries, 3);
        assert_eq!(stats.files, 2);
        assert_eq!(stats.directories, 1);
        assert_eq!(stats.scanned_bytes, 150);
        assert_eq!(stats.matched_bytes, 100);
        assert!((stats.reclaimable_ratio() - 100.0 / 150.0).abs() < f64::EPSILON);
        assert!(!stats.is_empty());
    }

    #[test]
    fn storage_ratio_of_empty_scan_is_zero() {
        let stats = ScanResult::new().storage();

        assert!(stats.is_empty());
        assert_eq!(stats.reclaimable_ratio(), 0.0);
    }

    #[test]
    fn scan_errors_are_bounded_but_counted() {
        let mut result = ScanResult::new();
        let total = MAX_RECORDED_SCAN_ERRORS + 5;

        for index in 0..total {
            result.record_error(format!("/tmp/f{index}"), "denied");
        }

        assert_eq!(result.errors().len(), MAX_RECORDED_SCAN_ERRORS);
        assert_eq!(result.error_count(), u64::try_from(total).unwrap());
        assert!(result.report().contains(&format!("errors: {total}")));
    }

    #[test]
    fn merge_combines_results() {
        let mut left = ScanResult::new();
        left.record_file(10);
        left.record_error("/tmp/a", "denied");
        left.push(
            JunkItem::new(
                "/tmp/a.tmp",
                JunkCategory::Temporary,
                DetectionConfidence::High,
                "x",
            )
            .with_size(10),
        );

        let mut right = ScanResult::new();
        right.record_file(20);
        right.record_directory();
        right.record_error("/tmp/b", "denied");
        right.mark_cancelled();

        left.merge(right);

        let stats = left.storage();
        assert_eq!(stats.entries, 3);
        assert_eq!(stats.files, 2);
        assert_eq!(stats.directories, 1);
        assert_eq!(stats.scanned_bytes, 30);
        assert_eq!(left.junk_count(), 1);
        assert_eq!(left.error_count(), 2);
        assert!(left.is_cancelled(), "cancelled is OR-ed");
    }

    fn populated_report(dry_run: bool) -> CleaningReport {
        let mut report = CleaningReport::new(dry_run);
        report.push_removed(CleanedItem {
            path: PathBuf::from("/tmp/a.tmp"),
            size: 1024,
        });
        report.push_failure(CleaningFailure {
            path: PathBuf::from("/tmp/locked"),
            kind: FailureKind::Locked,
            reason: "file is locked or in use".to_string(),
        });
        report.record_skipped(2);
        report
    }

    #[test]
    fn report_contains_removals_kinds_and_paths() {
        let report = populated_report(false).report();

        assert!(report.starts_with("Cleaning report"));
        assert!(report.contains("removed: 1 items"));
        assert!(report.contains("1.0 KiB"));
        assert!(report.contains("skipped: 2"));
        assert!(report.contains("failed: 1 (1 retryable)"));
        assert!(report.contains("locked: 1"));
        assert!(report.contains("/tmp/locked"));
        assert!(report.contains("[locked]"));
    }

    #[test]
    fn dry_run_report_is_labelled_as_preview() {
        let report = populated_report(true).report();

        assert!(report.starts_with("Cleaning preview"));
        assert!(report.contains("would remove"));
    }

    #[test]
    fn report_helpers_summarize_state() {
        let report = populated_report(false);

        assert!(!report.is_success());
        assert_eq!(report.processed(), 2);
        assert_eq!(report.to_string(), report.summary());

        let empty = CleaningReport::new(false);
        assert!(empty.is_success());
        assert_eq!(empty.processed(), 0);
    }

    #[test]
    fn long_failure_lists_are_truncated() {
        let mut report = CleaningReport::new(false);
        for index in 0..12 {
            report.push_failure(CleaningFailure {
                path: PathBuf::from(format!("/tmp/f{index}")),
                kind: FailureKind::Other,
                reason: "error".to_string(),
            });
        }

        let rendered = report.report();
        assert!(rendered.contains("... and 2 more"));
        assert!(
            !rendered.contains("/tmp/f11"),
            "only the first 10 are listed"
        );
    }

    #[test]
    fn format_bytes_uses_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
        assert!(format_bytes(u64::MAX).ends_with("TiB"));
    }

    fn populated_result() -> ScanResult {
        let mut result = ScanResult::new();
        result.record_file(300);
        result.record_directory();
        result.push(
            JunkItem::new(
                "/tmp/a.tmp",
                JunkCategory::Temporary,
                DetectionConfidence::High,
                "temporary",
            )
            .with_size(100),
        );
        result.push(
            JunkItem::new(
                "/tmp/b.tmp",
                JunkCategory::Temporary,
                DetectionConfidence::High,
                "temporary",
            )
            .with_size(50),
        );
        result.push(
            JunkItem::new(
                "/tmp/c.cache",
                JunkCategory::Cache,
                DetectionConfidence::Medium,
                "cache",
            )
            .with_size(25),
        );
        result.record_error("/tmp/locked", "permission denied");
        result
    }

    #[test]
    fn category_breakdown_is_sorted_and_aggregated() {
        let breakdown = populated_result().category_breakdown();

        assert_eq!(
            breakdown,
            vec![
                (JunkCategory::Cache, 1, 25),
                (JunkCategory::Temporary, 2, 150),
            ]
        );
    }

    #[test]
    fn report_contains_totals_breakdown_and_errors() {
        let report = populated_result().report();

        assert!(report.starts_with("Scan complete"));
        assert!(report.contains("junk: 3 items"));
        assert!(report.contains("temporary: 2 items"));
        assert!(report.contains("cache: 1 items"));
        assert!(report.contains("errors: 1"));
        assert!(report.contains("/tmp/locked"));
        assert!(report.contains("175 B"));
    }

    #[test]
    fn cancelled_report_is_labelled() {
        let mut result = populated_result();
        result.mark_cancelled();

        assert!(result.report().starts_with("Scan cancelled"));
    }

    #[test]
    fn display_is_a_one_line_summary() {
        let rendered = populated_result().to_string();

        assert!(rendered.contains("3 junk items"));
        assert!(rendered.contains("entries scanned"));
        assert!(!rendered.contains('\n'));
    }
}
